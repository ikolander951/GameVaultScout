from __future__ import annotations

import base64
import contextlib
import ctypes
import email.utils
import fnmatch
import math
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from dataclasses import dataclass, field
from typing import Callable, Iterator, Mapping, Optional

from app_paths import APP_VERSION

HONEST_USER_AGENT = f"GameVaultScout/{APP_VERSION}"
EASE_BACK_CLEAN_THRESHOLD = 20
TIMEOUT_BACKOFF_THRESHOLD = 2
DEFAULT_JITTER_RATIO = 0.20

BLOCK_STATUS_CODES = frozenset({401, 403, 451})
BACKOFF_STATUS_CODES = frozenset({429, 503})
_DPAPI_PREFIX = "dpapi:"
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class SiteCrawlError(RuntimeError):
    """Base error for site-level crawl policy violations or HTTP blocks."""


class SiteBlockedError(SiteCrawlError):
    """Raised when a remote site blocks GameVault Scout (e.g. HTTP 401/403/451)."""


class RestrictedItemError(SiteBlockedError):
    """Raised when an Internet Archive item is restricted and should fail fast."""


class RobotsDisallowedError(SiteBlockedError):
    """Raised when a site's robots.txt disallows fetching the target URL."""


# ---------------------------------------------------------------------------
# Windows DPAPI Cookie Encryption (never persist cookies in plain text)
# ---------------------------------------------------------------------------

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _dpapi_available() -> bool:
    return os.name == "nt" and hasattr(ctypes, "windll")


def protect_cookie(plaintext: str) -> str:
    """Encrypt a cookie string using Windows DPAPI (CurrentUser scope)."""
    if not plaintext:
        return ""
    if plaintext.startswith(_DPAPI_PREFIX):
        return plaintext
    if not _dpapi_available():
        raise RuntimeError(
            "Windows DPAPI is unavailable on this platform; refusing to store cookies in plain text."
        )

    raw = plaintext.encode("utf-8")
    buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    in_blob = _DATA_BLOB(len(raw), buf)
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "GameVaultScout Site Cookie",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("Windows DPAPI CryptProtectData failed.")
    try:
        encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)
    return _DPAPI_PREFIX + base64.b64encode(encrypted).decode("ascii")


def unprotect_cookie(protected: str) -> str:
    """Decrypt a DPAPI-protected cookie string."""
    if not protected:
        return ""
    if not protected.startswith(_DPAPI_PREFIX):
        # Refuse to silently treat arbitrary unencrypted payloads as DPAPI blobs
        return ""
    if not _dpapi_available():
        return ""

    try:
        encrypted = base64.b64decode(protected[len(_DPAPI_PREFIX) :], validate=True)
    except Exception:
        return ""
    if not encrypted:
        return ""

    buf = (ctypes.c_ubyte * len(encrypted)).from_buffer_copy(encrypted)
    in_blob = _DATA_BLOB(len(encrypted), buf)
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        return ""
    try:
        decrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)
    return decrypted.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Normalization, Header Sanitization & Pattern Matching
# ---------------------------------------------------------------------------

def normalize_host(host_or_url: str) -> str:
    """Normalize a hostname or full URL into a lowercase host without port."""
    raw = (host_or_url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname or ""
    else:
        parsed = urllib.parse.urlparse("https://" + raw.lstrip("/"))
        host = parsed.hostname or ""
    return host.strip(".").lower()


def sanitize_headers(headers: Optional[Mapping[str, str]]) -> dict[str, str]:
    """Return custom headers with User-Agent and Cookie stripped (no UA spoofing)."""
    cleaned: dict[str, str] = {}
    if not headers:
        return cleaned
    for key, val in headers.items():
        k = str(key).strip()
        v = str(val).strip()
        if not k or not v:
            continue
        low = k.lower()
        if low in ("user-agent", "cookie"):
            continue
        cleaned[k] = v
    return cleaned


def normalize_extensions(exts: Optional[list[str]]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in exts or []:
        tok = str(raw).strip().lower()
        if not tok:
            continue
        if not tok.startswith("."):
            tok = "." + tok
        if tok not in seen:
            seen.add(tok)
            result.append(tok)
    return result


def _pattern_matches_url(pattern: str, url: str) -> bool:
    pat = (pattern or "").strip()
    if not pat:
        return False
    # Treat patterns containing regex tokens as regex; fall back to glob/substring
    try:
        if any(ch in pat for ch in ("^", "$", "[", "]", "(", ")", "+", "|", "\\")):
            return re.search(pat, url, re.IGNORECASE) is not None
    except re.error:
        pass
    if "*" in pat or "?" in pat:
        return fnmatch.fnmatch(url.lower(), pat.lower())
    return pat.lower() in url.lower()


# ---------------------------------------------------------------------------
# SiteProfile & Registry
# ---------------------------------------------------------------------------

@dataclass
class SiteProfile:
    host: str
    max_concurrent_downloads: int = 2
    request_delay_ms: int = 500
    jitter_ratio: float = DEFAULT_JITTER_RATIO
    max_retries: int = 3
    backoff_base_ms: int = 1000
    backoff_max_ms: int = 60_000
    timeout_s: int = 25
    max_crawl_depth: int = 2
    include_patterns: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    file_extensions: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    cookies: str = ""
    adaptive_mode: bool = True
    respect_robots_txt: bool = True
    builtin: bool = False

    def __post_init__(self) -> None:
        self.host = normalize_host(self.host) if self.host else ""
        self.max_concurrent_downloads = max(1, min(16, int(self.max_concurrent_downloads)))
        self.request_delay_ms = max(0, min(300_000, int(self.request_delay_ms)))
        self.jitter_ratio = max(0.0, min(0.5, float(self.jitter_ratio)))
        self.max_retries = max(0, min(10, int(self.max_retries)))
        self.backoff_base_ms = max(100, min(120_000, int(self.backoff_base_ms)))
        self.backoff_max_ms = max(self.backoff_base_ms, min(600_000, int(self.backoff_max_ms)))
        self.timeout_s = max(5, min(300, int(self.timeout_s)))
        self.max_crawl_depth = max(0, min(10, int(self.max_crawl_depth)))
        self.include_patterns = [str(p).strip() for p in (self.include_patterns or []) if str(p).strip()]
        self.exclude_patterns = [str(p).strip() for p in (self.exclude_patterns or []) if str(p).strip()]
        self.file_extensions = normalize_extensions(self.file_extensions)
        self.headers = sanitize_headers(self.headers)
        self.cookies = str(self.cookies or "").strip()
        self.adaptive_mode = bool(self.adaptive_mode)
        self.respect_robots_txt = bool(self.respect_robots_txt)
        self.builtin = bool(self.builtin)

    def url_matches_filters(self, url: str) -> bool:
        if any(_pattern_matches_url(pat, url) for pat in self.exclude_patterns):
            return False
        if self.include_patterns:
            return any(_pattern_matches_url(pat, url) for pat in self.include_patterns)
        return True

    def extension_allowed(self, path_or_name: str) -> bool:
        if not self.file_extensions:
            return True
        low = (path_or_name or "").lower()
        return any(low.endswith(ext) for ext in self.file_extensions)

    def build_request_headers(self, extra_headers: Optional[Mapping[str, str]] = None) -> dict[str, str]:
        """Build final HTTP headers with honest User-Agent, sanitized custom headers, and cookies."""
        merged: dict[str, str] = {
            "Accept-Language": "en-US,en;q=0.9",
        }
        merged.update(sanitize_headers(self.headers))
        if extra_headers:
            for k, v in extra_headers.items():
                key = str(k).strip()
                val = str(v).strip()
                if not key or not val:
                    continue
                if key.lower() == "user-agent":
                    continue
                merged[key] = val
        # Honest User-Agent is always enforced and cannot be overridden
        merged["User-Agent"] = HONEST_USER_AGENT
        if self.cookies:
            existing_cookie = merged.get("Cookie", "").strip()
            if existing_cookie:
                merged["Cookie"] = f"{self.cookies}; {existing_cookie}"
            else:
                merged["Cookie"] = self.cookies
        return merged

    def to_config_dict(
        self,
        protect_fn: Callable[[str], str] = protect_cookie,
    ) -> dict:
        data: dict = {
            "max_concurrent_downloads": self.max_concurrent_downloads,
            "request_delay_ms": self.request_delay_ms,
            "jitter_ratio": self.jitter_ratio,
            "max_retries": self.max_retries,
            "backoff_base_ms": self.backoff_base_ms,
            "backoff_max_ms": self.backoff_max_ms,
            "timeout_s": self.timeout_s,
            "max_crawl_depth": self.max_crawl_depth,
            "include_patterns": list(self.include_patterns),
            "exclude_patterns": list(self.exclude_patterns),
            "file_extensions": list(self.file_extensions),
            "headers": sanitize_headers(self.headers),
            "adaptive_mode": self.adaptive_mode,
            "respect_robots_txt": self.respect_robots_txt,
        }
        if self.cookies:
            data["cookies_dpapi"] = protect_fn(self.cookies)
        else:
            data["cookies_dpapi"] = ""
        return data

    @classmethod
    def from_config_dict(
        cls,
        host: str,
        raw: Mapping[str, object],
        builtin: bool = False,
        unprotect_fn: Callable[[str], str] = unprotect_cookie,
    ) -> "SiteProfile":
        base = BUILTIN_SITE_PROFILES.get(normalize_host(host))
        defaults = base.to_config_dict(protect_fn=lambda _: "") if base else {}
        merged = {**defaults, **(dict(raw) if isinstance(raw, Mapping) else {})}

        cookies_plain = ""
        dpapi_blob = str(merged.get("cookies_dpapi") or "").strip()
        if dpapi_blob:
            cookies_plain = unprotect_fn(dpapi_blob)

        return cls(
            host=host,
            max_concurrent_downloads=int(merged.get("max_concurrent_downloads", 2)),
            request_delay_ms=int(merged.get("request_delay_ms", 500)),
            jitter_ratio=float(merged.get("jitter_ratio", DEFAULT_JITTER_RATIO)),
            max_retries=int(merged.get("max_retries", 3)),
            backoff_base_ms=int(merged.get("backoff_base_ms", 1000)),
            backoff_max_ms=int(merged.get("backoff_max_ms", 60_000)),
            timeout_s=int(merged.get("timeout_s", 25)),
            max_crawl_depth=int(merged.get("max_crawl_depth", 2)),
            include_patterns=list(merged.get("include_patterns") or []),
            exclude_patterns=list(merged.get("exclude_patterns") or []),
            file_extensions=list(merged.get("file_extensions") or []),
            headers=dict(merged.get("headers") or {}),
            cookies=cookies_plain,
            adaptive_mode=bool(merged.get("adaptive_mode", True)),
            respect_robots_txt=bool(merged.get("respect_robots_txt", True)),
            builtin=builtin or (normalize_host(host) in BUILTIN_SITE_PROFILES),
        )


def default_site_profile(host: str = "") -> SiteProfile:
    return SiteProfile(
        host=normalize_host(host),
        max_concurrent_downloads=2,
        request_delay_ms=500,
        max_retries=3,
        backoff_base_ms=1000,
        backoff_max_ms=60_000,
        timeout_s=25,
        max_crawl_depth=2,
        adaptive_mode=True,
        respect_robots_txt=True,
        builtin=False,
    )


BUILTIN_SITE_PROFILES: dict[str, SiteProfile] = {
    "archive.org": SiteProfile(
        host="archive.org",
        max_concurrent_downloads=2,
        request_delay_ms=1000,
        max_retries=3,
        backoff_base_ms=1000,
        backoff_max_ms=60_000,
        timeout_s=30,
        max_crawl_depth=2,
        adaptive_mode=True,
        respect_robots_txt=True,
        builtin=True,
    ),
}


class SiteProfileManager:
    """Manages built-in and user-configured per-site crawl profiles."""

    def __init__(self, profiles: Optional[Mapping[str, SiteProfile]] = None) -> None:
        self._lock = threading.RLock()
        self._profiles: dict[str, SiteProfile] = {}
        for host, prof in BUILTIN_SITE_PROFILES.items():
            self._profiles[host] = SiteProfile(**prof.__dict__)
        if profiles:
            for host, prof in profiles.items():
                norm = normalize_host(host or prof.host)
                if not norm:
                    continue
                prof_copy = SiteProfile(**{**prof.__dict__, "host": norm, "builtin": norm in BUILTIN_SITE_PROFILES})
                self._profiles[norm] = prof_copy

    def list_profiles(self) -> list[SiteProfile]:
        with self._lock:
            return [self._profiles[k] for k in sorted(self._profiles.keys())]

    def get_exact(self, host_or_url: str) -> Optional[SiteProfile]:
        norm = normalize_host(host_or_url)
        with self._lock:
            return self._profiles.get(norm)

    def get_profile_for_url(self, host_or_url: str) -> SiteProfile:
        """Resolve the most specific SiteProfile matching the host or any parent domain."""
        norm = normalize_host(host_or_url)
        if not norm:
            return default_site_profile("")
        with self._lock:
            parts = norm.split(".")
            for idx in range(len(parts)):
                candidate = ".".join(parts[idx:])
                if candidate in self._profiles:
                    return self._profiles[candidate]
        return default_site_profile(norm)

    def set_profile(self, profile: SiteProfile) -> SiteProfile:
        norm = normalize_host(profile.host)
        if not norm:
            raise ValueError("Hostname cannot be empty.")
        stored = SiteProfile(**{**profile.__dict__, "host": norm, "builtin": norm in BUILTIN_SITE_PROFILES})
        with self._lock:
            self._profiles[norm] = stored
        return stored

    def remove_profile(self, host: str) -> bool:
        norm = normalize_host(host)
        with self._lock:
            if norm in BUILTIN_SITE_PROFILES:
                # Reset built-in profile back to factory defaults
                self._profiles[norm] = SiteProfile(**BUILTIN_SITE_PROFILES[norm].__dict__)
                return True
            return self._profiles.pop(norm, None) is not None

    def to_config_dict(
        self,
        protect_fn: Callable[[str], str] = protect_cookie,
    ) -> dict[str, dict]:
        with self._lock:
            return {
                host: self._profiles[host].to_config_dict(protect_fn=protect_fn)
                for host in sorted(self._profiles.keys())
            }

    @classmethod
    def from_config_dict(
        cls,
        raw: Optional[Mapping[str, object]],
        unprotect_fn: Callable[[str], str] = unprotect_cookie,
    ) -> "SiteProfileManager":
        mgr = cls()
        if not isinstance(raw, Mapping):
            return mgr
        for host, entry in raw.items():
            norm = normalize_host(str(host))
            if not norm or not isinstance(entry, Mapping):
                continue
            prof = SiteProfile.from_config_dict(
                norm,
                entry,
                builtin=(norm in BUILTIN_SITE_PROFILES),
                unprotect_fn=unprotect_fn,
            )
            mgr.set_profile(prof)
        return mgr


# ---------------------------------------------------------------------------
# Internet Archive Fast-Fail Detection
# ---------------------------------------------------------------------------

_IA_RESTRICTED_BODY_MARKERS = (
    "item not available",
    "item is not available",
    "this item is only available to logged-in users",
    "only available to logged-in users",
    "must be logged in to access",
    "log in to access this item",
    "this item is restricted",
    "item cannot be downloaded",
    '"access-restricted-item": "true"',
    '"access-restricted-item":"true"',
    "available for borrowing",
    "lending library",
)


def is_archive_org_host(host_or_url: str) -> bool:
    host = normalize_host(host_or_url)
    return host == "archive.org" or host.endswith(".archive.org")


def check_archive_org_restricted(
    url: str,
    status_code: int,
    headers: Optional[Mapping[str, str]] = None,
    body_snippet: str = "",
    final_url: str = "",
) -> Optional[str]:
    """Return a clear restricted-item message if an archive.org response is restricted, else None."""
    if not (is_archive_org_host(url) or is_archive_org_host(final_url)):
        return None

    hdrs_low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if hdrs_low.get("x-archive-access-restricted", "").strip().lower() in ("1", "true", "yes"):
        return "Internet Archive restricted item: server marked this item as access-restricted."

    if final_url:
        parsed_final = urllib.parse.urlparse(final_url)
        if "/account/login" in (parsed_final.path or "").lower():
            return "Internet Archive restricted item: access requires an authorized account login."

    if status_code in (401, 403):
        return (
            f"Internet Archive restricted item (HTTP {status_code}): "
            "this item requires login or special access and will not be retried."
        )

    low_body = (body_snippet or "")[:16384].lower()
    for marker in _IA_RESTRICTED_BODY_MARKERS:
        if marker in low_body:
            return (
                "Internet Archive restricted item: this item is restricted or unavailable "
                "for direct download and will not be retried."
            )
    return None


# ---------------------------------------------------------------------------
# Retry-After, Backoff Maths & Adaptive Host Controller
# ---------------------------------------------------------------------------

def parse_retry_after(header_value: Optional[str], now_ts: Optional[float] = None) -> Optional[float]:
    """Parse HTTP Retry-After (delta-seconds or HTTP-date) into non-negative seconds."""
    if header_value is None:
        return None
    raw = str(header_value).strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        if math.isfinite(secs):
            return max(0.0, secs)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt is not None:
            now = time.time() if now_ts is None else now_ts
            return max(0.0, dt.timestamp() - now)
    except Exception:
        pass
    return None


def apply_jitter_ms(
    delay_ms: int,
    jitter_ratio: float = DEFAULT_JITTER_RATIO,
    rng: Optional[random.Random] = None,
) -> int:
    if delay_ms <= 0 or jitter_ratio <= 0:
        return max(0, int(delay_ms))
    r = rng if rng is not None else random
    factor = r.uniform(1.0 - jitter_ratio, 1.0 + jitter_ratio)
    return max(0, int(round(delay_ms * factor)))


def compute_backoff_delay_ms(
    attempt: int,
    base_ms: int,
    max_ms: int = 60_000,
    retry_after_s: Optional[float] = None,
    jitter_ratio: float = DEFAULT_JITTER_RATIO,
    rng: Optional[random.Random] = None,
) -> int:
    """Compute exponential retry backoff in ms with jitter, always honouring Retry-After."""
    exp_ms = min(max_ms, max(0, int(base_ms)) * (2 ** max(0, int(attempt))))
    jittered = apply_jitter_ms(exp_ms, jitter_ratio=jitter_ratio, rng=rng)
    if retry_after_s is not None and retry_after_s > 0:
        retry_after_ms = int(math.ceil(retry_after_s * 1000.0))
        return max(jittered, retry_after_ms)
    return jittered


@dataclass
class AdaptiveHostState:
    host_key: str
    base_delay_ms: int
    current_delay_ms: int
    max_delay_ms: int
    base_concurrency: int
    current_concurrency: int
    adaptive_mode: bool = True
    clean_streak: int = 0
    consecutive_timeouts: int = 0
    last_retry_after_s: Optional[float] = None
    next_allowed_at: float = 0.0
    backed_off: bool = False
    active_downloads: int = 0


class AdaptiveHostController:
    """Thread-safe adaptive rate-limiter & concurrency tracker per site profile host."""

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        rng: Optional[random.Random] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._states: dict[str, AdaptiveHostState] = {}
        self._clock = clock
        self._wall_clock = wall_clock
        self._rng = rng

    @staticmethod
    def _state_key(host_or_url: str, profile: SiteProfile) -> str:
        return profile.host or normalize_host(host_or_url) or "default"

    def get_state(self, host_or_url: str, profile: SiteProfile) -> AdaptiveHostState:
        key = self._state_key(host_or_url, profile)
        with self._lock:
            st = self._states.get(key)
            if st is None:
                st = AdaptiveHostState(
                    host_key=key,
                    base_delay_ms=profile.request_delay_ms,
                    current_delay_ms=profile.request_delay_ms,
                    max_delay_ms=max(profile.backoff_max_ms, profile.request_delay_ms * 16, 60_000),
                    base_concurrency=profile.max_concurrent_downloads,
                    current_concurrency=profile.max_concurrent_downloads,
                    adaptive_mode=profile.adaptive_mode,
                )
                self._states[key] = st
            else:
                # Sync baseline settings if user edited the site profile
                st.base_delay_ms = profile.request_delay_ms
                st.base_concurrency = profile.max_concurrent_downloads
                st.max_delay_ms = max(profile.backoff_max_ms, profile.request_delay_ms * 16, 60_000)
                st.adaptive_mode = profile.adaptive_mode
                if not st.backed_off:
                    st.current_delay_ms = profile.request_delay_ms
                    st.current_concurrency = profile.max_concurrent_downloads
                else:
                    st.current_delay_ms = max(st.current_delay_ms, profile.request_delay_ms)
                    st.current_concurrency = min(st.current_concurrency, profile.max_concurrent_downloads)
            return st

    def _trigger_backoff_locked(
        self,
        st: AdaptiveHostState,
        retry_after_s: Optional[float] = None,
    ) -> None:
        now = self._clock()
        st.last_retry_after_s = retry_after_s
        if st.adaptive_mode:
            seed_delay = st.current_delay_ms if st.current_delay_ms > 0 else max(st.base_delay_ms, 500)
            st.current_delay_ms = min(st.max_delay_ms, seed_delay * 2)
            st.current_concurrency = 1
            st.clean_streak = 0
            st.backed_off = True

        wait_s = st.current_delay_ms / 1000.0
        if retry_after_s is not None:
            wait_s = max(wait_s, retry_after_s)
        st.next_allowed_at = max(st.next_allowed_at, now + wait_s)

    def record_rate_limit(
        self,
        host_or_url: str,
        profile: SiteProfile,
        status_code: int,
        retry_after_header: Optional[str] = None,
    ) -> tuple[AdaptiveHostState, Optional[float]]:
        """Handle HTTP 429/503: double delay, drop concurrency to 1, and honour Retry-After."""
        _ = status_code
        retry_after_s = parse_retry_after(retry_after_header, now_ts=self._wall_clock())
        with self._lock:
            st = self.get_state(host_or_url, profile)
            st.consecutive_timeouts = 0
            self._trigger_backoff_locked(st, retry_after_s=retry_after_s)
            return st, retry_after_s

    def record_timeout(self, host_or_url: str, profile: SiteProfile) -> AdaptiveHostState:
        """Track request timeouts; on repeated timeouts (>=2), trigger adaptive backoff."""
        with self._lock:
            st = self.get_state(host_or_url, profile)
            st.consecutive_timeouts += 1
            st.clean_streak = 0
            if st.consecutive_timeouts >= TIMEOUT_BACKOFF_THRESHOLD:
                self._trigger_backoff_locked(st, retry_after_s=None)
            return st

    def record_success(self, host_or_url: str, profile: SiteProfile) -> AdaptiveHostState:
        """Record a clean response; after 20 clean requests, ease delay & concurrency back."""
        with self._lock:
            st = self.get_state(host_or_url, profile)
            st.consecutive_timeouts = 0
            st.last_retry_after_s = None
            if st.backed_off and st.adaptive_mode:
                st.clean_streak += 1
                if st.clean_streak >= EASE_BACK_CLEAN_THRESHOLD:
                    st.clean_streak = 0
                    st.current_delay_ms = max(st.base_delay_ms, st.current_delay_ms // 2)
                    st.current_concurrency = min(st.base_concurrency, st.current_concurrency + 1)
                    if (
                        st.current_delay_ms <= st.base_delay_ms
                        and st.current_concurrency >= st.base_concurrency
                    ):
                        st.current_delay_ms = st.base_delay_ms
                        st.current_concurrency = st.base_concurrency
                        st.backed_off = False
                    self._cond.notify_all()
            return st

    def wait_for_request_slot(
        self,
        host_or_url: str,
        profile: SiteProfile,
        min_delay_ms: int = 0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> float:
        """Pace outgoing requests with adaptive delay + jitter and Retry-After gate."""
        with self._lock:
            st = self.get_state(host_or_url, profile)
            now = self._clock()
            wait_until = st.next_allowed_at
            effective_delay_ms = max(st.current_delay_ms, int(min_delay_ms))
            jittered_s = apply_jitter_ms(effective_delay_ms, profile.jitter_ratio, rng=self._rng) / 1000.0
            sleep_s = max(0.0, wait_until - now)
            # Reserve next request slot after this one finishes waiting
            st.next_allowed_at = max(now, wait_until) + jittered_s

        if sleep_s > 0:
            sleep_fn(sleep_s)
        return sleep_s

    @contextlib.contextmanager
    def acquire_download_slot(self, host_or_url: str, profile: SiteProfile) -> Iterator[AdaptiveHostState]:
        """Context manager enforcing dynamic per-host max concurrent downloads."""
        with self._cond:
            st = self.get_state(host_or_url, profile)
            while st.active_downloads >= max(1, st.current_concurrency):
                self._cond.wait(timeout=0.5)
                st = self.get_state(host_or_url, profile)
            st.active_downloads += 1
        try:
            yield st
        finally:
            with self._cond:
                st = self.get_state(host_or_url, profile)
                st.active_downloads = max(0, st.active_downloads - 1)
                self._cond.notify_all()

    def format_status(self, host_or_url: str, profile: SiteProfile) -> str:
        """Format live per-site crawl parameters for the Scout status bar."""
        with self._lock:
            st = self.get_state(host_or_url, profile)
            mode_txt = "adaptive" if st.adaptive_mode else "fixed"
            if st.backed_off and st.adaptive_mode:
                extra = f"backoff · {st.clean_streak}/{EASE_BACK_CLEAN_THRESHOLD} clean"
                if st.last_retry_after_s is not None:
                    extra += f" · Retry-After {st.last_retry_after_s:.0f}s"
                mode_txt = extra
            robots_txt = "on" if profile.respect_robots_txt else "off"
            return (
                f"Site: {st.host_key} · Delay: {st.current_delay_ms} ms ({mode_txt}) · "
                f"Concurrency: {st.current_concurrency} · robots.txt: {robots_txt}"
            )


# ---------------------------------------------------------------------------
# robots.txt Policy Cache
# ---------------------------------------------------------------------------

class RobotsPolicyCache:
    """Caches parsed robots.txt policies per origin using the honest GameVaultScout UA."""

    def __init__(
        self,
        fetcher: Optional[Callable[[str, int], Optional[str]]] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._cache: dict[str, Optional[urllib.robotparser.RobotFileParser]] = {}
        self._fetcher = fetcher

    @staticmethod
    def _default_fetch(robots_url: str, timeout_s: int) -> Optional[str]:
        req = urllib.request.Request(
            robots_url,
            headers={"User-Agent": HONEST_USER_AGENT},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=min(10, timeout_s)) as resp:
                if getattr(resp, "status", 200) >= 400:
                    return None
                return resp.read(256 * 1024).decode("utf-8", errors="replace")
        except urllib.error.HTTPError:
            return None
        except Exception:
            return None

    def _get_parser(self, url: str, timeout_s: int) -> Optional[urllib.robotparser.RobotFileParser]:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None
        origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        with self._lock:
            if origin in self._cache:
                return self._cache[origin]

        robots_url = f"{origin}/robots.txt"
        fetch_fn = self._fetcher or self._default_fetch
        text = fetch_fn(robots_url, timeout_s)
        parser: Optional[urllib.robotparser.RobotFileParser] = None
        if text is not None:
            parser = urllib.robotparser.RobotFileParser()
            parser.set_url(robots_url)
            parser.parse(text.splitlines())

        with self._lock:
            self._cache[origin] = parser
        return parser

    def check_url(self, url: str, profile: SiteProfile) -> tuple[bool, Optional[float]]:
        """Return (allowed, crawl_delay_seconds)."""
        if not profile.respect_robots_txt:
            return True, None
        parser = self._get_parser(url, profile.timeout_s)
        if parser is None:
            return True, None
        allowed = bool(parser.can_fetch(HONEST_USER_AGENT, url))
        delay_raw = parser.crawl_delay(HONEST_USER_AGENT)
        crawl_delay = float(delay_raw) if delay_raw is not None else None
        return allowed, crawl_delay

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
