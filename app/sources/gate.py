from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
import urllib.parse
import urllib.robotparser
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Mapping, Optional

from app_paths import GITHUB_REPO
from site_profiles import (
    BACKOFF_STATUS_CODES,
    BLOCK_STATUS_CODES,
    HONEST_USER_AGENT,
    AdaptiveHostController,
    RestrictedItemError,
    RobotsDisallowedError,
    RobotsPolicyCache,
    SiteBlockedError,
    SiteProfile,
    SiteProfileManager,
    check_archive_org_restricted,
    compute_backoff_delay_ms,
    parse_retry_after,
    sanitize_headers,
)

try:
    from curl_cffi import requests as _http_client
except ImportError:  # pragma: no cover
    try:
        import requests as _http_client  # type: ignore[no-redef]
    except ImportError:  # pragma: no cover
        _http_client = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from .registry import SourceRegistry, SourceSpec

LEGAL_SOURCES_USER_AGENT = f"{HONEST_USER_AGENT} (+https://github.com/{GITHUB_REPO})"
MAX_REDIRECTS = 5
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_FORBIDDEN_DISCOVERY_ONLY_PATH_RE = re.compile(
    r"(?:^|/)(?:download|file|checkout)(?:/|$)", re.IGNORECASE
)
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class SourceNotAllowedError(RuntimeError):
    """Raised when a URL or host violates the bundled legal-source allowlist."""


class DownloadNotPermitted(SourceNotAllowedError):
    """Raised when automated download is forbidden for a source (e.g. discovery-only)."""


def _get_header_ci(headers: Optional[Mapping[str, str]], key: str) -> Optional[str]:
    if not headers:
        return None
    target = key.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return None


def _close_response(resp: object) -> None:
    close_fn = getattr(resp, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _is_timeout_exception(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return True
    msg = str(exc).lower()
    return "timed out" in msg or "timeout" in msg


def normalize_strict_host(url: str) -> str:
    """
    Validate an HTTPS URL and return its exact normalized ASCII/IDNA host.

    Rules (non-negotiable):
    - Scheme must be 'https' only.
    - Reject userinfo (user@host), whitespace/control chars, backslashes in authority.
    - Reject IP literals (IPv4, IPv6, numeric/hex/octal IPv4).
    - Reject any port other than absent or explicit 443.
    - Normalize lowercase, IDNA, strip explicit :443 port and single trailing dot.
    """
    if not isinstance(url, str):
        raise SourceNotAllowedError("URL must be a string.")
    raw = url.strip()
    if not raw or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
        raise SourceNotAllowedError(f"Malformed URL rejected: {url!r}")

    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        raise SourceNotAllowedError(f"Invalid URL syntax: {url!r}") from exc

    if parsed.scheme.lower() != "https":
        raise SourceNotAllowedError(f"Only https:// URLs are permitted (got {parsed.scheme!r}): {url}")

    netloc = parsed.netloc
    if not netloc:
        raise SourceNotAllowedError(f"URL is missing host: {url}")
    if "\\" in netloc:
        raise SourceNotAllowedError(f"Backslash in URL authority is forbidden: {url}")
    if "@" in netloc or parsed.username is not None or parsed.password is not None:
        raise SourceNotAllowedError(f"URL userinfo (user@host) is forbidden: {url}")

    # Validate port syntax if present (only absent or explicit 443 is permitted for HTTPS)
    try:
        port = parsed.port
    except ValueError as exc:
        raise SourceNotAllowedError(f"Invalid port in URL: {url}") from exc
    if port is not None and port != 443:
        raise SourceNotAllowedError(f"Non-standard HTTPS port {port} is forbidden: {url}")

    # Reject bracketed IPv6 literals immediately
    host_port = netloc
    if host_port.startswith("[") or "]" in host_port:
        raise SourceNotAllowedError(f"IP literal hosts are forbidden: {url}")

    # Extract host before optional :port
    if ":" in host_port:
        raw_host, raw_port = host_port.rsplit(":", 1)
        if raw_port != "443" or port != 443:
            raise SourceNotAllowedError(f"Non-standard or invalid HTTPS port in URL: {url}")
    else:
        raw_host = host_port

    if not raw_host:
        raise SourceNotAllowedError(f"Empty hostname in URL: {url}")

    # Strip at most one trailing dot (FQDN root); reject double dots or leading dot
    if raw_host.endswith("."):
        raw_host = raw_host[:-1]
    if not raw_host or raw_host.startswith(".") or raw_host.endswith(".") or ".." in raw_host:
        raise SourceNotAllowedError(f"Malformed hostname in URL: {url}")

    # Reject IP literals before IDNA conversion
    try:
        ipaddress.ip_address(raw_host)
    except ValueError:
        pass
    else:
        raise SourceNotAllowedError(f"IP literal hosts are forbidden: {url}")

    # Normalize via IDNA -> lowercase ASCII
    try:
        ascii_host = raw_host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise SourceNotAllowedError(f"Invalid IDNA hostname in URL: {url}") from exc

    # Re-check IP literal after IDNA
    try:
        ipaddress.ip_address(ascii_host)
    except ValueError:
        pass
    else:
        raise SourceNotAllowedError(f"IP literal hosts are forbidden: {url}")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise SourceNotAllowedError(f"Unqualified hostname is forbidden: {url}")

    # Reject octal/hex/decimal IPv4 encodings (all numeric labels or numeric TLD)
    if all(_NUMERIC_LABEL_RE.match(lbl) for lbl in labels) or _NUMERIC_LABEL_RE.match(labels[-1]):
        raise SourceNotAllowedError(f"Numeric/IP-like hostname is forbidden: {url}")

    for lbl in labels:
        if not _HOST_LABEL_RE.match(lbl):
            raise SourceNotAllowedError(f"Invalid DNS label in hostname: {url}")

    return ascii_host


def _extract_param_key(token: str) -> str:
    key_raw = token.split("=", 1)[0]
    return urllib.parse.unquote(key_raw).strip().lower()


def _has_forbidden_query_param(url: str, forbidden: frozenset[str]) -> Optional[str]:
    if not forbidden:
        return None
    parsed = urllib.parse.urlparse(url)
    # 1. Standard query string parameters (handles both & and ; separated params)
    if parsed.query:
        for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in forbidden:
                return k
        for part in re.split(r"[&;]", parsed.query):
            if not part:
                continue
            k = _extract_param_key(part)
            if k in forbidden:
                return k

    # 2. URL path parameters parsed by urlparse (e.g. /files/gba;show_restricted=1)
    if parsed.params:
        for part in re.split(r"[;&]", parsed.params):
            if not part:
                continue
            k = _extract_param_key(part)
            if k in forbidden:
                return k

    # 3. Path matrix parameters on any earlier segment (raw or percent-encoded ';')
    if parsed.path:
        for path_variant in (parsed.path, urllib.parse.unquote(parsed.path)):
            if ";" not in path_variant:
                continue
            for seg in path_variant.split("/"):
                if ";" not in seg:
                    continue
                _, param_tail = seg.split(";", 1)
                for part in re.split(r"[;&]", param_tail):
                    if not part:
                        continue
                    k = _extract_param_key(part)
                    if k in forbidden:
                        return k
    return None


class AllowlistGate:
    """Enforces bundled per-source host, scheme, query, and discovery-only gates."""

    def __init__(self, registry: "SourceRegistry") -> None:
        self._registry = registry

    @property
    def registry(self) -> "SourceRegistry":
        return self._registry

    def check_host_for_spec(self, url: str, spec: "SourceSpec") -> str:
        """Validate URL against a SourceSpec and return normalized host, or raise."""
        if not spec.enabled:
            raise SourceNotAllowedError(f"Source '{spec.id}' is disabled.")

        host = normalize_strict_host(url)

        # Reject non-canonical raw trailing-dot/lookalike evasion if it fails exact host match
        # after normalization (note: normalize_strict_host strips trailing dot & lowercases)
        allowed_host = host in spec.hosts or any(
            pat.fullmatch(host) is not None for pat in spec.compiled_host_patterns
        )
        if not allowed_host:
            raise SourceNotAllowedError(
                f"Host '{host}' is not on the allowlist for source '{spec.id}'."
            )

        # Enforce forbidden query params (e.g. PDRoms show_restricted)
        bad_param = _has_forbidden_query_param(url, spec.forbid_query_params)
        if bad_param is not None:
            raise SourceNotAllowedError(
                f"Query parameter '{bad_param}' is forbidden for source '{spec.id}'."
            )

        # Enforce discovery-only path guard (e.g. itch.io must never request /download/ or /file/)
        if spec.kind == "feed_discovery_only" or not spec.allow_automated_download:
            parsed_path = urllib.parse.urlsplit(url).path or ""
            if _FORBIDDEN_DISCOVERY_ONLY_PATH_RE.search(parsed_path):
                raise DownloadNotPermitted(
                    f"Source '{spec.id}' is discovery-only; path '{parsed_path}' is not permitted."
                )

        return host

    def check(self, url: str, source_id: str) -> str:
        """Gate a URL for `source_id`. Returns normalized host or raises SourceNotAllowedError."""
        spec = self._registry.get(source_id)
        if spec is None:
            raise SourceNotAllowedError(f"Unknown legal source: {source_id!r}")
        return self.check_host_for_spec(url, spec)


def _append_query_params(url: str, params: Optional[Mapping[str, object]]) -> str:
    if not params:
        return url
    parsed = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    extra: list[tuple[str, str]] = []
    for k, v in params.items():
        if isinstance(v, (list, tuple)):
            for item in v:
                extra.append((str(k), str(item)))
        elif v is not None:
            extra.append((str(k), str(v)))
    query = urllib.parse.urlencode(existing + extra, doseq=True)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment))


_ROBOTS_MAX_BYTES = 512 * 1024
_ROBOTS_FAIL_CLOSED_BACKOFF_S = 60.0
_ROBOTS_FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_ROBOTS_GROUP_DIRECTIVES = frozenset({
    "allow",
    "disallow",
    "crawl-delay",
    "request-rate",
    "visit-time",
    "clean-param",
    "noindex",
})
_ROBOTS_GLOBAL_DIRECTIVES = frozenset({
    "sitemap",
    "host",
    "content-signal",
    "content-usage",
    "comment",
})


def _read_robots_response_text(resp: object) -> str:
    """Strictly decode a robots.txt response body, rejecting binary/invalid UTF-8."""
    raw_bytes: Optional[bytes] = None
    content = getattr(resp, "content", None)
    if isinstance(content, (bytes, bytearray)):
        raw_bytes = bytes(content[: _ROBOTS_MAX_BYTES])
    else:
        body = getattr(resp, "_body", None)
        if isinstance(body, (bytes, bytearray)):
            raw_bytes = bytes(body[: _ROBOTS_MAX_BYTES])

    if raw_bytes is not None:
        if b"\x00" in raw_bytes:
            raise ValueError("robots.txt contains NUL bytes (binary content).")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"robots.txt is not valid UTF-8: {exc}") from exc
    else:
        raw_text = getattr(resp, "text", None)
        if not isinstance(raw_text, str):
            raise ValueError("robots.txt response body is not text.")
        text = raw_text[: _ROBOTS_MAX_BYTES]

    if "\x00" in text or "\ufffd" in text:
        raise ValueError("robots.txt contains invalid/replacement characters.")
    for ch in text:
        code = ord(ch)
        if code < 0x20 and ch not in ("\t", "\r", "\n"):
            raise ValueError("robots.txt contains disallowed binary control characters.")
    return text


def _parse_robots_txt_strict(
    text: str,
    *,
    robots_url: str,
    content_type: Optional[str] = None,
) -> urllib.robotparser.RobotFileParser:
    """
    Strictly validate and parse robots.txt content.
    Raises ValueError on HTML/JSON/binary/malformed content so callers fail closed.
    """
    if content_type:
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type and media_type != "text/plain":
            raise ValueError(f"Unexpected robots.txt Content-Type: {media_type!r}")

    cleaned = text.lstrip("\ufeff")
    stripped_whole = cleaned.lstrip()
    if stripped_whole.startswith(("<", "{", "[")):
        raise ValueError("robots.txt appears to be HTML/XML/JSON rather than robots.txt.")

    saw_user_agent = False
    saw_known_directive = False
    non_empty_lines = 0

    for line in cleaned.splitlines():
        effective = line.split("#", 1)[0].strip()
        if not effective:
            continue
        non_empty_lines += 1
        if ":" not in effective:
            raise ValueError(f"Malformed robots.txt line without colon: {effective[:80]!r}")
        field_raw, val_raw = effective.split(":", 1)
        field = field_raw.strip()
        val = val_raw.strip()
        if not _ROBOTS_FIELD_RE.fullmatch(field):
            raise ValueError(f"Invalid robots.txt directive name: {field!r}")
        fl = field.lower()
        if fl == "user-agent":
            if not val:
                raise ValueError("Empty User-agent directive in robots.txt.")
            saw_user_agent = True
            saw_known_directive = True
        elif fl in _ROBOTS_GROUP_DIRECTIVES:
            if not saw_user_agent:
                raise ValueError(f"robots.txt directive '{field}' appeared before any User-agent.")
            if fl == "crawl-delay":
                try:
                    delay_val = float(val)
                except ValueError as exc:
                    raise ValueError(f"Invalid Crawl-delay value in robots.txt: {val!r}") from exc
                if not math.isfinite(delay_val) or delay_val < 0:
                    raise ValueError(f"Invalid Crawl-delay value in robots.txt: {val!r}")
            saw_known_directive = True
        elif fl in _ROBOTS_GLOBAL_DIRECTIVES:
            saw_known_directive = True

    if non_empty_lines > 0 and not saw_known_directive:
        raise ValueError("robots.txt contains no recognized directives.")

    try:
        parser = urllib.robotparser.RobotFileParser()
        parser.set_url(robots_url)
        parser.parse(cleaned.splitlines())
    except Exception as exc:
        raise ValueError(f"RobotFileParser failed to parse robots.txt: {exc}") from exc
    return parser


@dataclass(frozen=True)
class _RobotsCacheEntry:
    kind: str  # "parsed" | "allow_all" | "disallowed"
    parser: Optional[urllib.robotparser.RobotFileParser] = None
    expires_at: Optional[float] = None
    reason: str = ""


class _LegalRobotsPolicyCache(RobotsPolicyCache):
    """
    Gated, manual-redirect, fail-closed robots.txt policy cache for legal sources.

    - Routes every robots.txt fetch through GatedSession._raw_get (allow_redirects=False,
      honest LEGAL_SOURCES_USER_AGENT, no cookies, no curl_cffi impersonation).
    - Gates the initial robots.txt URL, every manual redirect hop (max MAX_REDIRECTS),
      and response.url against AllowlistGate for the owning source_id.
    - Fails CLOSED (disallowed) on any network error, timeout, non-2xx response other
      than 404, redirect to a disallowed/off-list URL, missing redirect Location,
      excessive redirects, or unparsable robots.txt content.
    """

    def __init__(
        self,
        gate: AllowlistGate,
        raw_get_fn: Callable[..., object],
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        fail_closed_backoff_s: float = _ROBOTS_FAIL_CLOSED_BACKOFF_S,
    ) -> None:
        super().__init__(fetcher=None)
        self._gate = gate
        self._raw_get_fn = raw_get_fn
        self._clock = clock
        self._wall_clock = wall_clock
        self._fail_closed_backoff_s = max(0.0, float(fail_closed_backoff_s))
        self._legal_lock = threading.RLock()
        self._legal_cache: dict[tuple[str, str], _RobotsCacheEntry] = {}

    def clear(self) -> None:
        super().clear()
        with self._legal_lock:
            self._legal_cache.clear()

    def _fetch_policy_entry(self, origin: str, source_id: str, timeout_s: int) -> _RobotsCacheEntry:
        current_url = f"{origin}/robots.txt"
        headers = {
            "User-Agent": LEGAL_SOURCES_USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        }
        req_timeout = min(10, max(1, int(timeout_s)))

        for hop in range(MAX_REDIRECTS + 1):
            # Gate every robots.txt URL BEFORE sending any request
            try:
                self._gate.check(current_url, source_id)
            except SourceNotAllowedError as exc:
                return _RobotsCacheEntry(
                    kind="disallowed",
                    expires_at=self._clock() + self._fail_closed_backoff_s,
                    reason=f"robots.txt URL disallowed by allowlist: {exc}",
                )

            try:
                resp = self._raw_get_fn(
                    current_url,
                    headers=headers,
                    timeout=req_timeout,
                    stream=False,
                )
            except Exception as exc:
                return _RobotsCacheEntry(
                    kind="disallowed",
                    expires_at=self._clock() + self._fail_closed_backoff_s,
                    reason=f"network error fetching {current_url}: {exc}",
                )

            try:
                resp_headers = getattr(resp, "headers", {}) or {}
                resp_final_url = str(getattr(resp, "url", "") or current_url)

                # Gate final URL reported by HTTP client as well
                try:
                    self._gate.check(resp_final_url, source_id)
                except SourceNotAllowedError as exc:
                    return _RobotsCacheEntry(
                        kind="disallowed",
                        expires_at=self._clock() + self._fail_closed_backoff_s,
                        reason=f"robots.txt final URL disallowed by allowlist: {exc}",
                    )

                status_code = int(getattr(resp, "status_code", 0))

                if status_code in _REDIRECT_STATUS_CODES:
                    location = _get_header_ci(resp_headers, "Location")
                    if not location:
                        return _RobotsCacheEntry(
                            kind="disallowed",
                            expires_at=self._clock() + self._fail_closed_backoff_s,
                            reason=f"robots.txt HTTP {status_code} redirect missing Location header",
                        )
                    if hop >= MAX_REDIRECTS:
                        return _RobotsCacheEntry(
                            kind="disallowed",
                            expires_at=self._clock() + self._fail_closed_backoff_s,
                            reason=f"robots.txt exceeded maximum redirect limit ({MAX_REDIRECTS})",
                        )
                    next_url = urllib.parse.urljoin(current_url, location.strip())
                    try:
                        self._gate.check(next_url, source_id)
                    except SourceNotAllowedError as exc:
                        return _RobotsCacheEntry(
                            kind="disallowed",
                            expires_at=self._clock() + self._fail_closed_backoff_s,
                            reason=f"robots.txt redirect to disallowed target blocked: {exc}",
                        )
                    current_url = next_url
                    continue

                if status_code == 404:
                    return _RobotsCacheEntry(kind="allow_all")

                if 200 <= status_code < 300:
                    ct = _get_header_ci(resp_headers, "Content-Type")
                    try:
                        body_text = _read_robots_response_text(resp)
                        parser = _parse_robots_txt_strict(
                            body_text,
                            robots_url=current_url,
                            content_type=ct,
                        )
                    except ValueError as exc:
                        return _RobotsCacheEntry(
                            kind="disallowed",
                            expires_at=self._clock() + self._fail_closed_backoff_s,
                            reason=f"unparsable robots.txt from {current_url}: {exc}",
                        )
                    return _RobotsCacheEntry(kind="parsed", parser=parser)

                # Any non-2xx status other than 404 fails closed with backoff
                retry_after_s = parse_retry_after(
                    _get_header_ci(resp_headers, "Retry-After"),
                    now_ts=self._wall_clock(),
                )
                backoff_s = max(self._fail_closed_backoff_s, retry_after_s or 0.0)
                return _RobotsCacheEntry(
                    kind="disallowed",
                    expires_at=self._clock() + backoff_s,
                    reason=f"robots.txt returned HTTP {status_code}",
                )
            finally:
                _close_response(resp)

        return _RobotsCacheEntry(
            kind="disallowed",
            expires_at=self._clock() + self._fail_closed_backoff_s,
            reason=f"robots.txt exceeded maximum redirect limit ({MAX_REDIRECTS})",
        )

    def _get_entry(self, url: str, source_id: str, timeout_s: int) -> _RobotsCacheEntry:
        try:
            host = normalize_strict_host(url)
        except SourceNotAllowedError as exc:
            return _RobotsCacheEntry(
                kind="disallowed",
                reason=f"invalid URL for robots.txt check: {exc}",
            )
        origin = f"https://{host}"
        key = (source_id, origin)
        now = self._clock()
        with self._legal_lock:
            cached = self._legal_cache.get(key)
            if cached is not None and (cached.expires_at is None or now < cached.expires_at):
                return cached

        entry = self._fetch_policy_entry(origin, source_id, timeout_s)
        with self._legal_lock:
            self._legal_cache[key] = entry
        return entry

    def check_url_for_source(
        self,
        url: str,
        source_id: str,
        profile: SiteProfile,
    ) -> tuple[bool, Optional[float], str]:
        # Always enforce robots.txt regardless of profile.respect_robots_txt
        entry = self._get_entry(url, source_id, profile.timeout_s)
        if entry.kind == "allow_all":
            return True, None, ""
        if entry.kind == "disallowed" or entry.parser is None:
            return False, None, entry.reason or "robots.txt policy failed closed"
        allowed = bool(entry.parser.can_fetch(LEGAL_SOURCES_USER_AGENT, url))
        delay_raw = entry.parser.crawl_delay(LEGAL_SOURCES_USER_AGENT)
        crawl_delay = float(delay_raw) if delay_raw is not None else None
        reason = "" if allowed else "disallowed by robots.txt rules"
        return allowed, crawl_delay, reason

    def check_url(self, url: str, profile: SiteProfile) -> tuple[bool, Optional[float]]:
        # Without source_id context we cannot gate robots.txt against a source allowlist; fail closed.
        return False, None


class GatedSession:
    """
    The ONLY network path for legal sources.

    - Runs AllowlistGate on the initial URL, every manual redirect hop (max 5), and response.url.
    - Forces robots.txt ON and ignores user cookies / custom headers / robots-off toggles.
    - User settings (if provided via SiteProfileManager) can only make rate limits SLOWER.
    - Sends LEGAL_SOURCES_USER_AGENT with NO curl_cffi browser impersonation.
    """

    def __init__(
        self,
        gate: AllowlistGate,
        *,
        site_profiles: Optional[SiteProfileManager] = None,
        controller: Optional[AdaptiveHostController] = None,
        robots_cache: Optional[RobotsPolicyCache] = None,
        timeout: int = 30,
        status_cb: Optional[Callable[[str], None]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        http_get_fn: Optional[Callable[..., object]] = None,
    ) -> None:
        self.gate = gate
        self.site_profiles = site_profiles
        self.controller = controller or AdaptiveHostController()
        self.timeout = timeout
        self.status_cb = status_cb
        self._sleep = sleep_fn
        self._http_get_fn = http_get_fn
        self.robots_cache = robots_cache or _LegalRobotsPolicyCache(
            gate=self.gate,
            raw_get_fn=self._raw_get,
        )

    def effective_profile(self, spec: "SourceSpec", url: str) -> SiteProfile:
        """
        Build an enforced SiteProfile for a legal source:
        - robots.txt is ALWAYS True
        - cookies and user custom headers are NEVER applied
        - user rate limits may only make it slower (higher delay, lower concurrency)
        """
        base_delay_ms = max(0, int(math.ceil(1000.0 / max(0.01, spec.rate.requests_per_second))))
        base_concurrency = max(1, spec.rate.max_concurrent_downloads) if spec.rate.max_concurrent_downloads > 0 else 1
        base_backoff_ms = spec.rate.backoff_base_ms
        base_backoff_max_ms = spec.rate.backoff_max_ms
        timeout_s = self.timeout

        if self.site_profiles is not None:
            user_prof = self.site_profiles.get_profile_for_url(url)
            # Only allow user settings to slow down, never speed up
            base_delay_ms = max(base_delay_ms, user_prof.request_delay_ms)
            base_concurrency = min(base_concurrency, user_prof.max_concurrent_downloads)
            base_backoff_ms = max(base_backoff_ms, user_prof.backoff_base_ms)
            base_backoff_max_ms = max(base_backoff_max_ms, user_prof.backoff_max_ms)

        return SiteProfile(
            host=spec.hosts[0],
            max_concurrent_downloads=base_concurrency,
            request_delay_ms=base_delay_ms,
            max_retries=3,
            backoff_base_ms=base_backoff_ms,
            backoff_max_ms=base_backoff_max_ms,
            timeout_s=timeout_s,
            headers={},
            cookies="",
            adaptive_mode=True,
            respect_robots_txt=True,
            builtin=True,
        )

    def _build_headers(
        self,
        spec: "SourceSpec",
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept-Language": "en-US,en;q=0.9",
        }
        headers.update(sanitize_headers(spec.headers))
        if extra_headers:
            headers.update(sanitize_headers(extra_headers))
        # Honest UA + contact URL is never overridable
        headers["User-Agent"] = LEGAL_SOURCES_USER_AGENT
        return headers

    def _emit_status(self, url: str, profile: SiteProfile) -> None:
        if self.status_cb is not None:
            try:
                self.status_cb(self.controller.format_status(url, profile))
            except Exception:
                pass

    def _raw_get(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout: int,
        stream: bool,
    ):
        if self._http_get_fn is not None:
            return self._http_get_fn(
                url,
                headers=headers,
                timeout=timeout,
                stream=stream,
                allow_redirects=False,
            )
        if _http_client is None:
            raise RuntimeError("No HTTP client library available (install curl_cffi or requests).")
        # Deliberately NO impersonate= and ALWAYS allow_redirects=False
        return _http_client.get(
            url,
            headers=headers,
            timeout=timeout,
            stream=stream,
            allow_redirects=False,
        )

    def _check_robots_forced(self, url: str, source_id: str, profile: SiteProfile, host: str) -> Optional[float]:
        # Force respect_robots_txt=True even if a caller passed a standard RobotsPolicyCache
        enforced = SiteProfile(**{**profile.__dict__, "respect_robots_txt": True, "cookies": "", "headers": {}})
        if isinstance(self.robots_cache, _LegalRobotsPolicyCache):
            allowed, robots_delay_s, reason = self.robots_cache.check_url_for_source(url, source_id, enforced)
            if not allowed:
                detail = f" ({reason})" if reason else ""
                raise RobotsDisallowedError(
                    f"Blocked by {host}/robots.txt for {LEGAL_SOURCES_USER_AGENT}{detail}. "
                    "robots.txt enforcement cannot be disabled for legal sources."
                )
            return robots_delay_s
        allowed, robots_delay_s = self.robots_cache.check_url(url, enforced)
        if not allowed:
            raise RobotsDisallowedError(
                f"Blocked by {host}/robots.txt for {LEGAL_SOURCES_USER_AGENT}. "
                "robots.txt enforcement cannot be disabled for legal sources."
            )
        return robots_delay_s

    def get(
        self,
        url: str,
        source_id: str,
        *,
        params: Optional[Mapping[str, object]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        stream: bool = False,
        timeout: Optional[int] = None,
    ):
        spec = self.gate.registry.get(source_id)
        if spec is None:
            raise SourceNotAllowedError(f"Unknown legal source: {source_id!r}")

        current_url = _append_query_params(url, params)
        req_headers = self._build_headers(spec, extra_headers)

        for hop in range(MAX_REDIRECTS + 1):
            host = self.gate.check(current_url, source_id)
            profile = self.effective_profile(spec, current_url)
            req_timeout = timeout or profile.timeout_s

            robots_delay_s = self._check_robots_forced(current_url, source_id, profile, host)
            min_delay_ms = int(robots_delay_s * 1000) if robots_delay_s and robots_delay_s > 0 else 0
            self._emit_status(current_url, profile)

            resp = self._send_with_retries(
                current_url,
                source_id=source_id,
                host=host,
                profile=profile,
                headers=req_headers,
                timeout=req_timeout,
                stream=stream,
                min_delay_ms=min_delay_ms,
            )

            status_code = int(getattr(resp, "status_code", 200))
            resp_headers = getattr(resp, "headers", {}) or {}
            resp_final_url = str(getattr(resp, "url", "") or current_url)

            # Gate the final URL reported by the HTTP client as well
            try:
                self.gate.check(resp_final_url, source_id)
            except Exception:
                _close_response(resp)
                raise

            if status_code in _REDIRECT_STATUS_CODES:
                location = _get_header_ci(resp_headers, "Location")
                _close_response(resp)
                if not location:
                    raise RuntimeError(f"HTTP {status_code} redirect from {host} missing Location header.")
                if hop >= MAX_REDIRECTS:
                    raise SourceNotAllowedError(
                        f"Exceeded maximum redirect limit ({MAX_REDIRECTS}) for source '{source_id}'."
                    )
                next_url = urllib.parse.urljoin(current_url, location.strip())
                # Gate redirect target BEFORE requesting it
                self.gate.check(next_url, source_id)
                current_url = next_url
                continue

            return resp

        raise SourceNotAllowedError(
            f"Exceeded maximum redirect limit ({MAX_REDIRECTS}) for source '{source_id}'."
        )

    def _send_with_retries(
        self,
        url: str,
        *,
        source_id: str,
        host: str,
        profile: SiteProfile,
        headers: dict[str, str],
        timeout: int,
        stream: bool,
        min_delay_ms: int,
    ):
        last_exc: Optional[Exception] = None
        for attempt in range(profile.max_retries + 1):
            self.controller.wait_for_request_slot(
                url,
                profile,
                min_delay_ms=min_delay_ms,
                sleep_fn=self._sleep,
            )
            try:
                resp = self._raw_get(url, headers=headers, timeout=timeout, stream=stream)
            except Exception as exc:
                last_exc = exc
                if _is_timeout_exception(exc):
                    self.controller.record_timeout(url, profile)
                    self._emit_status(url, profile)
                    if attempt < profile.max_retries:
                        wait_ms = compute_backoff_delay_ms(
                            attempt,
                            profile.backoff_base_ms,
                            profile.backoff_max_ms,
                            jitter_ratio=profile.jitter_ratio,
                        )
                        self._sleep(wait_ms / 1000.0)
                        continue
                    raise RuntimeError(
                        f"Request to {host} timed out after {profile.max_retries + 1} attempts."
                    ) from exc
                raise

            status_code = int(getattr(resp, "status_code", 200))
            resp_headers = getattr(resp, "headers", {}) or {}
            final_url = str(getattr(resp, "url", "") or url)

            # Gate final URL immediately before inspecting anything else
            try:
                self.gate.check(final_url, source_id)
            except Exception:
                _close_response(resp)
                raise

            # Let redirects bubble up immediately to the manual redirect handler
            if status_code in _REDIRECT_STATUS_CODES:
                return resp

            body_snippet = ""
            if not stream or status_code >= 400:
                try:
                    body_snippet = str(getattr(resp, "text", "") or "")[:16384]
                except Exception:
                    body_snippet = ""

            ia_restricted_msg = check_archive_org_restricted(
                url,
                status_code=status_code,
                headers=resp_headers,
                body_snippet=body_snippet,
                final_url=final_url,
            )
            if ia_restricted_msg:
                _close_response(resp)
                raise RestrictedItemError(ia_restricted_msg)

            if status_code in BLOCK_STATUS_CODES:
                _close_response(resp)
                raise SiteBlockedError(
                    f"Blocked by {host} (HTTP {status_code}). "
                    f"{LEGAL_SOURCES_USER_AGENT} does not bypass site blocks."
                )

            if status_code in BACKOFF_STATUS_CODES:
                retry_after_hdr = _get_header_ci(resp_headers, "Retry-After")
                _, retry_after_s = self.controller.record_rate_limit(
                    url,
                    profile,
                    status_code=status_code,
                    retry_after_header=retry_after_hdr,
                )
                self._emit_status(url, profile)
                _close_response(resp)
                if attempt < profile.max_retries:
                    wait_ms = compute_backoff_delay_ms(
                        attempt,
                        profile.backoff_base_ms,
                        profile.backoff_max_ms,
                        retry_after_s=retry_after_s,
                        jitter_ratio=profile.jitter_ratio,
                    )
                    self._sleep(wait_ms / 1000.0)
                    continue
                raise RuntimeError(
                    f"{host} returned HTTP {status_code} after {profile.max_retries + 1} attempts."
                )

            if 500 <= status_code < 600:
                if attempt < profile.max_retries:
                    _close_response(resp)
                    wait_ms = compute_backoff_delay_ms(
                        attempt,
                        profile.backoff_base_ms,
                        profile.backoff_max_ms,
                        jitter_ratio=profile.jitter_ratio,
                    )
                    self._sleep(wait_ms / 1000.0)
                    continue
                _close_response(resp)
                raise RuntimeError(f"{host} returned HTTP {status_code}.")

            if status_code >= 400:
                try:
                    resp.raise_for_status()
                finally:
                    _close_response(resp)

            self.controller.record_success(url, profile)
            self._emit_status(url, profile)
            return resp

        if last_exc is not None:
            raise last_exc
        raise RuntimeError(f"Failed to fetch {url}")
