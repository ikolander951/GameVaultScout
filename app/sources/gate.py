from __future__ import annotations

import ipaddress
import math
import re
import time
import urllib.parse
import urllib.request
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
    - Normalize lowercase, IDNA, strip port and single trailing dot.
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

    # Validate port syntax if present
    try:
        _ = parsed.port
    except ValueError as exc:
        raise SourceNotAllowedError(f"Invalid port in URL: {url}") from exc

    # Reject bracketed IPv6 literals immediately
    host_port = netloc
    if host_port.startswith("[") or "]" in host_port:
        raise SourceNotAllowedError(f"IP literal hosts are forbidden: {url}")

    # Extract host before optional :port
    if ":" in host_port:
        raw_host = host_port.rsplit(":", 1)[0]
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


def _has_forbidden_query_param(url: str, forbidden: frozenset[str]) -> Optional[str]:
    if not forbidden:
        return None
    parsed = urllib.parse.urlsplit(url)
    if not parsed.query:
        return None
    for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if k.lower() in forbidden:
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


class _LegalRobotsPolicyCache(RobotsPolicyCache):
    """RobotsPolicyCache that always uses LEGAL_SOURCES_USER_AGENT."""

    @staticmethod
    def _default_fetch(robots_url: str, timeout_s: int) -> Optional[str]:
        req = urllib.request.Request(
            robots_url,
            headers={"User-Agent": LEGAL_SOURCES_USER_AGENT},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=min(10, timeout_s)) as resp:
                if getattr(resp, "status", 200) >= 400:
                    return None
                return resp.read(256 * 1024).decode("utf-8", errors="replace")
        except Exception:
            return None

    def check_url(self, url: str, profile: SiteProfile) -> tuple[bool, Optional[float]]:
        # Always enforce robots.txt regardless of profile.respect_robots_txt
        parser = self._get_parser(url, profile.timeout_s)
        if parser is None:
            return True, None
        allowed = bool(parser.can_fetch(LEGAL_SOURCES_USER_AGENT, url))
        delay_raw = parser.crawl_delay(LEGAL_SOURCES_USER_AGENT)
        crawl_delay = float(delay_raw) if delay_raw is not None else None
        return allowed, crawl_delay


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
        self.robots_cache = robots_cache or _LegalRobotsPolicyCache()
        self.timeout = timeout
        self.status_cb = status_cb
        self._sleep = sleep_fn
        self._http_get_fn = http_get_fn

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

    def _check_robots_forced(self, url: str, profile: SiteProfile, host: str) -> Optional[float]:
        # Force respect_robots_txt=True even if a caller passed a standard RobotsPolicyCache
        enforced = SiteProfile(**{**profile.__dict__, "respect_robots_txt": True, "cookies": "", "headers": {}})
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

            robots_delay_s = self._check_robots_forced(current_url, profile, host)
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
