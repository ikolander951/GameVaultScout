from __future__ import annotations

import re
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Callable, Mapping, Optional
from urllib.parse import unquote, urljoin, urlparse

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover - stdlib fallback for bare test environments
    BeautifulSoup = None  # type: ignore[assignment]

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
    normalize_host,
)
from system_profiles import ALL_GAME_EXTENSIONS, ARCHIVE_EXTENSIONS, detect_system_from_text

try:
    from curl_cffi import requests as http_client
except ImportError:  # pragma: no cover
    try:
        import requests as http_client  # type: ignore[no-redef]
    except ImportError:  # pragma: no cover
        http_client = None  # type: ignore[assignment]


HOSTER_RULES: dict[str, tuple[str, bool]] = {
    # hoster_name: (regex, direct_download_supported)
    "pixeldrain": (r"pixeldrain\.com/(?:u|l|api/file)/", True),
    "gofile": (r"gofile\.io/d/", True),
    "mediafire": (r"mediafire\.com/file/", True),
    "archive.org": (r"archive\.org/download/", True),
    "github": (r"github\.com/.+/releases/download/", True),
    "huggingface": (r"huggingface\.co/.+/resolve/", True),
    "1fichier": (r"1fichier\.com/", False),
    "filecrypt": (r"filecrypt\.(cc|co)/", False),
    "megaup": (r"megaup\.net/", False),
    "mega": (r"mega\.nz/", False),
    "qiwi": (r"qiwi\.gg/", False),
    "vikingfile": (r"vikingfile\.com/", False),
    "buzzheavier": (r"buzzheavier\.com/", False),
    "akirabox": (r"akirabox\.(to|com)/", False),
    "datanodes": (r"datanodes\.to/", False),
    "fuckingfast": (r"fuckingfast\.co/", False),
}

SKIP_PAGE_PATTERNS = (
    "/wp-login", "/wp-admin", "/feed", "/tag/", "/author/", "/cart",
    "/checkout", "/privacy", "/terms", "/dmca", "/contact", "javascript:", "mailto:", "#",
)


@dataclass
class ScrapedItem:
    title: str
    url: str
    item_type: str      # "direct_file" | "hoster_mirror" | "game_page"
    hoster: str         # "direct" | "pixeldrain" | "gofile" | "page" | ...
    direct_supported: bool
    detected_system: str = ""
    file_kind: str = ""  # Base | Update | DLC | Archive | Page
    size_hint: str = ""


def _is_timeout_exception(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return True
    msg = str(exc).lower()
    return "timed out" in msg or "timeout" in msg


def _get_header_ci(headers: Optional[Mapping[str, str]], key: str) -> Optional[str]:
    if not headers:
        return None
    target = key.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return None


def _close_response(resp) -> None:
    close_fn = getattr(resp, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


class _FallbackAnchor:
    def __init__(self, href: str, text: str) -> None:
        self._href = href
        self._text = text

    def __getitem__(self, key: str) -> str:
        if key == "href":
            return self._href
        raise KeyError(key)

    def get(self, key: str, default=None):
        return self._href if key == "href" else default

    def get_text(self, _sep: str = " ", strip: bool = False) -> str:
        return self._text.strip() if strip else self._text

    def find_parent(self, _names) -> None:
        return None


class _FallbackHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title_text = ""
        self.anchors: list[_FallbackAnchor] = []
        self._in_title = False
        self._cur_href: Optional[str] = None
        self._cur_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        if low == "title":
            self._in_title = True
        elif low == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            if "href" in attr_map:
                self._cur_href = attr_map["href"]
                self._cur_text = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_text += data
        if self._cur_href is not None:
            self._cur_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low == "title":
            self._in_title = False
        elif low == "a" and self._cur_href is not None:
            self.anchors.append(_FallbackAnchor(self._cur_href, " ".join("".join(self._cur_text).split())))
            self._cur_href = None
            self._cur_text = []


class _FallbackSoup:
    def __init__(self, html_text: str) -> None:
        parser = _FallbackHTMLParser()
        parser.feed(html_text or "")
        self._anchors = parser.anchors
        self.title = _FallbackAnchor("", parser.title_text) if parser.title_text else None

    def find_all(self, tag: str, href: bool = False):
        if tag == "a" and href:
            return list(self._anchors)
        return []

    def select(self, _selector: str):
        return []

    def select_one(self, _selector: str):
        return None


def _parse_html(html_text: str):
    if BeautifulSoup is not None:
        return BeautifulSoup(html_text, "html.parser")
    return _FallbackSoup(html_text)


class UniversalGameScraper:
    """
    Site-agnostic game & ROM scraper with per-site crawl profiles,
    adaptive backoff (honouring Retry-After), robots.txt support,
    and an honest GameVaultScout/<version> User-Agent.
    """

    def __init__(
        self,
        timeout: int = 25,
        site_profiles: Optional[SiteProfileManager] = None,
        controller: Optional[AdaptiveHostController] = None,
        robots_cache: Optional[RobotsPolicyCache] = None,
        status_cb: Optional[Callable[[str], None]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        http_get_fn: Optional[Callable[..., object]] = None,
    ) -> None:
        self.timeout = timeout
        self.site_profiles = site_profiles or SiteProfileManager()
        self.controller = controller or AdaptiveHostController()
        self.robots_cache = robots_cache or RobotsPolicyCache()
        self.status_cb = status_cb
        self._sleep = sleep_fn
        self._http_get_fn = http_get_fn
        self.headers = {
            "User-Agent": HONEST_USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        }

    def _emit_status(self, url: str, profile: SiteProfile) -> None:
        if self.status_cb is not None:
            try:
                self.status_cb(self.controller.format_status(url, profile))
            except Exception:
                pass

    def _raw_get(self, url: str, headers: dict[str, str], timeout: int, stream: bool):
        if self._http_get_fn is not None:
            return self._http_get_fn(url, headers=headers, timeout=timeout, stream=stream)
        if http_client is None:
            raise RuntimeError("No HTTP client library available (install curl_cffi or requests).")
        # Deliberately no browser impersonation or UA spoofing
        return http_client.get(url, headers=headers, timeout=timeout, stream=stream)

    def get(self, url: str, stream: bool = False, extra_headers: Optional[dict] = None):
        profile = self.site_profiles.get_profile_for_url(url)
        host = normalize_host(url) or url

        allowed, robots_delay_s = self.robots_cache.check_url(url, profile)
        if not allowed:
            raise RobotsDisallowedError(
                f"Blocked by {host}/robots.txt for {HONEST_USER_AGENT}. "
                "You can adjust per-site robots.txt settings under Settings -> Sites."
            )

        min_delay_ms = int(robots_delay_s * 1000) if robots_delay_s and robots_delay_s > 0 else 0
        req_headers = profile.build_request_headers(extra_headers)
        req_timeout = profile.timeout_s or self.timeout
        self._emit_status(url, profile)

        last_exc: Optional[Exception] = None
        for attempt in range(profile.max_retries + 1):
            self.controller.wait_for_request_slot(
                url,
                profile,
                min_delay_ms=min_delay_ms,
                sleep_fn=self._sleep,
            )

            try:
                resp = self._raw_get(url, headers=req_headers, timeout=req_timeout, stream=stream)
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
            body_snippet = ""
            if not stream or status_code >= 400:
                try:
                    body_snippet = str(getattr(resp, "text", "") or "")[:16384]
                except Exception:
                    body_snippet = ""

            # Fail fast on restricted Internet Archive items (never retry every file)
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

            # Site explicitly blocked the app — show clear error and stop immediately
            if status_code in BLOCK_STATUS_CODES:
                _close_response(resp)
                raise SiteBlockedError(
                    f"Blocked by {host} (HTTP {status_code}). "
                    f"{HONEST_USER_AGENT} does not bypass site blocks."
                )

            # Adaptive backoff on 429/503, honouring Retry-After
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

            # Retry transient 5xx server errors (other than 503 already handled above)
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
                resp.raise_for_status()

            if status_code >= 400:
                resp.raise_for_status()

            self.controller.record_success(url, profile)
            self._emit_status(url, profile)
            return resp

        if last_exc is not None:
            raise last_exc
        raise RuntimeError(f"Failed to fetch {url}")

    def scrape_url(self, url: str, include_subpages: bool = True, depth: int = 0) -> list[ScrapedItem]:
        """Scrape any URL for direct game files, hoster mirrors, and linked game pages."""
        profile = self.site_profiles.get_profile_for_url(url)
        resp = self.get(url)
        soup = _parse_html(resp.text)
        base_netloc = urlparse(url).netloc.lower()
        page_sys = detect_system_from_text(url + " " + (soup.title.get_text(" ", strip=True) if soup.title else "")) or ""

        items: list[ScrapedItem] = []
        seen: set[str] = set()

        # 1. Direct file links & third-party hoster mirrors
        for a in soup.find_all("a", href=True):
            raw_href = a["href"].strip()
            if not raw_href or any(raw_href.lower().startswith(p) for p in ("javascript:", "mailto:", "#")):
                continue
            full_url = urljoin(url, raw_href)
            if full_url in seen:
                continue

            parsed = urlparse(full_url)
            if parsed.scheme not in ("http", "https"):
                continue
            if not profile.url_matches_filters(full_url):
                continue

            path_low = unquote(parsed.path).lower()
            text = a.get_text(" ", strip=True)
            context = self._nearby_text(a)

            # Check direct game or archive file link
            if self._is_direct_download_path(path_low, profile):
                seen.add(full_url)
                fname = unquote(parsed.path.rsplit("/", 1)[-1]) or text or full_url
                items.append(
                    ScrapedItem(
                        title=fname,
                        url=full_url,
                        item_type="direct_file",
                        hoster="direct",
                        direct_supported=True,
                        detected_system=detect_system_from_text(fname + " " + full_url) or page_sys,
                        file_kind=self._classify_kind(fname + " " + context),
                        size_hint=self._extract_size(context),
                    )
                )
                continue

            # Check known third-party hoster mirror
            hoster, direct_ok = self._match_hoster(full_url)
            if hoster:
                seen.add(full_url)
                label = text or f"{hoster.upper()} mirror"
                if len(label) < 4:
                    label = f"{hoster.upper()} — {context[:60]}"
                items.append(
                    ScrapedItem(
                        title=label,
                        url=full_url,
                        item_type="hoster_mirror",
                        hoster=hoster,
                        direct_supported=direct_ok,
                        detected_system=detect_system_from_text(label + " " + context) or page_sys,
                        file_kind=self._classify_kind(label + " " + context),
                        size_hint=self._extract_size(context),
                    )
                )

        # 2. If this looks like a category/index page and within max_crawl_depth, collect game post links
        if include_subpages and depth < profile.max_crawl_depth:
            article_links = soup.select("article a[href], .post a[href], h2 a[href], h3 a[href], .entry-title a[href]")
            candidates = article_links if article_links else soup.find_all("a", href=True)
            for a in candidates:
                raw_href = a["href"].strip()
                full_url = urljoin(url, raw_href)
                if full_url in seen or full_url.rstrip("/") == url.rstrip("/"):
                    continue
                parsed = urlparse(full_url)
                if parsed.netloc.lower() != base_netloc:
                    continue
                if any(bad in full_url.lower() for bad in SKIP_PAGE_PATTERNS):
                    continue
                if not profile.url_matches_filters(full_url):
                    continue
                title = a.get_text(" ", strip=True)
                if len(title) < 4:
                    continue
                if re.fullmatch(r"(next|prev|previous|page\s*\d+|\d+|home|older|newer)", title, re.IGNORECASE):
                    continue
                seen.add(full_url)
                items.append(
                    ScrapedItem(
                        title=title,
                        url=full_url,
                        item_type="game_page",
                        hoster="page",
                        direct_supported=False,
                        detected_system=detect_system_from_text(title + " " + full_url) or page_sys,
                        file_kind="Game Page (Double-click to scrape)",
                    )
                )

        priority = {"direct_file": 0, "hoster_mirror": 1, "game_page": 2}
        items.sort(key=lambda x: (priority.get(x.item_type, 3), 0 if x.direct_supported else 1, x.title.lower()))
        return items

    def resolve_direct_url(self, item: ScrapedItem) -> tuple[str, Optional[dict]]:
        """Resolve a ScrapedItem into a direct streamable URL + optional headers."""
        url = item.url

        if item.item_type == "direct_file" or item.hoster in ("direct", "archive.org", "github", "huggingface"):
            return url, None

        if item.hoster == "pixeldrain":
            if "/api/file/" in url:
                return url, None
            m = re.search(r"pixeldrain\.com/(?:u|l)/([A-Za-z0-9]+)", url)
            if not m:
                raise ValueError("Unsupported Pixeldrain URL.")
            return f"https://pixeldrain.com/api/file/{m.group(1)}?download", None

        if item.hoster == "mediafire":
            soup = _parse_html(self.get(url).text)
            btn = soup.select_one("#downloadButton, a[aria-label='Download file']")
            if btn and btn.get("href"):
                return btn["href"], {"Referer": url}
            raise ValueError("Could not locate MediaFire direct download button.")

        if item.hoster == "gofile":
            m = re.search(r"gofile\.io/d/([A-Za-z0-9]+)", url)
            if not m:
                raise ValueError("Unsupported Gofile URL.")
            cid = m.group(1)
            if http_client is None:
                raise RuntimeError("No HTTP client library available.")
            acct_resp = http_client.post(
                "https://api.gofile.io/accounts",
                headers={"User-Agent": HONEST_USER_AGENT},
                timeout=self.timeout,
            ).json()
            token = acct_resp["data"]["token"]
            meta = self.get(
                f"https://api.gofile.io/contents/{cid}?wt=4fd6sg89d7s6",
                extra_headers={"Authorization": f"Bearer {token}"},
            ).json()
            for child in meta.get("data", {}).get("children", {}).values():
                if child.get("type") == "file" and child.get("link"):
                    return child["link"], {"Cookie": f"accountToken={token}"}
            raise ValueError("No downloadable file found in Gofile folder.")

        raise ValueError(
            f"Hoster '{item.hoster}' requires captcha/browser verification. "
            "Use 'Open in Browser' and then audit the downloaded folder in Tab 2."
        )

    @staticmethod
    def _is_direct_download_path(path_low: str, profile: Optional[SiteProfile] = None) -> bool:
        if profile is not None and profile.file_extensions:
            return profile.extension_allowed(path_low)
        for ext in ALL_GAME_EXTENSIONS | ARCHIVE_EXTENSIONS:
            if path_low.endswith(ext):
                return True
        return False

    @staticmethod
    def _match_hoster(url: str) -> tuple[str, bool]:
        low = url.lower()
        for name, (pattern, direct_ok) in HOSTER_RULES.items():
            if re.search(pattern, low):
                return name, direct_ok
        return "", False

    @staticmethod
    def _nearby_text(tag) -> str:
        parent = tag.find_parent(["tr", "li", "p", "div"])
        return parent.get_text(" ", strip=True)[:180] if parent else ""

    @staticmethod
    def _classify_kind(text: str) -> str:
        low = text.lower()
        if "dlc" in low:
            return "DLC"
        if "update" in low or re.search(r"\bv\d+(\.\d+)+\b", low):
            return "Update"
        if any(ext in low for ext in (".zip", ".7z", ".rar")):
            return "Archive"
        return "Base / File"

    @staticmethod
    def _extract_size(text: str) -> str:
        m = re.search(r"\b(\d+(?:\.\d+)?\s*(?:GB|MB|KB|GiB|MiB))\b", text, re.IGNORECASE)
        return m.group(1) if m else ""
