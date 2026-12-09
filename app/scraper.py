from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote, urljoin, urlparse

from bs4 import BeautifulSoup

from system_profiles import ALL_GAME_EXTENSIONS, ARCHIVE_EXTENSIONS, detect_system_from_text

try:
    from curl_cffi import requests as http_client
    _USE_CURL_CFFI = True
except ImportError:
    import requests as http_client
    _USE_CURL_CFFI = False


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


class UniversalGameScraper:
    """
    Site-agnostic game & ROM scraper.
    Works on:
      - Direct Apache/Nginx/Myrient/Archive.org file directories
      - WordPress ROM/game blogs (e.g., nswgf.com, etc.)
      - Individual game pages containing third-party hoster mirrors
      - Generic HTML pages with downloadable game/archive links
    """

    def __init__(self, timeout: int = 25) -> None:
        self.timeout = timeout
        self.headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/134.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        }

    def get(self, url: str, stream: bool = False, extra_headers: Optional[dict] = None):
        headers = {**self.headers, **(extra_headers or {})}
        kwargs = {"headers": headers, "timeout": self.timeout, "stream": stream}
        if _USE_CURL_CFFI:
            kwargs["impersonate"] = "chrome"
        resp = http_client.get(url, **kwargs)
        resp.raise_for_status()
        return resp

    def scrape_url(self, url: str, include_subpages: bool = True) -> list[ScrapedItem]:
        """Scrape any URL for direct game files, hoster mirrors, and linked game pages."""
        resp = self.get(url)
        soup = BeautifulSoup(resp.text, "html.parser")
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

            path_low = unquote(parsed.path).lower()
            text = a.get_text(" ", strip=True)
            context = self._nearby_text(a)

            # Check direct game or archive file link
            if self._is_direct_download_path(path_low):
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

        # 2. If this looks like a category/index page, also collect game post links
        if include_subpages:
            # Prefer article/post links first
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
                title = a.get_text(" ", strip=True)
                if len(title) < 4:
                    continue
                # Avoid pagination / tiny nav links unless they look like game entries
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

        # Sort: direct files first, then direct-capable mirrors, then browser mirrors, then subpages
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
            soup = BeautifulSoup(self.get(url).text, "html.parser")
            btn = soup.select_one("#downloadButton, a[aria-label='Download file']")
            if btn and btn.get("href"):
                return btn["href"], {"Referer": url}
            raise ValueError("Could not locate MediaFire direct download button.")

        if item.hoster == "gofile":
            m = re.search(r"gofile\.io/d/([A-Za-z0-9]+)", url)
            if not m:
                raise ValueError("Unsupported Gofile URL.")
            cid = m.group(1)
            acct_resp = http_client.post(
                "https://api.gofile.io/accounts",
                timeout=self.timeout,
                **({"impersonate": "chrome"} if _USE_CURL_CFFI else {}),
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
    def _is_direct_download_path(path_low: str) -> bool:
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
