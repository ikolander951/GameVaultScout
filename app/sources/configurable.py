from __future__ import annotations

import posixpath
import re
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from bs4 import BeautifulSoup

from .gate import DownloadNotPermitted, GatedSession, SourceNotAllowedError
from .registry import SourceSpec

_JSONPATH_TOKEN_RE = re.compile(
    r"""
    \.(?P<field>[A-Za-z0-9_-]+)
    | \[\*\]
    | \[\?\(\s*@\.?(?P<f_key>[A-Za-z0-9_-]+)\s*(?P<f_op>==|!=)\s*(?P<f_quote>['"])(?P<f_val>[^'"]*)(?P=f_quote)\s*\)\]
    """,
    re.VERBOSE,
)
_SYSTEM_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}$")
_PRICE_NUM_RE = re.compile(r"(\d+(?:\.\d+)?)")
_SIZE_PARSE_RE = re.compile(r"([\d.]+)\s*(B|KB|MB|GB|KiB|MiB|GiB)", re.IGNORECASE)
_IA_INTERNAL_FILES = frozenset({"__ia_thumb.jpg"})


@dataclass(frozen=True)
class SourceItem:
    source_id: str
    item_id: str
    title: str
    item_url: str
    license_url: str = ""
    author: str = ""
    system: str = ""
    size_hint: str = ""
    price: str = ""
    platforms: tuple[str, ...] = ()
    description: str = ""
    downloadable: bool = True
    note: str = ""  # why it can only be opened in the browser
    system_id: str = ""  # the app's own system name, when the source states it
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DownloadableFile:
    source_id: str
    item_id: str
    title: str
    item_url: str
    filename: str
    download_url: str
    size_bytes: int = 0
    license_url: str = ""
    checksums: Mapping[str, str] = field(default_factory=dict)
    system: str = ""
    system_id: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)


def eval_jsonpath(data: Any, expr: str) -> list[Any]:
    """
    Safe, minimal JSONPath evaluator supporting:
    - root '$'
    - dot fields '.foo.bar'
    - wildcard list expansion '[*]'
    - simple equality/inequality filters '[?(@.field == "value")]'
    """
    if not isinstance(expr, str) or not expr.startswith("$"):
        raise ValueError(f"Unsupported JSONPath expression: {expr!r}")

    pos = 1
    current: list[Any] = [data]
    length = len(expr)

    while pos < length:
        m = _JSONPATH_TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"Unsupported JSONPath syntax at index {pos} in {expr!r}")
        pos = m.end()
        nxt: list[Any] = []

        if m.group("field") is not None:
            field_name = m.group("field")
            for node in current:
                if isinstance(node, Mapping) and field_name in node:
                    nxt.append(node[field_name])
        elif m.group(0) == "[*]":
            for node in current:
                if isinstance(node, list):
                    nxt.extend(node)
        else:
            f_key = m.group("f_key")
            f_op = m.group("f_op")
            f_val = m.group("f_val")
            for node in current:
                items = node if isinstance(node, list) else []
                for elem in items:
                    if not isinstance(elem, Mapping):
                        continue
                    actual = elem.get(f_key)
                    matched = str(actual) == f_val if actual is not None else False
                    if (f_op == "==" and matched) or (f_op == "!=" and not matched):
                        nxt.append(elem)

        current = nxt

    return current


def normalize_license_url(raw_url: Any) -> Optional[tuple[str, str]]:
    """
    Parse a license URL into (normalized_host, normalized_path) or None if invalid.
    Accepts http:// or https:// only (default ports only); rejects userinfo, dot-segments
    ('.' / '..' raw or percent-encoded), backslashes, and malformed URLs.
    """
    if isinstance(raw_url, (list, tuple)):
        if len(raw_url) == 1 and isinstance(raw_url[0], str):
            raw_url = raw_url[0]
        else:
            return None
    if not isinstance(raw_url, str):
        return None
    s = raw_url.strip()
    if not s or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in s):
        return None
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if (
        not parsed.netloc
        or "\\" in parsed.netloc
        or "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    expected_port = 443 if scheme == "https" else 80
    if port is not None and port != expected_port:
        return None
    if ":" in parsed.netloc:
        _, raw_port = parsed.netloc.rsplit(":", 1)
        if raw_port != str(expected_port):
            return None

    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        return None
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    raw_path = parsed.path or "/"
    if "\\" in raw_path or "%2f" in raw_path.lower() or "%5c" in raw_path.lower() or "%00" in raw_path.lower():
        return None
    decoded_path = urllib.parse.unquote(raw_path)
    if "\\" in decoded_path or "\x00" in decoded_path:
        return None
    # Reject any '.' or '..' traversal segments before or after percent-decoding
    for candidate_path in (raw_path, decoded_path):
        for seg in candidate_path.split("/"):
            if seg in (".", ".."):
                return None

    norm_path = posixpath.normpath(decoded_path.lower())
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    return host, norm_path


def is_license_url_allowed(raw_url: Any, allowed_prefixes: Sequence[str]) -> bool:
    """
    Strict allowlist check for license URLs (e.g. Creative Commons / CC0 / PD mark).
    Matches exact host + normalized path prefix (scheme-less, case-insensitive) and
    requires at least one non-empty path segment after the prefix (e.g. /licenses/by/4.0).
    Rejects traversal ('..'), bare prefixes, and look-alike domains like creativecommons.org.evil.com.
    """
    if not allowed_prefixes:
        return False
    parsed = normalize_license_url(raw_url)
    if parsed is None:
        return False
    host, path = parsed
    path_no_trail = path.rstrip("/")

    for raw_pref in allowed_prefixes:
        pref = str(raw_pref).strip().lower()
        for scheme in ("https://", "http://"):
            if pref.startswith(scheme):
                pref = pref[len(scheme):]
        if "/" in pref:
            pref_host, pref_rest = pref.split("/", 1)
            pref_path = posixpath.normpath("/" + pref_rest).rstrip("/")
        else:
            pref_host = pref
            pref_path = ""
        pref_host = pref_host.rstrip(".")
        if host != pref_host:
            continue
        if not pref_path or pref_path == "/":
            segments = [seg for seg in path_no_trail.split("/") if seg]
            if segments:
                return True
            continue
        # Require path segment boundary AND at least one non-empty segment after pref_path
        if path_no_trail.startswith(pref_path + "/"):
            remainder = path_no_trail[len(pref_path) + 1 :]
            if any(seg for seg in remainder.split("/")):
                return True
    return False


def _parse_size_hint_bytes(text: str) -> int:
    m = _SIZE_PARSE_RE.search(text or "")
    if not m:
        return 0
    val = float(m.group(1))
    unit = m.group(2).lower()
    mult = {
        "b": 1,
        "kb": 1024,
        "kib": 1024,
        "mb": 1024 ** 2,
        "mib": 1024 ** 2,
        "gb": 1024 ** 3,
        "gib": 1024 ** 3,
    }.get(unit, 1)
    return int(val * mult)


def _is_itch_item_free(price_text: str, title_text: str) -> bool:
    raw = (price_text or "").strip()
    if raw:
        low = raw.lower()
        if low in ("free", "$0", "$0.00", "0", "0.00"):
            return True
        m = _PRICE_NUM_RE.search(raw)
        if m:
            try:
                return float(m.group(1)) == 0.0
            except ValueError:
                return False
        return False
    # If <price> tag is absent, require explicit [Free] marker in title
    return "[free]" in (title_text or "").lower()


def _parse_rss_safe(xml_text: str) -> ET.Element:
    """Parse RSS XML while rejecting DTD/ENTITY declarations."""
    head = (xml_text or "")[:4096].upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise ValueError("Refusing XML feed containing DOCTYPE or ENTITY declarations.")
    return ET.fromstring(xml_text)


class ConfigurableSource:
    """
    Config-driven legal source engine backed exclusively by a bundled SourceSpec
    and a GatedSession.
    """

    def __init__(self, spec: SourceSpec, session: GatedSession) -> None:
        if not isinstance(session, GatedSession):
            raise TypeError("ConfigurableSource requires a GatedSession (raw HTTP sessions are forbidden).")
        self.spec = spec
        self.session = session

    def search(self, query: str, page: int = 1, system: str = "") -> list[SourceItem]:
        if not self.spec.enabled:
            return []
        kind = self.spec.kind
        if kind == "api_json":
            return self._search_api_json(query=query, page=page)
        if kind == "html_index":
            # PDRoms robots.txt disallows site search (/search/, /?s=); filter fetched listing locally
            items = self._browse_html_index(system=system, page=page)
            q = (query or "").strip().lower()
            if not q:
                return items
            return [
                it for it in items
                if q in it.title.lower() or q in it.system.lower() or q in it.item_url.lower()
            ]
        if kind == "feed_discovery_only":
            items = self._browse_feeds(feed_filter=system)
            q = (query or "").strip().lower()
            if not q:
                return items
            return [
                it for it in items
                if q in it.title.lower()
                or q in it.author.lower()
                or q in it.description.lower()
                or any(q in p.lower() for p in it.platforms)
            ]
        return self._extra_items(query, system, page)

    def browse(self, system: str = "", page: int = 1) -> list[SourceItem]:
        if not self.spec.enabled:
            return []
        kind = self.spec.kind
        if kind == "api_json":
            q = system.strip() if system and system.strip() else "homebrew"
            return self._search_api_json(query=q, page=page)
        if kind == "html_index":
            return self._browse_html_index(system=system, page=page)
        if kind == "feed_discovery_only":
            return self._browse_feeds(feed_filter=system)
        return self._extra_items("", system, page)

    def _extra_items(self, query: str, system: str, page: int) -> list[SourceItem]:
        from . import extra_kinds

        if self.spec.kind == "homebrew_hub":
            return extra_kinds.hub_items(self.spec, self.session, query, system, page)
        if self.spec.kind == "mame_free_roms":
            return extra_kinds.mame_items(self.spec, self.session, query)
        if self.spec.kind == "github_releases":
            return extra_kinds.github_items(self.spec, query, system)
        return []

    def resolve(self, item: SourceItem) -> list[DownloadableFile]:
        if not self.spec.enabled:
            return []
        if item.source_id != self.spec.id:
            raise SourceNotAllowedError(
                f"Item belongs to source '{item.source_id}', cannot resolve with '{self.spec.id}'."
            )
        if self.spec.kind == "feed_discovery_only" or not self.spec.allow_automated_download:
            raise DownloadNotPermitted(
                f"Automated download is not permitted for '{self.spec.name}'. "
                "Open the project in your browser and use 'Import Downloaded File' to quarantine and audit it."
            )
        if self.spec.kind == "api_json":
            return self._resolve_api_json(item)
        if self.spec.kind == "html_index":
            return self._resolve_html_index(item)

        from . import extra_kinds

        if self.spec.kind == "homebrew_hub":
            return extra_kinds.hub_files(self.spec, self.session, item)
        if self.spec.kind == "mame_free_roms":
            return extra_kinds.mame_files(self.spec, self.session, item)
        if self.spec.kind == "github_releases":
            return extra_kinds.github_files(self.spec, self.session, item)
        return []

    # ------------------------------------------------------------------
    # Kind 1: api_json (Internet Archive)
    # ------------------------------------------------------------------
    def _search_api_json(self, *, query: str, page: int) -> list[SourceItem]:
        assert self.spec.search is not None
        q_clean = (query or "").strip() or "homebrew"
        page_num = max(1, int(page))

        search_url = str(self.spec.search["url"])
        raw_params = self.spec.search.get("params") or {}
        params: dict[str, Any] = {}
        for k, v in raw_params.items():
            if isinstance(v, str):
                params[k] = v.replace("{query}", q_clean).replace("{page}", str(page_num))
            elif isinstance(v, (list, tuple)):
                params[k] = [str(x) for x in v]
            else:
                params[k] = str(v)

        resp = self.session.get(search_url, self.spec.id, params=params)
        payload = resp.json()
        docs = eval_jsonpath(payload, str(self.spec.search["results"]))
        fields = self.spec.search["fields"]
        allowed_licenses = tuple(self.spec.filters.get("require_license_url_any") or ())
        reject_meta = self.spec.filters.get("reject_if_metadata") or {}

        items: list[SourceItem] = []
        for doc in docs:
            if not isinstance(doc, Mapping):
                continue
            item_id = str(doc.get(fields.get("id", "identifier"), "") or "").strip()
            if not item_id:
                continue
            title_val = doc.get(fields.get("title", "title"), item_id)
            if isinstance(title_val, list):
                title = str(title_val[0]) if title_val else item_id
            else:
                title = str(title_val or item_id).strip()

            lic_raw = doc.get(fields.get("license", "licenseurl"))
            if isinstance(lic_raw, list):
                lic_str = str(lic_raw[0]).strip() if len(lic_raw) == 1 else ""
            else:
                lic_str = str(lic_raw or "").strip()

            # Enforce open-license filter at discovery time
            if allowed_licenses and not is_license_url_allowed(lic_str, allowed_licenses):
                continue

            # Enforce reject_if_metadata if present in search doc
            if self._metadata_rejected(doc, reject_meta):
                continue

            item_url = f"https://{self.spec.hosts[0]}/details/{urllib.parse.quote(item_id, safe='')}"
            items.append(
                SourceItem(
                    source_id=self.spec.id,
                    item_id=item_id,
                    title=title,
                    item_url=item_url,
                    license_url=lic_str,
                    downloadable=True,
                    raw=dict(doc),
                )
            )
        return items

    @staticmethod
    def _metadata_rejected(metadata: Mapping[str, Any], reject_rules: Mapping[str, Any]) -> bool:
        for key, bad_val in reject_rules.items():
            if key not in metadata:
                continue
            actual = metadata.get(key)
            if isinstance(actual, bool):
                actual_str = "true" if actual else "false"
            else:
                actual_str = str(actual).strip().lower()
            if actual_str == str(bad_val).strip().lower():
                return True
        return False

    def _resolve_api_json(self, item: SourceItem) -> list[DownloadableFile]:
        assert self.spec.item is not None
        item_id_quoted = urllib.parse.quote(item.item_id, safe="")
        meta_url = str(self.spec.item["metadata_url"]).replace("{id}", item_id_quoted)
        resp = self.session.get(meta_url, self.spec.id)
        meta_doc = resp.json()
        if not isinstance(meta_doc, Mapping):
            return []

        metadata = meta_doc.get("metadata")
        if not isinstance(metadata, Mapping):
            return []

        # CRITICAL: Re-check license from /metadata/{id} at download time
        allowed_licenses = tuple(self.spec.filters.get("require_license_url_any") or ())
        meta_lic_raw = metadata.get("licenseurl")
        if isinstance(meta_lic_raw, list):
            meta_lic = str(meta_lic_raw[0]).strip() if len(meta_lic_raw) == 1 else ""
        else:
            meta_lic = str(meta_lic_raw or "").strip()

        if allowed_licenses and not is_license_url_allowed(meta_lic, allowed_licenses):
            return []

        # Reject access-restricted items
        reject_meta = self.spec.filters.get("reject_if_metadata") or {}
        if self._metadata_rejected(metadata, reject_meta):
            return []
        if self._metadata_rejected(meta_doc, reject_meta):
            return []

        file_entries = eval_jsonpath(meta_doc, str(self.spec.item["files"]))
        dl_template = str(self.spec.item["download_url"])
        checksum_fields = self.spec.item.get("checksums") or {}

        resolved: list[DownloadableFile] = []
        for fentry in file_entries:
            if not isinstance(fentry, Mapping):
                continue
            fname = str(fentry.get("name") or "").strip()
            if not fname or fname in _IA_INTERNAL_FILES:
                continue
            # Guard against path traversal in remote file names
            if ".." in fname.split("/") or fname.startswith("/"):
                continue

            size_raw = fentry.get("size")
            try:
                size_bytes = int(size_raw) if size_raw is not None else 0
            except (TypeError, ValueError):
                size_bytes = 0

            if self.spec.max_file_size_bytes > 0 and size_bytes > self.spec.max_file_size_bytes:
                continue

            encoded_name = urllib.parse.quote(fname, safe="/")
            dl_url = dl_template.replace("{id}", item_id_quoted).replace("{file.name}", encoded_name)
            # Gate the constructed download URL
            self.session.gate.check(dl_url, self.spec.id)

            checksums: dict[str, str] = {}
            for algo, field_name in checksum_fields.items():
                val = str(fentry.get(str(field_name)) or "").strip().lower()
                if val:
                    checksums[str(algo).lower()] = val

            resolved.append(
                DownloadableFile(
                    source_id=self.spec.id,
                    item_id=item.item_id,
                    title=item.title,
                    item_url=item.item_url,
                    filename=fname.rsplit("/", 1)[-1],
                    download_url=dl_url,
                    size_bytes=size_bytes,
                    license_url=meta_lic,
                    checksums=checksums,
                    system=item.system,
                )
            )
        return resolved

    # ------------------------------------------------------------------
    # Kind 2: html_index (PDRoms)
    # ------------------------------------------------------------------
    def _browse_html_index(self, *, system: str, page: int) -> list[SourceItem]:
        assert self.spec.index is not None
        slug = (system or "").strip().lower()
        systems_map = self.spec.index.get("systems") or {}
        if not slug:
            slug = next(iter(systems_map.keys()), "nintendo-game-boy-advance-gba")
        if not _SYSTEM_SLUG_RE.fullmatch(slug):
            raise ValueError(f"Invalid system slug for '{self.spec.id}': {slug!r}")

        page_num = max(1, int(page))
        index_url = (
            str(self.spec.index["url"])
            .replace("{system_slug}", slug)
            .replace("{page}", str(page_num))
        )
        resp = self.session.get(index_url, self.spec.id)
        soup = BeautifulSoup(resp.text, "html.parser")

        link_cfg = self.spec.index["item_link"]
        css_sel = str(link_cfg["css"])
        excl_re = re.compile(str(link_cfg["exclude_regex"]), re.IGNORECASE) if link_cfg.get("exclude_regex") else None

        items: list[SourceItem] = []
        seen_urls: set[str] = set()
        system_label = str(systems_map.get(slug, slug))

        for anchor in soup.select(css_sel):
            href = (anchor.get("href") or "").strip()
            if not href:
                continue
            full_url = urllib.parse.urljoin(index_url, href)
            if full_url in seen_urls:
                continue
            if excl_re is not None and excl_re.search(full_url):
                continue
            # Must pass allowlist gate (checks https, exact host, forbid_query_params like show_restricted)
            try:
                self.session.gate.check(full_url, self.spec.id)
            except SourceNotAllowedError:
                continue
            seen_urls.add(full_url)
            title = (
                anchor.get_text(" ", strip=True)
                or str(anchor.get("aria-label") or "").strip()
                or full_url.rsplit("/", 1)[-1]
            )
            item_id = full_url.rstrip("/").rsplit("/", 1)[-1]
            items.append(
                SourceItem(
                    source_id=self.spec.id,
                    item_id=item_id,
                    title=title,
                    item_url=full_url,
                    system=system_label,
                    downloadable=True,
                )
            )
        return items

    @staticmethod
    def _extract_html_field(soup: BeautifulSoup, page_text: str, cfg: Optional[Mapping[str, Any]]) -> str:
        if not cfg:
            return ""
        if "css" in cfg:
            el = soup.select_one(str(cfg["css"]))
            if el is None:
                return ""
            return el.get_text(" ", strip=True)
        if "regex" in cfg:
            m = re.search(str(cfg["regex"]), page_text, re.IGNORECASE)
            if not m:
                return ""
            return (m.group(1) if m.lastindex else m.group(0)).strip()
        return ""

    def _resolve_html_index(self, item: SourceItem) -> list[DownloadableFile]:
        assert self.spec.item is not None
        # Gate item URL first (refuses show_restricted or off-host)
        self.session.gate.check(item.item_url, self.spec.id)
        resp = self.session.get(item.item_url, self.spec.id)
        soup = BeautifulSoup(resp.text, "html.parser")
        page_text = soup.get_text(" ", strip=True)

        title = self._extract_html_field(soup, page_text, self.spec.item.get("title")) or item.title
        system_txt = self._extract_html_field(soup, page_text, self.spec.item.get("system")) or item.system
        size_txt = self._extract_html_field(soup, page_text, self.spec.item.get("size")) or item.size_hint
        size_bytes = _parse_size_hint_bytes(size_txt)

        dl_cfg = self.spec.item["download_link"]
        dl_regex_str = self.spec.filters.get("download_url_regex")
        dl_regex = re.compile(str(dl_regex_str)) if dl_regex_str else None

        files: list[DownloadableFile] = []
        seen_dl: set[str] = set()
        for anchor in soup.select(str(dl_cfg["css"])):
            href = (anchor.get("href") or "").strip()
            if not href:
                continue
            dl_url = urllib.parse.urljoin(item.item_url, href)
            if dl_url in seen_dl:
                continue
            if dl_regex is not None and dl_regex.fullmatch(dl_url) is None:
                continue
            try:
                self.session.gate.check(dl_url, self.spec.id)
            except SourceNotAllowedError:
                continue
            if self.spec.max_file_size_bytes > 0 and size_bytes > self.spec.max_file_size_bytes:
                continue
            seen_dl.add(dl_url)
            safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", title).strip("_") or item.item_id
            files.append(
                DownloadableFile(
                    source_id=self.spec.id,
                    item_id=item.item_id,
                    title=title,
                    item_url=item.item_url,
                    filename=f"{safe_slug}.zip",
                    download_url=dl_url,
                    size_bytes=size_bytes,
                    license_url="",
                    checksums={},
                    system=system_txt,
                )
            )
        return files

    # ------------------------------------------------------------------
    # Kind 3: feed_discovery_only (itch.io)
    # ------------------------------------------------------------------
    def _browse_feeds(self, *, feed_filter: str = "") -> list[SourceItem]:
        require_free = bool(self.spec.filters.get("require_free", True))
        feeds = list(self.spec.feeds)
        ff = (feed_filter or "").strip().lower()
        if ff:
            matched = [f for f in feeds if ff in f.lower()]
            if matched:
                feeds = matched

        items: list[SourceItem] = []
        seen_urls: set[str] = set()

        for feed_url in feeds:
            resp = self.session.get(feed_url, self.spec.id)
            root = _parse_rss_safe(resp.text)
            for elem in root.findall(".//item"):
                link = (elem.findtext("link") or elem.findtext("guid") or "").strip()
                if not link or link in seen_urls:
                    continue
                # Must be on itch.io allowlist (creator subdomain or itch.io) — never offsite mirrors
                try:
                    host = self.session.gate.check(link, self.spec.id)
                except SourceNotAllowedError:
                    continue

                raw_title = (elem.findtext("title") or "").strip()
                plain_title = (elem.findtext("plainTitle") or "").strip() or raw_title
                price_txt = (elem.findtext("price") or "").strip()

                if require_free and not _is_itch_item_free(price_txt, raw_title):
                    continue

                desc_raw = (elem.findtext("description") or "").strip()
                desc_text = BeautifulSoup(desc_raw, "html.parser").get_text(" ", strip=True) if desc_raw else ""

                platforms: list[str] = []
                plat_el = elem.find("platforms")
                if plat_el is not None:
                    for child in plat_el:
                        if (child.text or "").strip().lower() in ("yes", "true", "1"):
                            platforms.append(child.tag)

                author = host.split(".", 1)[0] if host.endswith(".itch.io") else "itch.io"
                item_id = link.rstrip("/").rsplit("/", 1)[-1] or plain_title

                seen_urls.add(link)
                items.append(
                    SourceItem(
                        source_id=self.spec.id,
                        item_id=item_id,
                        title=plain_title or item_id,
                        item_url=link,
                        license_url="",
                        author=author,
                        system=", ".join(platforms) if platforms else "itch.io",
                        price=price_txt or "Free",
                        platforms=tuple(platforms),
                        description=desc_text[:300],
                        downloadable=False,
                    )
                )
        return items
