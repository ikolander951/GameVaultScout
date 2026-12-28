from __future__ import annotations

import hashlib
import hmac
import importlib.util
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Optional

import yaml

from .gate import SourceNotAllowedError, normalize_strict_host

APP_DIR = Path(__file__).resolve().parent.parent
BUNDLED_DATA_DIR = (APP_DIR / "data").resolve()
BUNDLED_SOURCES_PATH = (BUNDLED_DATA_DIR / "sources.yaml").resolve()

_SOURCE_ID_RE = re.compile(r"^[a-z0-9_]+$")
_TEMPLATE_VAR_RE = re.compile(r"\{[a-zA-Z0-9_.]+\}")

_ALLOWED_KINDS = frozenset({
    "api_json",
    "html_index",
    "feed_discovery_only",
    "homebrew_hub",
    "mame_free_roms",
    "github_releases",
})
_ROOT_KEYS = frozenset({"schema_version", "sources"})
_COMMON_SOURCE_KEYS = frozenset({
    "id",
    "name",
    "enabled",
    "kind",
    "hosts",
    "host_patterns",
    "robots",
    "rate",
    "headers",
    "filters",
    "max_file_size_bytes",
    "terms",
})
_KIND_REQUIRED_KEYS: dict[str, frozenset[str]] = {
    "api_json": frozenset({"search", "item"}),
    "html_index": frozenset({"index", "item"}),
    "feed_discovery_only": frozenset({"feeds"}),
    "homebrew_hub": frozenset({"index"}),
    "mame_free_roms": frozenset({"index"}),
    "github_releases": frozenset({"index"}),
}
_RATE_KEYS = frozenset({
    "requests_per_second",
    "max_concurrent_downloads",
    "backoff_base_ms",
    "backoff_max_ms",
})
# The addresses each newer kind needs, with the placeholders that must be in them
_INDEX_URLS_BY_KIND: dict[str, dict[str, tuple[str, ...]]] = {
    "homebrew_hub": {
        "search_url": (),
        "entry_url": ("{id}",),
        "file_url": ("{id}", "{file}"),
        "page_url": ("{id}",),
    },
    "mame_free_roms": {"list_url": (), "file_url": ("{id}",)},
    "github_releases": {
        "page_url": ("{repo}",),
        "release_url": ("{repo}",),
        "asset_url": ("{repo}", "{asset}"),
    },
}
_PROJECT_KEYS = frozenset({"repo", "title", "system", "license", "file_regex", "review"})
_REPO_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
_API_SEARCH_KEYS = frozenset({"url", "params", "results", "fields"})
_API_ITEM_KEYS = frozenset({"metadata_url", "files", "download_url", "checksums"})
_HTML_INDEX_KEYS = frozenset({"url", "item_link", "systems"})
_HTML_ITEM_LINK_KEYS = frozenset({"css", "exclude_regex"})
_HTML_ITEM_KEYS = frozenset({"title", "author", "system", "size", "download_link"})
_SELECTOR_KEYS = frozenset({"css", "regex"})
_FILTER_KEYS_BY_KIND: dict[str, frozenset[str]] = {
    "api_json": frozenset({"require_license_url_any", "reject_if_metadata", "forbid_query_params"}),
    "html_index": frozenset({"download_url_regex", "forbid_query_params"}),
    "feed_discovery_only": frozenset({"require_free", "allow_automated_download", "forbid_query_params"}),
    "homebrew_hub": frozenset({"forbid_query_params"}),
    "mame_free_roms": frozenset({"forbid_query_params"}),
    "github_releases": frozenset({"forbid_query_params"}),
}


class SourcesRegistryError(RuntimeError):
    """Base error for bundled legal-source registry failures."""


class SourcesIntegrityError(SourcesRegistryError):
    """Raised when bundled sources.yaml fails its SHA-256 integrity check."""


class SourcesSchemaError(SourcesRegistryError):
    """Raised when sources.yaml fails strict v1 schema validation."""


@dataclass(frozen=True)
class RateSpec:
    requests_per_second: float
    max_concurrent_downloads: int
    backoff_base_ms: int = 2000
    backoff_max_ms: int = 120000


@dataclass(frozen=True)
class SourceSpec:
    id: str
    name: str
    enabled: bool
    kind: str
    hosts: tuple[str, ...]
    host_patterns: tuple[str, ...]
    compiled_host_patterns: tuple[re.Pattern[str], ...]
    robots: str
    rate: RateSpec
    headers: Mapping[str, str]
    max_file_size_bytes: int
    search: Optional[Mapping[str, Any]]
    index: Optional[Mapping[str, Any]]
    item: Optional[Mapping[str, Any]]
    feeds: tuple[str, ...]
    filters: Mapping[str, Any]
    forbid_query_params: frozenset[str]
    allow_automated_download: bool
    terms: str = ""  # shown once, and accepted by the user, before the first download

    def matches_host(self, host: str) -> bool:
        h = (host or "").strip().lower().rstrip(".")
        if h in self.hosts:
            return True
        return any(pat.fullmatch(h) is not None for pat in self.compiled_host_patterns)


class SourceRegistry:
    """Immutable registry of bundled, verified legal sources."""

    def __init__(self, sources: tuple[SourceSpec, ...], sha256: str) -> None:
        self._sources = sources
        self._by_id = MappingProxyType({s.id: s for s in sources})
        self._sha256 = sha256

    @property
    def sha256(self) -> str:
        return self._sha256

    def all_sources(self) -> tuple[SourceSpec, ...]:
        return self._sources

    def enabled_sources(self) -> tuple[SourceSpec, ...]:
        return tuple(s for s in self._sources if s.enabled)

    def get(self, source_id: str) -> Optional[SourceSpec]:
        return self._by_id.get(source_id)

    def matches_any_managed_host(self, host_or_url: str) -> bool:
        """Return True if a hostname belongs to any bundled legal source (for Settings->Sites isolation)."""
        raw = (host_or_url or "").strip()
        if not raw:
            return False
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
            host = (parsed.hostname or "").strip(".").lower()
        else:
            parsed = urllib.parse.urlsplit("https://" + raw.lstrip("/"))
            host = (parsed.hostname or "").strip(".").lower()
        if not host:
            return False
        for spec in self._sources:
            if spec.matches_host(host):
                return True
            # Also protect parent/subdomain relationships for exact legal source hosts
            for allowed in spec.hosts:
                if host == allowed or host.endswith("." + allowed):
                    return True
        return False


def _freeze(obj: Any) -> Any:
    if isinstance(obj, dict):
        return MappingProxyType({str(k): _freeze(v) for k, v in obj.items()})
    if isinstance(obj, list):
        return tuple(_freeze(v) for v in obj)
    return obj


def _check_keys(
    mapping: Any,
    *,
    allowed: frozenset[str],
    required: frozenset[str] = frozenset(),
    context: str,
) -> dict[str, Any]:
    if not isinstance(mapping, dict):
        raise SourcesSchemaError(f"{context} must be a mapping.")
    keys = set(mapping.keys())
    unknown = sorted(str(k) for k in (keys - allowed))
    if unknown:
        raise SourcesSchemaError(f"Unknown key(s) in {context}: {', '.join(unknown)}")
    missing = sorted(str(k) for k in (required - keys))
    if missing:
        raise SourcesSchemaError(f"Missing required key(s) in {context}: {', '.join(missing)}")
    return mapping


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _validate_host_entry(raw_host: Any, context: str) -> str:
    if not isinstance(raw_host, str) or not raw_host.strip():
        raise SourcesSchemaError(f"{context}: host must be a non-empty string.")
    s = raw_host.strip()
    if "://" in s or "/" in s or "*" in s or "@" in s or ":" in s:
        raise SourcesSchemaError(f"{context}: host '{s}' must be a bare exact hostname (no scheme/port/wildcard).")
    try:
        norm = normalize_strict_host(f"https://{s}/")
    except SourceNotAllowedError as exc:
        raise SourcesSchemaError(f"{context}: invalid host '{s}': {exc}") from exc
    if norm != s.lower():
        raise SourcesSchemaError(f"{context}: host '{s}' must be normalized lowercase ASCII/IDNA ('{norm}').")
    return norm


def _validate_host_pattern(raw_pat: Any, context: str) -> tuple[str, re.Pattern[str]]:
    if not isinstance(raw_pat, str) or not raw_pat:
        raise SourcesSchemaError(f"{context}: host_pattern must be a non-empty string.")
    if not (raw_pat.startswith("^") and raw_pat.endswith("$")):
        raise SourcesSchemaError(f"{context}: host_pattern '{raw_pat}' must be anchored with ^ and $.")
    if r"\." not in raw_pat:
        raise SourcesSchemaError(f"{context}: host_pattern '{raw_pat}' must contain a literal escaped dot (\\.).")
    try:
        compiled = re.compile(raw_pat)
    except re.error as exc:
        raise SourcesSchemaError(f"{context}: invalid regex '{raw_pat}': {exc}") from exc
    # Guard against overly broad wildcards matching arbitrary domains
    for canary in ("evil.com", "archive.org.evil.com", "itch.io.evil.com"):
        if compiled.fullmatch(canary) is not None:
            raise SourcesSchemaError(f"{context}: host_pattern '{raw_pat}' is too broad (matched {canary!r}).")
    return raw_pat, compiled


def _validate_templated_url(
    raw_url: Any,
    *,
    hosts: tuple[str, ...],
    compiled_patterns: tuple[re.Pattern[str], ...],
    context: str,
) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SourcesSchemaError(f"{context}: URL must be a non-empty string.")
    url = raw_url.strip()
    # Never allow template placeholders inside the scheme or authority/host portion
    if "://" not in url:
        raise SourcesSchemaError(f"{context}: URL must include https:// scheme: {url!r}")
    scheme_part, rest = url.split("://", 1)
    if scheme_part.lower() != "https":
        raise SourcesSchemaError(f"{context}: only https:// URLs are allowed: {url!r}")
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "{" in authority or "}" in authority:
        raise SourcesSchemaError(f"{context}: template placeholders are forbidden in URL host: {url!r}")

    concrete = _TEMPLATE_VAR_RE.sub("placeholder", url)
    try:
        norm_host = normalize_strict_host(concrete)
    except SourceNotAllowedError as exc:
        raise SourcesSchemaError(f"{context}: invalid URL {url!r}: {exc}") from exc

    if norm_host not in hosts and not any(p.fullmatch(norm_host) is not None for p in compiled_patterns):
        raise SourcesSchemaError(
            f"{context}: URL host '{norm_host}' is not in this source's hosts/host_patterns."
        )
    return url


def _validate_selector_dict(raw: Any, context: str) -> dict[str, str]:
    d = _check_keys(raw, allowed=_SELECTOR_KEYS, context=context)
    if not d:
        raise SourcesSchemaError(f"{context}: must specify 'css' and/or 'regex'.")
    out: dict[str, str] = {}
    for k, v in d.items():
        if not isinstance(v, str) or not v.strip():
            raise SourcesSchemaError(f"{context}.{k}: must be a non-empty string.")
        if k == "regex":
            try:
                re.compile(v)
            except re.error as exc:
                raise SourcesSchemaError(f"{context}.regex: invalid regex: {exc}") from exc
        out[k] = v
    return out


def _validate_new_kind_index(
    raw: Any,
    kind: str,
    *,
    hosts: tuple[str, ...],
    compiled_patterns: tuple[re.Pattern[str], ...],
    context: str,
) -> dict[str, Any]:
    urls = _INDEX_URLS_BY_KIND[kind]
    extra = {"homebrew_hub": {"systems"}, "github_releases": {"systems", "projects"}}.get(kind, set())
    keys = frozenset(urls) | frozenset(extra)
    index = _check_keys(raw, allowed=keys, required=keys, context=context)
    for key, placeholders in urls.items():
        _validate_templated_url(index[key], hosts=hosts, compiled_patterns=compiled_patterns, context=f"{context}.{key}")
        for placeholder in placeholders:
            if placeholder not in index[key]:
                raise SourcesSchemaError(f"{context}.{key} must contain {placeholder}.")
    if "systems" in keys:
        systems = index["systems"]
        if not isinstance(systems, dict) or not systems or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in systems.items()
        ):
            raise SourcesSchemaError(f"{context}.systems must be a non-empty string mapping.")
    if "projects" in keys:
        projects = index["projects"]
        if not isinstance(projects, list) or not projects:
            raise SourcesSchemaError(f"{context}.projects must be a non-empty list.")
        for n, project in enumerate(projects):
            where = f"{context}.projects[{n}]"
            _check_keys(project, allowed=_PROJECT_KEYS, required=_PROJECT_KEYS - {"review"}, context=where)
            if not all(isinstance(v, str) and v.strip() for v in project.values()):
                raise SourcesSchemaError(f"{where}: every value must be a non-empty string.")
            if not _REPO_RE.fullmatch(project["repo"]):
                raise SourcesSchemaError(f"{where}.repo must look like owner/name.")
            if project["system"] not in index["systems"]:
                raise SourcesSchemaError(f"{where}.system is not in this source's systems.")
            try:
                re.compile(project["file_regex"])
            except re.error as exc:
                raise SourcesSchemaError(f"{where}.file_regex invalid: {exc}") from exc
    return index


def parse_and_validate_sources_yaml(
    raw_bytes: bytes,
    *,
    expected_sha256: Optional[str] = None,
) -> SourceRegistry:
    """
    Verify optional SHA-256 digest and parse+validate sources.yaml bytes with yaml.safe_load.
    """
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
            raise SourcesIntegrityError("Invalid bundled sources.yaml expected SHA-256 digest.")
        if not hmac.compare_digest(actual_sha256.lower(), expected_sha256.lower()):
            raise SourcesIntegrityError(
                "Bundled sources.yaml integrity check failed (SHA-256 mismatch); "
                "Legal Sources engine is disabled."
            )

    try:
        text = raw_bytes.decode("utf-8")
        doc = yaml.safe_load(text)
    except Exception as exc:
        raise SourcesSchemaError(f"Failed to parse sources.yaml with yaml.safe_load: {exc}") from exc

    root = _check_keys(doc, allowed=_ROOT_KEYS, required=_ROOT_KEYS, context="sources.yaml")
    if not _is_strict_int(root["schema_version"]) or root["schema_version"] != 1:
        raise SourcesSchemaError(f"Unsupported schema_version: {root['schema_version']!r} (expected 1).")

    raw_sources = root["sources"]
    if not isinstance(raw_sources, list) or not raw_sources:
        raise SourcesSchemaError("sources.yaml 'sources' must be a non-empty list.")

    seen_ids: set[str] = set()
    specs: list[SourceSpec] = []

    for idx, entry in enumerate(raw_sources):
        if not isinstance(entry, dict):
            raise SourcesSchemaError(f"sources[{idx}] must be a mapping.")
        kind = entry.get("kind")
        if not isinstance(kind, str) or kind not in _ALLOWED_KINDS:
            raise SourcesSchemaError(f"sources[{idx}].kind must be one of {sorted(_ALLOWED_KINDS)}.")

        req_keys = frozenset({"id", "name", "enabled", "kind", "hosts", "robots", "rate", "filters"}) | _KIND_REQUIRED_KEYS[kind]
        allowed_keys = _COMMON_SOURCE_KEYS | _KIND_REQUIRED_KEYS[kind]
        src = _check_keys(entry, allowed=allowed_keys, required=req_keys, context=f"sources[{idx}]")

        src_id = src["id"]
        if not isinstance(src_id, str) or not _SOURCE_ID_RE.fullmatch(src_id):
            raise SourcesSchemaError(f"sources[{idx}].id must match ^[a-z0-9_]+$: {src_id!r}")
        if src_id in seen_ids:
            raise SourcesSchemaError(f"Duplicate source id: {src_id!r}")
        seen_ids.add(src_id)

        name = src["name"]
        if not isinstance(name, str) or not name.strip():
            raise SourcesSchemaError(f"sources.{src_id}.name must be a non-empty string.")

        enabled = src["enabled"]
        if not isinstance(enabled, bool):
            raise SourcesSchemaError(f"sources.{src_id}.enabled must be a boolean.")

        robots = src["robots"]
        if robots != "enforce":
            raise SourcesSchemaError(f"sources.{src_id}.robots must be 'enforce' (got {robots!r}).")

        raw_hosts = src["hosts"]
        if not isinstance(raw_hosts, list) or not raw_hosts:
            raise SourcesSchemaError(f"sources.{src_id}.hosts must be a non-empty list.")
        hosts = tuple(_validate_host_entry(h, f"sources.{src_id}.hosts") for h in raw_hosts)

        raw_patterns = src.get("host_patterns", [])
        if not isinstance(raw_patterns, list):
            raise SourcesSchemaError(f"sources.{src_id}.host_patterns must be a list.")
        pattern_pairs = [_validate_host_pattern(p, f"sources.{src_id}.host_patterns") for p in raw_patterns]
        host_patterns = tuple(p for p, _ in pattern_pairs)
        compiled_patterns = tuple(c for _, c in pattern_pairs)

        # Rate limits
        rate_dict = _check_keys(
            src["rate"],
            allowed=_RATE_KEYS,
            required=frozenset({"requests_per_second", "max_concurrent_downloads"}),
            context=f"sources.{src_id}.rate",
        )
        rps = rate_dict["requests_per_second"]
        if not _is_strict_number(rps) or float(rps) <= 0 or float(rps) > 10.0:
            raise SourcesSchemaError(f"sources.{src_id}.rate.requests_per_second must be in (0, 10].")
        max_conc = rate_dict["max_concurrent_downloads"]
        if not _is_strict_int(max_conc) or max_conc < 0 or max_conc > 4:
            raise SourcesSchemaError(f"sources.{src_id}.rate.max_concurrent_downloads must be an int in [0, 4].")
        if kind == "feed_discovery_only" and max_conc != 0:
            raise SourcesSchemaError(f"sources.{src_id}: feed_discovery_only requires max_concurrent_downloads == 0.")
        backoff_base = rate_dict.get("backoff_base_ms", 2000)
        backoff_max = rate_dict.get("backoff_max_ms", 120000)
        if not _is_strict_int(backoff_base) or backoff_base < 100:
            raise SourcesSchemaError(f"sources.{src_id}.rate.backoff_base_ms must be >= 100.")
        if not _is_strict_int(backoff_max) or backoff_max < backoff_base:
            raise SourcesSchemaError(f"sources.{src_id}.rate.backoff_max_ms must be >= backoff_base_ms.")
        rate_spec = RateSpec(
            requests_per_second=float(rps),
            max_concurrent_downloads=int(max_conc),
            backoff_base_ms=int(backoff_base),
            backoff_max_ms=int(backoff_max),
        )

        # Max file size cap
        default_cap = 0 if kind == "feed_discovery_only" else 2 * 1024 * 1024 * 1024
        max_size = src.get("max_file_size_bytes", default_cap)
        if not _is_strict_int(max_size) or max_size < 0:
            raise SourcesSchemaError(f"sources.{src_id}.max_file_size_bytes must be a non-negative integer.")

        # Extra headers (never User-Agent or Cookie)
        raw_headers = src.get("headers", {})
        if not isinstance(raw_headers, dict):
            raise SourcesSchemaError(f"sources.{src_id}.headers must be a mapping.")
        headers_clean: dict[str, str] = {}
        for hk, hv in raw_headers.items():
            if not isinstance(hk, str) or not isinstance(hv, str):
                raise SourcesSchemaError(f"sources.{src_id}.headers keys and values must be strings.")
            if hk.strip().lower() in ("user-agent", "cookie"):
                raise SourcesSchemaError(f"sources.{src_id}.headers cannot set {hk!r}.")
            headers_clean[hk.strip()] = hv.strip()

        # Filters
        filters_raw = _check_keys(
            src["filters"],
            allowed=_FILTER_KEYS_BY_KIND[kind],
            context=f"sources.{src_id}.filters",
        )
        forbid_qp_raw = filters_raw.get("forbid_query_params", [])
        if not isinstance(forbid_qp_raw, list) or not all(isinstance(x, str) and x.strip() for x in forbid_qp_raw):
            raise SourcesSchemaError(f"sources.{src_id}.filters.forbid_query_params must be a list of strings.")
        forbid_qp = frozenset(x.strip().lower() for x in forbid_qp_raw)

        allow_auto_dl = True
        search_cfg: Optional[dict[str, Any]] = None
        index_cfg: Optional[dict[str, Any]] = None
        item_cfg: Optional[dict[str, Any]] = None
        feeds_cfg: tuple[str, ...] = ()

        if kind == "api_json":
            s_raw = _check_keys(
                src["search"],
                allowed=_API_SEARCH_KEYS,
                required=frozenset({"url", "results", "fields"}),
                context=f"sources.{src_id}.search",
            )
            _validate_templated_url(
                s_raw["url"], hosts=hosts, compiled_patterns=compiled_patterns, context=f"sources.{src_id}.search.url"
            )
            if "params" in s_raw and not isinstance(s_raw["params"], dict):
                raise SourcesSchemaError(f"sources.{src_id}.search.params must be a mapping.")
            if not isinstance(s_raw["results"], str) or not s_raw["results"].startswith("$"):
                raise SourcesSchemaError(f"sources.{src_id}.search.results must be a JSONPath starting with '$'.")
            if not isinstance(s_raw["fields"], dict) or not s_raw["fields"]:
                raise SourcesSchemaError(f"sources.{src_id}.search.fields must be a non-empty mapping.")
            search_cfg = s_raw

            i_raw = _check_keys(
                src["item"],
                allowed=_API_ITEM_KEYS,
                required=frozenset({"metadata_url", "files", "download_url"}),
                context=f"sources.{src_id}.item",
            )
            _validate_templated_url(
                i_raw["metadata_url"],
                hosts=hosts,
                compiled_patterns=compiled_patterns,
                context=f"sources.{src_id}.item.metadata_url",
            )
            _validate_templated_url(
                i_raw["download_url"],
                hosts=hosts,
                compiled_patterns=compiled_patterns,
                context=f"sources.{src_id}.item.download_url",
            )
            if not isinstance(i_raw["files"], str) or not i_raw["files"].startswith("$"):
                raise SourcesSchemaError(f"sources.{src_id}.item.files must be a JSONPath starting with '$'.")
            if "checksums" in i_raw:
                if not isinstance(i_raw["checksums"], dict):
                    raise SourcesSchemaError(f"sources.{src_id}.item.checksums must be a mapping.")
                for ck in i_raw["checksums"]:
                    if ck not in ("md5", "sha1", "sha256"):
                        raise SourcesSchemaError(f"Unsupported checksum algorithm in sources.{src_id}: {ck!r}")
            item_cfg = i_raw

            lic_any = filters_raw.get("require_license_url_any", [])
            if not isinstance(lic_any, list) or not all(isinstance(x, str) and x.strip() for x in lic_any):
                raise SourcesSchemaError(f"sources.{src_id}.filters.require_license_url_any must be a list of strings.")
            rej_meta = filters_raw.get("reject_if_metadata", {})
            if not isinstance(rej_meta, dict):
                raise SourcesSchemaError(f"sources.{src_id}.filters.reject_if_metadata must be a mapping.")

        elif kind == "html_index":
            idx_raw = _check_keys(
                src["index"],
                allowed=_HTML_INDEX_KEYS,
                required=frozenset({"url", "item_link"}),
                context=f"sources.{src_id}.index",
            )
            _validate_templated_url(
                idx_raw["url"], hosts=hosts, compiled_patterns=compiled_patterns, context=f"sources.{src_id}.index.url"
            )
            il_raw = _check_keys(
                idx_raw["item_link"],
                allowed=_HTML_ITEM_LINK_KEYS,
                required=frozenset({"css"}),
                context=f"sources.{src_id}.index.item_link",
            )
            if not isinstance(il_raw["css"], str) or not il_raw["css"].strip():
                raise SourcesSchemaError(f"sources.{src_id}.index.item_link.css must be a non-empty string.")
            if "exclude_regex" in il_raw:
                if not isinstance(il_raw["exclude_regex"], str):
                    raise SourcesSchemaError(f"sources.{src_id}.index.item_link.exclude_regex must be a string.")
                try:
                    re.compile(il_raw["exclude_regex"])
                except re.error as exc:
                    raise SourcesSchemaError(f"sources.{src_id}.index.item_link.exclude_regex invalid: {exc}") from exc
            if "systems" in idx_raw:
                if not isinstance(idx_raw["systems"], dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in idx_raw["systems"].items()
                ):
                    raise SourcesSchemaError(f"sources.{src_id}.index.systems must be a slug->label string mapping.")
            index_cfg = idx_raw

            i_raw = _check_keys(
                src["item"],
                allowed=_HTML_ITEM_KEYS,
                required=frozenset({"title", "download_link"}),
                context=f"sources.{src_id}.item",
            )
            for field_name, field_spec in i_raw.items():
                _validate_selector_dict(field_spec, f"sources.{src_id}.item.{field_name}")
            item_cfg = i_raw

            if "download_url_regex" in filters_raw:
                dl_re = filters_raw["download_url_regex"]
                if not isinstance(dl_re, str) or not dl_re.startswith("^") or not dl_re.endswith("$"):
                    raise SourcesSchemaError(
                        f"sources.{src_id}.filters.download_url_regex must be an anchored regex (^...$)."
                    )
                try:
                    re.compile(dl_re)
                except re.error as exc:
                    raise SourcesSchemaError(f"sources.{src_id}.filters.download_url_regex invalid: {exc}") from exc

        elif kind == "feed_discovery_only":
            raw_feeds = src["feeds"]
            if not isinstance(raw_feeds, list) or not raw_feeds:
                raise SourcesSchemaError(f"sources.{src_id}.feeds must be a non-empty list.")
            feeds_cfg = tuple(
                _validate_templated_url(
                    f_url,
                    hosts=hosts,
                    compiled_patterns=compiled_patterns,
                    context=f"sources.{src_id}.feeds",
                )
                for f_url in raw_feeds
            )
            if filters_raw.get("allow_automated_download", False) is not False:
                raise SourcesSchemaError(
                    f"sources.{src_id}: feed_discovery_only requires allow_automated_download: false."
                )
            if not isinstance(filters_raw.get("require_free", True), bool):
                raise SourcesSchemaError(f"sources.{src_id}.filters.require_free must be a boolean.")
            allow_auto_dl = False

        else:
            index_cfg = _validate_new_kind_index(
                src["index"],
                kind,
                hosts=hosts,
                compiled_patterns=compiled_patterns,
                context=f"sources.{src_id}.index",
            )

        terms = src.get("terms", "")
        if not isinstance(terms, str):
            raise SourcesSchemaError(f"sources.{src_id}.terms must be a string.")

        specs.append(
            SourceSpec(
                id=src_id,
                name=name.strip(),
                enabled=enabled,
                kind=kind,
                hosts=hosts,
                host_patterns=host_patterns,
                compiled_host_patterns=compiled_patterns,
                robots=robots,
                rate=rate_spec,
                headers=_freeze(headers_clean),
                max_file_size_bytes=int(max_size),
                search=_freeze(search_cfg) if search_cfg is not None else None,
                index=_freeze(index_cfg) if index_cfg is not None else None,
                item=_freeze(item_cfg) if item_cfg is not None else None,
                feeds=feeds_cfg,
                filters=_freeze(filters_raw),
                forbid_query_params=forbid_qp,
                allow_automated_download=allow_auto_dl,
                terms=terms.strip(),
            )
        )

    return SourceRegistry(tuple(specs), sha256=actual_sha256)


def _load_expected_digest() -> str:
    expected_app_dir = Path(__file__).resolve().parent.parent
    raw_digest_path = expected_app_dir / "_sources_digest.py"
    if raw_digest_path.is_symlink():
        raise SourcesIntegrityError(
            f"Refusing to load symlinked _sources_digest.py: {raw_digest_path}"
        )
    expected_digest_path = raw_digest_path.resolve()
    if expected_digest_path.parent != expected_app_dir or not expected_digest_path.is_file():
        raise SourcesIntegrityError(
            "Bundled app/_sources_digest.py is missing; Legal Sources engine is disabled."
        )

    # Prefer package-relative import when imported under the 'app' package;
    # never fall back to a top-level sys.path/CWD import.
    if __package__ and "." in __package__:
        try:
            from .. import _sources_digest as mod  # type: ignore[no-redef]
        except ImportError as exc:
            raise SourcesIntegrityError(
                "Bundled app/_sources_digest.py is missing; Legal Sources engine is disabled."
            ) from exc
    else:
        spec = importlib.util.spec_from_file_location(
            "app._sources_digest_bundled",
            expected_digest_path,
        )
        if spec is None or spec.loader is None:
            raise SourcesIntegrityError(
                "Bundled app/_sources_digest.py could not be loaded; Legal Sources engine is disabled."
            )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

    mod_file = getattr(mod, "__file__", None)
    if not mod_file or Path(mod_file).resolve() != expected_digest_path:
        raise SourcesIntegrityError(
            "Refusing _sources_digest loaded from outside bundled app directory; Legal Sources engine is disabled."
        )

    digest = getattr(mod, "SOURCES_YAML_SHA256", "")
    if not isinstance(digest, str) or len(digest) != 64:
        raise SourcesIntegrityError(
            "Bundled app/_sources_digest.py contains an invalid SHA-256 digest; Legal Sources engine is disabled."
        )
    return digest


def _resolve_bundled_sources_path() -> Path:
    """Resolve and verify that BUNDLED_SOURCES_PATH is strictly inside bundled app/data/."""
    candidate = Path(BUNDLED_SOURCES_PATH)
    # Refuse symlinks or paths outside app/data/ (e.g. %APPDATA%, CWD, ./data/)
    if candidate.is_symlink():
        raise SourcesIntegrityError(
            f"Refusing to load symlinked sources.yaml: {candidate}"
        )
    resolved = candidate.resolve()
    expected_dir = (Path(__file__).resolve().parent.parent / "data").resolve()
    if resolved.parent != expected_dir or resolved.name != "sources.yaml":
        raise SourcesIntegrityError(
            f"Refusing to load sources.yaml outside bundled app/data/: {resolved}"
        )
    if not resolved.is_file():
        raise SourcesIntegrityError(
            f"Bundled sources.yaml not found at {resolved}; Legal Sources engine is disabled."
        )
    return resolved


def load_registry() -> SourceRegistry:
    """
    Load the bundled read-only app/data/sources.yaml with SHA-256 integrity check
    and strict schema validation.

    Never reads from %APPDATA%, CWD, CLI flags, env vars, URLs, or portable ./data/.
    """
    src_path = _resolve_bundled_sources_path()
    expected_sha256 = _load_expected_digest()
    raw_bytes = src_path.read_bytes()
    return parse_and_validate_sources_yaml(raw_bytes, expected_sha256=expected_sha256)


def try_load_registry() -> tuple[Optional[SourceRegistry], Optional[str]]:
    """Load the bundled registry, returning (registry, None) or (None, error_message)."""
    try:
        return load_registry(), None
    except Exception as exc:
        return None, str(exc)
