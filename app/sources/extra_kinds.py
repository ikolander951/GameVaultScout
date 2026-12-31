"""Homebrew Hub, MAMEdev free games and GitHub releases.

Each function takes the source's bundled spec and a gated session, so the allowlist, robots.txt and
speed limits apply here exactly as they do for the older kinds. Homebrew the author has licensed can
be downloaded. Anything with an unclear licence is listed with its page only.
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any, Mapping, Optional

from bs4 import BeautifulSoup

from .configurable import DownloadableFile, SourceItem
from .gate import DownloadNotPermitted, GatedSession, SourceNotAllowedError
from .registry import SourceSpec

_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
_MAME_SET_RE = re.compile(r"^/roms/([a-z0-9_]{1,32})/(?:index\.html?|\1\.zip)?$")
_NO_LICENCE = "No licence: see its page"


def _index(spec: SourceSpec) -> Mapping[str, Any]:
    assert spec.index is not None
    return spec.index


def _matches(item: SourceItem, query: str) -> bool:
    q = (query or "").strip().lower()
    return not q or q in item.title.lower() or q in item.author.lower() or q in item.description.lower()


# ----------------------------------------------------------------------
# Homebrew Hub: https://github.com/gbdev/homebrewhub/blob/main/API.md
# ----------------------------------------------------------------------
def _hub_developer(raw: Any) -> str:
    if isinstance(raw, Mapping):
        raw = raw.get("name")
    if isinstance(raw, (list, tuple)):
        return ", ".join(name for name in map(_hub_developer, raw) if name)
    return str(raw or "").strip()


def _hub_licence(entry: Mapping[str, Any]) -> str:
    return str(entry.get("license") or entry.get("gameLicense") or "").strip()


def _hub_file(entry: Mapping[str, Any]) -> str:
    """The playable file to fetch, or "" when the entry has none this app may take."""
    files = entry.get("files")
    playable = [
        f for f in (files if isinstance(files, list) else [])
        if isinstance(f, Mapping) and f.get("playable") and str(f.get("filename") or "").strip()
    ]
    playable.sort(key=lambda f: not f.get("default"))
    for f in playable:
        name = str(f["filename"]).strip()
        if not name.startswith("/") and "\\" not in name and ".." not in name.split("/"):
            return name
    return ""


def _hub_blocked(entry: Mapping[str, Any]) -> bool:
    use = entry.get("use-requirements")
    return bool(
        entry.get("commercial") is True
        or str(entry.get("typetag") or "").lower() == "hackrom"
        or (isinstance(use, Mapping) and use.get("disable-downloads"))
        or not _hub_file(entry)
    )


def hub_items(spec: SourceSpec, session: GatedSession, query: str, system: str, page: int) -> list[SourceItem]:
    index = _index(spec)
    systems = index["systems"]
    platform = system if system in systems else next(iter(systems))
    params: dict[str, Any] = {"platform": platform, "typetag": "game", "page": str(max(1, int(page)))}
    if (query or "").strip():
        params["title"] = query.strip()
    payload = session.get(str(index["search_url"]), spec.id, params=params).json()
    if not isinstance(payload, Mapping):
        return []
    # Asking for a page past the end gives the last page again
    current = payload.get("page_current")
    if isinstance(current, int) and current != max(1, int(page)):
        return []

    items: list[SourceItem] = []
    for entry in payload.get("entries") or ():
        if not isinstance(entry, Mapping) or _hub_blocked(entry):
            continue
        slug = str(entry.get("slug") or "")
        if not _SLUG_RE.fullmatch(slug):
            continue
        licence = _hub_licence(entry)
        entry_platform = str(entry.get("platform") or platform)
        items.append(
            SourceItem(
                source_id=spec.id,
                item_id=slug,
                title=str(entry.get("title") or slug).strip(),
                item_url=str(index["page_url"]).replace("{id}", slug),
                license_url=licence,
                author=_hub_developer(entry.get("developer")),
                system=str(systems.get(entry_platform, entry_platform)),
                system_id=entry_platform.lower(),
                description=str(entry.get("description") or "").strip()[:300],
                downloadable=bool(licence),
                note="" if licence else _NO_LICENCE,
                raw=dict(entry),
            )
        )
    return items


def hub_files(spec: SourceSpec, session: GatedSession, item: SourceItem) -> list[DownloadableFile]:
    index = _index(spec)
    if not _SLUG_RE.fullmatch(item.item_id):
        return []
    # Read the entry again, so a licence or a download switch that changed since the search counts
    entry = session.get(str(index["entry_url"]).replace("{id}", item.item_id), spec.id).json()
    if not isinstance(entry, Mapping) or _hub_blocked(entry):
        return []
    licence = _hub_licence(entry)
    if not licence:
        raise DownloadNotPermitted(f"'{item.title}' has no licence on {spec.name}. Open its page to check with the author.")
    name = _hub_file(entry)
    url = (
        str(index["file_url"])
        .replace("{id}", item.item_id)
        .replace("{file}", urllib.parse.quote(name, safe="/"))
    )
    session.gate.check(url, spec.id)
    platform = str(entry.get("platform") or "")
    return [
        DownloadableFile(
            source_id=spec.id,
            item_id=item.item_id,
            title=item.title,
            item_url=item.item_url,
            filename=name.rsplit("/", 1)[-1],
            download_url=url,
            license_url=licence,
            system=str(index["systems"].get(platform, platform)),
            system_id=platform.lower(),
        )
    ]


# ----------------------------------------------------------------------
# MAMEdev: arcade games whose owners allow free, non-commercial use
# ----------------------------------------------------------------------
def mame_items(spec: SourceSpec, session: GatedSession, query: str) -> list[SourceItem]:
    list_url = str(_index(spec)["list_url"])
    soup = BeautifulSoup(session.get(list_url, spec.id).text, "html.parser")
    found: dict[str, SourceItem] = {}
    for anchor in soup.select("a[href]"):
        url = urllib.parse.urljoin(list_url, str(anchor["href"]).strip())
        match = _MAME_SET_RE.fullmatch(urllib.parse.urlsplit(url).path)
        title = anchor.get_text(" ", strip=True)
        if match is None or not title:
            continue
        page_url = urllib.parse.urljoin(list_url, f"/roms/{match.group(1)}/")
        try:
            session.gate.check(url, spec.id)
        except SourceNotAllowedError:
            continue
        found.setdefault(
            match.group(1),
            SourceItem(
                source_id=spec.id,
                item_id=match.group(1),
                title=title,
                item_url=page_url,
                license_url="Free for non-commercial use",
                author="MAMEdev",
                system="Arcade",
                system_id="arcade",
            ),
        )
    return [item for item in found.values() if _matches(item, query)]


def mame_files(spec: SourceSpec, session: GatedSession, item: SourceItem) -> list[DownloadableFile]:
    name = item.item_id
    if _MAME_SET_RE.fullmatch(f"/roms/{name}/") is None:
        return []
    url = str(_index(spec)["file_url"]).replace("{id}", name)
    session.gate.check(url, spec.id)
    return [
        DownloadableFile(
            source_id=spec.id,
            item_id=name,
            title=item.title,
            item_url=item.item_url,
            filename=f"{name}.zip",
            download_url=url,
            license_url="Free for non-commercial use",
            system="Arcade",
            system_id="arcade",
        )
    ]


# ----------------------------------------------------------------------
# GitHub releases: a short bundled list of homebrew projects
# ----------------------------------------------------------------------
def github_items(spec: SourceSpec, query: str, system: str) -> list[SourceItem]:
    index = _index(spec)
    items = []
    for project in index["projects"]:
        if system and project["system"] != system:
            continue
        review = str(project.get("review") or "")
        items.append(
            SourceItem(
                source_id=spec.id,
                item_id=str(project["repo"]),
                title=str(project["title"]),
                item_url=str(index["page_url"]).replace("{repo}", str(project["repo"])),
                license_url=str(project["license"]),
                author=str(project["repo"]).split("/", 1)[0],
                system=str(index["systems"][project["system"]]),
                system_id=str(project["system"]),
                downloadable=not review,
                note=review,
            )
        )
    return [item for item in items if _matches(item, query)]


def github_files(spec: SourceSpec, session: GatedSession, item: SourceItem) -> list[DownloadableFile]:
    index = _index(spec)
    project: Optional[Mapping[str, Any]] = next((p for p in index["projects"] if p["repo"] == item.item_id), None)
    if project is None:
        return []
    if project.get("review"):
        raise DownloadNotPermitted(f"'{item.title}' is listed with its page only. {project['review']}")
    release = session.get(str(index["release_url"]).replace("{repo}", item.item_id), spec.id).json()
    wanted = re.compile(str(project["file_regex"]), re.IGNORECASE)
    files = []
    for asset in (release.get("assets") or ()) if isinstance(release, Mapping) else ():
        name = str(asset.get("name") or "")
        if not isinstance(asset.get("id"), int) or wanted.fullmatch(name) is None:
            continue
        size = asset.get("size") if isinstance(asset.get("size"), int) else 0
        if spec.max_file_size_bytes and size > spec.max_file_size_bytes:
            continue
        algo, _, digest = str(asset.get("digest") or "").partition(":")
        # The API address, not the web one: GitHub asks programs to stay off its web download pages
        url = str(index["asset_url"]).replace("{repo}", item.item_id).replace("{asset}", str(asset["id"]))
        session.gate.check(url, spec.id)
        files.append(
            DownloadableFile(
                source_id=spec.id,
                item_id=item.item_id,
                title=item.title,
                item_url=item.item_url,
                filename=name,
                download_url=url,
                size_bytes=size,
                license_url=str(project["license"]),
                checksums={"sha256": digest.lower()} if algo == "sha256" and digest else {},
                system=str(index["systems"][project["system"]]),
                system_id=str(project["system"]),
                headers={"Accept": "application/octet-stream"},
            )
        )
    return files
