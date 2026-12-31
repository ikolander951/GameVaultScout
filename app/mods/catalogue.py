"""The mods this app knows about: a short bundled list, plus patches the user added."""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mods.games import SYSTEMS

CATALOGUE_FILE = Path(__file__).resolve().parent.parent / "data" / "mods_catalog.json"

SOURCE_GAMEBANANA = "gamebanana"
SOURCE_GITHUB = "github"
SOURCE_PAGE = "page"  # the site asks programs not to download: open it in the browser instead
SOURCE_FILE = "file"  # a patch the user picked from their PC
_SOURCE_TYPES = (SOURCE_GAMEBANANA, SOURCE_GITHUB, SOURCE_PAGE, SOURCE_FILE)


@dataclass(frozen=True)
class Mod:
    id: str
    title: str
    system: str
    authors: str = ""
    summary: str = ""
    page: str = ""
    source_type: str = SOURCE_FILE
    source: dict[str, Any] = field(default_factory=dict)
    game_name: str = ""
    game_id: str = ""
    game_hashes: dict[str, str] = field(default_factory=dict)

    @property
    def can_download(self) -> bool:
        return self.source_type in (SOURCE_GAMEBANANA, SOURCE_GITHUB)

    @property
    def is_custom(self) -> bool:
        return self.source_type == SOURCE_FILE

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def is_web_page(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and bool(parsed.hostname)


def slugify(title: str) -> str:
    plain = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", plain.lower()).strip("-") or "mod"


def _parse_entry(raw: dict[str, Any]) -> Mod:
    source = dict(raw["source"])
    kind = source.pop("type")
    game = raw.get("game") or {}
    mod = Mod(
        id=raw["id"],
        title=raw["title"],
        system=raw["system"],
        authors=raw.get("authors", ""),
        summary=raw.get("summary", ""),
        page=raw.get("page", ""),
        source_type=kind,
        source=source,
        game_name=game.get("name", ""),
        game_id=game.get("id", ""),
        game_hashes=dict(game.get("hashes") or {}),
    )
    if not re.fullmatch(r"[a-z0-9-]+", mod.id) or mod.system not in SYSTEMS or kind not in _SOURCE_TYPES:
        raise ValueError(f"Bad mod entry: {mod.id}")
    if kind != SOURCE_FILE and not is_web_page(mod.page):
        raise ValueError(f"Mod {mod.id} needs an https page")
    if mod.can_download:
        re.compile(source["file_regex"])
    return mod


def load_catalogue(path: Path = CATALOGUE_FILE) -> tuple[list[Mod], list[dict[str, str]]]:
    """Returns (bundled mods, sites worth browsing by hand)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("Unknown mods_catalog.json version")
    mods = [_parse_entry(raw) for raw in data["mods"]]
    if len({m.id for m in mods}) != len(mods):
        raise ValueError("Two mods share an id")
    return mods, [site for site in data.get("browse", []) if is_web_page(site.get("url", ""))]


def mod_from_json(raw: dict[str, Any]) -> Mod:
    known = {k: raw[k] for k in Mod.__dataclass_fields__ if k in raw}
    mod = Mod(**known)
    if mod.system not in SYSTEMS:
        raise ValueError(f"Unknown console: {mod.system}")
    return mod
