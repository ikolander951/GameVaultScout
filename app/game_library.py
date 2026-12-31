"""Lists the games in the ROM folder, with the pictures and details already on this PC.

Nothing here goes online or changes a game. Pictures come from ES-DE, RetroBat or a file the user
picked, and details come from gamelist.xml.
"""
from __future__ import annotations

import os
import re
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional

from emulators import SYSTEM_NAMES, system_key

_DISC = (".iso", ".chd", ".cue", ".m3u", ".ccd", ".gdi", ".cso", ".pbp", ".bin", ".img")
# What counts as a game in each console's folder. The first match in a set of disc files wins.
EXTENSIONS: dict[str, tuple[str, ...]] = {
    "gc": (".iso", ".gcm", ".rvz", ".gcz", ".ciso", ".wia", ".dol", ".m3u"),
    "wii": (".iso", ".rvz", ".wbfs", ".gcz", ".ciso", ".wia", ".wad", ".dol"),
    "wiiu": (".wua", ".wud", ".wux", ".rpx"),
    "switch": (".nsp", ".xci", ".nsz", ".xcz", ".nca", ".nro"),
    "n64": (".z64", ".n64", ".v64", ".zip", ".7z"),
    "snes": (".sfc", ".smc", ".zip", ".7z"),
    "nes": (".nes", ".fds", ".unf", ".zip", ".7z"),
    "gb": (".gb", ".zip", ".7z"),
    "gbc": (".gbc", ".gb", ".zip", ".7z"),
    "gba": (".gba", ".zip", ".7z"),
    "nds": (".nds", ".dsi", ".zip", ".7z"),
    "n3ds": (".3ds", ".cci", ".cxi", ".cia", ".3dsx"),
    "psx": _DISC,
    "ps2": _DISC,
    "psp": (".iso", ".cso", ".chd", ".pbp"),
    "dreamcast": (".chd", ".gdi", ".cdi", ".cue", ".m3u"),
    "saturn": (".chd", ".cue", ".ccd", ".iso", ".m3u"),
    "genesis": (".md", ".gen", ".smd", ".bin", ".zip", ".7z"),
    "megadrive": (".md", ".gen", ".smd", ".bin", ".zip", ".7z"),
    "mastersystem": (".sms", ".zip", ".7z"),
    "gamegear": (".gg", ".zip", ".7z"),
    "arcade": (".zip", ".7z", ".chd"),
    "retro": (".nes", ".sfc", ".smc", ".md", ".gen", ".gb", ".gbc", ".sms", ".gg", ".pce"),
}
_SKIP_FOLDERS = frozenset({"media", "images", "videos", "manuals", "bios", "saves", "states", "updates", "dlc"})
_PICTURE_TYPES = (".png", ".jpg", ".jpeg", ".webp")
_ART_KINDS = ("covers", "miximages", "3dboxes", "screenshots", "titlescreens")
_TAG_RE = re.compile(r"\s*[(\[][^()\[\]]*[)\]]")
_FILE_LINE_RE = re.compile(r'^\s*FILE\s+"?(.+?)"?\s+\w+\s*$', re.IGNORECASE | re.MULTILINE)


@dataclass(frozen=True)
class Game:
    path: Path
    system: str  # the folder name inside the ROM folder
    title: str
    art: Optional[Path] = None
    details: dict[str, str] = field(default_factory=dict)  # Released, Developer, Genre, ...
    description: str = ""

    @property
    def key(self) -> str:
        return system_key(self.system)


def clean_title(name: str) -> str:
    """"Sample Game (USA) [!]" reads better as "Sample Game"."""
    title = _TAG_RE.sub("", name).replace("_", " ").strip()
    return title or name


def _read(path: Path, limit: int = 32 * 1024 * 1024) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""


def _parts_of_other_files(files: list[Path]) -> set[Path]:
    """Tracks and discs that a .cue, .gdi or .m3u already stands for."""
    parts: set[Path] = set()
    for file in files:
        kind = file.suffix.lower()
        if kind == ".cue":
            names = _FILE_LINE_RE.findall(_read(file, 1 << 20))
        elif kind == ".gdi":
            names = re.findall(r'"([^"]+)"|(\S+\.(?:bin|raw|iso))', _read(file, 1 << 20), re.IGNORECASE)
            names = [a or b for a, b in names]
        elif kind == ".m3u":
            names = [line.strip() for line in _read(file, 1 << 20).splitlines() if line.strip()[:1] not in ("", "#")]
        elif kind == ".ccd":
            names = [file.stem + ".img", file.stem + ".sub"]
        else:
            continue
        parts.update(file.parent / name.replace("\\", "/") for name in names)
    return parts


def _game_files(folder: Path, extensions: tuple[str, ...]) -> Iterator[Path]:
    for here, folders, names in os.walk(folder):
        folders[:] = sorted(f for f in folders if f.lower() not in _SKIP_FOLDERS and not f.startswith("."))
        files = [Path(here) / name for name in sorted(names, key=str.lower) if not name.startswith(".")]
        parts = _parts_of_other_files(files)
        for file in files:
            if file.suffix.lower() in extensions and file not in parts:
                yield file


def _gamelists(rom_root: Path, system: str) -> list[Path]:
    home = Path.home()
    return [
        rom_root / system / "gamelist.xml",
        home / "ES-DE" / "gamelists" / system / "gamelist.xml",
        home / ".emulationstation" / "gamelists" / system / "gamelist.xml",
    ]


def read_gamelist(path: Path) -> dict[str, dict[str, str]]:
    """What a gamelist.xml says about each game, by its path inside the console's folder."""
    text = _read(path)
    if not text or "<!DOCTYPE" in text or "<!ENTITY" in text:
        return {}
    # ES-DE can write a second top-level element, which strict XML doesn't allow
    text = re.sub(r"<\?xml[^>]*\?>", "", text, count=1)
    try:
        root = ET.fromstring(f"<all>{text}</all>")
    except ET.ParseError:
        return {}
    games = {}
    for node in root.iter("game"):
        info = {child.tag: (child.text or "").strip() for child in node if (child.text or "").strip()}
        name = info.get("path", "").replace("\\", "/")
        if name:
            games[name.removeprefix("./").lower()] = info
    return games


def _details(info: dict[str, str]) -> dict[str, str]:
    released = info.get("releasedate", "")[:4]
    rows = {
        "Released": released if released.isdigit() and released > "1950" else "",
        "Developer": info.get("developer", ""),
        "Publisher": info.get("publisher", ""),
        "Genre": info.get("genre", ""),
        "Players": info.get("players", ""),
    }
    return {name: value for name, value in rows.items() if value and value.lower() != "unknown"}


def _media_dirs(rom_root: Path, system: str) -> list[Path]:
    home = Path.home()
    dirs = [
        rom_root / system / "media",
        rom_root.parent / "downloaded_media" / system,
        rom_root.parent / "tools" / "downloaded_media" / system,  # EmuDeck
        home / "ES-DE" / "downloaded_media" / system,
        home / ".emulationstation" / "downloaded_media" / system,
    ]
    return [d for d in dirs if d.is_dir()]


def _pictures_in(folder: Path) -> dict[str, Path]:
    """Every picture under a folder, by its path without the file type."""
    found: dict[str, Path] = {}
    for here, _folders, names in os.walk(folder):
        for name in names:
            stem, kind = os.path.splitext(name)
            if kind.lower() in _PICTURE_TYPES:
                file = Path(here) / name
                found.setdefault((file.parent / stem).relative_to(folder).as_posix().lower(), file)
    return found


class _Art:
    def __init__(self, rom_root: Path, system: str, picked_dir: Path) -> None:
        self._folder = rom_root / system
        self._sets = [_pictures_in(picked_dir / system)]
        for media in _media_dirs(rom_root, system):
            self._sets += [_pictures_in(media / kind) for kind in _ART_KINDS if (media / kind).is_dir()]
        self._images = _pictures_in(self._folder / "images")

    def find(self, name: str, info: dict[str, str]) -> Optional[Path]:
        for pictures in self._sets:
            if name in pictures:
                return pictures[name]
        for tag in ("thumbnail", "image"):
            listed = info.get(tag, "")
            if listed:
                file = self._folder / listed.replace("\\", "/")
                if file.suffix.lower() in _PICTURE_TYPES and file.is_file():
                    return file
        for ending in ("-thumb", "-image", ""):
            if name + ending in self._images:
                return self._images[name + ending]
        return None


def system_folders(rom_root: Path) -> list[Path]:
    try:
        folders = [d for d in rom_root.iterdir() if d.is_dir() and system_key(d.name) in EXTENSIONS]
    except OSError:
        return []
    return sorted(folders, key=lambda d: SYSTEM_NAMES.get(system_key(d.name), d.name).lower())


def scan(
    rom_root: Path, picked_dir: Path, report: Callable[[str, int, int], None] = lambda *_: None
) -> list[Game]:
    """Every game in the ROM folder, sorted by title. `report` may raise to stop."""
    games: list[Game] = []
    folders = system_folders(rom_root)
    for n, folder in enumerate(folders):
        report(f"Looking in {folder.name}", n, len(folders))
        listed: dict[str, dict[str, str]] = {}
        for gamelist in reversed(_gamelists(rom_root, folder.name)):
            listed.update(read_gamelist(gamelist))
        art = _Art(rom_root, folder.name, picked_dir)
        for file in _game_files(folder, EXTENSIONS[system_key(folder.name)]):
            # ES-DE keeps a set of discs in a folder called "Game.m3u"
            shown = file.parent if file.parent.suffix.lower() == ".m3u" else file
            name = shown.relative_to(folder).as_posix().lower()
            info = listed.get(name) or listed.get(file.relative_to(folder).as_posix().lower(), {})
            if info.get("hidden") == "true":
                continue
            games.append(
                Game(
                    path=file,
                    system=folder.name,
                    title=info.get("name") or clean_title(shown.stem),
                    art=art.find(os.path.splitext(name)[0], info),
                    details=_details(info),
                    description=info.get("desc", ""),
                )
            )
            report(f"Looking in {folder.name}", n, len(folders))
    return sorted(games, key=lambda g: (g.title.lower(), g.system))


def pick_art(game: Game, rom_root: Path, picked_dir: Path, picture: Optional[Path]) -> Optional[Path]:
    """Keep a copy of the user's own picture for a game. None removes it."""
    shown = game.path.parent if game.path.parent.suffix.lower() == ".m3u" else game.path
    base = picked_dir / game.system / shown.relative_to(rom_root / game.system)
    for kind in _PICTURE_TYPES:
        base.with_name(base.stem + kind).unlink(missing_ok=True)
    if picture is None:
        return None
    target = base.with_name(base.stem + picture.suffix.lower())
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(picture, target)
    return target
