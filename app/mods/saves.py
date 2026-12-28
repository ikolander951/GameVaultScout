"""Finds and backs up a game's save files. Saves are only ever copied, never changed."""
from __future__ import annotations

import os
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

from mods.games import SYSTEMS

_MAX_SAVE = 32 * 1024 * 1024


def default_save_dirs(system: str) -> list[Path]:
    """Where the usual emulators keep saves for this console, limited to folders that exist."""
    home = Path.home()
    roaming = Path(os.environ.get("APPDATA") or home / ".config")
    if system == "gc":
        places = [
            roaming / "Dolphin Emulator" / "GC",
            home / "Documents" / "Dolphin Emulator" / "GC",
            home / ".local" / "share" / "dolphin-emu" / "GC",
            Path(r"C:\Emulation\saves\dolphin\GC"),
        ]
    else:
        places = [
            roaming / "RetroArch" / "saves",
            Path(r"C:\RetroArch-Win64\saves"),
            Path(r"C:\Emulation\saves\retroarch\saves"),
        ]
    return [p for p in places if p.is_dir()]


def find_saves(system: str, game_path: Path, save_dirs: Iterable[Path]) -> list[Path]:
    """
    Save files that belong to `game_path`.

    Cartridge saves share the game's file name. GameCube saves live on memory cards that several games
    share, so every card is returned.
    """
    exts = SYSTEMS[system].save_extensions
    found: dict[str, Path] = {}

    def keep(path: Path) -> None:
        if path.suffix.lower() in exts and path.is_file() and path.stat().st_size <= _MAX_SAVE:
            found.setdefault(str(path.resolve()).lower(), path)

    if system != "gc":
        for ext in exts:
            keep(game_path.with_suffix(ext))
    for folder in save_dirs:
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob("*")):
            if system == "gc" or path.stem.lower() == game_path.stem.lower():
                keep(path)
    return list(found.values())


def back_up_saves(saves: list[Path], backup_dir: Path, label: str) -> Optional[Path]:
    """Zip the saves with a note of where each came from. Returns the zip, or None if there were none."""
    if not saves:
        return None
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H%M%S")
    target = backup_dir / f"{stamp} {label}.zip"
    number = 2
    while target.exists():
        target = backup_dir / f"{stamp} {label} {number}.zip"
        number += 1
    part = target.with_suffix(".part")
    try:
        with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED) as zf:
            notes = []
            for index, path in enumerate(saves, 1):
                name = f"{index:02d} {path.name}"
                zf.write(path, name)
                notes.append(f"{name}\t{path}")
            zf.writestr("where these came from.txt", "\r\n".join(notes) + "\r\n")
        os.replace(part, target)
    finally:
        part.unlink(missing_ok=True)
    return target
