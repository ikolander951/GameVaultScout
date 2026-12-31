"""
Finds the emulators on this PC and opens games in them.

Folder names under the ROM root (gc, n64, snes...) say which console a game is for. Nothing here
downloads, installs or configures an emulator.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from app_paths import program_on_path

ROM = "{rom}"
CORE = "{core}"

SYSTEM_NAMES: dict[str, str] = {
    "gc": "GameCube",
    "wii": "Wii",
    "wiiu": "Wii U",
    "switch": "Switch",
    "n64": "Nintendo 64",
    "snes": "Super Nintendo",
    "nes": "NES",
    "gb": "Game Boy",
    "gbc": "Game Boy Color",
    "gba": "Game Boy Advance",
    "nds": "Nintendo DS",
    "n3ds": "Nintendo 3DS",
    "psx": "PlayStation",
    "ps2": "PlayStation 2",
    "ps3": "PlayStation 3",
    "psp": "PSP",
    "dreamcast": "Dreamcast",
    "saturn": "Saturn",
    "genesis": "Genesis / Mega Drive",
    "megadrive": "Genesis / Mega Drive",
    "mastersystem": "Master System",
    "gamegear": "Game Gear",
    "arcade": "Arcade",
}
# Other folder names people and this app use for the same consoles.
_ALIASES = {"3ds": "n3ds", "ps1": "psx", "gc_wii": "gc", "gamecube": "gc", "dc": "dreamcast", "mame": "arcade"}


def system_key(folder_name: str) -> str:
    """The console a ROM folder is for. Unknown folders keep their own name."""
    name = folder_name.lower()
    return _ALIASES.get(name, name)


def system_name(folder_name: str) -> str:
    return SYSTEM_NAMES.get(system_key(folder_name), folder_name)


class LaunchError(Exception):
    """The game couldn't be opened. The message is written for the person using the app."""


@dataclass(frozen=True)
class EmulatorKind:
    name: str
    # Program names without .exe, lower case. `*` matches version numbers and build tags.
    programs: tuple[str, ...]
    systems: tuple[str, ...]
    args: tuple[str, ...] = (ROM,)


# In order of preference for a console.
KINDS: tuple[EmulatorKind, ...] = (
    EmulatorKind("Dolphin", ("dolphin", "dolphin-emu"), ("gc", "wii"), ("-b", "-e", ROM)),
    EmulatorKind("Cemu", ("cemu",), ("wiiu",), ("-g", ROM)),
    EmulatorKind("Ryujinx", ("ryujinx",), ("switch",)),
    EmulatorKind("mGBA", ("mgba", "mgba-qt"), ("gba", "gbc", "gb")),
    EmulatorKind("melonDS", ("melonds",), ("nds",)),
    EmulatorKind("Azahar", ("azahar", "lime3ds-gui", "lime3ds", "citra-qt"), ("n3ds",)),
    EmulatorKind("DuckStation", ("duckstation-qt*", "duckstation"), ("psx",)),
    EmulatorKind("PCSX2", ("pcsx2-qt*", "pcsx2"), ("ps2",)),
    EmulatorKind("RPCS3", ("rpcs3",), ("ps3",)),
    EmulatorKind("PPSSPP", ("ppssppwindows64", "ppssppwindows", "ppssppsdl", "ppssppqt"), ("psp",)),
    EmulatorKind("Flycast", ("flycast",), ("dreamcast",)),
    EmulatorKind(
        "RetroArch",
        ("retroarch",),
        ("n64", "snes", "nes", "gb", "gbc", "gba", "genesis", "megadrive", "mastersystem", "gamegear",
         "arcade", "psx", "saturn", "dreamcast", "nds", "psp"),
        ("-L", CORE, ROM),
    ),
    EmulatorKind("Rosalie's Mupen GUI", ("rmg",), ("n64",)),
    EmulatorKind("simple64", ("simple64-gui",), ("n64",)),
    EmulatorKind("Project64", ("project64",), ("n64",)),
    EmulatorKind("Snes9x", ("snes9x*",), ("snes",)),
    EmulatorKind("bsnes", ("bsnes",), ("snes",)),
    EmulatorKind("ares", ("ares",), ("n64", "snes", "nes", "gb", "gbc", "gba", "genesis", "megadrive", "mastersystem")),
    EmulatorKind("Mesen", ("mesen",), ("nes", "snes", "gb", "gbc", "gba")),
    EmulatorKind("MAME", ("mame", "mame64"), ("arcade",), ("-rompath", "{rom_dir}", "{rom_stem}")),
)

# RetroArch cores in order of preference.
CORES: dict[str, tuple[str, ...]] = {
    "n64": ("mupen64plus_next", "parallel_n64"),
    "snes": ("snes9x", "bsnes", "bsnes_hd_beta", "mesen-s"),
    "nes": ("mesen", "nestopia", "fceumm", "quicknes"),
    "gb": ("gambatte", "sameboy", "mgba"),
    "gbc": ("gambatte", "sameboy", "mgba"),
    "gba": ("mgba", "vba_next", "gpsp"),
    "genesis": ("genesis_plus_gx", "picodrive", "blastem"),
    "megadrive": ("genesis_plus_gx", "picodrive", "blastem"),
    "mastersystem": ("genesis_plus_gx", "gearsystem", "picodrive"),
    "gamegear": ("genesis_plus_gx", "gearsystem"),
    "arcade": ("mame", "fbneo", "mame2003_plus"),
    "psx": ("swanstation", "mednafen_psx_hw", "mednafen_psx", "pcsx_rearmed"),
    "saturn": ("mednafen_saturn", "kronos", "yabause"),
    "dreamcast": ("flycast",),
    "nds": ("melondsds", "melonds", "desmume"),
    "psp": ("ppsspp",),
}


@dataclass(frozen=True)
class Emulator:
    program: Path
    name: str
    args: tuple[str, ...] = field(default=(ROM,))

    @property
    def is_retroarch(self) -> bool:
        return CORE in self.args


def _matches(stem: str, patterns: Iterable[str]) -> bool:
    return any(re.fullmatch(re.escape(p).replace(r"\*", ".*"), stem) for p in patterns)


def describe_program(program: Path) -> Emulator:
    """Recognise a program by its file name. An unknown one is simply handed the game."""
    name = program.name.lower()
    stem = name[:-4] if name.endswith(".exe") else name
    for kind in KINDS:
        if _matches(stem, kind.programs):
            return Emulator(program, kind.name, kind.args)
    return Emulator(program, program.stem)


def _env_dir(name: str) -> Optional[Path]:
    value = os.environ.get(name)
    return Path(value) if value else None


def default_search_dirs() -> list[Path]:
    """Folders that usually hold emulators: EmuDeck, portable copies and normal installs."""
    roaming, local = _env_dir("APPDATA"), _env_dir("LOCALAPPDATA")
    places: list[Optional[Path]] = [
        roaming / "EmuDeck" / "Emulators" if roaming else None,
        roaming / "RetroArch" if roaming else None,
        Path(r"C:\RetroArch-Win64"),
        Path(r"C:\RetroArch"),
        Path(r"C:\Emulation\emulators"),
        Path(r"C:\Emulation\tools"),
        Path(r"C:\Emulators"),
        local / "Programs" if local else None,
        _env_dir("ProgramFiles"),
        _env_dir("ProgramFiles(x86)"),
    ]
    return [p for p in places if p is not None and p.is_dir()]


def _programs_in(folder: Path, depth: int) -> Iterable[Path]:
    try:
        entries = sorted(os.scandir(folder), key=lambda e: e.name.lower())
    except OSError:
        return
    folders = []
    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                folders.append(Path(entry.path))
            elif entry.name.lower().endswith(".exe"):
                yield Path(entry.path)
        except OSError:
            continue
    if depth > 1:
        for child in folders:
            yield from _programs_in(child, depth - 1)


def find_emulators(search_dirs: Optional[Iterable[Path]] = None) -> list[Emulator]:
    """Every known emulator on this PC, one per kind, in order of preference."""
    found: dict[str, Emulator] = {}
    for folder in default_search_dirs() if search_dirs is None else search_dirs:
        for program in _programs_in(folder, 2):
            emulator = describe_program(program)
            if any(k.name == emulator.name for k in KINDS):
                found.setdefault(emulator.name, emulator)
    if search_dirs is None:
        for kind in KINDS:
            for name in kind.programs:
                program = program_on_path(name) if "*" not in name and kind.name not in found else None
                if program:
                    found[kind.name] = Emulator(Path(program), kind.name, kind.args)
    return [found[k.name] for k in KINDS if k.name in found]


def emulators_for(system: str, emulators: Iterable[Emulator]) -> list[Emulator]:
    """The emulators that can open this console's games. RetroArch counts only with a core for it."""
    system = system_key(system)
    systems = {k.name: k.systems for k in KINDS}
    return [
        e for e in emulators
        if system in systems.get(e.name, ()) and (not e.is_retroarch or find_core(e.program, system))
    ]


def _retroarch_dirs(program: Path) -> list[Path]:
    """Folders that may hold RetroArch's settings, cores and saves, most likely first."""
    roaming = _env_dir("APPDATA")
    places = [program.parent, *([roaming / "RetroArch"] if roaming else []), Path.home() / ".config" / "retroarch"]
    return [p for p in places if p.is_dir()]


def _retroarch_setting(program: Path, key: str) -> Optional[Path]:
    for folder in _retroarch_dirs(program):
        try:
            text = (folder / "retroarch.cfg").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(rf'^{key}\s*=\s*"(.*)"', text, re.MULTILINE)
        value = match.group(1) if match else ""
        if not value or value == "default":
            return None
        if value.startswith(":"):  # RetroArch writes ":" for its own folder
            return folder / value[1:].lstrip("\\/")
        return Path(value).expanduser()
    return None


def find_core(program: Path, system: str) -> Optional[Path]:
    folders = [_retroarch_setting(program, "libretro_directory")]
    folders += [d / "cores" for d in _retroarch_dirs(program)]
    for core in CORES.get(system_key(system), ()):
        for folder in folders:
            for suffix in (".dll", ".so"):
                path = folder / f"{core}_libretro{suffix}" if folder else None
                if path and path.is_file():
                    return path
    return None


def save_dirs(emulator: Emulator) -> list[Path]:
    """Where this copy of the emulator keeps its saves, limited to folders that exist."""
    home, places = Path.home(), []
    if emulator.is_retroarch:
        chosen = _retroarch_setting(emulator.program, "savefile_directory")
        places = [chosen] if chosen else [d / "saves" for d in _retroarch_dirs(emulator.program)]
    elif emulator.name == "Dolphin":
        roaming = _env_dir("APPDATA")
        places = [
            emulator.program.parent / "User" / "GC",
            home / "Documents" / "Dolphin Emulator" / "GC",
            *([roaming / "Dolphin Emulator" / "GC"] if roaming else []),
            home / ".local" / "share" / "dolphin-emu" / "GC",
        ]
    return [p for p in places if p.is_dir()]


def build_command(emulator: Emulator, system: str, rom: Path) -> list[str]:
    if not emulator.program.is_file():
        raise LaunchError(f"{emulator.name} isn't where it was. Choose it again.")
    if not rom.is_file():
        raise LaunchError("That game file isn't there any more.")
    core: Optional[Path] = None
    if emulator.is_retroarch:
        core = find_core(emulator.program, system)
        if core is None:
            raise LaunchError(
                f"RetroArch has no core for {system_name(system)} yet. "
                "In RetroArch, open Main Menu, Online Updater, Core Downloader and get one."
            )
    values = {ROM: str(rom), CORE: str(core), "{rom_dir}": str(rom.parent), "{rom_stem}": rom.stem}
    # Swapped whole, never spliced into text, so odd characters in a file name can't add arguments.
    return [str(emulator.program), *(values.get(arg, arg) for arg in emulator.args)]


def launch(emulator: Emulator, system: str, rom: Path) -> None:
    command = build_command(emulator, system, rom)
    flags = 0
    if os.name == "nt":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        subprocess.Popen(
            command,
            cwd=str(emulator.program.parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=flags,
        )
    except OSError as exc:
        raise LaunchError(f"{emulator.name} didn't start. ({exc.strerror or exc})") from exc
