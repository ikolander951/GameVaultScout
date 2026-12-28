from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class SystemProfile:
    id: str
    name: str
    valid_extensions: tuple[str, ...]
    # Optional folder layouts: each layout is a set of relative path patterns/markers
    # that identify an authentic unpacked folder (e.g. PS3 JB folder or Wii U Loadiine).
    folder_layouts: tuple[dict, ...] = ()
    min_rom_bytes: int = 1024  # Minimum realistic size for a main game file
    allow_windows_executables: bool = False
    expected_summary: str = ""
    magic_headers: dict[str, tuple[tuple[int, bytes], ...]] = field(default_factory=dict)


# Magic bytes: extension -> tuple of (offset, expected_bytes)
SYSTEM_PROFILES: dict[str, SystemProfile] = {
    "switch": SystemProfile(
        id="switch",
        name="Nintendo Switch",
        valid_extensions=(".nsp", ".xci", ".nsz", ".xcz"),
        min_rom_bytes=2 * 1024 * 1024,  # 2 MB (small indie/DLC/update can be a few MB)
        allow_windows_executables=False,
        expected_summary="Single or multi-file .nsp / .xci / .nsz / .xcz (Base + optional Update/DLC). No .exe/.dll/.bat files.",
        magic_headers={
            ".nsp": ((0, b"PFS0"),),
            ".nsz": ((0, b"PFS0"),),
            ".xci": ((0x100, b"HEAD"),),
        },
    ),
    "ps3": SystemProfile(
        id="ps3",
        name="PlayStation 3 (PS3)",
        valid_extensions=(".iso", ".pkg", ".rap", ".edat", ".ird"),
        folder_layouts=(
            {
                "name": "PS3 JB Disc Folder",
                "required_paths": ("PS3_GAME/PARAM.SFO", "PS3_GAME/USRDIR/EBOOT.BIN"),
                "optional_paths": ("PS3_DISC.SFB", "PS3_UPDATE", "PS3_GAME/ICON0.PNG", "PS3_GAME/TROPDIR"),
            },
        ),
        min_rom_bytes=1 * 1024 * 1024,
        allow_windows_executables=False,
        expected_summary="Either a .iso / .pkg (+ .rap) OR a JB folder containing PS3_GAME/PARAM.SFO and PS3_GAME/USRDIR/EBOOT.BIN.",
        magic_headers={
            ".pkg": ((0, b"\x7fPKG"),),
            ".iso": ((0x8001, b"CD001"), (0x8801, b"CD001")),
        },
    ),
    "wiiu": SystemProfile(
        id="wiiu",
        name="Nintendo Wii U",
        valid_extensions=(".wua", ".wux", ".wud", ".rpx", ".app", ".h3", ".tmd", ".tik"),
        folder_layouts=(
            {
                "name": "Wii U Loadiine / Decrypted Folder",
                "required_paths": ("code", "content", "meta/meta.xml"),
                "required_ext_in_dir": ("code", (".rpx",)),
            },
            {
                "name": "Wii U WUP Encrypted Folder",
                "required_paths": ("title.tmd",),
                "optional_paths": ("title.tik", "title.cert"),
                "required_ext_any": (".app",),
            },
        ),
        min_rom_bytes=1 * 1024 * 1024,
        allow_windows_executables=False,
        expected_summary="Either .wua/.wux/.wud, Loadiine folder (code/*.rpx + content/ + meta/meta.xml), or WUP folder (title.tmd + .app/.h3).",
        magic_headers={
            ".wux": ((0, b"WUX0"),),
            ".wua": ((0, b"ZArchive"),),
        },
    ),
    "3ds": SystemProfile(
        id="3ds",
        name="Nintendo 3DS",
        valid_extensions=(".3ds", ".cia", ".cci", ".cxi", ".3dsx"),
        min_rom_bytes=512 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .3ds / .cia / .cci / .cxi / .3dsx game file. No Windows executables.",
        magic_headers={
            ".3ds": ((0x100, b"NCSD"),),
            ".cci": ((0x100, b"NCSD"),),
            ".cxi": ((0x100, b"NCCH"),),
        },
    ),
    "ps2": SystemProfile(
        id="ps2",
        name="PlayStation 2 (PS2)",
        valid_extensions=(".iso", ".chd", ".bin", ".cue", ".gz", ".cso"),
        min_rom_bytes=5 * 1024 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .iso / .chd / .cso or paired .bin + .cue disc image.",
        magic_headers={
            ".chd": ((0, b"MComprHD"),),
            ".iso": ((0x8001, b"CD001"), (0x8801, b"CD001")),
        },
    ),
    "ps1": SystemProfile(
        id="ps1",
        name="PlayStation 1 (PS1)",
        valid_extensions=(".chd", ".bin", ".cue", ".pbp", ".iso", ".img", ".ccd", ".sub", ".m3u"),
        min_rom_bytes=1 * 1024 * 1024,
        allow_windows_executables=False,
        expected_summary=".chd, .pbp, or .bin + .cue (plus optional .m3u for multi-disc).",
        magic_headers={
            ".chd": ((0, b"MComprHD"),),
            ".pbp": ((0, b"\x00PBP"),),
        },
    ),
    "psp": SystemProfile(
        id="psp",
        name="PlayStation Portable (PSP)",
        valid_extensions=(".iso", ".cso", ".chd", ".pbp"),
        min_rom_bytes=1 * 1024 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .iso / .cso / .chd / .pbp file.",
        magic_headers={
            ".chd": ((0, b"MComprHD"),),
            ".cso": ((0, b"CISO"),),
            ".pbp": ((0, b"\x00PBP"),),
        },
    ),
    "gc_wii": SystemProfile(
        id="gc_wii",
        name="GameCube / Wii",
        valid_extensions=(".rvz", ".iso", ".gcz", ".wbfs", ".wia", ".ciso", ".gcm", ".wad", ".dol"),
        min_rom_bytes=1 * 1024 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .rvz / .iso / .wbfs / .gcz / .wia disc image, or a homebrew .dol.",
        magic_headers={
            ".rvz": ((0, b"RVZ\x01"),),
            ".wbfs": ((0, b"WBFS"),),
        },
    ),
    "nds": SystemProfile(
        id="nds",
        name="Nintendo DS",
        valid_extensions=(".nds", ".dsi", ".ids"),
        min_rom_bytes=128 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .nds ROM file.",
    ),
    "n64": SystemProfile(
        id="n64",
        name="Nintendo 64",
        valid_extensions=(".z64", ".n64", ".v64"),
        min_rom_bytes=512 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .z64 / .n64 / .v64 ROM file.",
        magic_headers={
            ".z64": ((0, b"\x80\x37\x12\x40"),),
            ".v64": ((0, b"\x37\x80\x40\x12"),),
            ".n64": ((0, b"\x40\x12\x37\x80"),),
        },
    ),
    "gba": SystemProfile(
        id="gba",
        name="Game Boy Advance",
        valid_extensions=(".gba",),
        min_rom_bytes=64 * 1024,
        allow_windows_executables=False,
        expected_summary="Single .gba ROM file.",
    ),
    "retro": SystemProfile(
        id="retro",
        name="Retro (NES / SNES / Genesis / GB)",
        valid_extensions=(".nes", ".sfc", ".smc", ".md", ".gen", ".gb", ".gbc", ".sms", ".gg", ".pce"),
        min_rom_bytes=8 * 1024,
        allow_windows_executables=False,
        expected_summary="Single classic cartridge ROM file.",
    ),
    "arcade": SystemProfile(
        id="arcade",
        name="Arcade (MAME)",
        valid_extensions=(".zip", ".7z", ".chd"),
        min_rom_bytes=1024,
        allow_windows_executables=False,
        expected_summary="One .zip per game, left packed, with the name MAME expects.",
    ),
    "pc": SystemProfile(
        id="pc",
        name="PC Game (Windows)",
        valid_extensions=(".exe", ".dll", ".pak", ".pck", ".bin", ".dat", ".wad", ".vpk", ".iso"),
        min_rom_bytes=512 * 1024,
        allow_windows_executables=True,
        expected_summary="Game executable (.exe) alongside asset/data folders and DLLs. Flags script droppers, shortcuts, and double extensions.",
    ),
}


ARCHIVE_EXTENSIONS: set[str] = {".zip", ".7z", ".rar", ".tar", ".gz"}

ALL_GAME_EXTENSIONS: set[str] = set()
for _prof in SYSTEM_PROFILES.values():
    ALL_GAME_EXTENSIONS.update(_prof.valid_extensions)
ALL_GAME_EXTENSIONS -= ARCHIVE_EXTENSIONS  # a zip is only a game in the arcade folder


def detect_system_from_text(text: str) -> Optional[str]:
    """Guess a system profile ID from a URL, filename, or page title."""
    low = text.lower()
    hints = [
        ("switch", ("switch", ".nsp", ".xci", ".nsz", ".xcz", "nswgf", "nxbrew", "nsw2u")),
        ("wiiu", ("wii u", "wiiu", "wii-u", ".wua", ".wux", ".wud", ".rpx")),
        ("3ds", ("3ds", ".cia", ".cci", ".cxi")),
        ("ps3", ("ps3", "playstation 3", "playstation-3", "ps3_game", ".pkg")),
        ("ps2", ("ps2", "playstation 2", "playstation-2")),
        ("ps1", ("ps1", "psx", "playstation 1")),
        ("psp", ("psp", "playstation portable", ".cso")),
        ("gc_wii", ("gamecube", "/wii/", "wii-", ".rvz", ".wbfs", ".gcz")),
        ("nds", ("nds", "nintendo ds", ".nds")),
        ("n64", ("n64", "nintendo 64", ".z64", ".v64")),
        ("gba", ("gba", "game boy advance", ".gba")),
        ("pc", ("pc-game", "windows", "repack", "gog", "steamrip")),
    ]
    for sys_id, tokens in hints:
        if any(tok in low for tok in tokens):
            return sys_id
    return None


# Library folders that share a profile with others
_PROFILE_FOR_FOLDER: dict[str, str] = {
    "gb": "retro",
    "gbc": "retro",
    "nes": "retro",
    "snes": "retro",
    "genesis": "retro",
    "gc": "gc_wii",
    "wii": "gc_wii",
}


def get_profile(system_id: str) -> SystemProfile:
    system_id = _PROFILE_FOR_FOLDER.get(system_id, system_id)
    return SYSTEM_PROFILES.get(system_id, SYSTEM_PROFILES["switch"])
