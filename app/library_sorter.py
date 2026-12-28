from __future__ import annotations

import csv
import ctypes
import hashlib
import os
import re
import secrets
import shutil
import threading
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

from system_profiles import ALL_GAME_EXTENSIONS, SYSTEM_PROFILES, detect_system_from_text

DEFAULT_ROM_ROOT = r"C:\Emulation\roms"
DEFAULT_MANIFEST_DIR = r"C:\Emulation\tools"
PROVENANCE_FILENAME = "source.json"
MANIFEST_FILENAME_PREFIX = "gamevault-sort-manifest-"
MANIFEST_COLUMNS = ("timestamp", "action", "source", "destination", "sha256")

FORBIDDEN_SUBDIRS = frozenset({"media"})
NO_M3U_SYSTEMS = frozenset({"3do"})

DEFAULT_BETTER_ON_PC_TITLES: tuple[str, ...] = (
    "FFX/X-2",
    "Kingdom Hearts",
    "Okami",
    "Disgaea",
    "SMT Nocturne HD",
    "Persona 3 Reload",
    "FF I–VI Pixel Remasters",
)

# Available system override choices (system_profiles + 3do + classic splits)
SORTABLE_SYSTEMS: tuple[tuple[str, str], ...] = (
    ("switch", "Nintendo Switch (switch)"),
    ("ps3", "PlayStation 3 (ps3)"),
    ("wiiu", "Nintendo Wii U (wiiu)"),
    ("3ds", "Nintendo 3DS (3ds)"),
    ("ps2", "PlayStation 2 (ps2)"),
    ("ps1", "PlayStation 1 (ps1)"),
    ("psp", "PlayStation Portable (psp)"),
    ("3do", "3DO Interactive Multiplayer (3do)"),
    ("gc_wii", "GameCube / Wii (gc_wii)"),
    ("gc", "Nintendo GameCube (gc)"),
    ("wii", "Nintendo Wii (wii)"),
    ("nds", "Nintendo DS (nds)"),
    ("n64", "Nintendo 64 (n64)"),
    ("gba", "Game Boy Advance (gba)"),
    ("retro", "Retro Classics (retro)"),
    ("nes", "NES (nes)"),
    ("snes", "SNES (snes)"),
    ("genesis", "Sega Genesis / Mega Drive (genesis)"),
    ("gb", "Game Boy (gb)"),
    ("gbc", "Game Boy Color (gbc)"),
    ("saturn", "Sega Saturn (saturn)"),
    ("dreamcast", "Sega Dreamcast (dreamcast)"),
    ("arcade", "Arcade / MAME (arcade)"),
    ("pc", "PC Game (pc)"),
)


class MediaJunctionProtectedError(RuntimeError):
    """Raised if any sort operation attempts to write into roms\\<system>\\media."""


class AuditNotVerifiedError(RuntimeError):
    """Raised when attempting to sort files that did not pass the security audit."""


class SortCancelled(Exception):
    """Raised from a `watch_hashing` callback to stop a job that has not changed anything on disk."""


# ---------------------------------------------------------------------------
# Recycle Bin Deletion via SHFileOperationW (FOF_ALLOWUNDO — never hard delete)
# ---------------------------------------------------------------------------

FO_DELETE = 0x0003
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400


class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", ctypes.c_void_p),
        ("wFunc", ctypes.c_uint),
        ("pFrom", ctypes.c_wchar_p),
        ("pTo", ctypes.c_wchar_p),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", ctypes.c_int),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", ctypes.c_wchar_p),
    ]


def send_to_recycle_bin(path: Path) -> None:
    """Move a file or directory to the Windows Recycle Bin using SHFileOperationW(FOF_ALLOWUNDO)."""
    target = Path(path).resolve()
    if not target.exists():
        return
    if os.name != "nt" or not hasattr(ctypes, "windll"):
        raise RuntimeError(
            "Windows Recycle Bin API (SHFileOperationW) is unavailable on this platform; "
            "refusing to perform a hard delete."
        )

    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = f"{target}\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = 0
    op.hNameMappings = None
    op.lpszProgressTitle = None

    shell32 = ctypes.windll.shell32
    result = shell32.SHFileOperationW(ctypes.byref(op))
    if result != 0 or op.fAnyOperationsAborted:
        raise OSError(f"SHFileOperationW failed to recycle '{target}' (error code {result}).")


# ---------------------------------------------------------------------------
# Hashing & Safety Helpers
# ---------------------------------------------------------------------------

_hash_watch = threading.local()


@contextmanager
def watch_hashing(callback: Callable[[int], None]) -> Iterator[None]:
    """Call `callback(bytes_read)` for every block `sha256_file` reads on this thread."""
    previous = getattr(_hash_watch, "callback", None)
    _hash_watch.callback = callback
    try:
        yield
    finally:
        _hash_watch.callback = previous


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    callback = getattr(_hash_watch, "callback", None)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
            if callback is not None:
                callback(len(chunk))
    return h.hexdigest().lower()


def _normalize_text(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    cleaned = re.sub(r"[^a-z0-9]+", " ", stripped.lower()).strip()
    return cleaned


def assert_not_media_path(rom_root: Path, system_id: str, dest: Path) -> None:
    """Strictly forbid writing anything inside <rom_root>\\<system>\\media (it is a junction)."""
    media_dir = (Path(rom_root) / system_id / "media").resolve()
    dest_resolved = Path(dest).resolve()
    if dest_resolved == media_dir or dest_resolved.is_relative_to(media_dir):
        raise MediaJunctionProtectedError(
            f"Refused to write into protected media junction: {dest}"
        )


# ---------------------------------------------------------------------------
# System Detection (reusing system_profiles.py + extension + magic headers)
# ---------------------------------------------------------------------------

_UNIQUE_EXT_TO_SYSTEM: dict[str, str] = {
    ".nsp": "switch",
    ".xci": "switch",
    ".nsz": "switch",
    ".xcz": "switch",
    ".pkg": "ps3",
    ".wua": "wiiu",
    ".wux": "wiiu",
    ".wud": "wiiu",
    ".rpx": "wiiu",
    ".3ds": "3ds",
    ".cia": "3ds",
    ".cci": "3ds",
    ".cxi": "3ds",
    ".3dsx": "3ds",
    ".rvz": "gc_wii",
    ".wbfs": "gc_wii",
    ".gcz": "gc_wii",
    ".gcm": "gc_wii",
    ".wia": "gc_wii",
    ".nds": "nds",
    ".dsi": "nds",
    ".z64": "n64",
    ".v64": "n64",
    ".n64": "n64",
    ".gba": "gba",
    ".nes": "retro",
    ".sfc": "retro",
    ".smc": "retro",
    ".md": "retro",
    ".gen": "retro",
    ".gb": "retro",
    ".gbc": "retro",
    ".sms": "retro",
    ".gg": "retro",
    ".pce": "retro",
}


def _detect_system_from_magic(file_path: Path) -> Optional[str]:
    if not file_path.is_file():
        return None
    ext = file_path.suffix.lower()
    try:
        file_size = file_path.stat().st_size
        with open(file_path, "rb") as f:
            for sys_id, prof in SYSTEM_PROFILES.items():
                sig_list = prof.magic_headers.get(ext)
                if not sig_list:
                    continue
                for offset, magic in sig_list:
                    if file_size >= offset + len(magic):
                        f.seek(offset)
                        if f.read(len(magic)) == magic:
                            # ISO9660 CD001 is shared across PS1/PS2/PS3/3DO, so don't force PS3 from CD001 alone
                            if magic == b"CD001":
                                continue
                            return sys_id
    except OSError:
        return None
    return None


def detect_system_for_path(target: Path) -> str:
    """Detect system ID using binary magic headers, extension, and system_profiles.py hints."""
    low_str = str(target).lower()
    if re.search(r"(?:^|[\\/_\-\s\(\[])3do(?:$|[\\/_\-\s\)\]])", low_str):
        return "3do"

    if target.is_file():
        magic_sys = _detect_system_from_magic(target)
        if magic_sys:
            return magic_sys
        ext = target.suffix.lower()
        if ext in _UNIQUE_EXT_TO_SYSTEM:
            return _UNIQUE_EXT_TO_SYSTEM[ext]

    text_guess = detect_system_from_text(low_str)
    if text_guess:
        return text_guess

    if target.is_dir():
        for child in sorted(target.rglob("*")):
            if child.is_file():
                magic_sys = _detect_system_from_magic(child)
                if magic_sys:
                    return magic_sys
                ext = child.suffix.lower()
                if ext in _UNIQUE_EXT_TO_SYSTEM:
                    return _UNIQUE_EXT_TO_SYSTEM[ext]
                hint = detect_system_from_text(str(child))
                if hint:
                    return hint
    return ""


# ---------------------------------------------------------------------------
# Rule 1: No-Intro / Redump Tag Parsing -> Main Folder vs. Underscore Subfolder
# ---------------------------------------------------------------------------

_PAREN_TAG_RE = re.compile(r"\(([^()]+)\)")
_BRACKET_TAG_RE = re.compile(r"\[([^\[\]]+)\]")

_LANGUAGE_MAP: dict[str, str] = {
    "fr": "french",
    "france": "french",
    "french": "french",
    "de": "german",
    "germany": "german",
    "german": "german",
    "es": "spanish",
    "spain": "spanish",
    "spanish": "spanish",
    "it": "italian",
    "italy": "italian",
    "italian": "italian",
    "ko": "korean",
    "korea": "korean",
    "korean": "korean",
    "zh": "chinese",
    "china": "chinese",
    "taiwan": "chinese",
    "hong kong": "chinese",
    "chinese": "chinese",
    "pt": "portuguese",
    "brazil": "portuguese",
    "portugal": "portuguese",
    "portuguese": "portuguese",
    "ru": "russian",
    "russia": "russian",
    "russian": "russian",
    "nl": "dutch",
    "netherlands": "dutch",
    "dutch": "dutch",
    "sv": "swedish",
    "sweden": "swedish",
    "swedish": "swedish",
    "pl": "polish",
    "poland": "polish",
    "polish": "polish",
    "da": "danish",
    "denmark": "danish",
    "danish": "danish",
    "no": "norwegian",
    "norway": "norwegian",
    "norwegian": "norwegian",
    "fi": "finnish",
    "finland": "finnish",
    "finnish": "finnish",
}

_ENGLISH_REGIONS = frozenset({"usa", "u", "world", "w", "uk", "united kingdom", "australia", "canada"})
_EUROPE_REGIONS = frozenset({"europe", "eu", "e"})
_JAPAN_REGIONS = frozenset({"japan", "jp", "jpn", "j", "ja"})
_KNOWN_LANG_CODES = frozenset({"en", "ja", "fr", "de", "es", "it", "ko", "zh", "pt", "ru", "nl", "sv", "pl", "da", "no", "fi"})


@dataclass(frozen=True)
class TagClassification:
    subfolder: str  # "" for main system folder, else "_hacks", "_translations", "_japan", "_<language>", "_demos", "_prototypes"
    rule_label: str


def classify_rom_tags(filename: str) -> TagClassification:
    """
    Classify a No-Intro / Redump filename into main folder ("") or underscore subfolder:
      - _translations ([T-En], [T+Eng], (Translated En), (English Translation))
      - _hacks ([h], [h1], [h1C], (Hack), (ROM Hack))
      - _demos ((Demo), (Demo 1), (Kiosk), (Trial), (Taikenban))
      - _prototypes ((Proto), (Prototype), (Beta), (Beta 1), (Alpha), (Sample), (Pre-release))
      - Main folder ("") for US/Europe English / World releases
      - _japan for Japan-only releases
      - _<language> for non-English language/region releases
    """
    stem = Path(filename).stem
    paren_tags = [m.group(1).strip() for m in _PAREN_TAG_RE.finditer(stem)]
    bracket_tags = [m.group(1).strip() for m in _BRACKET_TAG_RE.finditer(stem)]

    # 1. Translations (takes precedence over (Japan) so "Game (Japan) [T-En]" -> _translations)
    for bt in bracket_tags:
        if re.match(r"^t[\-+]", bt, re.IGNORECASE) or "translation" in bt.lower():
            return TagClassification("_translations", f"Translation tag [{bt}] -> _translations")
    for pt in paren_tags:
        low = pt.lower()
        if "translat" in low or re.match(r"^t[\-+]", low):
            return TagClassification("_translations", f"Translation tag ({pt}) -> _translations")

    # 2. Hacks
    for bt in bracket_tags:
        if re.match(r"^h(?:\d+[a-z]*|[a-z]*|\b)", bt, re.IGNORECASE) or "hack" in bt.lower():
            return TagClassification("_hacks", f"Hack tag [{bt}] -> _hacks")
    for pt in paren_tags:
        low = pt.lower()
        if low == "hack" or "rom hack" in low or low.startswith("hack ") or low.endswith(" hack"):
            return TagClassification("_hacks", f"Hack tag ({pt}) -> _hacks")

    # 3. Demos
    for pt in paren_tags:
        low = pt.lower()
        if re.search(r"\b(demo|kiosk|trial|taikenban|playable\s+demo|promo)\b", low):
            return TagClassification("_demos", f"Demo tag ({pt}) -> _demos")
    for bt in bracket_tags:
        if re.search(r"\bdemo\b", bt.lower()):
            return TagClassification("_demos", f"Demo tag [{bt}] -> _demos")

    # 4. Prototypes / Betas
    for pt in paren_tags:
        low = pt.lower()
        if re.search(r"\b(proto|prototype|beta|alpha|sample|pre-?release)\b", low):
            return TagClassification("_prototypes", f"Prototype/Beta tag ({pt}) -> _prototypes")
    for bt in bracket_tags:
        if re.search(r"\b(proto|prototype|beta|alpha)\b", bt.lower()):
            return TagClassification("_prototypes", f"Prototype/Beta tag [{bt}] -> _prototypes")

    # 5. Region & Language analysis
    has_us_or_world = False
    has_europe = False
    has_japan = False
    explicit_lang_list: list[str] = []
    other_languages: list[str] = []

    for pt in paren_tags:
        tokens = [tok.strip().lower() for tok in pt.split(",") if tok.strip()]
        if not tokens:
            continue
        # Detect No-Intro language-list tags like (En,Fr,De) or (Fr,De)
        if all(tok in _KNOWN_LANG_CODES or tok.startswith("en-") for tok in tokens):
            explicit_lang_list.extend(tokens)
            for tok in tokens:
                if tok in _LANGUAGE_MAP:
                    other_languages.append(_LANGUAGE_MAP[tok])
            continue

        for tok in tokens:
            if tok in _ENGLISH_REGIONS:
                has_us_or_world = True
            elif tok in _EUROPE_REGIONS:
                has_europe = True
            elif tok in _JAPAN_REGIONS:
                has_japan = True
            elif tok in _LANGUAGE_MAP:
                other_languages.append(_LANGUAGE_MAP[tok])

    has_explicit_english = any(code == "en" or code.startswith("en-") for code in explicit_lang_list)

    if has_us_or_world:
        if explicit_lang_list and not has_explicit_english:
            lang = other_languages[0] if other_languages else explicit_lang_list[0]
            return TagClassification(f"_{lang}", f"Non-English release ({lang}) -> _{lang}")
        return TagClassification("", "US/World English release -> main folder")

    if has_europe:
        if explicit_lang_list and not has_explicit_english:
            lang = other_languages[0] if other_languages else explicit_lang_list[0]
            return TagClassification(f"_{lang}", f"Europe non-English ({lang}) -> _{lang}")
        return TagClassification("", "Europe English release -> main folder")

    if has_explicit_english:
        return TagClassification("", "English release -> main folder")

    if has_japan and not other_languages:
        return TagClassification("_japan", "Japan-only release -> _japan")

    if other_languages:
        lang = other_languages[0]
        return TagClassification(f"_{lang}", f"Non-English release ({lang}) -> _{lang}")

    if has_japan:
        return TagClassification("_japan", "Japan release -> _japan")

    return TagClassification("", "Main release -> main folder")


# ---------------------------------------------------------------------------
# Rule 2: Multi-Disc Detection & .m3u Generation (never for 3do)
# ---------------------------------------------------------------------------

_DISC_TAG_RE = re.compile(
    r"\s*\(\s*(?:Disc|Disk|CD)\s*(\d+|[A-Za-z])(?:\s*of\s*\d+)?\s*\)",
    re.IGNORECASE,
)

_TRACK_TAG_RE = re.compile(
    r"\s*\(\s*(?:Audio\s+)?Track\s*\d+(?:\s*of\s*\d+)?\s*\)",
    re.IGNORECASE,
)

_DESCRIPTOR_LAUNCH_PRIORITY: dict[str, int] = {
    ".cue": 0,
    ".gdi": 1,
    ".ccd": 2,
    ".mds": 3,
}

_STANDALONE_LAUNCH_PRIORITY: dict[str, int] = {
    ".chd": 10,
    ".pbp": 11,
    ".iso": 12,
    ".cso": 13,
    ".rvz": 14,
    ".gcz": 15,
    ".wbfs": 16,
    ".wia": 17,
    ".cdi": 18,
    ".nrg": 19,
}

_TRACK_COMPANION_EXTS = frozenset({
    ".bin",
    ".raw",
    ".wav",
    ".img",
    ".sub",
    ".mdf",
    ".pcm",
    ".ape",
    ".ogg",
    ".mp3",
    ".flac",
})

_CUE_FILE_DIRECTIVE_RE = re.compile(r'^\s*FILE\s+(?:"([^"]+)"|(\S+))', re.IGNORECASE | re.MULTILINE)


def _norm_disc_token(tok: str) -> str:
    t = (tok or "").strip()
    if t.isdigit():
        return str(int(t))
    return t.upper()


def is_track_companion_file(filename: str) -> bool:
    p = Path(filename)
    if p.suffix.lower() in _TRACK_COMPANION_EXTS:
        return True
    return _TRACK_TAG_RE.search(p.stem) is not None


def extract_disc_info(filename: str) -> tuple[Optional[str], Optional[str]]:
    """
    If `filename` is part of a multi-disc set, return (base_title_without_disc_or_track, normalized_disc_token).
    Strips `(Track NN)` tags as well so multi-track CUE+BIN discs group with their `.cue`.
    Otherwise return (None, None).
    """
    stem = Path(filename).stem
    m = _DISC_TAG_RE.search(stem)
    if not m:
        return None, None
    disc_tok = _norm_disc_token(m.group(1))
    base_title = _DISC_TAG_RE.sub("", stem)
    base_title = _TRACK_TAG_RE.sub("", base_title).strip()
    base_title = re.sub(r"\s{2,}", " ", base_title)
    return base_title, disc_tok


def _disc_sort_key(filename: str) -> tuple[int, str]:
    _, tok = extract_disc_info(filename)
    if tok is None:
        return (9999, filename.lower())
    if tok.isdigit():
        return (int(tok), filename.lower())
    return (1000 + ord(tok.upper()[0]), filename.lower())


def select_m3u_launch_entries(disc_filenames: Iterable[str]) -> list[str]:
    """
    Select exactly ONE launchable entry per disc in numeric disc order:
      - Descriptor files (.cue, .gdi, .ccd, .mds) always take precedence over track/image files.
      - Standalone disc images (.chd, .iso, .pbp, etc.) are used when no descriptor exists for that disc.
      - Track/companion files (.bin, .raw, .img, .sub, (Track NN), etc.) are NEVER listed in the .m3u.
    """
    per_disc: dict[str, list[tuple[int, str]]] = {}
    for raw_name in disc_filenames:
        name = Path(raw_name).name
        if is_track_companion_file(name):
            continue
        ext = Path(name).suffix.lower()
        prio = _DESCRIPTOR_LAUNCH_PRIORITY.get(ext)
        if prio is None:
            prio = _STANDALONE_LAUNCH_PRIORITY.get(ext)
        if prio is None:
            continue
        _, tok = extract_disc_info(name)
        key = tok if tok is not None else name.lower()
        per_disc.setdefault(key, []).append((prio, name))

    chosen: list[str] = []
    for candidates in per_disc.values():
        candidates.sort(key=lambda pair: (pair[0], len(pair[1]), pair[1].lower()))
        chosen.append(candidates[0][1])

    chosen.sort(key=_disc_sort_key)
    return chosen


def build_m3u_content(disc_filenames: Iterable[str]) -> str:
    launch_entries = select_m3u_launch_entries(disc_filenames)
    if not launch_entries:
        return ""
    return "\n".join(launch_entries) + "\n"


def _extract_descriptor_referenced_names(desc_path: Path) -> set[str]:
    """Return lowercase basenames of companion track files referenced by a .cue/.gdi/.ccd descriptor."""
    ext = desc_path.suffix.lower()
    refs: set[str] = set()
    if ext == ".cue":
        try:
            text = desc_path.read_text(encoding="utf-8", errors="ignore")
            for m in _CUE_FILE_DIRECTIVE_RE.finditer(text):
                raw = (m.group(1) or m.group(2) or "").strip()
                if raw:
                    refs.add(Path(raw.replace("\\", "/")).name.lower())
        except OSError:
            pass
    elif ext == ".gdi":
        try:
            text = desc_path.read_text(encoding="utf-8", errors="ignore")
            for line in text.splitlines()[1:]:
                parts = re.findall(r'"([^"]+)"|(\S+)', line)
                tokens = [a or b for a, b in parts]
                if len(tokens) >= 5:
                    refs.add(Path(tokens[4].replace("\\", "/")).name.lower())
        except OSError:
            pass
    elif ext == ".ccd":
        stem_low = desc_path.stem.lower()
        refs.add(f"{stem_low}.img")
        refs.add(f"{stem_low}.sub")
    return refs


def _build_descriptor_units(files: list[Path]) -> dict[Path, list[Path]]:
    """
    Map every file belonging to a descriptor-backed disc unit (.cue/.gdi/.ccd + its companion tracks)
    to the full list of files in that unit.
    """
    by_dir_name: dict[tuple[Path, str], Path] = {(fp.parent, fp.name.lower()): fp for fp in files}
    units_by_member: dict[Path, set[Path]] = {}

    for fp in files:
        if fp.suffix.lower() not in _DESCRIPTOR_LAUNCH_PRIORITY:
            continue
        members: set[Path] = {fp}
        # 1. Explicit references parsed from .cue / .gdi / .ccd
        for ref_name in _extract_descriptor_referenced_names(fp):
            match = by_dir_name.get((fp.parent, ref_name))
            if match is not None:
                members.add(match)
        # 2. Stem/track companions in the same directory (e.g. `Game (USA).bin` or `Game (USA) (Track 01).bin`)
        desc_stem_low = fp.stem.lower()
        for other in files:
            if other.parent != fp.parent or other == fp:
                continue
            if not is_track_companion_file(other.name):
                continue
            other_stem_no_track = _TRACK_TAG_RE.sub("", other.stem).strip().lower()
            if other_stem_no_track == desc_stem_low:
                members.add(other)
        if len(members) >= 2:
            for m in members:
                units_by_member.setdefault(m, set()).update(members)

    return {m: sorted(group) for m, group in units_by_member.items()}


# ---------------------------------------------------------------------------
# Rule 3: Editable "Better on PC" Skip List
# ---------------------------------------------------------------------------

# Tightened alias patterns for the issue's shorthand seed entries (excludes distinct handheld/classic originals)
_SEED_ALIAS_PATTERNS: dict[str, tuple[str, ...]] = {
    "ffx x 2": (
        r"\bfinal fantasy x\b",
        r"\bfinal fantasy x\s*2\b",
        r"\bfinal fantasy 10\b",
        r"\bffx\b",
    ),
    "kingdom hearts": (
        r"^kingdom hearts(?:\s+(?:final mix|ii|2|iii|3|hd|1 5|2 5|2 8|birth by sleep|re chain of memories|dream drop distance|melody of memory))(?:\b|$)",
        r"^kingdom hearts$",
    ),
    "okami": (r"\bokami(?:\s+hd)?\b",),
    "disgaea": (r"\bdisgaea\b",),
    "smt nocturne hd": (
        r"\bsmt\s+(?:iii\s+)?nocturne\s+hd\b",
        r"\bshin megami tensei(?:\s+iii)?\s+nocturne\s+hd(?:\s+remaster)?\b",
    ),
    "persona 3 reload": (
        r"\bpersona 3 reload\b",
    ),
    "ff i vi pixel remasters": (
        r"\bfinal fantasy(?:\s+(?:i|ii|iii|iv|v|vi|1|2|3|4|5|6)(?:\s+vi|\s+6)?)?\s+pixel remasters?\b",
        r"\bff\s*(?:i\s*vi|[1-6](?:\s*6)?)\s+pixel remasters?\b",
    ),
}


def _strip_tags_for_title(filename: str) -> str:
    stem = Path(filename).stem
    no_tags = _PAREN_TAG_RE.sub(" ", stem)
    no_tags = _BRACKET_TAG_RE.sub(" ", no_tags)
    return _normalize_text(no_tags)


def match_better_on_pc(filename: str, skip_list: Iterable[str]) -> Optional[str]:
    """Return the matched Better-on-PC entry if `filename` matches, else None."""
    norm_title = _strip_tags_for_title(filename)
    if not norm_title:
        return None

    for raw_entry in skip_list:
        entry = str(raw_entry).strip()
        if not entry:
            continue
        norm_entry = _normalize_text(entry)
        if not norm_entry:
            continue

        # Exclude distinct handheld spin-offs (GBA Chain of Memories, DS 358/2 Days / Re:coded) from Kingdom Hearts seed
        if norm_entry == "kingdom hearts":
            if re.search(r"\b(?:358|re coded|recoded)\b", norm_title):
                continue
            if re.search(r"\bchain of memories\b", norm_title) and not re.search(r"\bre chain of memories\b", norm_title):
                continue

        aliases = _SEED_ALIAS_PATTERNS.get(norm_entry)
        if aliases:
            for pat in aliases:
                if re.search(pat, norm_title):
                    return entry

        # Direct normalized phrase match for any user-added entry
        if re.search(r"(?:^|\s)" + re.escape(norm_entry) + r"(?:\s|$)", norm_title):
            return entry

    return None


# ---------------------------------------------------------------------------
# Rule 4: Non-Game Content Detection (edutainment IS allowed)
# ---------------------------------------------------------------------------

_EDUTAINMENT_ALLOW_PATTERNS = (
    r"\bmario is missing\b",
    r"\bmario s time machine\b",
    r"\bcarmen sandiego\b",
    r"\boregon trail\b",
    r"\breader rabbit\b",
    r"\bmath blaster\b",
    r"\bzoombinis\b",
    r"\bputt putt\b",
    r"\bfreddi fish\b",
    r"\bpajama sam\b",
    r"\bspy fox\b",
    r"\bbrain age\b",
    r"\bbig brain academy\b",
    r"\bnumber munchers\b",
    r"\bword munchers\b",
    r"\bcluefinders\b",
    r"\bjumpstart\b",
    r"\bmagic school bus\b",
)

_NON_GAME_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("karaoke", (r"\bkaraoke\b", r"\bcd\s*g\b")),
    (
        "OS / Workbench / System utility",
        (
            r"\bworkbench\b",
            r"\bamigaos\b",
            r"\boperating system\b",
            r"\baction replay\b",
            r"\bgameshark\b",
            r"\bcodebreaker\b",
            r"\bxploder\b",
            r"\bswap magic\b",
            r"\bboot disc\b",
            r"\bsystem disc\b",
            r"\butility disc\b",
            r"\bweb browser\b",
            r"\bdreamkey\b",
            r"\bplanetweb\b",
            r"\bfirmware\b",
        ),
    ),
    (
        "video / media tool",
        (
            r"\bvideo cd\b",
            r"\bdvd player\b",
            r"\bmovie player\b",
            r"\bmedia player\b",
            r"\bmp3 player\b",
            r"\bvideo tool\b",
            r"\bvideo editor\b",
            r"\bmovie maker\b",
        ),
    ),
    (
        "encyclopedia / reference",
        (
            r"\bencyclopedia\b",
            r"\bencarta\b",
            r"\bbritannica\b",
            r"\bdictionary\b",
            r"\bworld atlas\b",
            r"\bthesaurus\b",
        ),
    ),
    (
        "magazine coverdisc",
        (
            r"\bcoverdisc\b",
            r"\bcover disc\b",
            r"\bmagazine\b",
            r"\bopm\b",
            r"\boxm\b",
            r"\bjampack\b",
            r"\bsampler disc\b",
            r"\binteractive cd sampler\b",
            r"\bplaystation underground\b",
        ),
    ),
    (
        "pure educational software",
        (
            r"\btyping tutor\b",
            r"\btyping instructor\b",
            r"\bmavis beacon\b",
            r"\bflashcards\b",
            r"\bstudy guide\b",
            r"\bexam prep\b",
            r"\btest prep\b",
            r"\bsat prep\b",
            r"\blanguage course\b",
            r"\bberlitz\b",
            r"\bmy (?:spanish|french|japanese|chinese|german) coach\b",
            r"\blearn (?:spanish|french|japanese|german|italian|english)\b",
            r"\bdriving test\b",
            r"\btheory test\b",
            r"\bhomework helper\b",
            r"\bcourseware\b",
        ),
    ),
)


def detect_non_game_content(filename: str) -> Optional[str]:
    """Return non-game category if `filename` is non-game content (edutainment is allowed)."""
    norm = _normalize_text(Path(filename).stem)
    if not norm:
        return None
    for allow_pat in _EDUTAINMENT_ALLOW_PATTERNS:
        if re.search(allow_pat, norm):
            return None
    for category, patterns in _NON_GAME_RULES:
        for pat in patterns:
            if re.search(pat, norm):
                return category
    return None


# ---------------------------------------------------------------------------
# Dry-Run Sort Plan & Execution
# ---------------------------------------------------------------------------

@dataclass
class SortPlanItem:
    source: Path
    destination: Optional[Path]
    action: str  # "move" | "move_conflict" | "skip_duplicate" | "skip_better_on_pc" | "flag_non_game" | "create_m3u"
    rule: str
    subfolder: str = ""
    system_id: str = ""
    flagged: bool = False
    flag_reason: str = ""
    sha256: str = ""
    m3u_content: str = ""
    user_choice: str = ""  # Optional user override: "sort" | "skip" | "recycle"


@dataclass
class SortPlan:
    rom_root: Path
    system_id: str
    items: list[SortPlanItem] = field(default_factory=list)


@dataclass
class SortExecutionResult:
    manifest_path: Optional[Path]
    batch_timestamp: str
    moved: int = 0
    m3u_created: int = 0
    recycled: int = 0
    skipped: int = 0
    conflicts_kept: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass
class UndoResult:
    manifest_path: Optional[Path]
    batch_timestamp: str = ""
    restored_moves: int = 0
    recycled_m3u: int = 0
    skipped_mismatches: int = 0
    recycled_notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def compute_target_fingerprints(target: Path) -> dict[str, str]:
    """Snapshot resolved path -> SHA-256 for every file under `target` at audit time."""
    return {str(fp.resolve()): sha256_file(fp) for fp in _collect_candidate_files(target)}


def verify_audit_fingerprints(target: Path, expected: dict[str, str]) -> tuple[bool, str]:
    """Re-verify every file in `target` still matches its audited SHA-256 snapshot."""
    current = compute_target_fingerprints(target)
    if not expected:
        return False, "No audited file hashes were recorded; please run Security Auditor first."
    for fpath, digest in current.items():
        if fpath not in expected:
            return False, f"File was added after the last audit: {Path(fpath).name}. Please re-audit."
        if expected[fpath] != digest:
            return False, f"File changed after the last audit (SHA-256 mismatch): {Path(fpath).name}. Please re-audit."
    return True, ""


def _write_text_no_overwrite(dest: Path, content: str) -> None:
    """Atomically create a new UTF-8 text file without ever overwriting an existing file."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(dest), flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(content)
    except Exception:
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _verified_move_no_overwrite(
    src: Path,
    dest: Path,
    expected_sha256: str = "",
    force_copy: bool = False,
) -> str:
    """
    Safely move `src` to `dest` without ever overwriting an existing `dest`.
    - For same-device moves (when not `force_copy`), tries atomic `os.link` (fails on existing dest),
      verifies SHA-256, then removes `src`.
    - For cross-drive moves (or fallback), copies to a unique temp file in `dest.parent`,
      verifies SHA-256 against `expected_sha256`, commits to `dest` without overwriting,
      and only then removes `src` (cleaning up any temp file on failure).
    """
    src = Path(src)
    dest = Path(dest)
    if not src.is_file():
        raise FileNotFoundError(f"Source file missing: {src}")
    if dest.exists():
        raise FileExistsError(f"Refused to overwrite existing destination: {dest}")

    expected = (expected_sha256 or sha256_file(src)).lower()
    dest.parent.mkdir(parents=True, exist_ok=True)

    # Fast same-volume atomic non-overwriting path via hard link
    if not force_copy:
        try:
            if src.stat().st_dev == dest.parent.stat().st_dev:
                os.link(str(src), str(dest))
                try:
                    actual = sha256_file(dest)
                    if actual != expected:
                        dest.unlink(missing_ok=True)
                        raise RuntimeError(
                            f"Post-move SHA-256 mismatch for '{dest.name}': expected {expected}, got {actual}"
                        )
                except Exception:
                    dest.unlink(missing_ok=True)
                    raise
                src.unlink()
                return actual
        except FileExistsError:
            raise
        except OSError:
            # Cross-drive (EXDEV) or filesystem without hard links — fall through to verified copy
            pass

    # Cross-drive safe copy -> verify SHA-256 -> non-overwriting commit -> delete source
    tmp_path = dest.parent / f".{dest.name}.gvs_tmp_{os.getpid()}_{secrets.token_hex(6)}"
    try:
        shutil.copy2(str(src), str(tmp_path))
        copied_sha = sha256_file(tmp_path)
        if copied_sha != expected:
            raise RuntimeError(
                f"Cross-drive copy SHA-256 verification failed for '{dest.name}': "
                f"expected {expected}, got {copied_sha}"
            )
        # Commit tmp_path -> dest without overwriting an existing destination
        try:
            os.link(str(tmp_path), str(dest))
            tmp_path.unlink(missing_ok=True)
        except FileExistsError:
            raise FileExistsError(f"Refused to overwrite existing destination: {dest}")
        except OSError:
            # Filesystem without hard links (e.g. FAT32/exFAT): re-check and rename (os.rename never overwrites on Windows)
            if dest.exists():
                raise FileExistsError(f"Refused to overwrite existing destination: {dest}")
            os.rename(str(tmp_path), str(dest))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    src.unlink()
    return copied_sha


def _collect_candidate_files(target: Path) -> list[Path]:
    target = Path(target)
    if target.is_file():
        return [target]
    if not target.is_dir():
        return []
    files: list[Path] = []
    for f in sorted(target.rglob("*")):
        if f.is_file():
            files.append(f)
    return files


def _resolve_conflict_destination(src: Path, dest: Path) -> tuple[Path, str, str, str]:
    """
    Never overwrite:
      - If dest does not exist: (dest, "move", src_sha, "")
      - If dest exists with same SHA-256: (dest, "skip_duplicate", src_sha, "Duplicate (identical SHA-256)")
      - If dest exists with different SHA-256: keep both with conflict suffix and flag.
    """
    src_sha = sha256_file(src)
    if not dest.exists():
        return dest, "move", src_sha, ""

    dest_sha = sha256_file(dest)
    if src_sha == dest_sha:
        return dest, "skip_duplicate", src_sha, "Same name & identical SHA-256 — skipped"

    short = src_sha[:8]
    candidate = dest.with_name(f"{dest.stem} [conflict-{short}]{dest.suffix}")
    counter = 2
    while candidate.exists():
        candidate = dest.with_name(f"{dest.stem} [conflict-{short}-{counter}]{dest.suffix}")
        counter += 1
    return (
        candidate,
        "move_conflict",
        src_sha,
        f"Hash conflict with existing '{dest.name}' — kept both as '{candidate.name}'",
    )


def build_sort_plan(
    target: Path,
    rom_root: Path,
    system_id: str,
    better_on_pc_list: Iterable[str] = DEFAULT_BETTER_ON_PC_TITLES,
    audit_passed: bool = True,
    verified_fingerprints: Optional[dict[str, str]] = None,
) -> SortPlan:
    """
    Build a dry-run SortPlan for `target` without touching the filesystem.
    Enforces audit_passed gate, optional SHA-256 audit-time fingerprint verification,
    and media junction protection.
    """
    if not audit_passed:
        raise AuditNotVerifiedError(
            "Only files that passed the security audit (verdict PASS) can be sorted into the library."
        )
    if verified_fingerprints is not None:
        ok, reason = verify_audit_fingerprints(Path(target), verified_fingerprints)
        if not ok:
            raise AuditNotVerifiedError(reason)

    norm_sys = (system_id or "").strip().lower()
    if not norm_sys:
        norm_sys = detect_system_for_path(Path(target))
    if not norm_sys:
        raise ValueError("Could not detect target system. Choose a system from the override dropdown.")
    if norm_sys in FORBIDDEN_SUBDIRS or "/" in norm_sys or "\\" in norm_sys or ".." in norm_sys:
        raise ValueError(f"Invalid system folder name: {norm_sys}")

    rom_root = Path(rom_root)
    # The app's own download record belongs with the staged download, not in the ROM folder
    provenance = Path(target) / PROVENANCE_FILENAME
    files = [fp for fp in _collect_candidate_files(Path(target)) if fp != provenance]
    audited = verified_fingerprints or {}
    plan = SortPlan(rom_root=rom_root, system_id=norm_sys)

    # First pass: classify each file, link descriptor+track units, and group potential multi-disc sets
    preliminary: list[tuple[Path, TagClassification, Optional[str], Optional[str], Optional[str], Optional[str]]] = []
    disc_groups: dict[tuple[str, str], list[Path]] = {}
    disc_group_tokens: dict[tuple[str, str], set[str]] = {}
    descriptor_units = _build_descriptor_units(files)

    for fp in files:
        tag_cls = classify_rom_tags(fp.name)
        bpc_match = match_better_on_pc(fp.name, better_on_pc_list)
        non_game_cat = detect_non_game_content(fp.name)
        disc_title, disc_tok = extract_disc_info(fp.name)
        preliminary.append((fp, tag_cls, bpc_match, non_game_cat, disc_title, disc_tok))
        if disc_title and disc_tok and not bpc_match and not non_game_cat:
            gkey = (tag_cls.subfolder, disc_title)
            disc_groups.setdefault(gkey, []).append(fp)
            disc_group_tokens.setdefault(gkey, set()).add(disc_tok)

    # Identify true multi-disc sets: >= 2 DISTINCT launchable discs sharing (subfolder, base_title), never for 3do
    true_multidisc_groups: set[tuple[str, str]] = set()
    if norm_sys not in NO_M3U_SYSTEMS:
        for gkey, gfiles in disc_groups.items():
            if len(disc_group_tokens.get(gkey, set())) >= 2:
                launch_entries = select_m3u_launch_entries([gf.name for gf in gfiles])
                if len(launch_entries) >= 2:
                    true_multidisc_groups.add(gkey)

    pending_m3u: list[SortPlanItem] = []
    m3u_created_groups: set[tuple[str, str]] = set()
    group_m3u_dirs: dict[tuple[str, str], tuple[Path, bool, str]] = {}
    group_resolved_disc_names: dict[tuple[str, str], list[str]] = {}
    sys_dir = rom_root / norm_sys

    # Pre-resolve ES-DE `<Title>.m3u\` directory per multi-disc group so descriptor+track units stay atomic
    for gkey in sorted(true_multidisc_groups):
        subfolder, disc_title = gkey
        if subfolder.lower() in FORBIDDEN_SUBDIRS:
            raise MediaJunctionProtectedError(f"Forbidden subfolder name: {subfolder}")
        base_dir = sys_dir / subfolder if subfolder else sys_dir
        cand_dir = base_dir / f"{disc_title}.m3u"
        gfiles = disc_groups[gkey]

        conflict_note = ""
        needs_conflict_dir = False
        if cand_dir.is_file():
            needs_conflict_dir = True
            conflict_note = f"existing file '{disc_title}.m3u' preserved"
        elif cand_dir.is_dir():
            # If any descriptor-backed disc (.cue/.gdi/.ccd + tracks) has a hash conflict in cand_dir,
            # move the ENTIRE multi-disc set as one intact unit into a conflict .m3u/ folder so .cue
            # FILE "..." references are never broken by an individual [conflict-xxxx] rename.
            has_descriptor = any(gf in descriptor_units for gf in gfiles)
            if has_descriptor:
                for gf in gfiles:
                    existing_member = cand_dir / gf.name
                    if existing_member.is_file() and sha256_file(existing_member) != sha256_file(gf):
                        needs_conflict_dir = True
                        conflict_note = f"CUE/BIN hash conflict in '{disc_title}.m3u/' — kept whole set intact"
                        break

        if needs_conflict_dir:
            counter = 1
            while True:
                suffix = " [conflict]" if counter == 1 else f" [conflict-{counter}]"
                alt = base_dir / f"{disc_title}{suffix}.m3u"
                if not alt.exists():
                    cand_dir = alt
                    break
                counter += 1
        group_m3u_dirs[gkey] = (cand_dir, needs_conflict_dir, conflict_note)

    # Detect flat descriptor-unit conflicts (single-disc CUE+BIN or 3DO CUE+BIN) so we NEVER break .cue links
    flat_cue_conflict_files: dict[Path, str] = {}
    checked_flat_units: set[tuple[Path, ...]] = set()
    for fp, tag_cls, bpc_match, non_game_cat, disc_title, _disc_tok in preliminary:
        if bpc_match or non_game_cat:
            continue
        gkey = (tag_cls.subfolder, disc_title) if disc_title else None
        if gkey is not None and gkey in true_multidisc_groups:
            continue
        unit = descriptor_units.get(fp)
        if not unit:
            continue
        unit_key = tuple(unit)
        if unit_key in checked_flat_units:
            continue
        checked_flat_units.add(unit_key)
        base_dir = sys_dir / tag_cls.subfolder if tag_cls.subfolder else sys_dir
        for member in unit:
            dest_member = base_dir / member.name
            if dest_member.is_file() and sha256_file(dest_member) != sha256_file(member):
                reason = (
                    f"CUE/BIN hash conflict with existing '{member.name}' — "
                    "refused partial rename to preserve descriptor references"
                )
                for m in unit:
                    flat_cue_conflict_files[m] = reason
                break

    for fp, tag_cls, bpc_match, non_game_cat, disc_title, _disc_tok in preliminary:
        if tag_cls.subfolder.lower() in FORBIDDEN_SUBDIRS:
            raise MediaJunctionProtectedError(f"Forbidden subfolder name: {tag_cls.subfolder}")

        base_dir = sys_dir / tag_cls.subfolder if tag_cls.subfolder else sys_dir
        gkey = (tag_cls.subfolder, disc_title) if disc_title is not None else None
        is_multidisc = gkey is not None and gkey in true_multidisc_groups

        m3u_dir_conflict = False
        m3u_conflict_note = ""
        if is_multidisc and gkey is not None:
            dest_dir, m3u_dir_conflict, m3u_conflict_note = group_m3u_dirs[gkey]
        else:
            dest_dir = base_dir

        intended_dest = dest_dir / fp.name
        assert_not_media_path(rom_root, norm_sys, intended_dest)

        if bpc_match:
            plan.items.append(
                SortPlanItem(
                    source=fp,
                    destination=intended_dest,
                    action="skip_better_on_pc",
                    rule=f"Better on PC ({bpc_match}) — not sorted",
                    subfolder=tag_cls.subfolder,
                    system_id=norm_sys,
                    flagged=True,
                    flag_reason=f"Better on PC: {bpc_match}",
                    sha256=audited.get(str(fp.resolve()), ""),
                    user_choice="skip",
                )
            )
            continue

        if non_game_cat:
            plan.items.append(
                SortPlanItem(
                    source=fp,
                    destination=intended_dest,
                    action="flag_non_game",
                    rule=f"Non-game content ({non_game_cat}) — flagged (opt in to Recycle Bin)",
                    subfolder=tag_cls.subfolder,
                    system_id=norm_sys,
                    flagged=True,
                    flag_reason=f"Non-game: {non_game_cat}",
                    sha256=audited.get(str(fp.resolve()), ""),
                    user_choice="skip",
                )
            )
            continue

        if fp in flat_cue_conflict_files:
            reason = flat_cue_conflict_files[fp]
            plan.items.append(
                SortPlanItem(
                    source=fp,
                    destination=intended_dest,
                    action="flag_cue_conflict",
                    rule=f"{tag_cls.rule_label} · {reason}",
                    subfolder=tag_cls.subfolder,
                    system_id=norm_sys,
                    flagged=True,
                    flag_reason=reason,
                    sha256=sha256_file(fp),
                    user_choice="skip",
                )
            )
            continue

        resolved_dest, action, src_sha, conflict_reason = _resolve_conflict_destination(fp, intended_dest)
        assert_not_media_path(rom_root, norm_sys, resolved_dest)

        rule_txt = tag_cls.rule_label
        if is_multidisc and gkey is not None:
            rule_txt = f"{rule_txt} (ES-DE multi-disc -> {dest_dir.name}/)"
            if m3u_dir_conflict and m3u_conflict_note:
                rule_txt = f"{rule_txt} · {m3u_conflict_note}"
            group_resolved_disc_names.setdefault(gkey, []).append(resolved_dest.name)
        elif norm_sys in NO_M3U_SYSTEMS and disc_title is not None:
            rule_txt = f"{rule_txt} (flat 3DO disc — no .m3u)"
        if conflict_reason:
            rule_txt = f"{rule_txt} · {conflict_reason}"

        plan.items.append(
            SortPlanItem(
                source=fp,
                destination=resolved_dest,
                action=action,
                rule=rule_txt,
                subfolder=tag_cls.subfolder,
                system_id=norm_sys,
                flagged=(action == "move_conflict" or m3u_dir_conflict),
                flag_reason=conflict_reason or m3u_conflict_note,
                sha256=src_sha,
                user_choice="skip" if action == "skip_duplicate" else "sort",
            )
        )

    # Queue ES-DE directory-as-file `<Title>.m3u/<Title>.m3u` playlist once per multi-disc group (never for 3do)
    for group_key, (m3u_dir, m3u_dir_conflict, m3u_conflict_note) in group_m3u_dirs.items():
        if group_key in m3u_created_groups:
            continue
        m3u_created_groups.add(group_key)
        subfolder, _disc_title = group_key
        all_disc_names = group_resolved_disc_names.get(group_key) or [gf.name for gf in disc_groups[group_key]]
        launch_entries = select_m3u_launch_entries(all_disc_names)
        if not launch_entries:
            continue
        m3u_dest = m3u_dir / m3u_dir.name
        assert_not_media_path(rom_root, norm_sys, m3u_dest)
        m3u_body = build_m3u_content(launch_entries)
        rule_desc = f"ES-DE directory-as-file playlist ({len(launch_entries)} discs -> {m3u_dir.name}/{m3u_dir.name})"
        if m3u_dir_conflict and m3u_conflict_note:
            rule_desc += f" · {m3u_conflict_note}"
        pending_m3u.append(
            SortPlanItem(
                source=disc_groups[group_key][0].parent,
                destination=m3u_dest,
                action="create_m3u",
                rule=rule_desc,
                subfolder=subfolder,
                system_id=norm_sys,
                flagged=m3u_dir_conflict,
                flag_reason=m3u_conflict_note,
                sha256=hashlib.sha256(m3u_body.encode("utf-8")).hexdigest(),
                m3u_content=m3u_body,
                user_choice="sort",
            )
        )

    plan.items.extend(pending_m3u)
    return plan


# ---------------------------------------------------------------------------
# Manifest CSV Writing & Undo Replay
# ---------------------------------------------------------------------------

def get_manifest_path(manifest_dir: Path, now: Optional[datetime] = None) -> Path:
    dt = now or datetime.now(timezone.utc)
    return Path(manifest_dir) / f"{MANIFEST_FILENAME_PREFIX}{dt.strftime('%Y%m%d')}.csv"


def append_manifest_row(
    manifest_path: Path,
    timestamp: str,
    action: str,
    source: str,
    destination: str,
    sha256: str,
) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    need_header = not manifest_path.exists() or manifest_path.stat().st_size == 0
    with open(manifest_path, "a", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        if need_header:
            writer.writerow(MANIFEST_COLUMNS)
        writer.writerow([timestamp, action, source, destination, sha256])


def execute_sort_plan(
    plan: SortPlan,
    manifest_dir: Path = Path(DEFAULT_MANIFEST_DIR),
    recycle_fn: Callable[[Path], None] = send_to_recycle_bin,
    now: Optional[datetime] = None,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> SortExecutionResult:
    """Execute a reviewed SortPlan, logging every move/m3u/recycle to the manifest CSV."""
    dt = now or datetime.now(timezone.utc)
    batch_ts = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    manifest_path = get_manifest_path(Path(manifest_dir), now=dt)
    result = SortExecutionResult(manifest_path=manifest_path, batch_timestamp=batch_ts)

    for index, item in enumerate(plan.items):
        if progress_cb is not None:
            shown = item.destination if item.action == "create_m3u" and item.destination else item.source
            progress_cb(index, len(plan.items), shown.name)
        choice = (item.user_choice or "").strip().lower()

        # Respect user's explicit per-row override (skip / recycle / sort)
        if choice == "skip" or (
            not choice and item.action in ("skip_duplicate", "skip_better_on_pc", "flag_non_game", "flag_cue_conflict")
        ):
            result.skipped += 1
            continue

        if choice == "recycle":
            if item.action == "create_m3u":
                result.skipped += 1
                continue
            try:
                digest = item.sha256 or (sha256_file(item.source) if item.source.is_file() else "")
                recycle_fn(item.source)
                append_manifest_row(manifest_path, batch_ts, "recycle", str(item.source), "", digest)
                result.recycled += 1
            except Exception as exc:
                result.errors.append(f"Recycle failed for {item.source.name}: {exc}")
            continue

        if item.action == "create_m3u":
            if item.destination is None:
                continue
            try:
                target_m3u = item.destination
                assert_not_media_path(plan.rom_root, plan.system_id, target_m3u)
                if target_m3u.exists():
                    existing_sha = sha256_file(target_m3u)
                    if existing_sha == item.sha256:
                        result.skipped += 1
                        continue
                    short = item.sha256[:8]
                    candidate = target_m3u.with_name(f"{target_m3u.stem} [conflict-{short}].m3u")
                    counter = 2
                    while candidate.exists():
                        if sha256_file(candidate) == item.sha256:
                            result.skipped += 1
                            candidate = None  # type: ignore[assignment]
                            break
                        candidate = target_m3u.with_name(f"{target_m3u.stem} [conflict-{short}-{counter}].m3u")
                        counter += 1
                    if candidate is None:
                        continue
                    target_m3u = candidate
                    result.conflicts_kept += 1
                assert_not_media_path(plan.rom_root, plan.system_id, target_m3u)
                _write_text_no_overwrite(target_m3u, item.m3u_content)
                item.destination = target_m3u
                append_manifest_row(
                    manifest_path,
                    batch_ts,
                    "create_m3u",
                    "",
                    str(target_m3u),
                    item.sha256,
                )
                result.m3u_created += 1
            except Exception as exc:
                result.errors.append(f"Failed creating {item.destination}: {exc}")
            continue

        # Standard move or conflict-safe move (or user chose "sort" on a flagged item)
        if item.destination is None:
            result.skipped += 1
            continue
        try:
            assert_not_media_path(plan.rom_root, plan.system_id, item.destination)
            # Re-verify conflict right before moving so we never overwrite even if disk state changed
            final_dest, resolved_action, src_sha, _ = _resolve_conflict_destination(item.source, item.destination)
            assert_not_media_path(plan.rom_root, plan.system_id, final_dest)
            if item.sha256 and src_sha != item.sha256:
                raise AuditNotVerifiedError("file changed after the preview was built. Please re-audit.")
            if resolved_action == "skip_duplicate":
                result.skipped += 1
                continue

            _verified_move_no_overwrite(item.source, final_dest, expected_sha256=src_sha)
            append_manifest_row(
                manifest_path,
                batch_ts,
                "move",
                str(item.source),
                str(final_dest),
                src_sha,
            )
            result.moved += 1
            if resolved_action == "move_conflict" or item.action == "move_conflict":
                result.conflicts_kept += 1
        except Exception as exc:
            result.errors.append(f"Move failed for {item.source.name}: {exc}")

    return result


def find_latest_manifest(manifest_dir: Path) -> Optional[Path]:
    mdir = Path(manifest_dir)
    if not mdir.is_dir():
        return None
    candidates = sorted(mdir.glob(f"{MANIFEST_FILENAME_PREFIX}*.csv"), reverse=True)
    return candidates[0] if candidates else None


def undo_last_sort(
    manifest_dir: Path = Path(DEFAULT_MANIFEST_DIR),
    manifest_path: Optional[Path] = None,
    recycle_fn: Callable[[Path], None] = send_to_recycle_bin,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> UndoResult:
    """Replay the most recent non-undone sort batch in the manifest CSV in reverse order."""
    target_manifest = Path(manifest_path) if manifest_path is not None else find_latest_manifest(Path(manifest_dir))
    if target_manifest is None or not target_manifest.is_file():
        return UndoResult(manifest_path=None, errors=["No sort manifest CSV found to undo."])

    rows: list[dict[str, str]] = []
    with open(target_manifest, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(dict(row))

    if not rows:
        return UndoResult(manifest_path=target_manifest, errors=["Manifest CSV is empty."])

    undone_batches = {
        r.get("destination", "").strip()
        for r in rows
        if r.get("action") == "undo_batch"
    }

    # Find the latest batch timestamp that hasn't already been undone
    last_ts = ""
    for row in reversed(rows):
        act = row.get("action", "")
        ts = row.get("timestamp", "").strip()
        if act in ("move", "create_m3u", "recycle") and ts and ts not in undone_batches:
            last_ts = ts
            break

    if not last_ts:
        return UndoResult(
            manifest_path=target_manifest,
            errors=["No remaining sort batches to undo in the latest manifest."],
        )

    batch_rows = [
        r for r in rows
        if r.get("timestamp", "").strip() == last_ts and r.get("action") in ("move", "create_m3u", "recycle")
    ]

    undo_res = UndoResult(manifest_path=target_manifest, batch_timestamp=last_ts)
    undo_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    m3u_dirs_to_prune: set[Path] = set()

    for index, row in enumerate(reversed(batch_rows)):
        if progress_cb is not None:
            progress_cb(index, len(batch_rows), Path(row.get("destination") or row.get("source") or "").name)
        act = row.get("action", "")
        src = Path(row["source"]) if row.get("source") else None
        dst = Path(row["destination"]) if row.get("destination") else None
        expected_sha = (row.get("sha256") or "").strip().lower()

        if act == "create_m3u" and dst is not None:
            try:
                if dst.exists():
                    if expected_sha:
                        actual_sha = sha256_file(dst)
                        if actual_sha != expected_sha:
                            undo_res.skipped_mismatches += 1
                            undo_res.errors.append(
                                f"SHA-256 mismatch for playlist '{dst}' "
                                f"(expected {expected_sha[:12]}..., found {actual_sha[:12]}...) — skipped."
                            )
                            continue
                    recycle_fn(dst)
                    undo_res.recycled_m3u += 1
                    if dst.parent.name.lower().endswith(".m3u"):
                        m3u_dirs_to_prune.add(dst.parent)
            except Exception as exc:
                undo_res.errors.append(f"Could not recycle generated playlist {dst}: {exc}")

        elif act == "move" and src is not None and dst is not None:
            try:
                if not dst.exists():
                    undo_res.errors.append(f"Cannot undo move; file missing at destination: {dst}")
                    continue
                if expected_sha:
                    actual_sha = sha256_file(dst)
                    if actual_sha != expected_sha:
                        undo_res.skipped_mismatches += 1
                        undo_res.errors.append(
                            f"SHA-256 mismatch for '{dst}' "
                            f"(expected {expected_sha[:12]}..., found {actual_sha[:12]}...) — skipped restore."
                        )
                        continue
                if src.exists():
                    undo_res.errors.append(f"Refused to overwrite existing file at original path: {src}")
                    continue
                _verified_move_no_overwrite(dst, src, expected_sha256=expected_sha)
                undo_res.restored_moves += 1
                if dst.parent.name.lower().endswith(".m3u"):
                    m3u_dirs_to_prune.add(dst.parent)
            except Exception as exc:
                undo_res.errors.append(f"Failed to restore {dst} -> {src}: {exc}")

        elif act == "recycle" and src is not None:
            undo_res.recycled_notes.append(
                f"Restore from Windows Recycle Bin: {src}"
            )

    # Clean up empty ES-DE `<Title>.m3u\` directories left behind after undo (never non-empty dirs)
    for m3u_dir in m3u_dirs_to_prune:
        try:
            if m3u_dir.is_dir() and not any(m3u_dir.iterdir()):
                m3u_dir.rmdir()
        except OSError:
            pass

    append_manifest_row(target_manifest, undo_ts, "undo_batch", "", last_ts, "")
    return undo_res
