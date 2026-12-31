"""Works out what a game file is, and whether a patch can use it."""
from __future__ import annotations

import hashlib
import re
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from mods.patching import (
    KIND_IPS,
    PatchError,
    Progress,
    WrongGameError,
    check_game,
    crc32_file,
    read_patch_info,
)


@dataclass(frozen=True)
class ModSystem:
    id: str
    name: str
    extensions: tuple[str, ...]
    save_extensions: tuple[str, ...]


# One entry per console. Adding a console here is all the Mods tab needs.
SYSTEMS: dict[str, ModSystem] = {
    s.id: s
    for s in (
        ModSystem("gc", "GameCube", (".iso", ".gcm"), (".raw", ".gci", ".sav")),
        ModSystem("n64", "Nintendo 64", (".z64", ".n64", ".v64"), (".srm", ".eep", ".sra", ".fla", ".mpk", ".sav")),
        ModSystem("gba", "Game Boy Advance", (".gba",), (".sav", ".srm")),
        ModSystem("snes", "Super Nintendo", (".sfc", ".smc"), (".srm", ".sav")),
    )
}

_DISC_CONTAINERS = {
    b"RVZ\x01": "RVZ",
    b"WIA\x01": "WIA",
    b"\x01\xc0\x0b\xb1": "GCZ",
    b"CISO": "CISO",
}
COMPRESSED_DISCS = (".rvz", ".wia", ".gcz", ".ciso")
_GC_MAGIC = b"\xc2\x33\x9f\x3d"
_CART_LIMIT = 80 * 1024 * 1024
_REGIONS = {
    "E": "USA", "P": "Europe", "J": "Japan", "K": "Korea", "D": "Germany",
    "F": "France", "S": "Spain", "I": "Italy", "U": "Australia",
}


@dataclass(frozen=True)
class GameFile:
    path: Path
    system: str
    game_id: str = ""
    title: str = ""
    # Why no patch can use this file as it is (compressed disc, archive...). Empty when it is fine.
    problem: str = ""
    # "RVZ", "GCZ"...: a disc that Dolphin's own tool can turn back into an ISO.
    container: str = ""

    @property
    def region(self) -> str:
        return _REGIONS.get(self.game_id[3:4], "") if self.system in ("gc", "gba", "n64") else ""

    @property
    def label(self) -> str:
        name = self.title or self.path.stem
        extra = ", ".join(x for x in (self.region, self.game_id) if x)
        return f"{name} ({extra})" if extra else name


@dataclass(frozen=True)
class GameCheck:
    # True: proven right. False: wrong. None: nothing to check it against.
    ok: Optional[bool]
    message: str
    game: Optional[GameFile] = None


def _ascii(raw: bytes) -> str:
    text = raw.split(b"\0", 1)[0].decode("ascii", "replace")
    return re.sub(r"\s+", " ", re.sub(r"[^\x20-\x7e]", " ", text)).strip()


def n64_to_z64(data: bytes) -> bytes:
    """Return the cartridge in .z64 byte order, whatever order it was dumped in."""
    out = bytearray(data[: len(data) - len(data) % 4])
    if data[:4] == b"\x37\x80\x40\x12":  # .v64: every two bytes swapped
        out[0::2], out[1::2] = out[1::2], out[0::2]
    elif data[:4] == b"\x40\x12\x37\x80":  # .n64: every four bytes reversed
        out[0::4], out[1::4], out[2::4], out[3::4] = out[3::4], out[2::4], out[1::4], out[0::4]
    else:
        return data
    return bytes(out)


def _snes_title(head: bytes, size: int) -> str:
    skip = 512 if size % 1024 == 512 else 0
    for base in (0x7FC0, 0xFFC0, 0x40FFC0):
        at = base + skip
        raw = head[at : at + 0x20]
        if len(raw) < 0x20:
            continue
        check, inverse = int.from_bytes(raw[0x1E:0x20], "little"), int.from_bytes(raw[0x1C:0x1E], "little")
        if check ^ inverse == 0xFFFF and check:
            return _ascii(raw[:21])
    return ""


def identify_game(path: Path, system: str = "") -> GameFile:
    """Read the game's own header. `system` is a hint for files whose header is missing."""
    size = path.stat().st_size
    with open(path, "rb") as fh:
        head = fh.read(0x410200 if size <= _CART_LIMIT else 0x400)
    ext = path.suffix.lower()
    if head[:4] in _DISC_CONTAINERS:
        kind = _DISC_CONTAINERS[head[:4]]
        # RVZ and WIA keep the first 128 bytes of the disc, with its ID and title, at 0x58.
        disc = head[0x58:0xD8] if kind in ("RVZ", "WIA") else b""
        known = disc[0x1C:0x20] == _GC_MAGIC
        return GameFile(
            path, "gc", _ascii(disc[:6]) if known else "", _ascii(disc[0x20:]) if known else "",
            f"This disc is stored as {kind}. In Dolphin, right-click the game, choose "
            "Convert File and pick ISO, then use that file.",
            kind,
        )
    if head[:4] == b"PK\x03\x04" or head[:6] == b"7z\xbc\xaf\x27\x1c":
        return GameFile(path, system, problem="This game is inside a zip or 7z file. Unpack it first.")
    if head[0x1C:0x20] == _GC_MAGIC:
        problem = ""
        if head[0x200:0x204] == b"NKIT":
            problem = "This is an NKit copy, which is missing data the patch needs. Convert it back to a full ISO first."
        return GameFile(path, "gc", _ascii(head[:6]), _ascii(head[0x20:0x60]), problem)
    if head[:4] in (b"\x80\x37\x12\x40", b"\x37\x80\x40\x12", b"\x40\x12\x37\x80"):
        fixed = n64_to_z64(head[:0x40])
        return GameFile(path, "n64", _ascii(fixed[0x3B:0x3F]), _ascii(fixed[0x20:0x34]))
    if ext == ".gba" or head[0x04:0x08] == b"\x24\xff\xae\x51":
        return GameFile(path, "gba", _ascii(head[0xAC:0xB0]), _ascii(head[0xA0:0xAC]))
    if ext in SYSTEMS["snes"].extensions:
        return GameFile(path, "snes", "", _snes_title(head, size))
    for sys_id, info in SYSTEMS.items():
        if ext in info.extensions:
            return GameFile(path, sys_id)
    return GameFile(path, system)


def _cart_variants(game: GameFile) -> list[tuple[str, bytes]]:
    """Harmless rewrites of a cartridge dump that patches often expect: (extension, data)."""
    if game.system not in ("n64", "snes") or game.path.stat().st_size > _CART_LIMIT:
        return []
    data = game.path.read_bytes()
    if game.system == "n64":
        fixed = n64_to_z64(data)
        return [(".z64", fixed)] if fixed is not data else []
    if len(data) % 1024 == 512:
        return [(".sfc", data[512:])]
    return [(".smc", bytes(512) + data)]


def _digests(path: Path, wanted: dict[str, str], progress: Optional[Progress]) -> bool:
    hashers = {name: hashlib.new(name) for name in wanted if name in ("md5", "sha1", "sha256")}
    total, done = path.stat().st_size, 0
    with open(path, "rb") as fh:
        while chunk := fh.read(4 * 1024 * 1024):
            for hasher in hashers.values():
                hasher.update(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
    return all(hasher.hexdigest() == wanted[name].lower() for name, hasher in hashers.items())


def check_game_file(
    path: Path,
    *,
    system: str = "",
    wanted_id: str = "",
    wanted_name: str = "",
    hashes: Optional[dict[str, str]] = None,
    patch: Optional[Path] = None,
    progress: Optional[Progress] = None,
    can_convert: bool = False,
) -> GameCheck:
    """
    Is this the game (and the exact version) the mod needs? Plain-language answer.

    `can_convert`: a compressed disc gets converted before building, so it isn't a problem by itself.
    """
    if not path.is_file():
        return GameCheck(False, "That file isn't there any more.")
    game = identify_game(path, system)
    needs = wanted_name or "the original game"
    converts = can_convert and bool(game.container)
    if game.problem and not converts:
        return GameCheck(False, game.problem, game)
    if system and game.system != system:
        found = SYSTEMS[game.system].name if game.system in SYSTEMS else "another kind of"
        return GameCheck(False, f"That looks like a {found} file. This mod is for {SYSTEMS[system].name}.", game)
    if wanted_id and game.game_id and game.game_id != wanted_id:
        return GameCheck(False, f"This is {game.label}. The mod needs {needs}, ID {wanted_id}.", game)
    if converts:
        return GameCheck(
            None,
            f"{game.label} is stored as {game.container}. Building makes a temporary ISO from it and checks "
            "the version then. Your file stays as it is.",
            game,
        )
    if patch is not None:
        result = check_game(patch, path, progress)
        if result is False:
            info = read_patch_info(patch)
            variant = _matching_variant(patch, game)
            if variant:
                variant[0].unlink()
                result = True
            elif info.target_size == path.stat().st_size and crc32_file(path) == info.target_crc32:
                return GameCheck(False, "This copy already has the mod in it. Pick your original, unmodified game.", game)
        if result is not None:
            return GameCheck(
                result,
                f"{game.label} is the right version." if result
                else f"This is {game.label}, but not the exact version the mod was made for. It needs {needs}.",
                game,
            )
    if hashes:
        ok = _digests(path, hashes, progress)
        return GameCheck(
            ok,
            f"{game.label} is the right version." if ok
            else f"This is {game.label}, but its checksum doesn't match. It may be a different release or a bad copy.",
            game,
        )
    return GameCheck(None, f"{game.label}. This mod has no checksum, so the version can't be confirmed.", game)


def _matching_variant(patch: Path, game: GameFile, work_dir: Optional[Path] = None) -> Optional[tuple[Path, str]]:
    """Write the first rewrite of the cartridge that `patch` accepts to a temporary file."""
    info = read_patch_info(patch)
    for ext, data in _cart_variants(game):
        if info.source_crc32 is not None and (
            len(data) != info.source_size or zlib.crc32(data) != info.source_crc32
        ):
            continue
        # IPS can't tell, but N64 patches are made against .z64 dumps.
        if info.kind == KIND_IPS and game.system != "n64":
            continue
        with tempfile.NamedTemporaryFile(dir=work_dir, suffix=ext, delete=False) as fh:
            fh.write(data)
        variant = Path(fh.name)
        if info.kind != KIND_IPS and not check_game(patch, variant):
            variant.unlink()
            continue
        return variant, ext
    return None


def fit_game_to_patch(patch: Path, path: Path, system: str, work_dir: Path) -> tuple[Path, str]:
    """
    Pick the form of the user's cartridge that the patch expects.

    Returns (file to patch, output extension). The original stays untouched: a rewritten form goes to a
    temporary file in `work_dir`. Discs are always used as they are.
    """
    game = identify_game(path, system)
    if game.problem:
        raise PatchError(game.problem)
    result = check_game(patch, path)
    if not result:
        variant = _matching_variant(patch, game, work_dir)
        if variant:
            return variant
    if result is False:
        raise WrongGameError("This isn't the exact version of the game that the mod was made for.")
    return path, path.suffix
