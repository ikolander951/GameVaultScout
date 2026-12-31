"""
Patch engine for IPS, UPS, BPS and xdelta (VCDIFF) files.

The game file is only ever opened for reading. Output goes to a separate path, and every checksum
the patch format carries is verified, so a wrong game version fails instead of producing a bad copy.
"""
from __future__ import annotations

import lzma
import mmap
import os
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterator, Optional

from mods import djw

# (bytes_done, bytes_total). Raise PatchCancelled from it to stop.
Progress = Callable[[int, int], None]

KIND_IPS = "ips"
KIND_UPS = "ups"
KIND_BPS = "bps"
KIND_XDELTA = "xdelta"
PATCH_EXTENSIONS = (".ips", ".ups", ".bps", ".xdelta", ".xdelta3", ".vcdiff")

_CHUNK = 4 * 1024 * 1024
_MAX_OUTPUT = 16 * 1024**3
_MAX_WINDOW = 256 * 1024**2


class PatchError(Exception):
    """The patch could not be applied."""


class WrongGameError(PatchError):
    """The patch was made for a different version of the game."""


class PatchCancelled(PatchError):
    """The user stopped the job."""


@dataclass(frozen=True)
class PatchInfo:
    kind: str
    source_size: Optional[int] = None
    source_crc32: Optional[int] = None
    target_size: Optional[int] = None
    target_crc32: Optional[int] = None
    # File name of the game the author patched, when an xdelta header records it.
    source_name: str = ""

    @property
    def checks_game(self) -> bool:
        """True when the format itself proves the right game file was used."""
        return self.kind != KIND_IPS


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------


@contextmanager
def _map_read(path: Path) -> Iterator[memoryview]:
    """Read-only view of a file (works for empty files, which mmap refuses)."""
    with open(path, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            yield memoryview(b"")
            return
        mapped = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        view = memoryview(mapped)
        try:
            yield view
        finally:
            view.release()
            mapped.close()


def crc32_file(path: Path, progress: Optional[Progress] = None) -> int:
    total = path.stat().st_size
    done = crc = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            crc = zlib.crc32(chunk, crc)
            done += len(chunk)
            if progress:
                progress(done, total)
    return crc


def _copy_with_crc(source: BinaryIO, dest: BinaryIO, limit: int, progress: Progress) -> int:
    """Copy up to `limit` bytes of `source`, returning the CRC32 of ALL of it."""
    crc = written = 0
    while chunk := source.read(_CHUNK):
        crc = zlib.crc32(chunk, crc)
        if written < limit:
            dest.write(chunk[: limit - written])
            written = min(limit, written + len(chunk))
        progress(written, limit)
    return crc


def _check_output_size(size: int) -> int:
    if not 0 <= size <= _MAX_OUTPUT:
        raise PatchError("The patch asks for an impossible file size, so it is damaged.")
    return size


# ---------------------------------------------------------------------------
# Reading patch headers
# ---------------------------------------------------------------------------


def _byuu_varint(data, pos: int) -> tuple[int, int]:
    """Number format shared by UPS and BPS. Returns (value, next position)."""
    value, shift = 0, 1
    while True:
        byte = data[pos]
        pos += 1
        value += (byte & 0x7F) * shift
        if byte & 0x80:
            return value, pos
        shift <<= 7
        value += shift
        if shift > 1 << 63:
            raise PatchError("The patch is damaged.")


def detect_kind(path: Path) -> str:
    """Patch format from the file's first bytes, or "" if it is not a patch we know."""
    with open(path, "rb") as fh:
        head = fh.read(5)
    if head in (b"PATCH", b"IPS32"):
        return KIND_IPS
    if head[:4] == b"UPS1":
        return KIND_UPS
    if head[:4] == b"BPS1":
        return KIND_BPS
    if head[:3] == b"\xd6\xc3\xc4":
        return KIND_XDELTA
    return ""


def read_patch_info(path: Path) -> PatchInfo:
    kind = detect_kind(path)
    if not kind:
        raise PatchError(f"{path.name} is not an IPS, UPS, BPS or xdelta patch.")
    if kind == KIND_IPS:
        return PatchInfo(kind)
    with _map_read(path) as patch:
        try:
            if kind == KIND_XDELTA:
                return PatchInfo(kind, source_name=_VcdiffHeader(patch).source_name)
            source_size, pos = _byuu_varint(patch, 4)
            target_size, pos = _byuu_varint(patch, pos)
            if len(patch) < pos + 12:
                raise PatchError("The patch file is cut short.")
            tail = bytes(patch[-12:])
        except IndexError:
            raise PatchError("The patch file is cut short.") from None
        if zlib.crc32(patch[:-4]) != int.from_bytes(tail[8:], "little"):
            raise PatchError("The patch file is damaged (its own checksum is wrong). Download it again.")
    return PatchInfo(
        kind,
        source_size=source_size,
        source_crc32=int.from_bytes(tail[:4], "little"),
        target_size=_check_output_size(target_size),
        target_crc32=int.from_bytes(tail[4:8], "little"),
    )


# ---------------------------------------------------------------------------
# Applying
# ---------------------------------------------------------------------------


def apply_patch(patch: Path, source: Path, output: Path, progress: Optional[Progress] = None) -> PatchInfo:
    """
    Write a patched copy of `source` to `output`. `source` is never modified.

    On any failure `output` is removed. `output` must not exist yet.
    """
    report = progress or (lambda _done, _total: None)
    if output.exists():
        raise PatchError(f"{output.name} already exists.")
    info = read_patch_info(patch)
    apply = {
        KIND_IPS: _apply_ips,
        KIND_UPS: _apply_ups,
        KIND_BPS: _apply_bps,
        KIND_XDELTA: _apply_xdelta,
    }[info.kind]
    done = False
    try:
        with _map_read(patch) as patch_view:
            apply(patch_view, source, output, info, report)
        done = True
    except (IndexError, ValueError) as exc:
        raise PatchError("The patch file is damaged or cut short.") from exc
    finally:
        if not done:
            output.unlink(missing_ok=True)
    return info


def _apply_ips(patch: memoryview, source: Path, output: Path, _info: PatchInfo, progress: Progress) -> None:
    wide = bytes(patch[:5]) == b"IPS32"
    width, marker = (4, b"EEOF") if wide else (3, b"EOF")
    buf = bytearray(source.read_bytes())
    pos, end = 5, len(patch)
    while True:
        head = bytes(patch[pos : pos + width])
        # An offset can spell the end marker, so it only counts at the real end (a cut length may follow).
        if head == marker and end - pos - width in (0, width):
            pos += width
            break
        if pos + width + 2 > end:
            raise PatchError("The patch file is cut short.")
        offset = int.from_bytes(head, "big")
        size = int.from_bytes(patch[pos + width : pos + width + 2], "big")
        pos += width + 2
        if size:
            data = bytes(patch[pos : pos + size])
            if len(data) != size:
                raise PatchError("The patch file is cut short.")
            pos += size
        else:
            data = bytes([patch[pos + 2]]) * int.from_bytes(patch[pos : pos + 2], "big")
            pos += 3
        if offset + len(data) > len(buf):
            buf.extend(bytes(offset + len(data) - len(buf)))
        buf[offset : offset + len(data)] = data
        progress(pos, end)
    if end - pos == width:
        del buf[int.from_bytes(patch[pos:end], "big") :]
    output.write_bytes(buf)


def _wrong_game(crc: int, info: PatchInfo) -> WrongGameError:
    if crc == info.target_crc32:
        return WrongGameError("This file already has the mod applied. Pick your original, unmodified game.")
    return WrongGameError(
        f"This is a different version of the game (checksum {crc:08X}, the mod needs {info.source_crc32:08X})."
    )


def _apply_ups(patch: memoryview, source: Path, output: Path, info: PatchInfo, progress: Progress) -> None:
    target_size = info.target_size or 0
    with open(source, "rb") as src, open(output, "w+b") as out:
        crc = _copy_with_crc(src, out, target_size, lambda d, t: progress(d // 2, t))
        if crc != info.source_crc32 or source.stat().st_size != info.source_size:
            raise _wrong_game(crc, info)
        out.truncate(target_size)
        out.flush()
        if target_size:
            data = bytes(patch)
            _, pos = _byuu_varint(data, 4)
            _, pos = _byuu_varint(data, pos)
            end = len(data) - 12
            start = pos
            with mmap.mmap(out.fileno(), target_size) as mapped:
                offset = steps = 0
                while pos < end:
                    skip, pos = _byuu_varint(data, pos)
                    offset += skip
                    stop = data.index(0, pos)
                    size = min(stop - pos, max(0, target_size - offset))
                    if size > 0:
                        old = int.from_bytes(mapped[offset : offset + size], "little")
                        new = old ^ int.from_bytes(data[pos : pos + size], "little")
                        mapped[offset : offset + size] = new.to_bytes(size, "little")
                    offset += stop - pos + 1
                    pos = stop + 1
                    steps += 1
                    if steps % 20000 == 0:
                        progress(target_size // 2 + target_size * (pos - start) // (end - start) // 4, target_size)
    _check_target(output, info, progress)


def _check_target(output: Path, info: PatchInfo, progress: Progress) -> None:
    crc = crc32_file(output, lambda d, t: progress(t * 3 // 4 + d // 4, t))
    if crc != info.target_crc32:
        raise PatchError("The patched copy failed its final checksum, so it was thrown away.")


def _apply_bps(patch: memoryview, source: Path, output: Path, info: PatchInfo, progress: Progress) -> None:
    target_size = info.target_size or 0
    if source.stat().st_size != info.source_size:
        raise _wrong_game(crc32_file(source), info)
    crc = crc32_file(source, lambda d, t: progress(target_size * d // max(1, t) // 4, target_size))
    if crc != info.source_crc32:
        raise _wrong_game(crc, info)
    if not target_size:
        output.write_bytes(b"")
        return
    data = bytes(patch)
    pos = 4
    for _ in range(2):
        _, pos = _byuu_varint(data, pos)
    meta, pos = _byuu_varint(data, pos)
    pos += meta
    end = len(data) - 12
    with _map_read(source) as src, open(output, "w+b") as out:
        out.truncate(target_size)
        with mmap.mmap(out.fileno(), target_size) as mapped:
            at = src_rel = out_rel = steps = 0
            while pos < end:
                word, pos = _byuu_varint(data, pos)
                size, action = (word >> 2) + 1, word & 3
                if at + size > target_size:
                    raise PatchError("The patch file is damaged.")
                if action == 0:
                    mapped[at : at + size] = src[at : at + size]
                elif action == 1:
                    mapped[at : at + size] = data[pos : pos + size]
                    pos += size
                else:
                    move, pos = _byuu_varint(data, pos)
                    move = -(move >> 1) if move & 1 else move >> 1
                    if action == 2:
                        src_rel += move
                        if src_rel < 0:
                            raise PatchError("The patch file is damaged.")
                        mapped[at : at + size] = src[src_rel : src_rel + size]
                        src_rel += size
                    else:
                        out_rel += move
                        if not 0 <= out_rel < at:
                            raise PatchError("The patch file is damaged.")
                        gap = at - out_rel
                        if size <= gap:
                            mapped[at : at + size] = mapped[out_rel : out_rel + size]
                        else:  # overlapping copy repeats the last `gap` bytes
                            block = mapped[out_rel:at]
                            mapped[at : at + size] = (block * (size // gap + 1))[:size]
                        out_rel += size
                at += size
                steps += 1
                if steps % 20000 == 0:
                    progress(target_size // 4 + at // 2, target_size)
            if at != target_size:
                raise PatchError("The patch file is cut short.")
    _check_target(output, info, progress)


# ---------------------------------------------------------------------------
# xdelta (VCDIFF, RFC 3284, plus xdelta3's checksum, app header and LZMA sections)
# ---------------------------------------------------------------------------

_ADD, _RUN, _COPY = 1, 2, 3
_NOOP = 0


def _default_code_table() -> list[tuple[int, int, int, int, int, int]]:
    """RFC 3284 section 5.6: (type, size, mode) twice for each of the 256 opcodes."""
    table = [(_RUN, 0, 0, _NOOP, 0, 0)]
    table += [(_ADD, size, 0, _NOOP, 0, 0) for size in range(18)]
    for mode in range(9):
        table += [(_COPY, size, mode, _NOOP, 0, 0) for size in (0, *range(4, 19))]
    for mode in range(6):
        table += [(_ADD, add, 0, _COPY, copy, mode) for add in range(1, 5) for copy in range(4, 7)]
    for mode in range(6, 9):
        table += [(_ADD, add, 0, _COPY, 4, mode) for add in range(1, 5)]
    table += [(_COPY, 4, mode, _ADD, 1, 0) for mode in range(9)]
    return table


_CODE_TABLE = _default_code_table()


def _vcd_int(data, pos: int) -> tuple[int, int]:
    value = 0
    while True:
        byte = data[pos]
        pos += 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, pos
        if value > 1 << 56:
            raise PatchError("The patch file is damaged.")


# How an xdelta patch can pack its sections
_DJW, _LZMA = 1, 2


class _VcdiffHeader:
    def __init__(self, patch: memoryview) -> None:
        if patch[3] != 0:
            raise PatchError("This xdelta patch uses a newer format than this app can read.")
        flags, pos = patch[4], 5
        self.compressor = 0
        if flags & 1:
            self.compressor = patch[pos]
            pos += 1
        if flags & 2:
            raise PatchError("This xdelta patch uses a custom code table, which isn't supported.")
        self.source_name = ""
        if flags & 4:
            size, pos = _vcd_int(patch, pos)
            # xdelta3 writes "<output name>/<codec>/<source name>/<codec>/"
            parts = bytes(patch[pos : pos + size]).decode("utf-8", "replace").split("/")
            if len(parts) >= 3:
                self.source_name = parts[2].replace("\\", "/").rsplit("/", 1)[-1]
            pos += size
        self.first_window = pos


class _Section:
    """One of a patch's three streams. LZMA state carries over from window to window."""

    def __init__(self, compressor: int) -> None:
        self._compressor = compressor
        self._lzma: Optional[lzma.LZMADecompressor] = None

    def read(self, raw: bytes, compressed: bool, limit: int) -> bytes:
        if not compressed:
            return raw
        size, pos = _vcd_int(raw, 0)
        if size > limit:
            raise PatchError("The patch file is damaged.")
        if self._compressor == _DJW:
            try:
                return djw.unpack(raw[pos:], size)
            except djw.DjwError as exc:
                raise PatchError("The patch file is damaged.") from exc
        if self._lzma is None:
            self._lzma = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=512 * 1024 * 1024)
        try:
            data = self._lzma.decompress(raw[pos:], max_length=size)
            while len(data) < size:
                more = self._lzma.decompress(b"", max_length=size - len(data))
                if not more:
                    raise PatchError("The patch file is damaged.")
                data += more
        except (lzma.LZMAError, EOFError) as exc:
            raise PatchError("The patch file is damaged.") from exc
        return data


def _decode_window(src, data: bytes, inst: bytes, addr: bytes, target_len: int) -> bytearray:
    out = bytearray()
    src_len = len(src)
    near = [0, 0, 0, 0]
    near_at = 0
    same = [0] * 768
    dpos = ipos = apos = 0
    inst_len = len(inst)
    table = _CODE_TABLE
    while ipos < inst_len:
        kind, size, mode, kind2, size2, mode2 = table[inst[ipos]]
        ipos += 1
        while kind:
            if not size:
                size, ipos = _vcd_int(inst, ipos)
            if len(out) + size > target_len:
                raise PatchError("The patch file is damaged.")
            if kind == _ADD:
                out += data[dpos : dpos + size]
                dpos += size
            elif kind == _RUN:
                out += bytes((data[dpos],)) * size
                dpos += 1
            else:
                here = src_len + len(out)
                if mode >= 6:
                    where = same[(mode - 6) * 256 + addr[apos]]
                    apos += 1
                else:
                    where, apos = _vcd_int(addr, apos)
                    if mode == 1:
                        where = here - where
                    elif mode:
                        where += near[mode - 2]
                if not 0 <= where < here:
                    raise PatchError("The patch file is damaged.")
                near[near_at] = where
                near_at = (near_at + 1) & 3
                same[where % 768] = where
                left = size
                if where < src_len:
                    count = min(left, src_len - where)
                    out += src[where : where + count]
                    left -= count
                    where += count
                if left:
                    begin = where - src_len
                    gap = len(out) - begin
                    if left <= gap:
                        out += out[begin : begin + left]
                    else:
                        block = bytes(out[begin:])
                        out += (block * (left // gap + 1))[:left]
            kind, size, mode, kind2 = kind2, size2, mode2, 0
    if len(out) != target_len:
        raise PatchError("The patch file is damaged.")
    return out


def _apply_xdelta(patch: memoryview, source: Path, output: Path, _info: PatchInfo, progress: Progress) -> None:
    with open(output, "w+b") as out:
        _run_xdelta(patch, source, out, progress)


def _run_xdelta(
    patch: memoryview, source: Path, out: Optional[BinaryIO], progress: Progress, max_source_windows: int = 0
) -> int:
    """Decode every window (or just the first few that use the game). Returns how many proved the game right."""
    header = _VcdiffHeader(patch)
    if header.compressor not in (0, _DJW, _LZMA):
        raise PatchError(
            "This xdelta patch uses an old compression type this app can't read. "
            "Ask the mod's page for a newer patch file."
        )
    sections = tuple(_Section(header.compressor) for _ in range(3))
    pos, end = header.first_window, len(patch)
    written = checked = 0
    with _map_read(source) as src:
        while pos < end:
            flags = patch[pos]
            pos += 1
            segment = memoryview(b"")
            seg_len = seg_at = 0
            if flags & 3:
                seg_len, pos = _vcd_int(patch, pos)
                seg_at, pos = _vcd_int(patch, pos)
            if flags & 1:
                if seg_at + seg_len > len(src):
                    raise WrongGameError("Your game file is smaller than the version this mod was made for.")
            elif flags & 2:
                if out is None:
                    return checked
                if seg_at + seg_len > written:
                    raise PatchError("The patch file is damaged.")
                out.seek(seg_at)
                segment = memoryview(out.read(seg_len))
                out.seek(written)
            _, pos = _vcd_int(patch, pos)
            target_len, pos = _vcd_int(patch, pos)
            if target_len > _MAX_WINDOW:
                raise PatchError("The patch file is damaged.")
            _check_output_size(written + target_len)
            packed = patch[pos]
            pos += 1
            sizes = []
            for _ in range(3):
                size, pos = _vcd_int(patch, pos)
                sizes.append(size)
            expected = None
            if flags & 4:
                expected = int.from_bytes(patch[pos : pos + 4], "big")
                pos += 4
            streams = []
            for index, size in enumerate(sizes):
                raw = bytes(patch[pos : pos + size])
                if len(raw) != size:
                    raise PatchError("The patch file is cut short.")
                pos += size
                limit = 8 * target_len + 1024
                streams.append(sections[index].read(raw, bool(packed & (1 << index)), limit))
            if flags & 1:
                segment = src[seg_at : seg_at + seg_len]
            try:
                window = _decode_window(segment, *streams, target_len)
            finally:
                segment.release()
            if expected is not None and zlib.adler32(window) != expected:
                if flags & 1:
                    raise WrongGameError("This is a different version of the game than the one this mod was made for.")
                raise PatchError("The patch file is damaged.")
            written += target_len
            if out is not None:
                out.write(window)
            if flags & 1 and expected is not None:
                checked += 1
                if max_source_windows and checked >= max_source_windows:
                    return checked
            progress(pos, end)
    return checked


def check_game(patch: Path, source: Path, progress: Optional[Progress] = None) -> Optional[bool]:
    """
    Is `source` the game version this patch needs?

    True or False when the patch can tell, None for IPS, which has no checksum. For xdelta this tests
    the first windows only; applying the patch tests all of them.
    """
    info = read_patch_info(patch)
    report = progress or (lambda _done, _total: None)
    if info.kind == KIND_IPS:
        return None
    if info.kind == KIND_XDELTA:
        try:
            with _map_read(patch) as view:
                return True if _run_xdelta(view, source, None, report, max_source_windows=3) else None
        except WrongGameError:
            return False
        except IndexError as exc:
            raise PatchError("The patch file is cut short.") from exc
    if source.stat().st_size != info.source_size:
        return False
    return crc32_file(source, report) == info.source_crc32
