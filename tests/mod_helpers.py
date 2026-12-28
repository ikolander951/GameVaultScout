"""Made-up games and small patch writers for the Mods tests. No real game data is used."""
from __future__ import annotations

import random
import zlib


def byuu_number(value: int) -> bytes:
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value == 0:
            out.append(low | 0x80)
            return bytes(out)
        out.append(low)
        value -= 1


def _crc(data: bytes) -> bytes:
    return zlib.crc32(data).to_bytes(4, "little")


def make_ups(old: bytes, new: bytes) -> bytes:
    size = max(len(old), len(new))
    a, b = old.ljust(size, b"\0"), new.ljust(size, b"\0")
    body = bytearray(b"UPS1" + byuu_number(len(old)) + byuu_number(len(new)))
    last = pos = 0
    while pos < size:
        if a[pos] == b[pos]:
            pos += 1
            continue
        body += byuu_number(pos - last)
        while pos < size and a[pos] != b[pos]:
            body.append(a[pos] ^ b[pos])
            pos += 1
        body.append(0)
        pos += 1
        last = pos
    body += _crc(old) + _crc(new)
    return bytes(body) + _crc(bytes(body))


def make_bps(old: bytes, new: bytes, actions: list[tuple]) -> bytes:
    """`actions`: ("source", n), ("data", bytes), ("copy_old", offset, n), ("copy_new", offset, n)."""
    body = bytearray(b"BPS1" + byuu_number(len(old)) + byuu_number(len(new)) + byuu_number(4) + b"meta")
    rel = {2: 0, 3: 0}
    for action in actions:
        if action[0] == "source":
            body += byuu_number((action[1] - 1) << 2)
        elif action[0] == "data":
            body += byuu_number((len(action[1]) - 1) << 2 | 1) + action[1]
        else:
            code = 2 if action[0] == "copy_old" else 3
            move = action[1] - rel[code]
            body += byuu_number((action[2] - 1) << 2 | code) + byuu_number(abs(move) << 1 | (move < 0))
            rel[code] = action[1] + action[2]
    body += _crc(old) + _crc(new)
    return bytes(body) + _crc(bytes(body))


def make_ips(changes: list[tuple[int, bytes]], cut: int | None = None) -> bytes:
    out = bytearray(b"PATCH")
    for offset, data in changes:
        out += offset.to_bytes(3, "big") + len(data).to_bytes(2, "big") + data
    out += b"EOF"
    if cut is not None:
        out += cut.to_bytes(3, "big")
    return bytes(out)


def fake_disc(game_id: str = "GTSE01", title: str = "Test Game", size: int = 300_000, seed: int = 1) -> bytes:
    data = bytearray(random.Random(seed).randbytes(size))
    data[0:0x400] = bytes(0x400)
    data[0:6] = game_id.encode()
    data[0x1C:0x20] = b"\xc2\x33\x9f\x3d"
    data[0x20 : 0x20 + len(title)] = title.encode()
    return bytes(data)


def fake_n64(title: str = "TEST CART", code: str = "NTSE", size: int = 64 * 1024) -> bytes:
    data = bytearray(random.Random(2).randbytes(size))
    data[0:4] = b"\x80\x37\x12\x40"
    data[0x20:0x34] = title.encode().ljust(20)
    data[0x3B:0x3F] = code.encode()
    return bytes(data)


def fake_snes(title: str = "TEST SNES", size: int = 64 * 1024) -> bytes:
    data = bytearray(random.Random(3).randbytes(size))
    data[0x7FC0:0x7FD5] = title.encode().ljust(21)
    data[0x7FDC:0x7FE0] = b"\xcb\xed\x34\x12"
    return bytes(data)


def tweak(data: bytes, seed: int = 9, count: int = 40, grow: int = 700) -> bytes:
    rng = random.Random(seed)
    out = bytearray(data)
    for _ in range(count):
        at = rng.randrange(0x9000, len(out) - 64)
        out[at : at + 16] = rng.randbytes(16)
    return bytes(out) + rng.randbytes(grow)
