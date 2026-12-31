"""
Reads "DJW" sections, the Huffman packing some older xdelta patches use.

The format has no written description. This follows the decoder in xdelta3 (xdelta3-djw.h by Joshua
MacDonald, Apache License 2.0): a few groups of Huffman codes, and a list saying which group each
short run of bytes uses. The code lengths and that list are themselves packed with move-to-front,
run lengths and Huffman codes.
"""
from __future__ import annotations

_MAX_LENGTH = 20
_LENGTH_SYMBOLS = _MAX_LENGTH + 2
_FAST_BITS = 12
# Starting order of code lengths, from most to least likely
_LENGTH_ORDER = (0, 4, 5, 6, 7, 8, 9, 10, 3, 11, 2, 12, 13, 1, 14, 15, 16, 17, 18, 19, 20)
_FLIP = bytes(int(f"{value:08b}"[::-1], 2) for value in range(256))


class DjwError(ValueError):
    pass


class _Codes:
    """Canonical Huffman codes. Short ones are looked up at once, longer ones a bit at a time."""

    def __init__(self, lengths: bytes) -> None:
        self.fast = [0] * (1 << _FAST_BITS)  # symbol << 5 | length, or 0
        self.slow: dict[tuple[int, int], int] = {}
        code = 0
        for length in range(1, max(lengths) + 1):
            for symbol, its_length in enumerate(lengths):
                if its_length != length:
                    continue
                if code >> length:
                    raise DjwError("too many codes")
                if length <= _FAST_BITS:
                    spare = _FAST_BITS - length
                    self.fast[code << spare : (code + 1) << spare] = [symbol << 5 | length] * (1 << spare)
                else:
                    self.slow[length, code] = symbol
                code += 1
            code <<= 1


class _Bits:
    def __init__(self, data: bytes) -> None:
        self.size = len(data)
        # Bits come lowest first. Flipping each byte makes the whole section one long number.
        self.data = data.translate(_FLIP) + bytes(16)
        self.pos = 0  # next byte to load
        self.held = 0
        self.count = 0  # bits in `held`

    def _load(self) -> None:
        if self.pos > self.size + 8:
            raise DjwError("cut short")
        self.held = (self.held & ((1 << self.count) - 1)) << 48 | int.from_bytes(
            self.data[self.pos : self.pos + 6].ljust(6, b"\0"), "big"
        )
        self.pos += 6
        self.count += 48

    def take(self, count: int) -> int:
        if self.count < count:
            self._load()
        self.count -= count
        return self.held >> self.count & ((1 << count) - 1)

    def symbol(self, codes: _Codes) -> int:
        if self.count < _MAX_LENGTH:
            self._load()
        entry = codes.fast[self.held >> (self.count - _FAST_BITS) & ((1 << _FAST_BITS) - 1)]
        if entry:
            self.count -= entry & 31
            return entry >> 5
        for length in range(_FAST_BITS + 1, _MAX_LENGTH + 1):
            symbol = codes.slow.get((length, self.held >> (self.count - length) & ((1 << length) - 1)))
            if symbol is not None:
                self.count -= length
                return symbol
        raise DjwError("unknown code")

    def run(self, codes: _Codes, count: int, out: bytearray) -> None:
        """Add `count` symbols to `out`. The same as calling `symbol` that often, but much faster."""
        fast, mask, add = codes.fast, (1 << _FAST_BITS) - 1, out.append
        held, have = self.held, self.count
        while count:
            if have < _MAX_LENGTH:
                self.held, self.count = held, have
                self._load()
                held, have = self.held, self.count
            entry = fast[held >> (have - _FAST_BITS) & mask]
            if entry:
                have -= entry & 31
                add(entry >> 5)
            else:
                self.held, self.count = held, have
                add(self.symbol(codes))
                have = self.count
            count -= 1
        self.held, self.count = held, have

    def check_end(self) -> None:
        used = self.pos * 8 - self.count
        if (used + 7) // 8 != self.size:
            raise DjwError("wrong length")


def _unpack_list(bits: _Bits, codes: _Codes, order: list[int], count: int, group: int = 0) -> bytearray:
    """
    Undo run lengths and move-to-front. With `group`, a zero in one group means the same place in every
    later group is zero too, and isn't stored.
    """
    values = bytearray()
    repeat = moved = shift = 0
    while len(values) < count:
        if group and len(values) >= group and values[-group] == 0:
            values.append(0)
        elif repeat:
            values.append(order[0])
            repeat -= 1
        elif moved:
            if moved >= len(order):
                raise DjwError("bad list")
            order.insert(0, order.pop(moved))
            values.append(order[0])
            moved = 0
        else:
            symbol = bits.symbol(codes)
            if symbol <= 1:
                repeat = (symbol + 1) << shift
                shift += 1
                if repeat > count:
                    raise DjwError("bad repeat")
            else:
                moved = symbol - 1
                shift = 0
    if repeat:
        raise DjwError("bad repeat")
    return values


def unpack(data: bytes, size: int) -> bytes:
    """Unpack one section that holds exactly `size` bytes. Raises DjwError if it is damaged."""
    if size <= 0:
        raise DjwError("empty")
    bits = _Bits(data)
    groups = bits.take(3) + 1
    sector = (bits.take(5) + 1) * 5 if groups > 1 else size

    stored = bits.take(4) + 7
    length_codes = _Codes(bytes(bits.take(4) for _ in range(stored)).ljust(_LENGTH_SYMBOLS, b"\0"))
    lengths = _unpack_list(bits, length_codes, list(_LENGTH_ORDER), 256 * groups, 256)
    codes = [_Codes(bytes(lengths[at : at + 256])) for at in range(0, len(lengths), 256)]

    out = bytearray()
    if groups == 1:
        bits.run(codes[0], size, out)
    else:
        picks = _Codes(bytes(bits.take(3) for _ in range(groups + 1)))
        sectors = (size + sector - 1) // sector
        for pick in _unpack_list(bits, picks, list(range(groups)), sectors):
            bits.run(codes[pick], min(sector, size - len(out)), out)
    bits.check_end()
    return bytes(out)
