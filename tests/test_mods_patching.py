from __future__ import annotations

import hashlib
import lzma
import random
import sys
import tempfile
import unittest
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent / "app"
for folder in (APP_DIR, Path(__file__).resolve().parent):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from mod_helpers import fake_disc, make_bps, make_ips, make_ups, tweak  # noqa: E402
from mods import djw  # noqa: E402
from mods.patching import (  # noqa: E402
    PatchCancelled,
    PatchError,
    WrongGameError,
    apply_patch,
    check_game,
    detect_kind,
    read_patch_info,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mods"
# What the real xdelta3 3.0.11 was given as the new file when it wrote the .xdelta fixtures.
XDELTA_RESULT = "8c16062ba0742dce2e4c4b7e2e6d11ce5e37fdc7de6bf24c769733dd1308f089"


class PatchingTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def _file(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def _apply(self, patch: bytes, old: bytes) -> bytes:
        source, out = self._file("old.bin", old), self.dir / "out.bin"
        out.unlink(missing_ok=True)
        apply_patch(self._file("mod.patch", patch), source, out)
        self.assertEqual(source.read_bytes(), old, "the original must never change")
        return out.read_bytes()

    def test_ups_grows_and_shrinks(self) -> None:
        old = fake_disc()
        for new in (tweak(old), old[:200_000] + b"\x01"):
            self.assertEqual(self._apply(make_ups(old, new), old), new)

    def test_bps_every_action(self) -> None:
        old = bytes(range(256)) * 8
        new = old[:100] + b"hello" + old[1000:1300] + b"ab" * 50 + old[3:40]
        actions = [
            ("source", 100), ("data", b"hello"), ("copy_old", 1000, 300),
            ("data", b"ab"), ("copy_new", 405, 98), ("copy_old", 3, 37),
        ]
        self.assertEqual(self._apply(make_bps(old, new, actions), old), new)

    def test_ips_records_runs_growth_and_cut(self) -> None:
        old = bytes(1000)
        run = (500).to_bytes(3, "big") + b"\0\0" + (20).to_bytes(2, "big") + b"\x7f"
        patch = make_ips([(10, b"abc"), (1100, b"end")]).replace(b"EOF", run + b"EOF")
        want = bytearray(old + bytes(103))
        want[10:13], want[1100:1103], want[500:520] = b"abc", b"end", b"\x7f" * 20
        self.assertEqual(self._apply(patch, old), bytes(want))
        self.assertEqual(self._apply(make_ips([(0, b"x")], cut=400), old), b"x" + bytes(399))

    def test_ips_offset_that_spells_eof(self) -> None:
        old = bytes(0x454F46 + 10)
        out = self._apply(make_ips([(0x454F46, b"zz")]), old)
        self.assertEqual(out[0x454F46 : 0x454F46 + 3], b"zz\0")

    def test_xdelta_files_from_the_real_tool(self) -> None:
        old = lzma.decompress((FIXTURES / "original.bin.xz").read_bytes())
        for name in ("plain.xdelta", "lzma.xdelta", "djw.xdelta"):
            patch = (FIXTURES / name).read_bytes()
            self.assertEqual(hashlib.sha256(self._apply(patch, old)).hexdigest(), XDELTA_RESULT, name)
        self.assertEqual(read_patch_info(FIXTURES / "plain.xdelta").source_name, "a.bin")

    def test_xdelta_unknown_compression_says_so(self) -> None:
        patch = bytearray((FIXTURES / "djw.xdelta").read_bytes())
        self.assertEqual(patch[5], 1)
        patch[5] = 16  # FGK, which xdelta3 itself calls experimental
        with self.assertRaisesRegex(PatchError, "old compression"):
            self._apply(bytes(patch), b"x" * 100)

    def test_djw_sections_that_are_damaged(self) -> None:
        rng = random.Random(5)
        whole = (FIXTURES / "djw.xdelta").read_bytes()
        old = lzma.decompress((FIXTURES / "original.bin.xz").read_bytes())
        refused = 0
        for _ in range(60):
            patch = bytearray(whole)
            patch[rng.randrange(60, len(patch))] ^= 1 << rng.randrange(8)
            try:
                out = self._apply(bytes(patch), old)
            except PatchError:
                refused += 1
            else:  # a bit nothing reads, such as the padding after a section
                self.assertEqual(hashlib.sha256(out).hexdigest(), XDELTA_RESULT)
        self.assertGreater(refused, 50)
        with self.assertRaises(PatchError):
            self._apply(whole[:-40], old)
        for junk in (b"", b"\0", b"\xff" * 200, rng.randbytes(400)):
            with self.assertRaises(djw.DjwError):
                djw.unpack(junk, 5000)

    def test_wrong_game_is_refused_and_leaves_nothing(self) -> None:
        old = fake_disc()
        other = bytes(old[:-1]) + bytes([old[-1] ^ 1])
        base = lzma.decompress((FIXTURES / "original.bin.xz").read_bytes())
        cases = (
            (make_ups(old, tweak(old)), other),
            (make_bps(old, old[:50], [("source", 50)]), other),
            ((FIXTURES / "lzma.xdelta").read_bytes(), bytes(len(base))),
            ((FIXTURES / "lzma.xdelta").read_bytes(), b"tiny"),
        )
        for patch, game in cases:
            with self.assertRaises(WrongGameError):
                self._apply(patch, game)
            self.assertFalse((self.dir / "out.bin").exists())
            self.assertIs(check_game(self.dir / "mod.patch", self.dir / "old.bin"), False)

    def test_already_modded_copy_is_named_as_such(self) -> None:
        old = fake_disc()
        new = tweak(old)
        with self.assertRaisesRegex(WrongGameError, "already has the mod"):
            self._apply(make_ups(old, new), new)

    def test_check_game_accepts_the_right_file(self) -> None:
        old = fake_disc()
        source = self._file("old.bin", old)
        self.assertIs(check_game(self._file("a", make_ups(old, tweak(old))), source), True)
        self.assertIsNone(check_game(self._file("b", make_ips([(0, b"x")])), source))
        base = self._file("base.bin", lzma.decompress((FIXTURES / "original.bin.xz").read_bytes()))
        self.assertIs(check_game(FIXTURES / "plain.xdelta", base), True)

    def test_damaged_patches_are_refused(self) -> None:
        old = fake_disc()
        ups = make_ups(old, tweak(old))
        base = lzma.decompress((FIXTURES / "original.bin.xz").read_bytes())
        plain = (FIXTURES / "plain.xdelta").read_bytes()
        cases = [(ups[:-20], old), (ups[:900] + b"\xff" + ups[901:], old), (ups[:6], old), (b"UPS1", old)]
        cases += [(plain[:cut], base) for cut in (4, 5, 25, 300, len(plain) - 1)]
        cases += [(make_ips([(5, b"abc")])[:9], old), (b"PATCH", old), (b"nonsense", old)]
        for patch, game in cases:
            with self.subTest(size=len(patch)), self.assertRaises(PatchError):
                self._apply(patch, game)
            self.assertFalse((self.dir / "out.bin").exists())

    def test_flipped_bytes_never_give_a_silently_wrong_result(self) -> None:
        base = lzma.decompress((FIXTURES / "original.bin.xz").read_bytes())
        plain = (FIXTURES / "plain.xdelta").read_bytes()
        for at in range(30, len(plain), 97):
            broken = plain[:at] + bytes([plain[at] ^ 0x55]) + plain[at + 1 :]
            try:
                result = self._apply(broken, base)
            except PatchError:
                continue
            self.assertEqual(hashlib.sha256(result).hexdigest(), XDELTA_RESULT)

    def test_cancelling_removes_the_part_file(self) -> None:
        old = fake_disc()

        def stop(_done: int, _total: int) -> None:
            raise PatchCancelled("stopped")

        out = self.dir / "out.bin"
        with self.assertRaises(PatchCancelled):
            apply_patch(self._file("p", make_ups(old, tweak(old))), self._file("o", old), out, stop)
        self.assertFalse(out.exists())

    def test_existing_output_is_never_overwritten(self) -> None:
        old = fake_disc()
        out = self._file("out.bin", b"precious")
        with self.assertRaises(PatchError):
            apply_patch(self._file("p", make_ups(old, tweak(old))), self._file("o", old), out)
        self.assertEqual(out.read_bytes(), b"precious")

    def test_detect_kind(self) -> None:
        self.assertEqual(detect_kind(self._file("x", b"PATCHEOF")), "ips")
        self.assertEqual(detect_kind(self._file("x", b"")), "")
        self.assertEqual(detect_kind(self._file("x", fake_disc())), "")


if __name__ == "__main__":
    unittest.main()
