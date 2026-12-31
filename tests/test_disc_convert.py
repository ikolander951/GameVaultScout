import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

APP_DIR = Path(__file__).resolve().parent.parent / "app"
for folder in (APP_DIR, Path(__file__).resolve().parent):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from mods import disc_convert  # noqa: E402
from mods.disc_convert import convert_to_iso, find_dolphin_tool  # noqa: E402
from mods.patching import PatchCancelled, PatchError  # noqa: E402

# Stands in for DolphinTool. It writes the arguments it got as the "ISO".
FAKE_SCRIPT = '''import os, sys, time
mode, args = os.environ["FAKE_MODE"], sys.argv[1:]
if mode != "nofile":
    with open(args[args.index("-o") + 1], "w", encoding="utf-8") as handle:
        handle.write("" if mode == "empty" else "\\n".join(args))
if mode == "sleep":
    time.sleep(30)
sys.exit(1 if mode == "fail" else 0)
'''


class DiscConvertTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.work = self.dir / "work"
        self.work.mkdir()
        self.script = self.file("fake_tool.py", FAKE_SCRIPT.encode())
        self.source = self.file("my game & co é.rvz", b"disc")
        self.iso = self.work / "my game & co é.iso"
        self.real_popen = subprocess.Popen

    def file(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def convert(self, mode: str = "ok", keep_going=lambda: True) -> Path:
        def fake_popen(args, **kwargs):
            return self.real_popen([sys.executable, str(self.script), *args[1:]], **kwargs)

        with mock.patch.dict(os.environ, FAKE_MODE=mode), \
                mock.patch.object(disc_convert.subprocess, "Popen", fake_popen):
            return convert_to_iso(self.dir / "DolphinTool.exe", self.source, self.work, keep_going)

    def tearDown(self) -> None:
        self.assertEqual(self.source.read_bytes(), b"disc")

    def test_success(self) -> None:
        self.assertEqual(self.convert(), self.iso)
        self.assertEqual(
            self.iso.read_text(encoding="utf-8").splitlines(),
            ["convert", "-i", str(self.source), "-o", str(self.iso), "-f", "iso"],
        )

    def test_failures_leave_nothing_behind(self) -> None:
        for mode in ("fail", "nofile", "empty"):
            with self.subTest(mode), self.assertRaisesRegex(PatchError, "couldn't convert"):
                self.convert(mode)
            self.assertFalse(self.iso.exists())

    def test_tool_that_cannot_start(self) -> None:
        with self.assertRaisesRegex(PatchError, "couldn't convert"):
            convert_to_iso(self.dir / "missing.exe", self.source, self.work)

    def test_stops_when_cancelled_or_on_an_error(self) -> None:
        def cancel() -> bool:
            return not self.iso.exists()

        def fail() -> bool:
            if self.iso.exists():
                raise RuntimeError("stop")
            return True

        for keep_going, error in ((cancel, PatchCancelled), (fail, RuntimeError)):
            start = time.monotonic()
            with self.subTest(error.__name__), self.assertRaises(error):
                self.convert("sleep", keep_going)
            self.assertLess(time.monotonic() - start, 10)
            self.assertFalse(self.iso.exists())

    def test_never_replaces_a_file(self) -> None:
        self.iso.write_bytes(b"old")
        with self.assertRaisesRegex(PatchError, "in the way"):
            self.convert()
        self.assertEqual(self.iso.read_bytes(), b"old")

    def test_not_enough_space(self) -> None:
        with mock.patch.object(disc_convert.shutil, "disk_usage", return_value=mock.Mock(free=1000)):
            with self.assertRaisesRegex(PatchError, "free space"):
                self.convert()

    def test_find_dolphin_tool(self) -> None:
        dolphin = self.file("Dolphin.exe", b"")
        self.assertIsNone(find_dolphin_tool(dolphin))
        linux = self.file("dolphin-tool", b"")
        self.assertEqual(find_dolphin_tool(dolphin), linux)
        windows = self.file("DolphinTool.exe", b"")
        self.assertEqual(find_dolphin_tool(dolphin), windows)


if __name__ == "__main__":
    unittest.main()
