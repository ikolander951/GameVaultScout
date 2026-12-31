"""The Windows build removes parts of Python. The app must not need any part it removes."""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Files the build removes that belong to an importable module
MODULE_FOR_FILE = {"_sqlite3.pyd": "sqlite3", "_msi.pyd": "msilib", "winsound.pyd": "winsound", "_bz2.pyd": "bz2",
                   "_lzma.pyd": "lzma", "_multiprocessing.pyd": "multiprocessing", "_zoneinfo.pyd": "zoneinfo"}


class WindowsBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.build = (ROOT / "build_windows.py").read_text(encoding="utf-8")

    def test_no_import_was_pruned(self) -> None:
        removed = {name for file, name in MODULE_FOR_FILE.items() if f'"{file}"' in self.build}
        zip_part = self.build[self.build.index("def _repack_python_stdlib_zip"):self.build.index("def step_prune")]
        removed |= {name.strip("/").replace("/", ".") for name in re.findall(r'"([\w/]+/)"', zip_part)}
        removed |= {name for name in re.findall(r'"(\w+)\.pyc"', zip_part)}
        self.assertIn("tarfile", removed)
        self.assertIn("xml.dom", removed)
        for file in (ROOT / "app").rglob("*.py"):
            for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = [node.module or ""]
                for name in names:
                    parts = name.split(".")
                    prefixes = {".".join(parts[:n]) for n in range(1, len(parts) + 1)}
                    self.assertFalse(prefixes & removed, f"{file.name} imports {name}, which the build removes")

    def test_box_art_formats_are_kept(self) -> None:
        self.assertIn('"qjpeg.dll"', self.build)
        self.assertIn('"qwebp.dll"', self.build)

    def test_the_apps_own_self_test_passes(self) -> None:
        """The built Windows app runs this too, so it has to keep up with the pages."""
        run = subprocess.run([sys.executable, str(ROOT / "app" / "launcher_entry.py"), "--self-test"],
                             capture_output=True, text=True, timeout=120, env={**os.environ, "QT_QPA_PLATFORM": "offscreen"})
        self.assertEqual((run.returncode, run.stdout.strip()), (0, "SELF_TEST_OK"), run.stderr)


if __name__ == "__main__":
    unittest.main()
