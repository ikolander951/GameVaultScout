from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "app") not in sys.path:
    sys.path.insert(0, str(ROOT / "app"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QObject, Qt, Signal  # noqa: E402
from PySide6.QtGui import QImage  # noqa: E402
from PySide6.QtWidgets import QApplication, QHBoxLayout  # noqa: E402

from emulators import Emulator  # noqa: E402
from games_page import GamesPage  # noqa: E402
from ui_theme import DARK_PALETTE  # noqa: E402


class FakeLauncher(QObject):
    changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.played: list[tuple[str, str]] = []
        self.emulator = None

    def emulator_for(self, _system):
        return self.emulator

    def ask_for_emulator(self, _system):
        self.emulator = Emulator(Path("mGBA.exe"), "mGBA")
        self.changed.emit()

    def play(self, system, rom):
        self.played.append((system, rom.name))


class GamesPageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.qa = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        home = mock.patch.object(Path, "home", return_value=self.tmp / "home")
        home.start()
        self.addCleanup(home.stop)
        self.roms = self.tmp / "ROMs"
        for name in ("gba/Beta (USA).gba", "gba/Alpha.gba", "gc/Gamma.iso"):
            (self.roms / name).parent.mkdir(parents=True, exist_ok=True)
            (self.roms / name).write_bytes(b"x")
        self.notes: list[str] = []
        self.launcher = FakeLauncher()
        self.page = GamesPage(self.roms, self.tmp / "art", self.launcher, lambda _p: None,
                              lambda text, _tone: self.notes.append(text), QHBoxLayout())
        self.addCleanup(self.page.stop)
        self.page.apply_palette(DARK_PALETTE)
        self.page.resize(1000, 700)
        self.page.show()
        self.until(lambda: self.page.job is None)

    def until(self, done) -> None:
        end = time.monotonic() + 5
        while not done():
            self.assertLess(time.monotonic(), end, "timed out")
            self.qa.processEvents()
        self.qa.processEvents()

    def titles(self) -> list[str]:
        return [g.title for g in self.page.model.games]

    def test_opening_the_page_lists_the_games(self) -> None:
        self.assertEqual(self.titles(), ["Alpha", "Beta", "Gamma"])
        self.assertEqual(self.page.title_lbl.text(), "Alpha")
        labels = [self.page.system_combo.itemText(i) for i in range(self.page.system_combo.count())]
        self.assertEqual(labels, ["All consoles (3)", "Game Boy Advance (2)", "GameCube (1)"])

    def test_filters(self) -> None:
        self.page.search_input.setText("GAM")
        self.assertEqual((self.titles(), self.page.title_lbl.text()), (["Gamma"], "Gamma"))
        self.page.search_input.setText("zzz")
        self.assertEqual(self.page.empty.title_lbl.text(), "No match")
        self.assertTrue(self.page.detail.isHidden())
        self.page.search_input.clear()
        self.page.system_combo.setCurrentIndex(1)
        self.assertEqual(self.titles(), ["Alpha", "Beta"])

    def test_play_and_choose_emulator(self) -> None:
        self.assertIn("No emulator found", self.page.emulator_lbl.text())
        self.page.emulator_btn.click()
        self.assertEqual(self.page.emulator_lbl.text(), "Opens in mGBA")
        self.page.play_btn.click()
        self.page.grid.activated.emit(self.page.model.index(2))
        self.page.grid.setCurrentIndex(self.page.model.index(2))
        self.page.play_btn.click()
        self.assertEqual(self.launcher.played, [("gba", "Alpha.gba"), ("gc", "Gamma.iso"), ("gc", "Gamma.iso")])

    def test_my_own_picture_shows_and_can_be_removed(self) -> None:
        picture = self.tmp / "p.png"
        image = QImage(40, 60, QImage.Format_RGB32)
        image.fill(Qt.red)
        image.save(str(picture))
        self.page.grid.setCurrentIndex(self.page.model.index(1))
        self.page._set_picture(picture)
        self.until(lambda: self.page.job is None)
        game = self.page.model.games[1]
        self.assertIsNotNone(game.art)
        self.assertEqual(self.page.title_lbl.text(), "Beta")
        self.until(lambda: self.page.model.cover(game) is not None)
        self.page._set_picture(None)
        self.until(lambda: self.page.job is None)
        self.assertIsNone(self.page.model.games[1].art)

    def test_empty_folder_says_where_games_go(self) -> None:
        self.page.set_rom_root(self.tmp / "none")
        self.until(lambda: self.page.job is None)
        self.assertEqual(self.page.empty.title_lbl.text(), "No games found")
        self.assertIn(str(self.tmp / "none"), self.page.empty.desc_lbl.text())
        self.assertEqual(self.page.system_combo.count(), 1)


if __name__ == "__main__":
    unittest.main()
