"""Drives the Mods page the way a person would, with made-up games."""
import os
import sys
import tempfile
import time
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "app"), str(Path(__file__).resolve().parent)]

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication, QHBoxLayout, QMessageBox

from mods.catalogue import SOURCE_GITHUB, SOURCE_PAGE, Mod
from mods.fetch import FetchError, Release
from mods.library import STATUS_INSTALLED, STATUS_UPDATE_READY, ModLibrary
from mods_page import ModsHost, ModsPage
from mod_helpers import fake_disc, make_ups, tweak

GAME = {"game_name": "Test Game (USA)", "game_id": "GTSE01"}


class ModsPageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.online = Mod("online", "Online Mod", "gc", page="https://github.com/a/b", source_type=SOURCE_GITHUB,
                          source={"repo": "a/b", "file_regex": r"\.ups$"}, **GAME)
        self.by_hand = Mod("by-hand", "By Hand", "gc", page="https://example.org/", source_type=SOURCE_PAGE, **GAME)
        self.said: list[tuple[str, str]] = []
        self.played: list = []
        self.library = ModLibrary(self.dir / "mods", self.dir / "roms", bundled=[self.online, self.by_hand])
        host = ModsHost(
            notify=lambda text, tone: self.said.append((text, tone)),
            play=lambda system, path: self.played.append((system, path)) or True,
            save_dirs=lambda system: [],
            seven_zip=lambda: "",
            scan=lambda path: "",
            open_folder=lambda path: None,
        )
        self.page = ModsPage(self.library, host, QHBoxLayout())
        self.old = fake_disc()
        self.game = self.write("game.iso", self.old)
        self.v1 = self.write("mod_v1.0.ups", make_ups(self.old, tweak(self.old, 1)))
        self.v2 = self.write("mod_v1.1.ups", make_ups(self.old, tweak(self.old, 2)))

    def write(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def wait(self) -> None:
        loop = QEventLoop()
        timer = QTimer()
        timer.timeout.connect(lambda: self.page.job or loop.quit())
        timer.start(5)
        QTimer.singleShot(20000, loop.quit)
        loop.exec()
        self.assertIsNone(self.page.job, "the job never finished")

    def shown(self, widget) -> bool:
        return not widget.isHidden()

    def install(self, patch: Path) -> None:
        self.page.use_patch_file(self.online, patch)
        self.wait()
        self.page.build_btn.click()
        self.wait()

    def test_from_nothing_to_playing(self) -> None:
        page = self.page
        self.assertFalse(page.build_btn.isEnabled())
        page.use_game(self.online, self.game)
        self.wait()
        self.assertFalse(page.build_btn.isEnabled())
        self.install(self.v1)
        self.assertEqual(self.said[-1], ("Online Mod 1.0 is ready to play.", "success"))
        self.assertEqual(self.library.status(self.online), STATUS_INSTALLED)
        self.assertEqual(self.game.read_bytes(), self.old)
        page.play_btn.click()
        self.assertEqual(self.played, [("gc", self.dir / "roms" / "gc" / "Online Mod.iso")])

    def test_update_and_go_back(self) -> None:
        self.page.use_game(self.online, self.game)
        self.wait()
        self.install(self.v1)
        self.assertFalse(self.shown(self.page.back_btn))
        self.page.use_patch_file(self.online, self.v2)
        self.wait()
        self.assertEqual(self.page.build_btn.text(), "Update to 1.1")
        self.page.build_btn.click()
        self.wait()
        self.assertEqual(self.page.back_btn.text(), "Go back to 1.0")
        self.page.back_btn.click()
        self.wait()
        self.assertEqual(self.library.build(self.online).version, "1.0")
        self.assertEqual(self.library.status(self.online), STATUS_UPDATE_READY)

    def test_compressed_disc_builds_when_dolphin_is_here(self) -> None:
        rvz = self.write("game.rvz", b"RVZ\x01" + bytes(0x54) + self.old[:0x80] + bytes(400))
        self.library.set_patch(self.online, self.v1)
        self.page.use_game(self.online, rvz)
        self.wait()
        self.assertIn("In Dolphin, right-click the game", self.page.game_step.note.text())
        self.assertFalse(self.page.build_btn.isEnabled())

        self.page.host = replace(self.page.host, disc_tool=lambda: Path("DolphinTool.exe"))
        discs = [self.old, fake_disc(seed=5)]

        def convert(tool, source, folder, keep_going):
            keep_going()
            out = folder / "game.iso"
            out.write_bytes(discs.pop())
            return out

        with mock.patch("mods.library.convert_to_iso", side_effect=convert):
            self.page.use_game(self.online, rvz)
            self.wait()
            self.assertIn("temporary ISO", self.page.game_step.note.text())
            self.page.build_btn.click()
            self.wait()
            self.assertEqual(self.said[-1][1], "danger")
            self.assertIsNone(self.library.build(self.online))
            self.page.use_game(self.online, rvz)
            self.wait()
            self.page.build_btn.click()
            self.wait()
        self.assertEqual(self.said[-1], ("Online Mod 1.0 is ready to play.", "success"))
        self.assertEqual(self.library.game(self.online), str(rvz))

    def test_picking_a_patch_checks_the_game_again(self) -> None:
        self.page.use_game(self.online, self.write("game2.iso", fake_disc(seed=5)))
        self.wait()
        self.assertIsNone(self.page._checks["online"].ok)
        self.page.use_patch_file(self.online, self.v1)
        self.wait()
        self.assertIn("not the exact version", self.page.game_step.note.text())
        self.assertFalse(self.page.build_btn.isEnabled())

    def test_wrong_game_stops_the_build(self) -> None:
        self.library.set_patch(self.online, self.v1)
        other = self.write("other.iso", fake_disc("GZZE01", "Other"))
        self.page.use_game(self.online, other)
        self.wait()
        self.assertIn("The mod needs Test Game (USA)", self.page.game_step.note.text())
        self.assertFalse(self.page.build_btn.isEnabled())

    def test_game_that_changed_since_the_check_is_caught_at_build_time(self) -> None:
        self.library.set_patch(self.online, self.v1)
        self.library.set_game(self.online, self.write("game2.iso", fake_disc(seed=5)))
        self.page.refresh()
        self.page.build_btn.click()
        self.wait()
        self.assertEqual(self.said[-1][1], "danger")
        self.assertIsNone(self.library.build(self.online))

    def test_download(self) -> None:
        release = Release("1.1", self.v2.name, "https://github.com/x", 10, "sha256", "ab")

        def fake_download(mod, rel, folder, progress=None):
            folder.mkdir(parents=True)
            progress(5, 10)
            target = folder / rel.file_name
            target.write_bytes(self.v2.read_bytes())
            return target

        with mock.patch("mods.library.latest_release", return_value=release), \
                mock.patch("mods.library.download", side_effect=fake_download):
            self.page.download_btn.click()
            self.wait()
        self.assertEqual(self.library.patch(self.online).version, "1.1")
        self.assertFalse(self.shown(self.page.download_btn))
        self.assertIn("Up to date", self.page.patch_step.note.text())

    def test_newer_version_warns_about_saves_and_asks_first(self) -> None:
        self.page.use_game(self.online, self.game)
        self.wait()
        self.install(self.v1)
        release = Release("1.1", "b.ups", "https://github.com/x", 2**21, "sha256", "ab", notes="Old saves won't work.")
        with mock.patch("mods.library.latest_release", return_value=release):
            self.page.check_btn.click()
            self.wait()
        self.assertIn("Update available: Online Mod", self.said[-1][0])
        self.assertIn("old saves won't carry over", self.page.patch_step.note.text())
        self.assertEqual(self.page.download_btn.text(), "Download 1.1")
        self.library.set_patch(self.online, self.v2)
        self.page.refresh()
        with mock.patch("mods_page.QMessageBox.question", return_value=QMessageBox.No) as ask:
            self.page.build_btn.click()
        ask.assert_called_once()
        self.assertEqual(self.library.build(self.online).version, "1.0")

    def test_patch_taken_out_of_its_archive_is_not_called_outdated(self) -> None:
        loose = self.write("mod_v1.1.xdelta", self.v2.read_bytes())
        self.page.use_patch_file(self.online, loose)
        self.wait()
        release = Release("1.1", "mod_v1.1.ups", "https://github.com/x", 10, "sha256", "ab")
        with mock.patch("mods.library.latest_release", return_value=release):
            self.page.check_btn.click()
            self.wait()
        self.assertEqual(self.said[-1], ("Your mods are up to date", "success"))

    def test_check_that_fails_says_so_but_the_weekly_one_stays_quiet(self) -> None:
        self.library.set_patch(self.online, self.v1)
        with mock.patch("mods.library.latest_release", side_effect=FetchError("No connection.")):
            self.page.check_if_due()
            self.wait()
            self.assertEqual(self.said, [])
            self.page.check_btn.click()
            self.wait()
        self.assertEqual(self.said, [("Online Mod: No connection.", "warning")])

    def test_weekly_check_waits_a_week(self) -> None:
        self.library.set_patch(self.online, self.v1)
        release = Release("1.0", "a.ups", "https://github.com/x", 1, "sha256", "")
        with mock.patch("mods.library.latest_release", return_value=release) as look:
            self.page.check_if_due()
            self.wait()
            self.page.check_if_due()
            self.wait()
        self.assertEqual(look.call_count, 1)

    def test_page_only_mod_never_offers_a_download(self) -> None:
        self.page.select("by-hand")
        self.assertFalse(self.shown(self.page.download_btn))
        self.assertTrue(self.shown(self.page.open_page_btn))

    def test_add_own_patch_from_a_zip(self) -> None:
        archive = self.dir / "My hack v3.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("readme.txt", "hi")
            zf.writestr("hack.ups", self.v1.read_bytes())
        self.page.add_patch("My Hack", "gc", archive)
        self.wait()
        mod = self.library.get("my-my-hack")
        self.assertEqual(self.library.patch(mod).version, "3")
        self.assertEqual(self.page.title_lbl.text(), "My Hack")

    def test_a_game_is_refused_as_a_patch_and_leaves_no_entry(self) -> None:
        self.page.add_patch("Full game", "gc", self.game)
        self.wait()
        self.assertIn("That's a game, not a patch", self.said[-1][0])
        self.assertEqual(len(self.library.mods()), 2)

    def test_cancel_leaves_nothing_behind(self) -> None:
        self.library.set_patch(self.online, self.v1)
        self.library.set_game(self.online, self.game)
        self.page.refresh()
        real = self.library.install

        def install_once_cancelled(*args):
            while not self.page.job._stop:
                time.sleep(0.001)
            return real(*args)

        with mock.patch.object(self.library, "install", install_once_cancelled):
            self.page.build_btn.click()
            self.page.banner.cancel_btn.click()
            self.wait()
        self.assertIn("Cancelled", self.said[-1][0])
        self.assertIsNone(self.library.build(self.online))
        self.assertEqual([p for p in (self.dir / "roms").rglob("*") if p.is_file()], [])

    def test_same_version_number_with_a_new_file_can_be_rebuilt(self) -> None:
        self.page.use_game(self.by_hand, self.game)
        self.wait()
        self.page.select("by-hand")
        for data in (self.v1.read_bytes(), self.v2.read_bytes()):
            self.page.use_patch_file(self.by_hand, self.write("plain.ups", data))
            self.wait()
            self.assertTrue(self.page.build_btn.isEnabled() and self.shown(self.page.build_btn))
            self.page.build_btn.click()
            self.wait()
        self.assertEqual((self.dir / "roms/gc/By Hand.iso").read_bytes(), tweak(self.old, 2))


if __name__ == "__main__":
    unittest.main()
