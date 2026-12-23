from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
APP_DIR = Path(__file__).resolve().parent.parent / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from PySide6.QtCore import Qt, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import app as app_mod  # noqa: E402
import library_sorter as ls  # noqa: E402
from downloader import DownloadAndAuditWorker  # noqa: E402
from library_tasks import LibraryTaskDialog, LibraryTaskWorker  # noqa: E402
from scraper import ScrapedItem  # noqa: E402
from security_audit import GameSecurityAuditor  # noqa: E402
from updater import UpdateDownloadWorker  # noqa: E402

THREE_GB = 3 * 1024**3


def _qapp() -> QApplication:
    return QApplication.instance() or QApplication([])


def _wait_until(cond, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        _qapp().processEvents()
        if cond():
            return True
        time.sleep(0.005)
    return False


class LargeFileProgressTests(unittest.TestCase):
    """Qt's `int` is 32-bit, so byte counts past 2 GiB used to arrive as negative numbers."""

    def setUp(self) -> None:
        _qapp()

    def test_progress_signals_carry_more_than_2gb(self) -> None:
        dl = DownloadAndAuditWorker(mock.Mock(spec=ScrapedItem), Path("."), "ps2")
        upd = UpdateDownloadWorker(mock.Mock())
        legal = app_mod.LegalQueueWorker(mock.Mock())
        got: list[tuple] = []
        for sig in (dl.progress_changed, upd.progress, legal.entry_progress):
            sig.connect(lambda *a: got.append(a), Qt.DirectConnection)
        dl.progress_changed.emit(THREE_GB, THREE_GB + 1)
        upd.progress.emit(THREE_GB, THREE_GB + 1, "x")
        legal.entry_progress.emit("id", THREE_GB, THREE_GB + 1)
        self.assertEqual(
            got,
            [(THREE_GB, THREE_GB + 1), (THREE_GB, THREE_GB + 1, "x"), ("id", THREE_GB, THREE_GB + 1)],
        )


class AuditGateTests(unittest.TestCase):
    def test_passing_audit_records_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rom = Path(tmp) / "Game (USA).nes"
            rom.write_bytes(b"NES\x1a" + b"\0" * 60_000)
            report = GameSecurityAuditor().audit(Path(tmp), "retro", run_defender=False)
            self.assertEqual(report.verdict, "PASS", [f.message for f in report.findings])
            self.assertEqual(report.fingerprints, {str(rom.resolve()): ls.sha256_file(rom)})

    def test_file_changed_after_preview_is_not_sorted(self) -> None:
        for name in ("Game (USA).nes", "Final Fantasy X (USA).iso"):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp) / "stage"
                stage.mkdir()
                rom = stage / name
                rom.write_bytes(b"audited")
                plan = ls.build_sort_plan(
                    stage, Path(tmp) / "roms", "nes", verified_fingerprints=ls.compute_target_fingerprints(stage)
                )
                plan.items[0].user_choice = "sort"
                rom.write_bytes(b"swapped")
                res = ls.execute_sort_plan(plan, manifest_dir=Path(tmp) / "m")
                self.assertEqual(res.moved, 0)
                self.assertIn("re-audit", res.errors[0])
                self.assertEqual(rom.read_bytes(), b"swapped")


class ProvenanceTests(unittest.TestCase):
    def test_download_record_stays_out_of_the_rom_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            stage.mkdir()
            (stage / "Game (USA).nes").write_bytes(b"rom")
            (stage / ls.PROVENANCE_FILENAME).write_text("{}")
            plan = ls.build_sort_plan(
                stage, Path(tmp) / "roms", "nes", verified_fingerprints=ls.compute_target_fingerprints(stage)
            )
            self.assertEqual([it.source.name for it in plan.items], ["Game (USA).nes"])


class ThemeSwitchTests(unittest.TestCase):
    def test_every_badge_delegate_follows_the_theme(self) -> None:
        _qapp()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"APPDATA": tmp, "LOCALAPPDATA": tmp}
        ):
            win = app_mod.GameVaultScoutWindow(persist_state=False)
            try:
                win.apply_theme("light", save=False)
                delegates = win.findChildren(app_mod.StatusBadgeDelegate)
                self.assertGreaterEqual(len(delegates), 5)
                for delegate in delegates:
                    self.assertIs(delegate._palette, win._palette)
            finally:
                win.close()


class SortDialogThreadingTests(unittest.TestCase):
    def setUp(self) -> None:
        _qapp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.rom = self.stage / "Game (USA).nes"
        self.rom.write_bytes(b"rom")
        self.sorted_rom = self.root / "roms" / "nes" / self.rom.name

    def _dialog(self) -> app_mod.SortPreviewDialog:
        return app_mod.SortPreviewDialog(
            parent=None,
            target=self.stage,
            rom_root=self.root / "roms",
            manifest_dir=self.root / "m",
            better_on_pc_list=[],
            initial_system="nes",
            verified_fingerprints=ls.compute_target_fingerprints(self.stage),
        )

    def test_plan_apply_and_undo_hash_off_the_ui_thread(self) -> None:
        threads: set[int] = set()
        real = ls.sha256_file

        def spy(path):
            threads.add(threading.get_ident())
            return real(path)

        dlg = self._dialog()
        self.assertTrue(_wait_until(lambda: dlg.plan is not None))
        with mock.patch.object(ls, "sha256_file", spy):
            dlg._rebuild_plan()
            self.assertFalse(dlg.apply_btn.isEnabled())
            self.assertTrue(_wait_until(lambda: dlg.plan is not None))
            self.assertTrue(dlg.apply_btn.isEnabled())
            dlg._apply_sort()
            self.assertTrue(_wait_until(lambda: dlg.exec_result is not None))
            self.assertEqual(dlg.exec_result.moved, 1)
            self.assertTrue(self.sorted_rom.is_file())

            worker = LibraryTaskWorker(lambda p: ls.undo_last_sort(manifest_dir=self.root / "m", progress_cb=p))
            LibraryTaskDialog(None, "Undo", worker).run_task()
            self.assertEqual(worker.error, "")
            self.assertEqual(worker.result.restored_moves, 1)
        self.assertTrue(self.rom.is_file())
        self.assertTrue(threads)
        self.assertNotIn(threading.get_ident(), threads)

    def test_ui_stays_live_and_closing_cancels_a_slow_plan(self) -> None:
        def slow_hash(path):
            for _ in range(2000):
                time.sleep(0.005)
                ls._hash_watch.callback(1)
            return "x"

        with mock.patch.object(ls, "verify_audit_fingerprints", lambda t, e: (bool(slow_hash(t)), "")):
            dlg = self._dialog()
            ticks: list[int] = []
            timer = QTimer()
            timer.timeout.connect(lambda: ticks.append(1))
            timer.start(5)
            self.assertTrue(_wait_until(lambda: len(ticks) >= 5))
            worker = dlg._worker
            started = time.monotonic()
            dlg.reject()
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertTrue(worker.isFinished())
            self.assertTrue(worker.cancelled)
            _qapp().processEvents()
        self.assertIsNone(dlg.plan)
        self.assertTrue(self.rom.is_file())

    def test_dialog_cannot_be_closed_while_files_move(self) -> None:
        dlg = self._dialog()
        self.assertTrue(_wait_until(lambda: dlg.plan is not None))
        dlg.show()
        gate = threading.Event()
        real = ls.execute_sort_plan

        def held(*args, **kwargs):
            gate.wait(5)
            return real(*args, **kwargs)

        with mock.patch.object(app_mod, "execute_sort_plan", held):
            dlg._apply_sort()
            dlg.reject()
            dlg.close()
            self.assertTrue(dlg.isVisible())
            gate.set()
            self.assertTrue(_wait_until(lambda: dlg.exec_result is not None))
        self.assertFalse(dlg.isVisible())
        self.assertTrue(self.sorted_rom.is_file())

    def test_plan_error_is_shown_and_apply_stays_off(self) -> None:
        with mock.patch.object(app_mod, "build_sort_plan", side_effect=ls.AuditNotVerifiedError("changed")):
            dlg = self._dialog()
            self.assertTrue(_wait_until(lambda: dlg._worker is None))
        self.assertIn("changed", dlg.summary_lbl.text())
        self.assertFalse(dlg.apply_btn.isEnabled())


if __name__ == "__main__":
    unittest.main()
