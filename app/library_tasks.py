from __future__ import annotations

import ctypes
import os
import time
from typing import Callable, Optional

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import QDialog, QLabel, QProgressBar, QVBoxLayout, QWidget

from library_sorter import SortCancelled, watch_hashing

# (items_done, items_total, current_name)
ItemProgress = Callable[[int, int, str], None]

_EMIT_INTERVAL_S = 0.1


class LibraryTaskWorker(QThread):
    """
    Runs one library job (plan, sort or undo) off the UI thread.

    Read `result` / `error` / `cancelled` after `finished`. Cancelling takes effect while a file
    is being hashed, so only jobs that change nothing on disk may be started with `cancellable=True`.
    """

    items_changed = Signal(int, int, str)
    hashed_changed = Signal("qlonglong")

    def __init__(self, fn: Callable[[ItemProgress], object], cancellable: bool = False) -> None:
        super().__init__()
        self._fn = fn
        self._cancellable = cancellable
        self._cancel_requested = False
        self._hashed = 0
        self._last_emit = 0.0
        self.result: Optional[object] = None
        self.error = ""
        self.cancelled = False

    def cancel(self) -> None:
        if self._cancellable:
            self._cancel_requested = True

    def _on_hashed(self, count: int) -> None:
        if self._cancel_requested:
            raise SortCancelled("Cancelled.")
        self._hashed += count
        now = time.monotonic()
        if now - self._last_emit >= _EMIT_INTERVAL_S:
            self._last_emit = now
            self.hashed_changed.emit(self._hashed)

    def run(self) -> None:
        # The Recycle Bin call (SHFileOperationW) needs COM initialised on the calling thread.
        ole32 = ctypes.windll.ole32 if os.name == "nt" else None
        com_ready = ole32 is not None and ole32.CoInitializeEx(None, 0x2) >= 0
        try:
            with watch_hashing(self._on_hashed):
                self.result = self._fn(self.items_changed.emit)
        except SortCancelled:
            self.cancelled = True
        except Exception as exc:
            self.error = str(exc) or type(exc).__name__
        finally:
            if com_ready:
                ole32.CoUninitialize()


class LibraryTaskDialog(QDialog):
    """Small modal progress window for a job that must not be interrupted. Closes itself when done."""

    def __init__(self, parent: Optional[QWidget], title: str, worker: LibraryTaskWorker) -> None:
        super().__init__(parent)
        self.worker = worker
        self.setWindowTitle(title)
        self.setMinimumWidth(420)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)
        self.status_lbl = QLabel("Checking files...")
        self.status_lbl.setObjectName("mutedLabel")
        self.status_lbl.setWordWrap(True)
        root.addWidget(self.status_lbl)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        root.addWidget(self.progress_bar)
        worker.items_changed.connect(self._on_items)
        worker.finished.connect(self._on_finished)

    def _on_items(self, done: int, total: int, name: str) -> None:
        self.progress_bar.setRange(0, max(1, total))
        self.progress_bar.setValue(done)
        self.status_lbl.setText(f"File {min(done + 1, total)} of {total}: {name}")

    def _on_finished(self) -> None:
        self.worker.wait()
        self.accept()

    def reject(self) -> None:
        # Esc and the window's X must not abandon a job that is moving files.
        if not self.worker.isRunning():
            super().reject()

    def run_task(self) -> LibraryTaskWorker:
        self.worker.start()
        self.exec()
        self.worker.wait()
        return self.worker
