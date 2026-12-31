"""Opening games from the app: picks the emulator, asks once when it can't, remembers the answer."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

import emulators
from emulators import Emulator, LaunchError
from mods.disc_convert import find_dolphin_tool


class GameLauncher(QObject):
    changed = Signal()

    def __init__(
        self,
        config: dict,
        save: Callable[[], None],
        notify: Callable[[str, str], None],
        parent: QWidget,
        find: Callable[[], list[Emulator]] = emulators.find_emulators,
    ) -> None:
        super().__init__(parent)
        self._window = parent
        self._config = config
        self._save = save
        self._notify = notify
        self._find = find
        self._found: Optional[list[Emulator]] = None

    def found(self, refresh: bool = False) -> list[Emulator]:
        if self._found is None or refresh:
            self._found = self._find()
        return self._found

    def _choices(self) -> dict[str, str]:
        chosen = self._config.get("emulators")
        return chosen if isinstance(chosen, dict) else {}

    def is_chosen(self, system: str) -> bool:
        """Whether the user picked this console's emulator, rather than the app finding it."""
        return Path(self._choices().get(emulators.system_key(system), "")).is_file()

    def emulator_for(self, system: str) -> Optional[Emulator]:
        if self.is_chosen(system):
            return emulators.describe_program(Path(self._choices()[emulators.system_key(system)]))
        return next(iter(emulators.emulators_for(system, self.found())), None)

    def set_emulator(self, system: str, program: Optional[Path]) -> None:
        """None goes back to the emulator the app finds by itself."""
        chosen = dict(self._choices())
        key = emulators.system_key(system)
        if program is None:
            chosen.pop(key, None)
        else:
            chosen[key] = str(program)
        self._config["emulators"] = chosen
        self._save()
        self.changed.emit()

    def ask_for_emulator(self, system: str) -> Optional[Emulator]:
        name = emulators.system_name(system)
        path, _ = QFileDialog.getOpenFileName(
            self._window, f"Choose the program that plays {name} games", "", "Programs (*.exe);;All files (*)"
        )
        if not path:
            return None
        self.set_emulator(system, Path(path))
        return self.emulator_for(system)

    def save_dirs(self, system: str) -> list[Path]:
        emulator = self.emulator_for(system)
        return emulators.save_dirs(emulator) if emulator else []

    def disc_tool(self) -> Optional[Path]:
        """Dolphin's command line program, which turns compressed discs back into ISOs."""
        for emulator in (self.emulator_for("gc"), *self.found()):
            if emulator and emulator.name == "Dolphin":
                tool = find_dolphin_tool(emulator.program)
                if tool:
                    return tool
        return None

    def play(self, system: str, rom: Path) -> bool:
        emulator = self.emulator_for(system) or self.ask_for_emulator(system)
        if emulator is None:
            return False
        try:
            emulators.launch(emulator, system, rom)
        except LaunchError as exc:
            self._notify(str(exc), "warning")
            return False
        self._notify(f"Opening {rom.stem} in {emulator.name}", "info")
        return True


class EmulatorSettings(QFrame):
    """Settings section: which program opens each console's games."""

    def __init__(self, launcher: GameLauncher) -> None:
        super().__init__()
        self.setObjectName("settingSection")
        self.setMaximumWidth(860)
        self._launcher = launcher
        column = QVBoxLayout(self)
        column.setContentsMargins(16, 12, 16, 12)
        column.setSpacing(7)
        title = QLabel("Emulators")
        title.setObjectName("sectionTitle")
        intro = QLabel("Play opens games in the emulators already on this PC. Pick a different one here if you like.")
        intro.setObjectName("mutedLabel")
        intro.setWordWrap(True)
        column.addWidget(title)
        column.addWidget(intro)

        self.system_combo = QComboBox()
        self.system_combo.setMinimumWidth(190)
        for key, name in emulators.SYSTEM_NAMES.items():
            if key != "megadrive":  # the same console as genesis
                self.system_combo.addItem(name, key)
        self.system_combo.currentIndexChanged.connect(lambda _index: self.refresh())
        self.program_lbl = QLabel()
        self.program_lbl.setTextFormat(Qt.PlainText)
        self.program_lbl.setWordWrap(True)
        self.choose_btn = QPushButton("Choose...")
        self.choose_btn.setCursor(Qt.PointingHandCursor)
        self.choose_btn.clicked.connect(lambda _=False: launcher.ask_for_emulator(self.system()))
        self.reset_btn = QPushButton("Use the one found")
        self.reset_btn.setObjectName("ghostBtn")
        self.reset_btn.setCursor(Qt.PointingHandCursor)
        self.reset_btn.clicked.connect(lambda _=False: launcher.set_emulator(self.system(), None))
        row = QGridLayout()
        row.setHorizontalSpacing(12)
        row.setColumnStretch(1, 1)
        for index, widget in enumerate((self.system_combo, self.program_lbl, self.reset_btn, self.choose_btn)):
            row.addWidget(widget, 0, index)
        column.addLayout(row)
        launcher.changed.connect(self.refresh)

    def system(self) -> str:
        return str(self.system_combo.currentData())

    def showEvent(self, event) -> None:  # type: ignore[override]
        super().showEvent(event)
        self.refresh()

    def refresh(self) -> None:
        if not self.isVisible():  # looking for emulators reads the disk, so wait until someone looks
            return
        system = self.system()
        emulator, chosen = self._launcher.emulator_for(system), self._launcher.is_chosen(system)
        if emulator:
            self.program_lbl.setText(f"{emulator.name} ({'your choice' if chosen else 'found on this PC'})")
            self.program_lbl.setToolTip(str(emulator.program))
        else:
            self.program_lbl.setText("None found. You'll be asked when you press Play.")
            self.program_lbl.setToolTip("")
        self.reset_btn.setVisible(chosen)
