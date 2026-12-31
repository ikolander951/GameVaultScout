"""The Mods page: pick a mod, point at your own game, get the patch, build a modded copy, play it."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import QSize, Qt, QThread, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFontMetrics
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from mods.archives import ARCHIVE_EXTENSIONS
from mods.catalogue import SOURCE_PAGE, Mod, is_web_page, load_catalogue
from mods.fetch import SAVES_BREAK, SAVES_KEEP, Release, _version_in, save_outlook
from mods.games import COMPRESSED_DISCS, SYSTEMS, GameCheck
from mods.library import (
    STATUS_INSTALLED,
    STATUS_READY,
    STATUS_UPDATE_AVAILABLE,
    STATUS_UPDATE_READY,
    Build,
    InstallResult,
    ModLibrary,
    PatchFile,
    Report,
    is_newer,
)
from mods.patching import PATCH_EXTENSIONS, PatchCancelled, PatchError
from ui_icons import get_icon
from ui_theme import DARK_PALETTE, ThemePalette
from ui_widgets import DownloadTelemetryBar, EmptyStateWidget, FilterChipBar, FlowLayout, _repolish

CHECK_EVERY = timedelta(days=7)
_STATUS_PILLS = {
    STATUS_READY: ("Ready to build", "accent"),
    STATUS_INSTALLED: ("Installed", "success"),
    STATUS_UPDATE_READY: ("Update ready", "warning"),
    STATUS_UPDATE_AVAILABLE: ("Update available", "warning"),
}


@dataclass(frozen=True)
class ModsHost:
    """What the page needs from the rest of the app."""

    notify: Callable[[str, str], None]
    play: Callable[[str, Path], bool]
    save_dirs: Callable[[str], list[Path]]
    seven_zip: Callable[[], str]
    # Returns why a downloaded file must be refused, or "" when it is fine.
    scan: Callable[[Path], str]
    open_folder: Callable[[Path], None]
    # Dolphin's command line program, when Dolphin is on this PC.
    disc_tool: Callable[[], Optional[Path]] = lambda: None


class ModJob(QThread):
    """Runs one piece of mod work off the UI thread. Read `result` / `error` / `cancelled` after `finished`."""

    # Thousandths instead of bytes: a disc has more bytes than a Qt int can hold. -1 means no total yet.
    progressed = Signal(str, int)

    def __init__(self, work: Callable[[Report], object]) -> None:
        super().__init__()
        self._work = work
        self._stop = False
        self._last: tuple[str, int] = ("", -2)
        self.result: object = None
        self.error = ""
        self.cancelled = False

    def cancel(self) -> None:
        self._stop = True

    def _report(self, text: str, done: int, total: int) -> None:
        if self._stop:
            raise PatchCancelled("Cancelled.")
        now = (text, min(1000, done * 1000 // total) if total else -1)
        if now != self._last:
            self._last = now
            self.progressed.emit(*now)

    def run(self) -> None:
        try:
            self.result = self._work(self._report)
        except PatchCancelled:
            self.cancelled = True
        except PatchError as exc:
            self.error = str(exc)
        except OSError as exc:
            self.error = f"A file couldn't be read or written. ({exc.strerror or exc})"
        except Exception as exc:  # shown to the user instead of silently ending the thread
            self.error = f"Something unexpected went wrong: {exc or type(exc).__name__}"


def _size_text(size: int) -> str:
    if size >= 1024**3:
        return f"{size / 1024**3:.1f} GB"
    return f"{size / 1024**2:.0f} MB" if size >= 1024**2 else f"{max(1, size // 1024)} KB"


def _label(name: str, wrap: bool = True) -> QLabel:
    label = QLabel()
    label.setObjectName(name)
    label.setWordWrap(wrap)
    # Text comes from mod sites and file names, so it is never treated as HTML.
    label.setTextFormat(Qt.PlainText)
    return label


def _button(text: str, on_click: Callable[[], object], name: str = "") -> QPushButton:
    button = QPushButton(text)
    if name:
        button.setObjectName(name)
    button.setCursor(Qt.PointingHandCursor)
    button.clicked.connect(lambda _=False: on_click())
    return button


def _set_tone(label: QLabel, text: str, tone: str = "") -> None:
    label.setText(text)
    label.setVisible(bool(text))
    label.setProperty("tone", tone)
    _repolish(label)


class ModCard(QPushButton):
    def __init__(self, mod: Mod) -> None:
        super().__init__()
        self.setObjectName("modCard")
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self._title = mod.title
        column = QVBoxLayout(self)
        column.setContentsMargins(14, 11, 12, 11)
        column.setSpacing(5)
        self.title_lbl = _label("cardTitle", wrap=False)
        self.info_lbl = _label("mutedLabel", wrap=False)
        self.pill = _label("pill", wrap=False)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.info_lbl, 1)
        row.addWidget(self.pill)
        column.addWidget(self.title_lbl)
        column.addLayout(row)
        for label in (self.title_lbl, self.info_lbl, self.pill):
            label.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.title_lbl.setMinimumWidth(10)

    def show_state(self, info: str, pill: tuple[str, str]) -> None:
        self.info_lbl.setText(info)
        _set_tone(self.pill, *pill)
        self.setAccessibleName(f"{self._title}, {info}, {pill[0]}")

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        room = self.width() - 28
        text = QFontMetrics(self.title_lbl.font()).elidedText(self._title, Qt.ElideRight, room)
        self.title_lbl.setText(text)
        self.setToolTip(self._title if text != self._title else "")

    def sizeHint(self) -> QSize:  # type: ignore[override]
        return self.layout().sizeHint()

    minimumSizeHint = sizeHint


class StepCard(QFrame):
    """One numbered step: a heading, a line or two of text, a coloured note and buttons."""

    def __init__(self, number: int, title: str) -> None:
        super().__init__()
        self.setObjectName("settingSection")
        self._number = str(number)
        grid = QGridLayout(self)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        self.badge = _label("stepNumber", wrap=False)
        self.badge.setFixedSize(22, 22)
        self.badge.setAlignment(Qt.AlignCenter)
        heading = _label("sectionTitle", wrap=False)
        heading.setText(title)
        self.text = _label("mutedLabel")
        self.note = _label("noteLabel")
        self.buttons = FlowLayout()
        self.buttons.setContentsMargins(0, 6, 0, 0)
        grid.addWidget(self.badge, 0, 0, Qt.AlignTop)
        grid.addWidget(heading, 0, 1)
        grid.addWidget(self.text, 1, 1)
        grid.addWidget(self.note, 2, 1)
        grid.addLayout(self.buttons, 3, 1)
        grid.setColumnStretch(1, 1)
        self.set_done(False)

    def set_done(self, done: bool) -> None:
        self.badge.setText("✓" if done else self._number)
        self.badge.setProperty("done", "true" if done else "false")
        _repolish(self.badge)


class AddPatchDialog(QDialog):
    """Asks for a patch file from the PC and what it is for."""

    def __init__(self, parent: QWidget, system: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle("Add a patch")
        self.setMinimumWidth(520)
        self.patch: Optional[Path] = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(8)
        intro = _label("mutedLabel")
        intro.setText(
            "Pick a patch you downloaded: IPS, UPS, BPS or xdelta, or a ZIP or 7z with one inside. "
            "Full games aren't accepted here."
        )
        layout.addWidget(intro)

        self.file_input = QLineEdit()
        self.file_input.setReadOnly(True)
        self.file_input.setPlaceholderText("No file chosen")
        file_row = QHBoxLayout()
        file_row.addWidget(self.file_input, 1)
        file_row.addWidget(_button("Browse...", self._browse))
        self.title_input = QLineEdit()
        self.title_input.setPlaceholderText("For example: Super Mario Eclipse")
        self.system_combo = QComboBox()
        for entry in SYSTEMS.values():
            self.system_combo.addItem(entry.name, entry.id)
        self.system_combo.setCurrentIndex(max(0, self.system_combo.findData(system)))
        self.page_input = QLineEdit()
        self.page_input.setPlaceholderText("https://... (optional)")
        for caption, field in (
            ("Patch file", file_row),
            ("Name of the mod", self.title_input),
            ("Console", self.system_combo),
            ("The mod's web page", self.page_input),
        ):
            label = _label("sectionTitle", wrap=False)
            label.setText(caption)
            layout.addSpacing(4)
            layout.addWidget(label)
            layout.addLayout(field) if isinstance(field, QHBoxLayout) else layout.addWidget(field)

        self.problem = _label("noteLabel")
        self.problem.hide()
        layout.addWidget(self.problem)
        layout.addSpacing(8)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(_button("Cancel", self.reject))
        self.add_btn = _button("Add patch", self._finish, "primaryBtn")
        self.add_btn.setDefault(True)
        row.addWidget(self.add_btn)
        layout.addLayout(row)

    def _browse(self) -> None:
        path = choose_patch_file(self)
        if path:
            self.set_file(path)

    def set_file(self, path: Path) -> None:
        self.patch = path
        self.file_input.setText(str(path))
        if not self.title_input.text().strip():
            self.title_input.setText(path.stem.replace("_", " "))

    def _finish(self) -> None:
        page = self.page_input.text().strip()
        if self.patch is None:
            _set_tone(self.problem, "Choose the patch file first.", "danger")
        elif not self.title_input.text().strip():
            _set_tone(self.problem, "Give the mod a name.", "danger")
        elif page and not is_web_page(page):
            _set_tone(self.problem, "The web page has to start with https://", "danger")
        else:
            self.accept()


def choose_patch_file(parent: QWidget) -> Optional[Path]:
    kinds = " ".join(f"*{ext}" for ext in (*PATCH_EXTENSIONS, *ARCHIVE_EXTENSIONS))
    path, _ = QFileDialog.getOpenFileName(parent, "Choose the patch", "", f"Patches ({kinds});;All files (*)")
    return Path(path) if path else None


class ModsPage(QWidget):
    updates_changed = Signal(int)

    def __init__(self, library: ModLibrary, host: ModsHost, header: QHBoxLayout) -> None:
        super().__init__()
        self.setObjectName("pageContainer")
        self.library = library
        self.host = host
        self.job: Optional[ModJob] = None
        self._palette = DARK_PALETTE
        self._checks: dict[str, GameCheck] = {}
        self._cards: dict[str, ModCard] = {}
        self._current = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(14)
        self.check_btn = _button("Check for updates", self.check_all)
        self.add_btn = _button("Add a patch...", self._add_patch, "primaryBtn")
        header.addWidget(self.check_btn)
        header.addWidget(self.add_btn)
        outer.addLayout(header)

        self.chips = FilterChipBar()
        self.chips.set_items([("all", "All"), *((s.id, s.name) for s in SYSTEMS.values())])
        self.chips.filter_changed.connect(lambda _key: self._fill_list())
        outer.addWidget(self.chips)

        body = QHBoxLayout()
        body.setSpacing(16)
        body.addWidget(self._build_list(), 0)
        self.stack = QStackedWidget()
        self.empty = EmptyStateWidget(
            "puzzle",
            "No mods for this console yet",
            "Get a patch from one of the sites on the left, then press Add a patch. "
            "You also need your own copy of the game it was made for.",
        )
        self.stack.addWidget(self.empty)
        self.stack.addWidget(self._build_detail())
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)

        self.banner = DownloadTelemetryBar()
        self.banner.cancel_requested.connect(self._cancel)
        outer.addWidget(self.banner)
        self._fill_list()

    # -- layout ------------------------------------------------------------

    def _build_list(self) -> QWidget:
        side = QWidget()
        side.setFixedWidth(278)
        column = QVBoxLayout(side)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(10)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        inner = QWidget()
        inner.setObjectName("scrollContent")
        self._list = QVBoxLayout(inner)
        self._list.setContentsMargins(0, 0, 6, 0)
        self._list.setSpacing(8)
        scroll.setWidget(inner)
        column.addWidget(scroll, 1)

        title = _label("sectionTitle", wrap=False)
        title.setText("Find more mods")
        column.addWidget(title)
        sites = QGridLayout()
        sites.setContentsMargins(0, 0, 6, 0)
        sites.setSpacing(6)
        self._site_buttons: list[QPushButton] = []
        for index, site in enumerate(load_catalogue()[1]):
            button = _button(site["name"], lambda url=site["url"]: self._open_url(url), "ghostBtn")
            button.setToolTip(f"{site.get('about', '')}\nOpens {site['url']}".strip())
            sites.addWidget(button, index // 2, index % 2)
            self._site_buttons.append(button)
        column.addLayout(sites)
        return side

    def _build_detail(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        inner = QWidget()
        inner.setObjectName("scrollContent")
        column = QVBoxLayout(inner)
        column.setContentsMargins(0, 0, 8, 0)
        column.setSpacing(12)

        self.title_lbl = _label("detailTitle")
        self.byline_lbl = _label("mutedLabel")
        self.summary_lbl = _label("summaryText")
        self.page_btn = _button("Mod's page", self._open_page, "ghostBtn")
        self.remove_btn = _button("Remove from list", self._remove, "ghostBtn")
        top = QHBoxLayout()
        top.setSpacing(8)
        names = QVBoxLayout()
        names.setSpacing(3)
        names.addWidget(self.title_lbl)
        names.addWidget(self.byline_lbl)
        top.addLayout(names, 1)
        top.addWidget(self.remove_btn, 0, Qt.AlignTop)
        top.addWidget(self.page_btn, 0, Qt.AlignTop)
        column.addLayout(top)
        column.addWidget(self.summary_lbl)

        self.game_step = StepCard(1, "Your game")
        self.game_btn = _button("Choose your game...", self._choose_game)
        self.game_step.buttons.addWidget(self.game_btn)

        self.patch_step = StepCard(2, "The patch")
        self.download_btn = _button("Download", self._download, "primaryBtn")
        self.open_page_btn = _button("Get it from the mod's page", self._open_page, "primaryBtn")
        self.file_btn = _button("Use a patch file...", self._choose_patch)
        for button in (self.download_btn, self.open_page_btn, self.file_btn):
            self.patch_step.buttons.addWidget(button)

        self.build_step = StepCard(3, "Modded copy")
        self.play_btn = _button("Play", self._play, "successBtn")
        self.build_btn = _button("Build modded copy", self._install, "primaryBtn")
        self.back_btn = _button("Go back", self._roll_back)
        self.folder_btn = _button("Show in folder", self._show_folder)
        self.saves_btn = _button("Save backups", self._show_saves)
        for button in (self.play_btn, self.build_btn, self.back_btn, self.folder_btn, self.saves_btn):
            self.build_step.buttons.addWidget(button)

        for step in (self.game_step, self.patch_step, self.build_step):
            column.addWidget(step)
        column.addStretch(1)
        scroll.setWidget(inner)
        return scroll

    def apply_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.banner.apply_palette(palette)
        self.empty.apply_palette(palette)
        plain, white = palette.text_primary, "#ffffff"
        for button, icon, colour in (
            (self.check_btn, "refresh", plain),
            (self.add_btn, "plus", white),
            (self.page_btn, "external_link", palette.text_secondary),
            (self.remove_btn, "x", palette.text_secondary),
            (self.game_btn, "file", plain),
            (self.download_btn, "download", white),
            (self.open_page_btn, "external_link", white),
            (self.file_btn, "file", plain),
            (self.play_btn, "play", white),
            (self.build_btn, "puzzle", white),
            (self.back_btn, "undo", plain),
            (self.folder_btn, "folder", plain),
            (self.saves_btn, "folder", plain),
        ):
            button.setIcon(get_icon(icon, colour, 14))

    # -- showing state -----------------------------------------------------

    def set_library(self, library: ModLibrary) -> None:
        self.library = library
        self._checks.clear()
        self._fill_list()

    def _mod(self) -> Mod:
        return self.library.get(self._current)

    def _fill_list(self) -> None:
        mods = self.library.mods()
        counts = {s: sum(m.system == s for m in mods) for s in SYSTEMS}
        self.chips.set_counts({"all": len(mods), **counts})
        wanted = self.chips.current_key()
        while self._list.count():
            item = self._list.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        self._cards.clear()
        for mod in mods:
            if wanted not in ("", "all", mod.system):
                continue
            card = ModCard(mod)
            card.clicked.connect(lambda _=False, i=mod.id: self.select(i))
            self._cards[mod.id] = card
            self._list.addWidget(card)
        self._list.addStretch(1)
        if self._current not in self._cards:
            self._current = next(iter(self._cards), "")
        self.refresh()

    def select(self, mod_id: str) -> None:
        if mod_id not in self._cards:
            self.chips.set_current("all")
            self._fill_list()
        self._current = mod_id
        self.refresh()

    def refresh(self) -> None:
        waiting = 0
        for mod in self.library.mods():
            status = self.library.status(mod)
            waiting += status in (STATUS_UPDATE_AVAILABLE, STATUS_UPDATE_READY)
            card = self._cards.get(mod.id)
            if card is None:
                continue
            have = self.library.build(mod) or self.library.patch(mod)
            info = SYSTEMS[mod.system].name + (f" · {have.version}" if have and have.version else "")
            card.show_state(info, _STATUS_PILLS.get(status, ("", "")))
            card.setChecked(mod.id == self._current)
        self.updates_changed.emit(waiting)
        self.stack.setCurrentIndex(1 if self._current else 0)
        if self._current:
            self._show_mod(self._mod())
        self._sync_enabled()

    def _show_mod(self, mod: Mod) -> None:
        self.title_lbl.setText(mod.title)
        self.byline_lbl.setText(" · ".join(x for x in (SYSTEMS[mod.system].name, mod.authors and f"by {mod.authors}") if x))
        self.summary_lbl.setText(mod.summary)
        self.summary_lbl.setVisible(bool(mod.summary))
        self.page_btn.setVisible(bool(mod.page))
        self.remove_btn.setVisible(mod.is_custom)
        self._show_game(mod)
        self._show_patch(mod)
        self._show_build(mod)

    def _show_game(self, mod: Mod) -> None:
        step, path = self.game_step, self.library.game(mod)
        there = bool(path) and Path(path).is_file()
        check = self._checks.get(mod.id) if there else None
        needs = f"your own copy of {mod.game_name}" if mod.game_name else "your own copy of the game this patch is for"
        step.text.setText(Path(path).name if there else f"Needs {needs}. It's only read, never changed.")
        step.text.setToolTip(path)
        if path and not there:
            _set_tone(step.note, "The game you picked isn't there any more. Choose it again.", "warning")
        elif check:
            tone = {True: "success", False: "danger", None: "warning"}[check.ok]
            if check.ok is None and check.game and check.game.container:
                tone = ""  # only waiting to be converted, nothing to worry about
            _set_tone(step.note, check.message, tone)
        else:
            _set_tone(step.note, "The version is checked before anything is built." if there else "")
        step.set_done(there and not (check and check.ok is False))
        self.game_btn.setText("Choose another..." if there else "Choose your game...")

    def _show_patch(self, mod: Mod) -> None:
        step, patch = self.patch_step, self.library.patch(mod)
        latest, newer = self.library.latest(mod), self.library.newer_release(mod)
        offer = newer or (latest if not patch else None)
        if patch:
            step.text.setText(f"{_named(patch.version)} · {Path(patch.path).name}")
        elif offer:
            step.text.setText(f"Version {offer.version} is available ({_size_text(offer.size)}).")
        elif mod.source_type == SOURCE_PAGE:
            step.text.setText("This mod's site asks for downloads by hand. Get the patch there, then choose the file here.")
        elif mod.can_download:
            step.text.setText("Not downloaded yet.")
        else:
            step.text.setText("No patch chosen yet.")

        note, tone = "", ""
        if newer:
            have = patch or self.library.build(mod)
            news = "has a new file" if have and have.version == newer.version else "is out"
            note, tone = f"Version {newer.version} {news} ({_size_text(newer.size)}).", "warning"
        if offer and (newer or self.library.build(mod)):
            note = f"{note} {self._save_note(offer)}".strip()
        if not note and patch and mod.can_download and self.library.last_checked(mod):
            note = f"Up to date. Last checked {_day(self.library.last_checked(mod))}."
        if not note and patch and mod.source_type == SOURCE_PAGE:
            note = "This site can't be checked automatically. Look at the mod's page for new versions."
        _set_tone(step.note, note, tone)
        step.set_done(bool(patch) and not newer)
        self.download_btn.setVisible(mod.can_download and (bool(offer) or not patch))
        self.download_btn.setText(f"Download {offer.version}" if offer else "Download")
        self.open_page_btn.setVisible(mod.source_type == SOURCE_PAGE and not patch)
        self.file_btn.setText("Use a patch file..." if not patch else "Use another file...")

    @staticmethod
    def _save_note(release: Release) -> str:
        return {
            SAVES_BREAK: "Its notes say old saves won't carry over.",
            SAVES_KEEP: "Its notes say old saves still work.",
        }.get(save_outlook(release.notes), "Its notes don't say if old saves still work.")

    def _show_build(self, mod: Mod) -> None:
        step = self.build_step
        patch, build, previous = self.library.patch(mod), self.library.build(mod), self.library.previous(mod)
        status = self.library.status(mod)
        note, tone = "", ""
        if build:
            step.text.setText(f"{_named(build.version)} · {Path(build.path).name}")
            step.text.setToolTip(build.path)
            if status == STATUS_UPDATE_READY and patch:
                note, tone = "There's another patch in step 2. Build it when you're ready.", "warning"
            elif previous:
                note = f"{_named(previous.version, 'The earlier version')} is kept, so you can go back."
        else:
            step.text.setText("Makes a separate modded copy. Your saves are backed up first.")
            step.text.setToolTip("")
            if patch and not self.library.game(mod):
                note = "Choose your game first."
        _set_tone(step.note, note, tone)
        step.set_done(status == STATUS_INSTALLED or status == STATUS_UPDATE_AVAILABLE)
        self.play_btn.setVisible(bool(build))
        self.folder_btn.setVisible(bool(build))
        self.back_btn.setVisible(bool(previous))
        self.back_btn.setText(f"Go back {f'to {previous.version}' if previous and previous.version else ''}".strip())
        self.build_btn.setVisible(not build or status == STATUS_UPDATE_READY)
        self.build_btn.setText(_build_text(build, patch))
        self.saves_btn.setVisible(self._saves_folder(mod).is_dir())

    def _sync_enabled(self) -> None:
        idle = self.job is None
        for button in (
            self.check_btn, self.add_btn, self.remove_btn, self.game_btn, self.download_btn, self.file_btn,
            self.back_btn, self.play_btn,
        ):
            button.setEnabled(idle)
        if self._current:
            mod = self._mod()
            check = self._checks.get(mod.id)
            ready = bool(self.library.patch(mod)) and Path(self.library.game(mod) or "?").is_file()
            self.build_btn.setEnabled(idle and ready and not (check and check.ok is False))

    # -- running work ------------------------------------------------------

    @property
    def busy(self) -> bool:
        return self.job is not None

    def _start(
        self,
        title: str,
        work: Callable[[Report], object],
        done: Callable[[object], None],
        quiet: bool = False,
        failed: Optional[Callable[[], None]] = None,
    ) -> None:
        if self.job is not None:
            return
        job = self.job = ModJob(work)
        if not quiet:
            self.banner.start(title)
        job.progressed.connect(self._on_progress)
        job.finished.connect(lambda: self._on_finished(job, done, quiet, failed))
        self._sync_enabled()
        job.start()

    def _on_progress(self, text: str, thousandths: int) -> None:
        if thousandths < 0:
            self.banner.update_progress(0, f"{text}...", indeterminate=True)
        else:
            self.banner.update_progress(thousandths // 10, f"{text} · {thousandths // 10}%")

    def _on_finished(
        self, job: ModJob, done: Callable[[object], None], quiet: bool, failed: Optional[Callable[[], None]]
    ) -> None:
        self.job = None
        self.banner.finish()
        if failed and (job.error or job.cancelled):
            failed()
        if job.error and not quiet:
            self.host.notify(job.error, "danger")
        elif job.cancelled:
            self.host.notify("Cancelled. Nothing was changed.", "info")
        elif not job.error:
            done(job.result)
        self.refresh()

    def _cancel(self) -> None:
        if self.job:
            self.banner.cancel_btn.setEnabled(False)
            self.job.cancel()

    def stop(self) -> None:
        """Called when the app closes. A half-built copy is removed by the job itself."""
        if self.job:
            self.job.cancel()
            self.job.wait(15000)

    # -- updates -----------------------------------------------------------

    def _checkable(self) -> list[Mod]:
        return [m for m in self.library.mods() if m.can_download]

    def check_if_due(self) -> None:
        """The weekly look for updates, only for mods the user has. Says nothing if it can't connect."""
        def due(mod: Mod) -> bool:
            last = self.library.last_checked(mod)
            return not last or datetime.now() - datetime.fromisoformat(last) >= CHECK_EVERY

        mods = [m for m in self._checkable() if (self.library.patch(m) or self.library.build(m)) and due(m)]
        if mods:
            self._start("", lambda report: self._check_mods(mods, report), self._announce, quiet=True)

    def check_all(self) -> None:
        mods = self._checkable()

        def done(problems: object) -> None:
            if problems:
                self.host.notify(str(problems[0]), "warning")  # type: ignore[index]
            else:
                self._announce(problems, say_nothing_new=True)

        self._start("Checking for updates", lambda report: self._check_mods(mods, report), done)

    def _check_mods(self, mods: list[Mod], report: Report) -> list[str]:
        problems = []
        for index, mod in enumerate(mods):
            report(f"Checking {mod.title}", index, len(mods))
            try:
                self.library.check_for_update(mod)
            except PatchCancelled:
                raise
            except PatchError as exc:
                problems.append(f"{mod.title}: {exc}")
        return problems

    def _announce(self, _problems: object, say_nothing_new: bool = False) -> None:
        names = [m.title for m in self.library.mods() if self.library.newer_release(m)]
        if names:
            self.host.notify(f"Update available: {', '.join(names)}", "info")
        elif say_nothing_new:
            self.host.notify("Your mods are up to date", "success")

    # -- actions -----------------------------------------------------------

    def _open_url(self, url: str) -> None:
        QDesktopServices.openUrl(QUrl(url))

    def _open_page(self) -> None:
        self._open_url(self._mod().page)

    def _choose_game(self) -> None:
        mod = self._mod()
        extensions = SYSTEMS[mod.system].extensions
        if mod.system == "gc" and self.host.disc_tool():
            extensions += COMPRESSED_DISCS
        kinds = " ".join(f"*{ext}" for ext in extensions)
        start = self.library.game(mod) or str(self.library.rom_root / mod.system)
        path, _ = QFileDialog.getOpenFileName(
            self, f"Choose your own copy of {mod.game_name or 'the game'}", start,
            f"{SYSTEMS[mod.system].name} games ({kinds});;All files (*)",
        )
        if path:
            self.use_game(mod, Path(path))

    def use_game(self, mod: Mod, path: Path) -> None:
        def done(check: object) -> None:
            assert isinstance(check, GameCheck)
            self._checks[mod.id] = check
            self.library.set_game(mod, path)

        can_convert = self.host.disc_tool() is not None
        self._start(
            "Checking your game", lambda report: self.library.check_game(mod, path, report, can_convert), done
        )

    def _choose_patch(self) -> None:
        path = choose_patch_file(self)
        if path:
            self.use_patch_file(self._mod(), path)

    def use_patch_file(self, mod: Mod, file: Path, failed: Optional[Callable[[], None]] = None) -> None:
        def work(report: Report) -> tuple[list[Path], str]:
            found = self.library.unpack(mod, file, self.host.seven_zip(), report)
            return found, self.library.hash_for(mod, file)

        def done(result: object) -> None:
            found, digest = result  # type: ignore[misc]
            self._keep_patch(mod, found, "", _version_in(file.stem), digest)

        self._start("Reading the patch", work, done, failed=failed)

    def _keep_patch(self, mod: Mod, found: list[Path], version: str, fallback: str, digest: str) -> None:
        patch: Optional[Path] = found[0] if found else None
        if len(found) > 1:
            names = [p.name for p in found]
            name, ok = QInputDialog.getItem(self, "Choose a patch", "This download has more than one patch:", names, 0, False)
            patch = found[names.index(name)] if ok else None
        if patch is None:
            return
        try:
            self.library.set_patch(mod, patch, version or _version_in(patch.stem) or fallback, digest)
        except PatchError as exc:
            self.host.notify(str(exc), "danger")
            return
        # The patch knows exactly which game it needs, so an earlier answer may no longer hold.
        self._checks.pop(mod.id, None)
        game = self.library.game(mod)
        if game and Path(game).is_file():
            self.use_game(mod, Path(game))

    def _download(self) -> None:
        mod = self._mod()

        def work(report: Report) -> tuple[Release, list[Path]]:
            report("Looking up the newest version", 0, 0)
            release = self.library.check_for_update(mod)
            return release, self.library.download(mod, release, self.host.seven_zip(), self.host.scan, report)

        def done(result: object) -> None:
            release, found = result  # type: ignore[misc]
            self._keep_patch(mod, found, release.version, "", release.hash_value)

        self._start(f"Downloading {mod.title}", work, done)

    def _install(self) -> None:
        mod = self._mod()
        patch, build, latest = self.library.patch(mod), self.library.build(mod), self.library.latest(mod)
        if patch and build and latest and latest.version == patch.version and save_outlook(latest.notes) == SAVES_BREAK:
            answer = QMessageBox.question(
                self, "Old saves won't carry over",
                f"The notes for {mod.title} {patch.version} say old saves won't work with it.\n\n"
                f"Your saves are backed up first, and the version you have now is kept so you can go back. Update now?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return
        game, folders = Path(self.library.game(mod)), self.host.save_dirs(mod.system)
        disc_tool = self.host.disc_tool()

        def work(report: Report) -> object:
            with self.library.plain_disc(mod, game, disc_tool, report) as disc:
                check = self.library.check_game(mod, disc, report)
                if check.ok is False:
                    return check
                return check, self.library.install(mod, disc, folders, report, game)

        def done(result: object) -> None:
            if isinstance(result, GameCheck):
                self._checks[mod.id] = result
                self.host.notify(result.message, "danger")
                return
            check, installed = result  # type: ignore[misc]
            self._checks[mod.id] = check
            self._say_built(mod, installed)

        self._start(f"Building {mod.title}", work, done)

    def _say_built(self, mod: Mod, installed: InstallResult) -> None:
        saved = " Your saves were backed up." if installed.save_backup else ""
        self.host.notify(f"{f'{mod.title} {installed.build.version}'.strip()} is ready to play.{saved}", "success")

    def _roll_back(self) -> None:
        mod = self._mod()
        folders = self.host.save_dirs(mod.system)
        self._start(
            f"Going back to the earlier {mod.title}",
            lambda report: self.library.roll_back(mod, folders, report),
            lambda result: self._say_built(mod, result),  # type: ignore[arg-type]
        )

    def _play(self) -> None:
        build = self.library.build(self._mod())
        if build:
            self.host.play(self._mod().system, Path(build.path))

    def _show_folder(self) -> None:
        build = self.library.build(self._mod())
        if build:
            self.host.open_folder(Path(build.path).parent)

    def _saves_folder(self, mod: Mod) -> Path:
        return self.library.mods_dir / mod.id / "saves"

    def _show_saves(self) -> None:
        self.host.open_folder(self._saves_folder(self._mod()))

    def _add_patch(self) -> None:
        key = self.chips.current_key()
        dialog = AddPatchDialog(self, key if key in SYSTEMS else "")
        if dialog.exec() != QDialog.Accepted or dialog.patch is None:
            return
        self.add_patch(
            dialog.title_input.text(), dialog.system_combo.currentData(), dialog.patch, dialog.page_input.text().strip()
        )

    def add_patch(self, title: str, system: str, file: Path, page: str = "") -> None:
        mod = self.library.add_custom(title, system, page)
        self._fill_list()
        self.select(mod.id)

        def forget() -> None:
            self.library.remove_custom(mod)
            self._fill_list()

        self.use_patch_file(mod, file, failed=forget)

    def _remove(self) -> None:
        mod = self._mod()
        answer = QMessageBox.question(
            self, "Remove from list",
            f"Remove {mod.title} from the list? The modded copy and save backups stay on your PC.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if answer == QMessageBox.Yes:
            self.library.remove_custom(mod)
            self._current = ""
            self._fill_list()


def _named(version: str, without: str = "No version number") -> str:
    return f"Version {version}" if version else without


def _build_text(build: Optional[Build], patch: Optional[PatchFile]) -> str:
    if not build or not patch:
        return "Build modded copy"
    if not patch.version:
        return "Rebuild with this patch"
    return f"{'Update' if is_newer(patch.version, build.version) else 'Switch'} to {patch.version}"


def _day(stamp: str) -> str:
    when = datetime.fromisoformat(stamp)
    days = (datetime.now().date() - when.date()).days
    return {0: "today", 1: "yesterday"}.get(days, f"{when:%B} {when.day}")
