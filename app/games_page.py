"""The My Games page: every game in the ROM folder, with its cover, its details and a Play button."""
from __future__ import annotations

from collections import Counter, OrderedDict
from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import (
    QAbstractListModel, QModelIndex, QObject, QRect, QRunnable, QSize, Qt, QThreadPool, Signal,
)
from PySide6.QtGui import QColor, QFont, QImage, QImageReader, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QListView, QMenu, QPushButton,
    QScrollArea, QStackedWidget, QStyle, QStyledItemDelegate, QVBoxLayout, QWidget,
)

import game_library
from emulator_ui import GameLauncher
from emulators import system_name
from game_library import Game
from mods_page import ModJob, _label
from ui_icons import get_icon
from ui_theme import ThemePalette
from ui_widgets import EmptyStateWidget, FlowLayout

COVER = QSize(132, 168)
_TILE = QSize(COVER.width() + 20, COVER.height() + 58)
_BIG_COVER = QSize(252, 230)
_KEEP_COVERS = 600


class _LoaderSignals(QObject):
    loaded = Signal(str, QImage)


class _Loader(QRunnable):
    """Reads one picture, already shrunk to the size it's shown at."""

    def __init__(self, path: Path, size: QSize, signals: _LoaderSignals) -> None:
        super().__init__()
        self._path, self._size, self._signals = path, size, signals

    def run(self) -> None:
        reader = QImageReader(str(self._path))
        reader.setAutoTransform(True)
        size = reader.size()
        if size.isValid():
            reader.setScaledSize(size.scaled(self._size, Qt.KeepAspectRatio))
        image = reader.read()
        try:
            self._signals.loaded.emit(str(self._path), image)
        except RuntimeError:
            pass  # the page closed while the picture was loading


class GamesModel(QAbstractListModel):
    def __init__(self, parent: QObject) -> None:
        super().__init__(parent)
        self.games: list[Game] = []
        self._covers: OrderedDict[str, Optional[QPixmap]] = OrderedDict()
        self._signals = _LoaderSignals(self)
        self._signals.loaded.connect(self._on_loaded)
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(2)

    def show(self, games: list[Game]) -> None:
        self.beginResetModel()
        self.games = games
        self.endResetModel()

    def forget_covers(self) -> None:
        self._covers.clear()

    def stop(self) -> None:
        self._pool.clear()
        self._pool.waitForDone(3000)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.games)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole):
        if not index.isValid():
            return None
        game = self.games[index.row()]
        if role == Qt.DisplayRole:
            return game.title
        if role == Qt.UserRole:
            return game
        if role in (Qt.ToolTipRole, Qt.AccessibleTextRole):
            return f"{game.title}, {system_name(game.system)}"
        return None

    def cover(self, game: Game) -> Optional[QPixmap]:
        """The cover if it's ready. Otherwise it starts loading and the tile repaints later."""
        if game.art is None:
            return None
        key = str(game.art)
        if key in self._covers:
            self._covers.move_to_end(key)
            return self._covers[key]
        self._covers[key] = None
        while len(self._covers) > _KEEP_COVERS:
            self._covers.popitem(last=False)
        self._pool.start(_Loader(game.art, COVER * 2, self._signals))
        return None

    def _on_loaded(self, key: str, image: QImage) -> None:
        if key not in self._covers or image.isNull():
            return
        self._covers[key] = QPixmap.fromImage(image)
        for row, game in enumerate(self.games):
            if str(game.art) == key:
                self.dataChanged.emit(self.index(row), self.index(row))


def paint_cover(painter: QPainter, area: QRect, game: Game, picture: Optional[QPixmap], palette: ThemePalette) -> None:
    painter.save()
    painter.setRenderHints(QPainter.Antialiasing | QPainter.SmoothPixmapTransform)
    shape = QPainterPath()
    shape.addRoundedRect(area, 8, 8)
    painter.setClipPath(shape)
    painter.fillRect(area, QColor(palette.bg_elevated))
    if picture is not None and not picture.isNull():
        size = picture.size().scaled(area.size(), Qt.KeepAspectRatio)
        spot = QRect(0, 0, size.width(), size.height())
        spot.moveCenter(area.center())
        painter.drawPixmap(spot, picture)
    else:
        icon = QRect(0, 0, 34, 34)
        icon.moveCenter(area.center())
        icon.translate(0, -14)
        get_icon("gamepad", palette.text_muted, 34).paint(painter, icon)
        painter.setPen(QColor(palette.text_muted))
        text = area.adjusted(10, 0, -10, 0)
        text.setTop(icon.bottom() + 8)
        painter.drawText(text, Qt.AlignHCenter | Qt.AlignTop | Qt.TextWordWrap, system_name(game.system))
    painter.setClipping(False)
    painter.setPen(QColor(palette.border_subtle))
    painter.drawPath(shape)
    painter.restore()


class _TileDelegate(QStyledItemDelegate):
    def __init__(self, model: GamesModel, page: "GamesPage") -> None:
        super().__init__(page)
        self._model, self._page = model, page

    def sizeHint(self, _option, _index) -> QSize:
        return _TILE

    def paint(self, painter: QPainter, option, index: QModelIndex) -> None:
        palette = self._page.palette_
        if palette is None:
            return
        game: Game = index.data(Qt.UserRole)
        tile = option.rect.adjusted(2, 2, -2, -2)
        selected = bool(option.state & QStyle.State_Selected)
        if selected or option.state & QStyle.State_MouseOver:
            painter.save()
            painter.setRenderHint(QPainter.Antialiasing)
            painter.setPen(QColor(palette.accent) if selected else Qt.NoPen)
            painter.setBrush(QColor(palette.bg_selected if selected else palette.bg_hover))
            painter.drawRoundedRect(tile, 10, 10)
            painter.restore()
        area = QRect(tile.left() + (tile.width() - COVER.width()) // 2, tile.top() + 8, COVER.width(), COVER.height())
        paint_cover(painter, area, game, self._model.cover(game), palette)
        painter.save()
        font = QFont(option.font)
        font.setWeight(QFont.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor(palette.text_primary))
        line = QRect(area.left(), area.bottom() + 6, area.width(), 18)
        painter.drawText(line, Qt.AlignLeft | Qt.AlignVCenter,
                         painter.fontMetrics().elidedText(game.title, Qt.ElideRight, line.width()))
        painter.setFont(option.font)
        painter.setPen(QColor(palette.text_muted))
        line.translate(0, 17)
        painter.drawText(line, Qt.AlignLeft | Qt.AlignVCenter, system_name(game.system))
        painter.restore()


class _BigCover(QWidget):
    def __init__(self, page: "GamesPage") -> None:
        super().__init__()
        self._page = page
        self._game: Optional[Game] = None
        self._picture: Optional[QPixmap] = None
        self.setFixedSize(_BIG_COVER)

    def show_game(self, game: Game) -> None:
        self._game, self._picture = game, None
        if game.art is not None:
            reader = QImageReader(str(game.art))
            reader.setAutoTransform(True)
            size = reader.size()
            if size.isValid():
                reader.setScaledSize(size.scaled(_BIG_COVER * 2, Qt.KeepAspectRatio))
            image = reader.read()
            self._picture = None if image.isNull() else QPixmap.fromImage(image)
        self.update()

    def paintEvent(self, _event) -> None:
        if self._game is not None and self._page.palette_ is not None:
            painter = QPainter(self)
            paint_cover(painter, self.rect().adjusted(0, 0, -1, -1), self._game, self._picture, self._page.palette_)


class GamesPage(QWidget):
    def __init__(
        self,
        rom_root: Path,
        picked_dir: Path,
        launcher: GameLauncher,
        open_folder: Callable[[Path], None],
        notify: Callable[[str, str], None],
        header: QHBoxLayout,
    ) -> None:
        super().__init__()
        self.setObjectName("pageContainer")
        self.palette_: Optional[ThemePalette] = None
        self.rom_root = rom_root
        self._picked_dir = picked_dir
        self._launcher = launcher
        self._open_folder = open_folder
        self._notify = notify
        self._games: list[Game] = []
        self._game: Optional[Game] = None
        self._scanned = False
        self.job: Optional[ModJob] = None

        column = QVBoxLayout(self)
        column.setContentsMargins(24, 22, 24, 20)
        column.setSpacing(14)
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.setCursor(Qt.PointingHandCursor)
        self.refresh_btn.clicked.connect(self.rescan)
        header.addWidget(self.refresh_btn)
        column.addLayout(header)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Find a game...")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._fill)
        self.system_combo = QComboBox()
        self.system_combo.setAccessibleName("Console")
        self.system_combo.setMinimumWidth(220)
        self.system_combo.addItem("All consoles", "")
        self.system_combo.currentIndexChanged.connect(self._fill)
        filters = QHBoxLayout()
        filters.setSpacing(10)
        filters.addWidget(self.search_input, 1)
        filters.addWidget(self.system_combo)
        column.addLayout(filters)

        self.model = GamesModel(self)
        self.grid = QListView()
        self.grid.setObjectName("gameGrid")
        self.grid.setAccessibleName("Games")
        self.grid.setModel(self.model)
        self.grid.setItemDelegate(_TileDelegate(self.model, self))
        self.grid.setViewMode(QListView.IconMode)
        self.grid.setResizeMode(QListView.Adjust)
        self.grid.setMovement(QListView.Static)
        self.grid.setUniformItemSizes(True)
        self.grid.setSpacing(4)
        self.grid.setMouseTracking(True)
        self.grid.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.grid.setFrameShape(QFrame.NoFrame)
        self.grid.selectionModel().currentChanged.connect(self._on_current)
        self.grid.activated.connect(self._on_activated)

        self.empty = EmptyStateWidget("gamepad", "", "")
        self.stack = QStackedWidget()
        self.stack.addWidget(self.empty)
        self.stack.addWidget(self.grid)
        body = QHBoxLayout()
        body.setSpacing(16)
        body.addWidget(self.stack, 1)
        self.detail = self._build_detail()
        body.addWidget(self.detail)
        column.addLayout(body, 1)

        launcher.changed.connect(self._show_emulator)
        self._fill()

    def _build_detail(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setObjectName("detailScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setFixedWidth(_BIG_COVER.width() + 18)
        inner = QWidget()
        column = QVBoxLayout(inner)
        column.setContentsMargins(0, 0, 12, 0)
        column.setSpacing(8)
        self.cover = _BigCover(self)
        self.title_lbl = _label("detailTitle")
        self.system_lbl = _label("mutedLabel")
        self.play_btn = QPushButton("Play")
        self.play_btn.setObjectName("primaryBtn")
        self.play_btn.setCursor(Qt.PointingHandCursor)
        self.play_btn.clicked.connect(self._play)
        self.emulator_lbl = _label("mutedLabel")
        self.emulator_btn = QPushButton("Change emulator")
        self.emulator_btn.clicked.connect(self._change_emulator)
        self.picture_btn = QPushButton("Picture")
        self.picture_btn.clicked.connect(self._picture_menu)
        self.folder_btn = QPushButton("Open folder")
        self.folder_btn.clicked.connect(lambda: self._game and self._open_folder(self._game.path.parent))
        row = FlowLayout(8)
        for button in (self.emulator_btn, self.picture_btn, self.folder_btn):
            button.setObjectName("ghostBtn")
            button.setCursor(Qt.PointingHandCursor)
            row.addWidget(button)
        self.facts_lbl = _label("mutedLabel")
        self.about_lbl = _label("detailText")
        for widget in (self.cover, self.title_lbl, self.system_lbl, self.play_btn, self.emulator_lbl):
            column.addWidget(widget)
        column.addLayout(row)
        column.addWidget(self.facts_lbl)
        column.addWidget(self.about_lbl)
        column.addStretch(1)
        scroll.setWidget(inner)
        scroll.viewport().setAutoFillBackground(False)
        inner.setAutoFillBackground(False)
        return scroll

    # -- Reading the folder ------------------------------------------------
    def set_rom_root(self, rom_root: Path) -> None:
        if rom_root != self.rom_root:
            self.stop()
            self.rom_root = rom_root
            self._games, self._scanned = [], False
            self._fill_systems()
            self._fill()
            if self.isVisible():
                self.rescan()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._scanned:
            self.rescan()

    def rescan(self) -> None:
        if self.job is not None:
            return
        self._scanned = True
        rom_root, picked = self.rom_root, self._picked_dir
        self.job = ModJob(lambda report: game_library.scan(rom_root, picked, report))
        self.job.finished.connect(self._on_scanned)
        self.refresh_btn.setEnabled(False)
        self._fill()
        self.job.start()

    def _on_scanned(self) -> None:
        job, self.job = self.job, None
        if job is None:
            return
        self.refresh_btn.setEnabled(True)
        if job.error:
            self._notify(job.error, "warning")
        elif not job.cancelled:
            self._games = job.result
            self.model.forget_covers()
            self._fill_systems()
        self._fill()

    def _fill_systems(self) -> None:
        keep = self.system_combo.currentData()
        counts = Counter(g.key for g in self._games)
        self.system_combo.blockSignals(True)
        self.system_combo.clear()
        self.system_combo.addItem(f"All consoles ({len(self._games)})" if counts else "All consoles", "")
        for key in sorted(counts, key=lambda k: system_name(k).lower()):
            self.system_combo.addItem(f"{system_name(key)} ({counts[key]})", key)
        self.system_combo.setCurrentIndex(max(0, self.system_combo.findData(keep)))
        self.system_combo.blockSignals(False)

    def stop(self) -> None:
        job, self.job = self.job, None
        if job is not None:
            job.cancel()
            job.wait(5000)
            self.refresh_btn.setEnabled(True)
        self.model.stop()

    # -- Showing it ---------------------------------------------------------
    def _fill(self, *_args) -> None:
        wanted, words = self.system_combo.currentData(), self.search_input.text().lower().split()
        games = [
            g for g in self._games
            if wanted in ("", g.key) and all(word in g.title.lower() for word in words)
        ]
        before = self._game
        self.model.show(games)
        if games:
            row = next((n for n, g in enumerate(games) if before and g.path == before.path), 0)
            self.stack.setCurrentIndex(1)
            self.grid.setCurrentIndex(self.model.index(row))
            self._show_game(games[row])
            return
        self._game = None
        self.detail.setVisible(False)
        self.stack.setCurrentIndex(0)
        if self.job is not None:
            text = "Looking for games", "Reading your ROM folder."
        elif self._games:
            text = "No match", "Try a shorter name or another console."
        else:
            text = "No games found", (
                f"Games go in {self.rom_root}, in a folder for each console, such as gba or gc. "
                "You can change that folder in Settings."
            )
        self.empty.set_text(*text)

    def _on_current(self, index: QModelIndex, _before: QModelIndex) -> None:
        if index.isValid():
            self._show_game(index.data(Qt.UserRole))

    def _on_activated(self, index: QModelIndex) -> None:
        self._show_game(index.data(Qt.UserRole))
        self._play()

    def _show_game(self, game: Game) -> None:
        self._game = game
        self.detail.setVisible(True)
        self.cover.show_game(game)
        self.title_lbl.setText(game.title)
        self.system_lbl.setText(system_name(game.system))
        self.facts_lbl.setText("\n".join(f"{name}: {value}" for name, value in game.details.items()))
        self.facts_lbl.setVisible(bool(game.details))
        self.about_lbl.setText(game.description)
        self.about_lbl.setVisible(bool(game.description))
        self._show_emulator()

    def _show_emulator(self) -> None:
        if self._game is None:
            return
        emulator = self._launcher.emulator_for(self._game.system)
        self.emulator_lbl.setText(
            f"Opens in {emulator.name}" if emulator else "No emulator found. Play asks you to choose one."
        )
        self.emulator_btn.setText("Change emulator" if emulator else "Choose emulator")

    # -- Buttons -------------------------------------------------------------
    def _play(self) -> None:
        if self._game is not None:
            self._launcher.play(self._game.system, self._game.path)

    def _change_emulator(self) -> None:
        if self._game is not None:
            self._launcher.ask_for_emulator(self._game.system)

    def _picture_menu(self) -> None:
        menu = QMenu(self)
        menu.addAction("Choose a picture...", self._choose_picture)
        remove = menu.addAction("Remove my picture", lambda: self._set_picture(None))
        art = self._game.art if self._game else None
        remove.setEnabled(art is not None and self._picked_dir in art.parents)
        menu.exec(self.picture_btn.mapToGlobal(self.picture_btn.rect().bottomLeft()))

    def _choose_picture(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Choose a picture", "", "Pictures (*.png *.jpg *.jpeg *.webp)")
        if name:
            self._set_picture(Path(name))

    def _set_picture(self, picture: Optional[Path]) -> None:
        if self._game is None:
            return
        try:
            game_library.pick_art(self._game, self.rom_root, self._picked_dir, picture)
        except OSError as exc:
            self._notify(f"The picture couldn't be saved. ({exc.strerror or exc})", "warning")
            return
        self.rescan()

    def apply_palette(self, palette: ThemePalette) -> None:
        self.palette_ = palette
        self.empty.apply_palette(palette)
        self.refresh_btn.setIcon(get_icon("refresh", palette.text_primary, 14))
        self.play_btn.setIcon(get_icon("play", "#ffffff", 14))
        self.folder_btn.setIcon(get_icon("folder", palette.text_secondary, 14))
        self.grid.viewport().update()
        self.cover.update()
