from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QEasingCurve, QObject, QPointF, QPropertyAnimation, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLayoutItem,
    QProxyStyle,
    QPushButton,
    QStyle,
    QStyledItemDelegate,
    QStyleFactory,
    QStyleOption,
    QStyleOptionViewItem,
    QVBoxLayout,
    QWidget,
)

from app_paths import APP_NAME, APP_VERSION, get_assets_dir
from security_audit import AuditReport
from ui_icons import get_icon, get_pixmap
from ui_theme import DARK_PALETTE, ThemePalette


# The pages in the order they are stacked in the main window. Ctrl+1, Ctrl+2... follow this order.
NAV_PAGES = (
    ("compass", "Scout & Download"),
    ("shield", "Security Auditor"),
    ("hard_drive", "Vault & Quarantine"),
    ("layers", "BIOS Checker"),
    ("shield_check", "Legal Sources"),
    ("gamepad", "My Games"),
    ("puzzle", "Mods"),
    ("sliders", "Settings"),
)
PAGE_MODS = 6
PAGE_SETTINGS = len(NAV_PAGES) - 1


def _repolish(widget: QWidget) -> None:
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


class AppProxyStyle(QProxyStyle):
    """Fusion-based proxy style removing focus rects and rendering crisp checkboxes & arrows."""

    def __init__(self) -> None:
        super().__init__(QStyleFactory.create("Fusion"))
        self._palette: ThemePalette = DARK_PALETTE

    def set_palette_tokens(self, palette: ThemePalette) -> None:
        self._palette = palette

    def drawPrimitive(self, element, option: QStyleOption, painter: QPainter, widget: Optional[QWidget] = None) -> None:
        if element == QStyle.PE_FrameFocusRect:
            return

        if element == QStyle.PE_IndicatorCheckBox:
            p = self._palette
            painter.save()
            painter.setRenderHint(QPainter.Antialiasing, True)
            rect = QRectF(option.rect)
            side = min(rect.width(), rect.height(), 18.0)
            cx = rect.center().x()
            cy = rect.center().y()
            box = QRectF(cx - side / 2.0, cy - side / 2.0, side, side)

            checked = bool(option.state & QStyle.State_On)
            partial = bool(option.state & QStyle.State_NoChange)
            hovered = bool(option.state & QStyle.State_MouseOver)
            enabled = bool(option.state & QStyle.State_Enabled)

            if checked or partial:
                fill = QColor(p.accent if enabled else p.border_strong)
                border = fill
                painter.setBrush(fill)
                painter.setPen(QPen(border, 1.4))
                painter.drawRoundedRect(box, 4.5, 4.5)
                mark_pen = QPen(QColor("#ffffff"), 2.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
                painter.setPen(mark_pen)
                if checked:
                    x0, y0 = box.left(), box.top()
                    painter.drawPolyline([
                        QPointF(x0 + side * 0.24, y0 + side * 0.52),
                        QPointF(x0 + side * 0.43, y0 + side * 0.72),
                        QPointF(x0 + side * 0.78, y0 + side * 0.30),
                    ])
                else:
                    painter.drawLine(
                        QPointF(box.left() + side * 0.26, box.center().y()),
                        QPointF(box.right() - side * 0.26, box.center().y()),
                    )
            else:
                border_col = QColor(p.accent if (hovered and enabled) else p.border_strong)
                painter.setBrush(QColor(p.bg_input))
                painter.setPen(QPen(border_col, 1.5))
                painter.drawRoundedRect(box, 4.5, 4.5)

            painter.restore()
            return

        if element in (QStyle.PE_IndicatorArrowDown, QStyle.PE_IndicatorArrowUp):
            p = self._palette
            painter.save()
            painter.setRenderHint(QPainter.Antialiasing, True)
            enabled = bool(option.state & QStyle.State_Enabled)
            col = QColor(p.text_secondary if enabled else p.text_muted)
            painter.setPen(QPen(col, 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            c = QRectF(option.rect).center()
            if element == QStyle.PE_IndicatorArrowDown:
                painter.drawPolyline([
                    QPointF(c.x() - 4.0, c.y() - 2.0),
                    QPointF(c.x(), c.y() + 2.5),
                    QPointF(c.x() + 4.0, c.y() - 2.0),
                ])
            else:
                painter.drawPolyline([
                    QPointF(c.x() - 4.0, c.y() + 2.0),
                    QPointF(c.x(), c.y() - 2.5),
                    QPointF(c.x() + 4.0, c.y() + 2.0),
                ])
            painter.restore()
            return

        super().drawPrimitive(element, option, painter, widget)


class StatusBadgeDelegate(QStyledItemDelegate):
    """Paints rounded pill status badges cleanly inside table cells."""

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._palette: ThemePalette = DARK_PALETTE

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette

    def _resolve_colors(self, text: str, tone_hint: str) -> tuple[QColor, QColor, QColor]:
        p = self._palette
        t = (tone_hint or "").lower()
        low = text.lower()
        if not t:
            if any(k in low for k in ("direct", "pass", "clean", "verified")):
                t = "success"
            elif any(k in low for k in ("critical", "block", "threat", "fail")):
                t = "danger"
            elif any(k in low for k in ("warn", "browser", "captcha", "archive")):
                t = "warning"
            elif any(k in low for k in ("subpage", "page", "game")):
                t = "accent"
            else:
                t = "muted"

        if t == "success":
            return QColor(p.success_soft), QColor(p.success), QColor(p.success)
        if t == "danger":
            return QColor(p.danger_soft), QColor(p.danger), QColor(p.danger)
        if t == "warning":
            return QColor(p.warning_soft), QColor(p.warning), QColor(p.warning)
        if t == "accent":
            return QColor(p.accent_soft), QColor(p.accent), QColor(p.accent)
        return QColor(p.bg_elevated), QColor(p.text_secondary), QColor(p.border_strong)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        p = self._palette
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing, True)

        # Row background matching QTableWidget styling
        if option.state & QStyle.State_Selected:
            bg = QColor(p.bg_selected)
        elif option.features & QStyleOptionViewItem.Alternate:
            bg = QColor(p.bg_elevated)
        else:
            bg = QColor(p.bg_surface)

        painter.fillRect(option.rect, bg)
        painter.setPen(QPen(QColor(p.border_subtle), 1.0))
        painter.drawLine(option.rect.bottomLeft(), option.rect.bottomRight())

        text = str(index.data(Qt.DisplayRole) or "").strip()
        if not text:
            painter.restore()
            return

        tone_hint = str(index.data(Qt.UserRole + 1) or "")
        bg_pill, fg_pill, border_pill = self._resolve_colors(text, tone_hint)
        border_pill.setAlpha(95)

        font = QFont(option.font)
        font.setPointSizeF(max(8.5, option.font.pointSizeF() - 1.2 if option.font.pointSizeF() > 0 else 9.0))
        font.setWeight(QFont.DemiBold)
        painter.setFont(font)
        fm = QFontMetrics(font)

        max_pill_w = max(40, option.rect.width() - 16)
        text_w = fm.horizontalAdvance(text)
        pill_w = min(max_pill_w, text_w + 20)
        pill_h = 24
        px = option.rect.left() + 8
        py = option.rect.top() + (option.rect.height() - pill_h) // 2
        pill_rect = QRectF(px, py, pill_w, pill_h)

        painter.setBrush(bg_pill)
        painter.setPen(QPen(border_pill, 1.0))
        painter.drawRoundedRect(pill_rect, 12.0, 12.0)

        painter.setPen(fg_pill)
        elided = fm.elidedText(text, Qt.ElideRight, int(pill_w - 14))
        painter.drawText(pill_rect, Qt.AlignCenter, elided)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        text = str(index.data(Qt.DisplayRole) or "").strip()
        font = QFont(option.font)
        font.setWeight(QFont.DemiBold)
        fm = QFontMetrics(font)
        w = max(92, fm.horizontalAdvance(text) + 42)
        return QSize(w, 38)


class NavButton(QPushButton):
    """Left navigation rail button with accent strip, vector icon, label, and optional count badge."""

    def __init__(self, icon_name: str, label: str, parent: Optional[QWidget] = None) -> None:
        super().__init__("", parent)
        self.setObjectName("navBtn")
        self.setCheckable(False)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedHeight(42)
        self.setMinimumWidth(180)
        self._icon_name = icon_name
        self._label = label
        self._active = False
        self._badge_text = ""
        self._badge_tone = "neutral"
        self._palette = DARK_PALETTE
        self.setAccessibleName(label)

    def set_active(self, active: bool) -> None:
        self._active = active
        self.setProperty("active", "true" if active else "false")
        _repolish(self)

    def set_badge(self, text: str, tone: str = "neutral") -> None:
        self._badge_text = text.strip()
        self._badge_tone = tone
        self.update()

    def apply_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        p = self._palette
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)

        w = self.width()
        h = self.height()

        if self._active:
            bar_rect = QRectF(3.0, (h - 20.0) / 2.0, 3.0, 20.0)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(p.accent))
            painter.drawRoundedRect(bar_rect, 1.5, 1.5)

        hovered = self.underMouse()
        icon_color = p.accent if self._active else (p.text_primary if hovered else p.text_secondary)
        pm = get_pixmap(self._icon_name, icon_color, 17)
        painter.drawPixmap(15, (h - 17) // 2, pm)

        font = QFont(self.font())
        font.setPointSizeF(9.8)
        font.setWeight(QFont.DemiBold if self._active else QFont.Medium)
        painter.setFont(font)
        text_color = QColor(p.text_primary if (self._active or hovered) else p.text_secondary)
        painter.setPen(text_color)

        badge_space = 0
        if self._badge_text:
            bfont = QFont(self.font())
            bfont.setPointSizeF(8.3)
            bfont.setWeight(QFont.Bold)
            bfm = QFontMetrics(bfont)
            bw = max(22, bfm.horizontalAdvance(self._badge_text) + 12)
            bh = 20
            bx = w - bw - 10
            by = (h - bh) // 2
            badge_space = bw + 16

            if self._badge_tone == "warning":
                b_bg, b_fg = QColor(p.warning_soft), QColor(p.warning)
            elif self._badge_tone == "danger":
                b_bg, b_fg = QColor(p.danger_soft), QColor(p.danger)
            elif self._badge_tone == "success":
                b_bg, b_fg = QColor(p.success_soft), QColor(p.success)
            elif self._badge_tone == "accent":
                b_bg, b_fg = QColor(p.accent_soft), QColor(p.accent)
            else:
                b_bg, b_fg = QColor(p.bg_input), QColor(p.text_secondary)

            painter.save()
            painter.setBrush(b_bg)
            painter.setPen(QPen(QColor(p.border_subtle), 1.0))
            painter.drawRoundedRect(QRectF(bx, by, bw, bh), 10.0, 10.0)
            painter.setFont(bfont)
            painter.setPen(b_fg)
            painter.drawText(QRectF(bx, by, bw, bh), Qt.AlignCenter, self._badge_text)
            painter.restore()

        fm = QFontMetrics(font)
        max_lbl_w = max(40, w - 42 - badge_space - 8)
        elided = fm.elidedText(self._label, Qt.ElideRight, max_lbl_w)
        painter.drawText(QRect(42, 0, max_lbl_w, h), Qt.AlignVCenter | Qt.AlignLeft, elided)
        painter.end()


class NavRail(QFrame):
    """Windows 11 sidebar navigation rail with brand mark, badges, Defender status, and theme switcher."""

    page_selected = Signal(int)
    theme_selected = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("navRail")
        self.setFixedWidth(226)
        self._palette = DARK_PALETTE
        self._active_index = 0
        self._active_theme_mode = "system"
        self._defender_ready = False

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 14, 12, 14)
        root.setSpacing(6)

        # Brand Header
        brand_frame = QFrame()
        brand_frame.setObjectName("navHeader")
        brand_row = QHBoxLayout(brand_frame)
        brand_row.setContentsMargins(4, 2, 4, 8)
        brand_row.setSpacing(10)

        self.logo_lbl = QLabel()
        self.logo_lbl.setFixedSize(34, 34)
        self._load_brand_logo()

        title_col = QVBoxLayout()
        title_col.setContentsMargins(0, 0, 0, 0)
        title_col.setSpacing(1)
        brand_title = QLabel(APP_NAME)
        brand_title.setObjectName("brandTitle")
        brand_ver = QLabel(f"v{APP_VERSION} · Win64")
        brand_ver.setObjectName("brandVersion")
        title_col.addWidget(brand_title)
        title_col.addWidget(brand_ver)

        brand_row.addWidget(self.logo_lbl)
        brand_row.addLayout(title_col, 1)
        root.addWidget(brand_frame)

        div1 = QFrame()
        div1.setObjectName("railDivider")
        root.addWidget(div1)
        root.addSpacing(6)

        self.nav_buttons: list[NavButton] = []
        for idx, (icon_name, label) in enumerate(NAV_PAGES):
            btn = NavButton(icon_name, label)
            btn.setToolTip(f"{label} (Ctrl+{idx + 1})")
            btn.clicked.connect(lambda _=False, i=idx: self._on_nav_clicked(i))
            self.nav_buttons.append(btn)
            root.addWidget(btn)

        root.addStretch(1)

        div2 = QFrame()
        div2.setObjectName("railDivider")
        root.addWidget(div2)

        # Utility Footer: Defender readiness + Theme Segmented Switch
        footer = QFrame()
        footer.setObjectName("navFooter")
        f_layout = QVBoxLayout(footer)
        f_layout.setContentsMargins(4, 8, 4, 0)
        f_layout.setSpacing(10)

        def_row = QHBoxLayout()
        def_row.setContentsMargins(4, 0, 4, 0)
        def_row.setSpacing(7)
        self.defender_dot = QLabel()
        self.defender_dot.setFixedSize(14, 14)
        self.defender_lbl = QLabel("Heuristics Active")
        self.defender_lbl.setObjectName("mutedLabel")
        def_row.addWidget(self.defender_dot)
        def_row.addWidget(self.defender_lbl, 1)
        f_layout.addLayout(def_row)

        theme_bar = QFrame()
        theme_bar.setObjectName("themeBar")
        tb_layout = QHBoxLayout(theme_bar)
        tb_layout.setContentsMargins(3, 3, 3, 3)
        tb_layout.setSpacing(3)

        self.theme_buttons: dict[str, QPushButton] = {}
        for mode, icon_name, caption in (
            ("system", "monitor", "Auto"),
            ("dark", "moon", "Dark"),
            ("light", "sun", "Light"),
        ):
            tbtn = QPushButton(f" {caption}")
            tbtn.setObjectName("themeSegBtn")
            tbtn.setCursor(Qt.PointingHandCursor)
            tbtn.setToolTip(f"Switch theme to {caption}")
            tbtn.clicked.connect(lambda _=False, m=mode: self.theme_selected.emit(m))
            self.theme_buttons[mode] = tbtn
            tb_layout.addWidget(tbtn, 1)

        f_layout.addWidget(theme_bar)
        root.addWidget(footer)
        self.set_active_index(0)

    def _load_brand_logo(self) -> None:
        assets_dir = get_assets_dir()
        for name in ("icon_64.png", "icon_256.png", "GameVaultScout.ico"):
            cand = assets_dir / name
            if cand.exists():
                pm = QPixmap(str(cand))
                if not pm.isNull():
                    self.logo_lbl.setPixmap(pm.scaled(34, 34, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                    return
        self.logo_lbl.setPixmap(get_pixmap("shield_check", self._palette.accent, 28))

    def _on_nav_clicked(self, idx: int) -> None:
        self.set_active_index(idx)
        self.page_selected.emit(idx)

    def set_active_index(self, idx: int) -> None:
        self._active_index = idx
        for i, btn in enumerate(self.nav_buttons):
            btn.set_active(i == idx)

    def set_badge(self, idx: int, text: str, tone: str = "neutral") -> None:
        if 0 <= idx < len(self.nav_buttons):
            self.nav_buttons[idx].set_badge(text, tone)

    def set_defender_ready(self, ready: bool) -> None:
        self._defender_ready = ready
        self._refresh_defender_pill()

    def _refresh_defender_pill(self) -> None:
        p = self._palette
        if self._defender_ready:
            self.defender_dot.setPixmap(get_pixmap("shield_check", p.success, 14))
            self.defender_lbl.setText("Defender Ready")
            self.defender_lbl.setToolTip("Windows Defender CLI (MpCmdRun.exe) detected")
        else:
            self.defender_dot.setPixmap(get_pixmap("shield", p.accent, 14))
            self.defender_lbl.setText("Heuristics Active")
            self.defender_lbl.setToolTip("Built-in PE header, heuristic, and structure checks active")

    def apply_theme(self, palette: ThemePalette, active_mode: str) -> None:
        self._palette = palette
        self._active_theme_mode = active_mode
        for btn in self.nav_buttons:
            btn.apply_palette(palette)
        self._refresh_defender_pill()
        icons = {"system": "monitor", "dark": "moon", "light": "sun"}
        for mode, btn in self.theme_buttons.items():
            is_act = mode == active_mode
            btn.setProperty("active", "true" if is_act else "false")
            col = "#ffffff" if is_act else palette.text_secondary
            btn.setIcon(get_icon(icons[mode], col, 13))
            btn.setIconSize(QSize(13, 13))
            _repolish(btn)


class FlowLayout(QLayout):
    """A row of widgets that continues on the next line when it runs out of room."""

    def __init__(self, spacing: int = 8) -> None:
        super().__init__()
        self._items: list[QLayoutItem] = []
        self.setContentsMargins(0, 0, 0, 0)
        self.setSpacing(spacing)

    def addItem(self, item: QLayoutItem) -> None:  # type: ignore[override]
        self._items.append(item)

    def count(self) -> int:  # type: ignore[override]
        return len(self._items)

    def itemAt(self, index: int) -> Optional[QLayoutItem]:  # type: ignore[override]
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index: int) -> Optional[QLayoutItem]:  # type: ignore[override]
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self) -> Qt.Orientation:  # type: ignore[override]
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:  # type: ignore[override]
        return True

    def heightForWidth(self, width: int) -> int:  # type: ignore[override]
        return self._place(QRect(0, 0, width, 0), move=False)

    def setGeometry(self, rect: QRect) -> None:  # type: ignore[override]
        super().setGeometry(rect)
        self._place(rect, move=True)

    def minimumSize(self) -> QSize:  # type: ignore[override]
        margins = self.contentsMargins()
        size = QSize()
        for item in self._items:
            if not item.isEmpty():
                size = size.expandedTo(item.minimumSize())
        return size + QSize(margins.left() + margins.right(), margins.top() + margins.bottom())

    sizeHint = minimumSize

    def _place(self, rect: QRect, move: bool) -> int:
        """Lay the visible items out inside `rect`. Returns the height they take."""
        area = rect.marginsRemoved(self.contentsMargins())
        x, y, line = area.x(), area.y(), 0
        for item in self._items:
            if item.isEmpty():
                continue
            hint = item.sizeHint()
            if line and x + hint.width() > area.right() + 1:
                x, y, line = area.x(), y + line + self.spacing(), 0
            if move:
                item.setGeometry(QRect(x, y, min(hint.width(), area.width()), hint.height()))
            x += hint.width() + self.spacing()
            line = max(line, hint.height())
        margins = self.contentsMargins()
        return y + line - rect.y() + margins.bottom()


class FilterChipBar(QWidget):
    """Horizontal segmented pill filter bar with dynamic counts."""

    filter_changed = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(6)
        self._buttons: dict[str, QPushButton] = {}
        self._labels: dict[str, str] = {}
        self._counts: dict[str, int] = {}
        self._current_key = ""
        self._layout.addStretch(1)

    def set_items(self, items: list[tuple[str, str]]) -> None:
        for btn in self._buttons.values():
            btn.deleteLater()
        self._buttons.clear()
        self._labels.clear()
        self._counts.clear()

        while self._layout.count():
            self._layout.takeAt(0)

        for idx, (key, label) in enumerate(items):
            btn = QPushButton(label)
            btn.setObjectName("chipBtn")
            btn.setMinimumHeight(28)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _=False, k=key: self._select_key(k, emit=True))
            self._buttons[key] = btn
            self._labels[key] = label
            self._layout.addWidget(btn)
            if idx == 0 and not self._current_key:
                self._current_key = key

        self._layout.addStretch(1)
        if items and self._current_key not in self._buttons:
            self._current_key = items[0][0]
        self._sync_styles()

    def set_counts(self, counts: dict[str, int]) -> None:
        self._counts = dict(counts)
        for key, btn in self._buttons.items():
            base = self._labels.get(key, key)
            if key in counts:
                btn.setText(f"{base} ({counts[key]})")
            else:
                btn.setText(base)

    def current_key(self) -> str:
        return self._current_key

    def set_current(self, key: str) -> None:
        self._select_key(key, emit=False)

    def _select_key(self, key: str, emit: bool) -> None:
        if key not in self._buttons:
            return
        changed = self._current_key != key
        self._current_key = key
        self._sync_styles()
        if emit and changed:
            self.filter_changed.emit(key)
        elif emit and not changed:
            self.filter_changed.emit(key)

    def _sync_styles(self) -> None:
        for key, btn in self._buttons.items():
            btn.setProperty("active", "true" if key == self._current_key else "false")
            _repolish(btn)


class EmptyStateWidget(QFrame):
    """Focused centered empty state with crisp icon badge, description, and direct actions."""

    def __init__(
        self,
        icon_name: str,
        title: str,
        description: str,
        dashed_border: bool = False,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("emptyState")
        self.setProperty("dashed", "true" if dashed_border else "false")
        self._icon_name = icon_name
        self._palette = DARK_PALETTE

        outer = QVBoxLayout(self)
        outer.setContentsMargins(32, 32, 32, 32)
        outer.setSpacing(14)
        outer.addStretch(1)

        self.badge = QFrame()
        self.badge.setObjectName("emptyIconBadge")
        self.badge.setFixedSize(52, 52)
        b_layout = QVBoxLayout(self.badge)
        b_layout.setContentsMargins(0, 0, 0, 0)
        b_layout.setAlignment(Qt.AlignCenter)
        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(24, 24)
        self.icon_lbl.setAlignment(Qt.AlignCenter)
        b_layout.addWidget(self.icon_lbl)
        outer.addWidget(self.badge, 0, Qt.AlignCenter)

        self.title_lbl = QLabel(title)
        self.title_lbl.setAlignment(Qt.AlignCenter)
        tfont = QFont()
        tfont.setPointSize(13)
        tfont.setWeight(QFont.DemiBold)
        self.title_lbl.setFont(tfont)
        outer.addWidget(self.title_lbl, 0, Qt.AlignCenter)

        self.desc_lbl = QLabel(description)
        self.desc_lbl.setObjectName("mutedLabel")
        self.desc_lbl.setAlignment(Qt.AlignCenter)
        self.desc_lbl.setWordWrap(True)
        self.desc_lbl.setFixedWidth(480)
        # An alignment flag makes the layout ignore height-for-width and clip wrapped text, so centre with stretches.
        desc_row = QHBoxLayout()
        desc_row.addStretch(1)
        desc_row.addWidget(self.desc_lbl)
        desc_row.addStretch(1)
        outer.addLayout(desc_row)

        self.actions_row = QHBoxLayout()
        self.actions_row.setSpacing(10)
        self.actions_row.setAlignment(Qt.AlignCenter)
        outer.addLayout(self.actions_row)
        outer.addStretch(1)

    def set_text(self, title: str, description: str) -> None:
        self.title_lbl.setText(title)
        self.desc_lbl.setText(description)

    def add_action_button(self, btn: QPushButton) -> None:
        btn.setMinimumHeight(36)
        self.actions_row.addWidget(btn)

    def apply_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.icon_lbl.setPixmap(get_pixmap(self._icon_name, palette.accent, 24))


class SecurityLayersBar(QWidget):
    """4 horizontal security layer telemetry tiles (Defender, Heuristics, Structure, VirusTotal)."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._palette = DARK_PALETTE
        self._last_report: Optional[AuditReport] = None
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        self._tiles: list[tuple[QFrame, QLabel, QLabel, QLabel]] = []
        titles = (
            "1. Windows Defender",
            "2. Heuristics & Headers",
            "3. Structure Match",
            "4. VirusTotal Hash",
        )
        for title in titles:
            tile = QFrame()
            tile.setObjectName("layerTile")
            t_layout = QHBoxLayout(tile)
            t_layout.setContentsMargins(12, 10, 12, 10)
            t_layout.setSpacing(10)

            icon_lbl = QLabel()
            icon_lbl.setFixedSize(18, 18)

            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(2)

            head = QLabel(title)
            head.setObjectName("subtleLabel")
            val = QLabel("Pending")
            vfont = QFont()
            vfont.setWeight(QFont.DemiBold)
            val.setFont(vfont)

            text_col.addWidget(head)
            text_col.addWidget(val)
            t_layout.addWidget(icon_lbl)
            t_layout.addLayout(text_col, 1)
            layout.addWidget(tile, 1)
            self._tiles.append((tile, icon_lbl, head, val))

        self.reset(DARK_PALETTE)

    def _set_tile(self, idx: int, icon_name: str, status: str, tone: str, tip: str = "") -> None:
        p = self._palette
        _tile, icon_lbl, _head, val_lbl = self._tiles[idx]
        color_map = {
            "pass": p.success,
            "warn": p.warning,
            "block": p.danger,
            "accent": p.accent,
            "muted": p.text_secondary,
        }
        col = color_map.get(tone, p.text_secondary)
        icon_lbl.setPixmap(get_pixmap(icon_name, col, 18))
        val_lbl.setText(status)
        val_lbl.setStyleSheet(f"color: {col}; font-weight: 600; background: transparent;")
        _tile.setToolTip(tip or status)

    def reset(self, palette: ThemePalette) -> None:
        self._palette = palette
        self._last_report = None
        for idx in range(4):
            self._set_tile(idx, "clock", "Not run", "muted")

    def update_from_report(self, report: Optional[AuditReport], palette: ThemePalette) -> None:
        self._palette = palette
        self._last_report = report
        if report is None:
            self.reset(palette)
            return

        # Layer 1: Defender
        d_low = report.defender_status.lower()
        if "clean" in d_low or "0 threat" in d_low:
            self._set_tile(0, "shield_check", "Clean (0 threats)", "pass", report.defender_status)
        elif "threat detected" in d_low or ("threat" in d_low and "0 threat" not in d_low):
            self._set_tile(0, "shield_x", "Threat Detected", "block", report.defender_status)
        elif "unavailable" in d_low or "not run" in d_low:
            self._set_tile(0, "shield", "Skipped / Unavailable", "muted", report.defender_status)
        else:
            self._set_tile(0, "shield_alert", report.defender_status, "warn", report.defender_status)

        # Layer 2: Heuristics & Headers
        heur_crit = sum(
            1 for f in report.findings if f.category in ("Heuristic", "Header") and f.severity == "CRITICAL"
        )
        heur_warn = sum(
            1 for f in report.findings if f.category in ("Heuristic", "Header", "Junk") and f.severity == "WARNING"
        )
        if heur_crit:
            self._set_tile(1, "x_circle", f"{heur_crit} Critical Threat(s)", "block")
        elif heur_warn:
            self._set_tile(1, "alert_triangle", f"{heur_warn} Warning(s)", "warn")
        else:
            self._set_tile(1, "check_circle", "No Threats Found", "pass")

        # Layer 3: Structure
        struct_crit = any(f.category == "Structure" and f.severity == "CRITICAL" for f in report.findings)
        struct_warn = any(f.category == "Structure" and f.severity == "WARNING" for f in report.findings)
        struct_label = report.structure_matched or "Unknown"
        if struct_crit:
            self._set_tile(2, "x_circle", struct_label, "block")
        elif struct_warn:
            self._set_tile(2, "alert_triangle", struct_label, "warn")
        else:
            self._set_tile(2, "check_circle", struct_label, "pass")

        # Layer 4: VirusTotal
        vt_low = report.vt_status.lower()
        vt_crit = any("virustotal flagged" in f.message.lower() for f in report.findings)
        if vt_crit:
            self._set_tile(3, "shield_x", report.vt_status, "block")
        elif "invalid" in vt_low:
            self._set_tile(3, "alert_triangle", "Invalid API Key", "warn")
        elif "checked" in vt_low:
            self._set_tile(3, "check_circle", report.vt_status, "pass")
        else:
            self._set_tile(3, "info", report.vt_status or "Skipped", "muted")


class DownloadTelemetryBar(QFrame):
    """Contextual footer download progress bar with speed/ETA and inline Cancel."""

    cancel_requested = Signal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("downloadBanner")
        self._palette = DARK_PALETTE

        row = QHBoxLayout(self)
        row.setContentsMargins(14, 10, 14, 10)
        row.setSpacing(12)

        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(20, 20)
        row.addWidget(self.icon_lbl)

        center = QVBoxLayout()
        center.setContentsMargins(0, 0, 0, 0)
        center.setSpacing(6)

        top_info = QHBoxLayout()
        top_info.setContentsMargins(0, 0, 0, 0)
        self.title_lbl = QLabel("Downloading...")
        tfont = QFont()
        tfont.setWeight(QFont.DemiBold)
        self.title_lbl.setFont(tfont)

        self.metrics_lbl = QLabel("")
        self.metrics_lbl.setObjectName("mutedLabel")

        top_info.addWidget(self.title_lbl, 1)
        top_info.addWidget(self.metrics_lbl)

        from PySide6.QtWidgets import QProgressBar

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)

        center.addLayout(top_info)
        center.addWidget(self.progress)
        row.addLayout(center, 1)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("dangerBtn")
        self.cancel_btn.setCursor(Qt.PointingHandCursor)
        self.cancel_btn.clicked.connect(self.cancel_requested.emit)
        row.addWidget(self.cancel_btn)

        self.setVisible(False)

    def apply_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.icon_lbl.setPixmap(get_pixmap("download", palette.accent, 19))
        self.cancel_btn.setIcon(get_icon("x", "#ffffff", 14))

    def start(self, title: str) -> None:
        self.title_lbl.setText(title)
        self.metrics_lbl.setText("Starting...")
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.cancel_btn.setEnabled(True)
        self.setVisible(True)

    def update_status(self, message: str) -> None:
        self.metrics_lbl.setText(message)

    def update_progress(self, pct: int, metrics: str, indeterminate: bool = False) -> None:
        if indeterminate:
            self.progress.setRange(0, 0)
        else:
            if self.progress.maximum() == 0:
                self.progress.setRange(0, 100)
            self.progress.setValue(max(0, min(100, pct)))
        self.metrics_lbl.setText(metrics)

    def finish(self) -> None:
        self.setVisible(False)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)


class ToastManager(QObject):
    """Non-blocking animated in-window notification toast overlay."""

    def __init__(self, host_window: QWidget) -> None:
        super().__init__(host_window)
        self._host = host_window
        self._palette = DARK_PALETTE

        self.card = QFrame(host_window)
        self.card.setObjectName("toastCard")
        self.card.setVisible(False)
        self.card.setMaximumWidth(420)

        layout = QHBoxLayout(self.card)
        layout.setContentsMargins(14, 10, 10, 10)
        layout.setSpacing(10)

        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(18, 18)

        self.msg_lbl = QLabel()
        self.msg_lbl.setWordWrap(True)

        self.close_btn = QPushButton()
        self.close_btn.setObjectName("iconBtn")
        self.close_btn.setFixedSize(24, 24)
        self.close_btn.setCursor(Qt.PointingHandCursor)
        self.close_btn.clicked.connect(self.hide_now)

        layout.addWidget(self.icon_lbl)
        layout.addWidget(self.msg_lbl, 1)
        layout.addWidget(self.close_btn)

        self._opacity = QGraphicsOpacityEffect(self.card)
        self._opacity.setOpacity(0.0)
        self.card.setGraphicsEffect(self._opacity)

        self._anim = QPropertyAnimation(self._opacity, b"opacity", self)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.finished.connect(self._on_anim_finished)

        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self._fade_out)
        self._hiding = False

    def apply_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.close_btn.setIcon(get_icon("x", palette.text_secondary, 13))

    def show_toast(self, message: str, tone: str = "info", duration_ms: int = 3600) -> None:
        p = self._palette
        icon_map = {
            "success": ("check_circle", p.success),
            "warning": ("alert_triangle", p.warning),
            "danger": ("x_circle", p.danger),
            "info": ("info", p.accent),
        }
        icon_name, col = icon_map.get(tone, icon_map["info"])
        self.card.setProperty("tone", tone)
        _repolish(self.card)
        self.icon_lbl.setPixmap(get_pixmap(icon_name, col, 18))
        self.msg_lbl.setText(message)
        self.card.adjustSize()
        self.reposition()

        self._hiding = False
        self.card.setVisible(True)
        self.card.raise_()
        self._anim.stop()
        self._anim.setDuration(160)
        self._anim.setStartValue(self._opacity.opacity())
        self._anim.setEndValue(1.0)
        self._anim.start()
        self._hide_timer.start(duration_ms)

    def _fade_out(self) -> None:
        self._hiding = True
        self._anim.stop()
        self._anim.setDuration(220)
        self._anim.setStartValue(self._opacity.opacity())
        self._anim.setEndValue(0.0)
        self._anim.start()

    def _on_anim_finished(self) -> None:
        if self._hiding:
            self.card.setVisible(False)
            self._hiding = False

    def hide_now(self) -> None:
        self._hide_timer.stop()
        self._anim.stop()
        self.card.setVisible(False)

    def reposition(self) -> None:
        if not self._host:
            return
        hint = self.card.sizeHint()
        w = min(max(240, hint.width()), max(240, self._host.width() - 48))
        self.card.setFixedWidth(w)
        self.card.adjustSize()
        x = max(16, self._host.width() - self.card.width() - 20)
        y = max(44, self._host.height() - self.card.height() - 20)
        self.card.move(x, y)


class DropOverlay(QFrame):
    """Translucent window-wide drag & drop target banner."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("dropOverlay")
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setVisible(False)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(12)

        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(44, 44)
        self.icon_lbl.setAlignment(Qt.AlignCenter)

        title = QLabel("Drop folder or game file to audit")
        tfont = QFont()
        tfont.setPointSize(16)
        tfont.setWeight(QFont.Bold)
        title.setFont(tfont)
        title.setAlignment(Qt.AlignCenter)

        sub = QLabel("GameVault Scout will inspect headers, scripts, and system layout in Security Auditor")
        sub.setObjectName("mutedLabel")
        sub.setAlignment(Qt.AlignCenter)

        layout.addWidget(self.icon_lbl, 0, Qt.AlignCenter)
        layout.addWidget(title, 0, Qt.AlignCenter)
        layout.addWidget(sub, 0, Qt.AlignCenter)

    def apply_palette(self, palette: ThemePalette) -> None:
        self.icon_lbl.setPixmap(get_pixmap("upload", palette.accent, 40))

    def sync_geometry(self, host: QWidget) -> None:
        margin = 16
        self.setGeometry(margin, margin + 26, max(100, host.width() - margin * 2), max(100, host.height() - margin * 2 - 26))
