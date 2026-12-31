from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass

from app_paths import get_assets_dir

try:
    import darkdetect
except ImportError:  # pragma: no cover
    darkdetect = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ThemePalette:
    name: str
    is_dark: bool
    bg_base: str
    bg_sidebar: str
    bg_surface: str
    bg_elevated: str
    bg_hover: str
    bg_selected: str
    bg_input: str
    border_subtle: str
    border_strong: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_pressed: str
    accent_soft: str
    success: str
    success_btn: str
    success_btn_hover: str
    success_soft: str
    warning: str
    warning_soft: str
    danger: str
    danger_btn: str
    danger_btn_hover: str
    danger_soft: str


DARK_PALETTE = ThemePalette(
    name="dark",
    is_dark=True,
    bg_base="#0b0f14",
    bg_sidebar="#0f141c",
    bg_surface="#141a23",
    bg_elevated="#1a222e",
    bg_hover="#212b3a",
    bg_selected="#182a42",
    bg_input="#111720",
    border_subtle="#222c3a",
    border_strong="#313f52",
    text_primary="#edf2f7",
    text_secondary="#94a3b8",
    text_muted="#64748b",
    accent="#2f81f7",
    accent_hover="#4c94ff",
    accent_pressed="#1f6feb",
    accent_soft="#15263d",
    success="#3fb950",
    success_btn="#238636",
    success_btn_hover="#2ea043",
    success_soft="#12281c",
    warning="#e3b341",
    warning_soft="#2b2312",
    danger="#f85149",
    danger_btn="#cf222e",
    danger_btn_hover="#e0313d",
    danger_soft="#2d1519",
)

LIGHT_PALETTE = ThemePalette(
    name="light",
    is_dark=False,
    bg_base="#f4f6f9",
    bg_sidebar="#ebeff5",
    bg_surface="#ffffff",
    bg_elevated="#f8fafc",
    bg_hover="#e6ecf4",
    bg_selected="#dceafe",
    bg_input="#ffffff",
    border_subtle="#dce3ec",
    border_strong="#c2cddb",
    text_primary="#0f172a",
    text_secondary="#475569",
    text_muted="#64748b",
    accent="#1a68e5",
    accent_hover="#1557c4",
    accent_pressed="#1148a3",
    accent_soft="#e6f0fe",
    success="#1a7f37",
    success_btn="#1f883d",
    success_btn_hover="#1a7f37",
    success_soft="#e6f6ec",
    warning="#9a6700",
    warning_soft="#fdf4dc",
    danger="#cf222e",
    danger_btn="#cf222e",
    danger_btn_hover="#b41c27",
    danger_soft="#fde8ea",
)


def resolve_theme(mode: str) -> ThemePalette:
    norm = (mode or "system").strip().lower()
    if norm == "light":
        return LIGHT_PALETTE
    if norm == "dark":
        return DARK_PALETTE
    # System auto-detection via darkdetect (defaults to dark if undetermined)
    try:
        if darkdetect is not None:
            detected = darkdetect.isDark()
            if detected is False:
                return LIGHT_PALETTE
    except Exception:
        pass
    return DARK_PALETTE


def _hex_to_colorref(hex_color: str) -> int:
    clean = hex_color.lstrip("#")
    r = int(clean[0:2], 16)
    g = int(clean[2:4], 16)
    b = int(clean[4:6], 16)
    return (b << 16) | (g << 8) | r


def apply_windows_chrome(hwnd: int, palette: ThemePalette) -> None:
    if os.name != "nt" or not hwnd:
        return
    try:
        dwmapi = ctypes.windll.dwmapi
    except Exception:
        return

    def _set_int(attr: int, val: int) -> bool:
        try:
            c_val = ctypes.c_int(val)
            res = dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(c_val),
                ctypes.sizeof(c_val),
            )
            return res == 0
        except Exception:
            return False

    dark_val = 1 if palette.is_dark else 0
    if not _set_int(20, dark_val):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10 20H1+)
        _set_int(19, dark_val)      # Fallback attribute for older Win10 builds

    _set_int(33, 2)  # DWMWA_WINDOW_CORNER_PREFERENCE -> DWMWCP_ROUND
    _set_int(34, _hex_to_colorref(palette.border_subtle))  # DWMWA_BORDER_COLOR
    _set_int(35, _hex_to_colorref(palette.bg_sidebar))     # DWMWA_CAPTION_COLOR
    _set_int(36, _hex_to_colorref(palette.text_primary))   # DWMWA_TEXT_COLOR


def build_stylesheet(p: ThemePalette) -> str:
    chevron_file = get_assets_dir() / ("chevron_down_dark.png" if p.is_dark else "chevron_down_light.png")
    chevron_css = f'image: url("{chevron_file.resolve().as_posix()}");' if chevron_file.exists() else ""
    chevron_up_file = chevron_file.with_name(chevron_file.name.replace("_down_", "_up_"))
    chevron_up_css = f'image: url("{chevron_up_file.resolve().as_posix()}");' if chevron_up_file.exists() else ""
    return f"""
QMainWindow, QDialog {{
    background-color: {p.bg_base};
    color: {p.text_primary};
    font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}}

QWidget {{
    color: {p.text_primary};
    font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}}

QWidget#pageContainer, QWidget#scrollContent {{
    background-color: {p.bg_base};
}}

QLabel {{
    background-color: transparent;
    color: {p.text_primary};
}}

QLabel#pageTitle {{
    font-size: 20px;
    font-weight: 700;
    color: {p.text_primary};
}}

QLabel#pageSubtitle {{
    font-size: 13px;
    color: {p.text_secondary};
}}

QLabel#sectionTitle {{
    font-size: 14px;
    font-weight: 700;
    color: {p.text_primary};
}}

QLabel#mutedLabel {{
    font-size: 12px;
    color: {p.text_secondary};
}}

QLabel#subtleLabel {{
    font-size: 12px;
    color: {p.text_muted};
}}

QLabel#brandTitle {{
    font-size: 14px;
    font-weight: 700;
    color: {p.text_primary};
}}

QLabel#brandVersion {{
    font-size: 11px;
    color: {p.text_muted};
    font-weight: 600;
}}

QLabel#statValue {{
    font-size: 20px;
    font-weight: 700;
    color: {p.text_primary};
}}

/* Menu bar & Menus */
QMenuBar {{
    background-color: {p.bg_sidebar};
    color: {p.text_primary};
    border-bottom: 1px solid {p.border_subtle};
    padding: 3px 8px;
}}

QMenuBar::item {{
    background-color: transparent;
    padding: 5px 10px;
    border-radius: 6px;
}}

QMenuBar::item:selected {{
    background-color: {p.bg_hover};
    color: {p.text_primary};
}}

QMenu {{
    background-color: {p.bg_surface};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 5px;
}}

QMenu::item {{
    padding: 7px 24px 7px 12px;
    border-radius: 6px;
}}

QMenu::item:selected {{
    background-color: {p.accent};
    color: #ffffff;
}}

QMenu::separator {{
    height: 1px;
    background-color: {p.border_subtle};
    margin: 4px 8px;
}}

/* Left Navigation Rail */
QFrame#navRail {{
    background-color: {p.bg_sidebar};
    border-right: 1px solid {p.border_subtle};
}}

QFrame#railDivider {{
    background-color: {p.border_subtle};
    max-height: 1px;
    min-height: 1px;
}}

QFrame#navHeader, QFrame#navFooter {{
    background-color: transparent;
}}

QPushButton#navBtn {{
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 9px 12px;
    text-align: left;
    font-weight: 600;
    color: {p.text_secondary};
}}

QPushButton#navBtn:hover {{
    background-color: {p.bg_hover};
    color: {p.text_primary};
}}

QPushButton#navBtn[active="true"] {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    color: {p.text_primary};
}}

QFrame#themeBar {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
}}

QPushButton#themeSegBtn {{
    background-color: transparent;
    border: none;
    border-radius: 6px;
    padding: 5px 8px;
    font-size: 12px;
    font-weight: 600;
    color: {p.text_secondary};
}}

QPushButton#themeSegBtn:hover {{
    background-color: {p.bg_hover};
    color: {p.text_primary};
}}

QPushButton#themeSegBtn[active="true"] {{
    background-color: {p.accent};
    color: #ffffff;
}}

/* Surface Panels & Cards */
QFrame#panel, QFrame#summaryCard, QFrame#settingSection {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
}}

QFrame#layerTile {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
}}

QFrame#verdictBanner {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
}}

QFrame#verdictBanner[verdict="pass"] {{
    background-color: {p.success_soft};
    border: 1px solid {p.success};
}}

QFrame#verdictBanner[verdict="warn"] {{
    background-color: {p.warning_soft};
    border: 1px solid {p.warning};
}}

QFrame#verdictBanner[verdict="block"] {{
    background-color: {p.danger_soft};
    border: 1px solid {p.danger};
}}

/* Mods and My Games */
QPushButton#modCard {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
    padding: 0;
    text-align: left;
}}

QPushButton#modCard:hover, QPushButton#modCard:focus {{
    border-color: {p.border_strong};
    background-color: {p.bg_hover};
}}

QPushButton#modCard:checked {{
    border-color: {p.accent};
    background-color: {p.accent_soft};
}}

QLabel#cardTitle {{
    font-size: 13px;
    font-weight: 700;
}}

QLabel#detailTitle {{
    font-size: 18px;
    font-weight: 700;
}}

QListView#gameGrid {{
    background: transparent;
    border: none;
    outline: none;
}}

QLabel#stepNumber {{
    background-color: {p.accent_soft};
    color: {p.accent};
    border-radius: 11px;
    font-size: 12px;
    font-weight: 700;
}}

QLabel#stepNumber[done="true"] {{
    background-color: {p.success_soft};
    color: {p.success};
}}

QLabel#pill {{
    border-radius: 9px;
    padding: 2px 9px;
    font-size: 11px;
    font-weight: 700;
    background-color: {p.bg_elevated};
    color: {p.text_secondary};
}}

QLabel#pill[tone="success"] {{ background-color: {p.success_soft}; color: {p.success}; }}
QLabel#pill[tone="accent"] {{ background-color: {p.accent_soft}; color: {p.accent}; }}
QLabel#pill[tone="warning"] {{ background-color: {p.warning_soft}; color: {p.warning}; }}

QLabel#noteLabel {{ font-size: 12px; color: {p.text_secondary}; }}
QLabel#noteLabel[tone="success"] {{ color: {p.success}; }}
QLabel#noteLabel[tone="warning"] {{ color: {p.warning}; }}
QLabel#noteLabel[tone="danger"] {{ color: {p.danger}; }}

QFrame#downloadBanner {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_strong};
    border-radius: 10px;
}}

QFrame#emptyState {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 12px;
}}

QFrame#emptyState[dashed="true"] {{
    background-color: {p.bg_surface};
    border: 1px dashed {p.border_strong};
    border-radius: 12px;
}}

QFrame#emptyIconBadge {{
    background-color: {p.accent_soft};
    border: 1px solid {p.border_subtle};
    border-radius: 26px;
}}

/* Inputs */
QLineEdit, QComboBox, QPlainTextEdit, QSpinBox {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
    padding: 8px 12px;
    color: {p.text_primary};
    selection-background-color: {p.accent};
    selection-color: #ffffff;
}}

QSpinBox::up-button, QSpinBox::down-button {{
    subcontrol-origin: border;
    width: 20px;
    border: none;
    background: transparent;
}}
QSpinBox::up-button {{ subcontrol-position: top right; }}
QSpinBox::down-button {{ subcontrol-position: bottom right; }}
QSpinBox::up-arrow {{ width: 10px; height: 10px; {chevron_up_css} }}
QSpinBox::down-arrow {{ width: 10px; height: 10px; {chevron_css} }}

QLineEdit:hover, QComboBox:hover, QPlainTextEdit:hover, QSpinBox:hover {{
    border-color: {p.border_strong};
}}

QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QSpinBox:focus {{
    border: 1px solid {p.accent};
}}

QComboBox {{
    padding-right: 28px;
}}

QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 28px;
    border: none;
    background: transparent;
}}

QComboBox::down-arrow {{
    width: 12px;
    height: 12px;
    {chevron_css}
}}

QComboBox QAbstractItemView {{
    background-color: {p.bg_surface};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 4px;
    selection-background-color: {p.accent_soft};
    selection-color: {p.text_primary};
    outline: none;
}}

/* Buttons */
QPushButton {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
    padding: 8px 14px;
    font-weight: 600;
    color: {p.text_primary};
}}

QPushButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
}}

QPushButton:pressed {{
    background-color: {p.bg_selected};
}}

QPushButton:disabled {{
    background-color: {p.bg_surface};
    border-color: {p.border_subtle};
    color: {p.text_muted};
}}

QPushButton#primaryBtn {{
    background-color: {p.accent};
    border: 1px solid {p.accent};
    color: #ffffff;
}}

QPushButton#primaryBtn:hover {{
    background-color: {p.accent_hover};
    border-color: {p.accent_hover};
}}

QPushButton#primaryBtn:pressed {{
    background-color: {p.accent_pressed};
}}

QPushButton#primaryBtn:disabled {{
    background-color: {p.bg_elevated};
    border-color: {p.border_subtle};
    color: {p.text_muted};
}}

QPushButton#successBtn {{
    background-color: {p.success_btn};
    border: 1px solid {p.success_btn};
    color: #ffffff;
}}

QPushButton#successBtn:hover {{
    background-color: {p.success_btn_hover};
    border-color: {p.success_btn_hover};
}}

QPushButton#successBtn:disabled {{
    background-color: {p.bg_elevated};
    border-color: {p.border_subtle};
    color: {p.text_muted};
}}

QPushButton#dangerBtn {{
    background-color: {p.danger_btn};
    border: 1px solid {p.danger_btn};
    color: #ffffff;
}}

QPushButton#dangerBtn:hover {{
    background-color: {p.danger_btn_hover};
    border-color: {p.danger_btn_hover};
}}

QPushButton#dangerBtn:disabled {{
    background-color: {p.bg_elevated};
    border-color: {p.border_subtle};
    color: {p.text_muted};
}}

QPushButton#ghostBtn, QPushButton#iconBtn {{
    background-color: transparent;
    border: 1px solid {p.border_subtle};
    color: {p.text_secondary};
}}

QPushButton#ghostBtn:hover, QPushButton#iconBtn:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
    color: {p.text_primary};
}}

QPushButton#iconBtn {{
    padding: 7px 10px;
}}

QPushButton#chipBtn {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 12px;
    padding: 4px 12px;
    font-size: 12px;
    font-weight: 600;
    color: {p.text_secondary};
}}

QPushButton#chipBtn:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
    color: {p.text_primary};
}}

QPushButton#chipBtn[active="true"] {{
    background-color: {p.accent_soft};
    border: 1px solid {p.accent};
    color: {p.text_primary};
}}

/* CheckBoxes */
QCheckBox {{
    spacing: 10px;
    color: {p.text_primary};
    background-color: transparent;
}}

QCheckBox::indicator {{
    width: 18px;
    height: 18px;
}}

/* Tables */
QTableWidget {{
    background-color: {p.bg_surface};
    alternate-background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
    gridline-color: transparent;
    selection-background-color: {p.bg_selected};
    selection-color: {p.text_primary};
    outline: none;
}}

QTableWidget::item {{
    padding: 6px 10px;
    border-bottom: 1px solid {p.border_subtle};
}}

QTableWidget::item:selected {{
    background-color: {p.bg_selected};
    color: {p.text_primary};
}}

QHeaderView {{
    background-color: {p.bg_elevated};
    border-top-left-radius: 10px;
    border-top-right-radius: 10px;
}}

QHeaderView::section {{
    background-color: {p.bg_elevated};
    color: {p.text_secondary};
    padding: 9px 10px;
    border: none;
    border-bottom: 1px solid {p.border_subtle};
    font-size: 12px;
    font-weight: 700;
}}

QTableCornerButton::section {{
    background-color: {p.bg_elevated};
    border: none;
    border-bottom: 1px solid {p.border_subtle};
}}

/* Progress bar */
QProgressBar {{
    background-color: {p.bg_input};
    border: none;
    border-radius: 4px;
    text-align: center;
    min-height: 7px;
    max-height: 7px;
    color: transparent;
}}

QProgressBar::chunk {{
    background-color: {p.accent};
    border-radius: 4px;
}}

/* ScrollAreas & Slim ScrollBars */
QScrollArea {{
    border: none;
    background-color: transparent;
}}

QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 4px 2px;
}}

QScrollBar::handle:vertical {{
    background: {p.border_strong};
    border-radius: 4px;
    min-height: 28px;
}}

QScrollBar::handle:vertical:hover {{
    background: {p.text_muted};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: none;
    height: 0px;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
    margin: 2px 4px;
}}

QScrollBar::handle:horizontal {{
    background: {p.border_strong};
    border-radius: 4px;
    min-width: 28px;
}}

QScrollBar::handle:horizontal:hover {{
    background: {p.text_muted};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    background: none;
    width: 0px;
}}

/* Toast & Drop Overlay */
QFrame#toastCard {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_strong};
    border-radius: 10px;
}}

QFrame#toastCard[tone="success"] {{
    border-left: 4px solid {p.success};
}}

QFrame#toastCard[tone="warning"] {{
    border-left: 4px solid {p.warning};
}}

QFrame#toastCard[tone="danger"] {{
    border-left: 4px solid {p.danger};
}}

QFrame#toastCard[tone="info"] {{
    border-left: 4px solid {p.accent};
}}

QFrame#dropOverlay {{
    background-color: {"rgba(11, 15, 20, 215)" if p.is_dark else "rgba(244, 246, 249, 225)"};
    border: 2px dashed {p.accent};
    border-radius: 12px;
}}

QToolTip {{
    background-color: {p.bg_elevated};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 6px;
    padding: 5px 8px;
    font-size: 12px;
}}
"""
