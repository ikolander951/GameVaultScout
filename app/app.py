from __future__ import annotations

import ctypes
import html
import json
import os
import platform
import shutil
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

import PySide6
from PySide6.QtCore import QPoint, QSize, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QAction,
    QActionGroup,
    QColor,
    QDesktopServices,
    QDragEnterEvent,
    QDropEvent,
    QFont,
    QIcon,
    QKeySequence,
    QPixmap,
    QShortcut,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app_paths import (
    APP_NAME,
    APP_USER_MODEL_ID,
    APP_VERSION,
    GITHUB_RELEASES_URL,
    get_app_root,
    get_assets_dir,
    get_config_path,
    get_data_dir,
    get_log_dir,
    is_portable_mode,
)
from emulator_ui import EmulatorSettings, GameLauncher
from mods.library import ModLibrary
from mods.saves import default_save_dirs
from games_page import GamesPage
from mods_page import ModsHost, ModsPage
from bios_checker import (
    DEFAULT_BIOS_DIR,
    STATUS_MISSING,
    STATUS_OK,
    STATUS_PRESENT_UNVERIFIABLE,
    STATUS_UNKNOWN_EXTRA,
    STATUS_WRONG_HASH,
    BiosScanReport,
    export_missing_csv,
    export_missing_text,
    inspect_bios_source,
    install_bios_from_source,
    load_bios_catalog,
    md5_file,
    recycle_bios_source,
    scan_bios_directory,
)
from downloader import DownloadAndAuditWorker, StandaloneAuditWorker, find_7z_executable
from library_tasks import LibraryTaskDialog, LibraryTaskWorker
from library_sorter import (
    DEFAULT_BETTER_ON_PC_TITLES,
    DEFAULT_MANIFEST_DIR,
    DEFAULT_ROM_ROOT,
    SORTABLE_SYSTEMS,
    SortExecutionResult,
    SortPlan,
    UndoResult,
    build_sort_plan,
    detect_system_for_path,
    execute_sort_plan,
    send_to_recycle_bin,
    undo_last_sort,
)
from scraper import ScrapedItem, UniversalGameScraper
from security_audit import AuditFinding, AuditReport, GameSecurityAuditor
from site_profiles import (
    HONEST_USER_AGENT,
    AdaptiveHostController,
    RobotsPolicyCache,
    SiteProfile,
    SiteProfileManager,
    normalize_host,
)
from sources import (
    LEGAL_SOURCES_USER_AGENT,
    STATE_DONE,
    STATE_DOWNLOADING,
    STATE_FAILED,
    STATE_PAUSED,
    STATE_QUEUED,
    STATE_VERIFYING,
    AllowlistGate,
    ConfigurableSource,
    DownloadableFile,
    GatedSession,
    QueueEntry,
    SourceDownloadQueue,
    SourceItem,
    SourceRegistry,
    SourceSpec,
    import_downloaded_file,
    try_load_registry,
)
from system_profiles import SYSTEM_PROFILES, detect_system_from_text
from ui_icons import get_icon, get_pixmap
from updater import (
    UpdateCheckWorker,
    UpdateDownloadWorker,
    UpdateInfo,
    launch_downloaded_update,
)
from ui_theme import (
    DARK_PALETTE,
    ThemePalette,
    apply_windows_chrome,
    build_stylesheet,
    resolve_theme,
)
from ui_widgets import (
    AppProxyStyle,
    DownloadTelemetryBar,
    DropOverlay,
    EmptyStateWidget,
    FilterChipBar,
    NAV_PAGES,
    NavRail,
    PAGE_MODS,
    PAGE_SETTINGS,
    SecurityLayersBar,
    StatusBadgeDelegate,
    ToastManager,
    _repolish,
)

APP_DIR = Path(__file__).resolve().parent


@dataclass
class VaultEntry:
    name: str
    location_label: str
    path: Path
    file_count: int
    total_bytes: int
    modified_ts: float
    system_id: str
    kind: str  # "quarantine" | "library"


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    val = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        val /= 1024.0
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit == "KB" else f"{val:.2f} {unit}"
    return f"{num_bytes} B"


def _format_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    if sec < 60:
        return f"{sec}s"
    mins, rem = divmod(sec, 60)
    if mins < 60:
        return f"{mins}m {rem:02d}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h {mins:02d}m"


def _set_windows_app_id() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        pass


def _load_app_icon() -> QIcon:
    assets_dir = get_assets_dir()
    for candidate in (
        assets_dir / "GameVaultScout.ico",
        assets_dir / "icon_256.png",
        assets_dir / "icon_64.png",
    ):
        if candidate.exists():
            icon = QIcon(str(candidate))
            if not icon.isNull():
                return icon
    return QIcon()


def _apply_app_metadata_and_icon(qt_app: QApplication) -> QIcon:
    qt_app.setApplicationName(APP_NAME)
    qt_app.setApplicationDisplayName(APP_NAME)
    qt_app.setApplicationVersion(APP_VERSION)
    qt_app.setOrganizationName("GameVault")
    icon = _load_app_icon()
    if not icon.isNull():
        qt_app.setWindowIcon(icon)
    return icon


class ScrapeWorker(QThread):
    finished_items = Signal(list)
    crawl_status = Signal(str)
    failed = Signal(str)

    def __init__(
        self,
        url: str,
        site_profiles: Optional[SiteProfileManager] = None,
        controller: Optional[AdaptiveHostController] = None,
        robots_cache: Optional[RobotsPolicyCache] = None,
    ) -> None:
        super().__init__()
        self.url = url
        self.site_profiles = site_profiles or SiteProfileManager()
        self.controller = controller or AdaptiveHostController()
        self.robots_cache = robots_cache or RobotsPolicyCache()

    def run(self) -> None:
        try:
            scraper = UniversalGameScraper(
                site_profiles=self.site_profiles,
                controller=self.controller,
                robots_cache=self.robots_cache,
                status_cb=lambda msg: self.crawl_status.emit(msg),
            )
            items = scraper.scrape_url(self.url, include_subpages=True)
            self.finished_items.emit(items)
        except Exception as exc:
            self.failed.emit(str(exc))


class LegalSourceFetchWorker(QThread):
    finished_items = Signal(list)
    failed = Signal(str)

    def __init__(
        self,
        source: ConfigurableSource,
        *,
        mode: str,
        query: str = "",
        system: str = "",
        page: int = 1,
    ) -> None:
        super().__init__()
        self.source = source
        self.mode = mode
        self.query = query
        self.system = system
        self.page = page

    def run(self) -> None:
        try:
            if self.mode == "browse":
                items = self.source.browse(system=self.system, page=self.page)
            else:
                items = self.source.search(query=self.query, page=self.page, system=self.system)
            self.finished_items.emit(items)
        except Exception as exc:
            self.failed.emit(str(exc))


class LegalSourceResolveWorker(QThread):
    resolved_files = Signal(object, list)
    failed = Signal(str)

    def __init__(self, source: ConfigurableSource, item: SourceItem) -> None:
        super().__init__()
        self.source = source
        self.item = item

    def run(self) -> None:
        try:
            files = self.source.resolve(self.item)
            self.resolved_files.emit(self.item, files)
        except Exception as exc:
            self.failed.emit(str(exc))


class LegalQueueWorker(QThread):
    entry_progress = Signal(str, "qlonglong", "qlonglong")
    entry_status = Signal(str, str)
    queue_changed = Signal()
    audit_ready = Signal(str, object)
    entry_failed = Signal(str, str)

    def __init__(self, queue: SourceDownloadQueue) -> None:
        super().__init__()
        self.queue = queue
        self._stop_requested = False

    def request_stop(self) -> None:
        self._stop_requested = True

    def run(self) -> None:
        while not self._stop_requested:
            nxt = self.queue.next_queued_entry()
            if nxt is None:
                break
            entry_id = nxt.entry_id
            self.queue_changed.emit()
            try:
                _entry, report = self.queue.process_entry(
                    entry_id,
                    progress_cb=lambda eid, done, total: self.entry_progress.emit(eid, done, total),
                    status_cb=lambda eid, msg: self.entry_status.emit(eid, msg),
                )
                self.queue_changed.emit()
                if report is not None:
                    self.audit_ready.emit(entry_id, report)
            except Exception as exc:
                self.queue_changed.emit()
                self.entry_failed.emit(entry_id, str(exc))


class LegalImportWorker(QThread):
    status_changed = Signal(str)
    import_ready = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        local_file: Path,
        item: SourceItem,
        quarantine_root: Path,
        *,
        gate: Optional[AllowlistGate],
        system_id: str,
        auto_extract: bool,
        run_defender: bool,
        vt_api_key: str,
    ) -> None:
        super().__init__()
        self.local_file = local_file
        self.item = item
        self.quarantine_root = quarantine_root
        self.gate = gate
        self.system_id = system_id
        self.auto_extract = auto_extract
        self.run_defender = run_defender
        self.vt_api_key = vt_api_key

    def run(self) -> None:
        try:
            _stage_dir, _dest_file, _prov_path, report = import_downloaded_file(
                self.local_file,
                self.item,
                self.quarantine_root,
                gate=self.gate,
                system_id=self.system_id,
                auto_extract=self.auto_extract,
                run_defender=self.run_defender,
                vt_api_key=self.vt_api_key,
                log_cb=lambda msg: self.status_changed.emit(msg),
            )
            self.import_ready.emit(report)
        except Exception as exc:
            self.failed.emit(str(exc))


class SiteProfileDialog(QDialog):
    def __init__(
        self,
        parent: QWidget,
        profile: Optional[SiteProfile] = None,
        app_icon: Optional[QIcon] = None,
    ) -> None:
        super().__init__(parent)
        self._editing_builtin = bool(profile and profile.builtin)
        self._cookie_revealed = False
        self.result_profile: Optional[SiteProfile] = None

        self.setWindowTitle("Edit Site Profile" if profile else "Add Site Profile")
        self.setMinimumWidth(560)
        if app_icon and not app_icon.isNull():
            self.setWindowIcon(app_icon)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(10)

        note = QLabel(
            f"Profiles match exact hostnames and subdomains (e.g. archive.org matches *.archive.org). "
            f"User-Agent is always {HONEST_USER_AGENT}."
        )
        note.setObjectName("mutedLabel")
        note.setWordWrap(True)
        root.addWidget(note)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)

        self.host_input = QLineEdit(profile.host if profile else "")
        self.host_input.setPlaceholderText("e.g. archive.org or example.org")
        if self._editing_builtin:
            self.host_input.setReadOnly(True)
            self.host_input.setToolTip("Built-in hostname cannot be renamed; you can still tune its settings.")

        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(1, 16)
        self.concurrency_spin.setValue(profile.max_concurrent_downloads if profile else 2)

        self.delay_spin = QSpinBox()
        self.delay_spin.setRange(0, 300000)
        self.delay_spin.setSingleStep(100)
        self.delay_spin.setSuffix(" ms")
        self.delay_spin.setValue(profile.request_delay_ms if profile else 500)

        self.retries_spin = QSpinBox()
        self.retries_spin.setRange(0, 10)
        self.retries_spin.setValue(profile.max_retries if profile else 3)

        self.backoff_spin = QSpinBox()
        self.backoff_spin.setRange(100, 120000)
        self.backoff_spin.setSingleStep(250)
        self.backoff_spin.setSuffix(" ms")
        self.backoff_spin.setValue(profile.backoff_base_ms if profile else 1000)

        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 300)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setValue(profile.timeout_s if profile else 25)

        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(0, 10)
        self.depth_spin.setValue(profile.max_crawl_depth if profile else 2)

        grid.addWidget(QLabel("Hostname:"), 0, 0)
        grid.addWidget(self.host_input, 0, 1, 1, 3)

        grid.addWidget(QLabel("Max Concurrent Downloads:"), 1, 0)
        grid.addWidget(self.concurrency_spin, 1, 1)
        grid.addWidget(QLabel("Request Delay (with jitter):"), 1, 2)
        grid.addWidget(self.delay_spin, 1, 3)

        grid.addWidget(QLabel("Max Retries:"), 2, 0)
        grid.addWidget(self.retries_spin, 2, 1)
        grid.addWidget(QLabel("Backoff Base:"), 2, 2)
        grid.addWidget(self.backoff_spin, 2, 3)

        grid.addWidget(QLabel("Timeout:"), 3, 0)
        grid.addWidget(self.timeout_spin, 3, 1)
        grid.addWidget(QLabel("Max Crawl Depth:"), 3, 2)
        grid.addWidget(self.depth_spin, 3, 3)
        root.addLayout(grid)

        self.adaptive_chk = QCheckBox(
            "Adaptive backoff (on 429/503 or repeated timeouts, double delay & drop concurrency to 1; ease back after 20 clean requests; honour Retry-After)"
        )
        self.adaptive_chk.setChecked(profile.adaptive_mode if profile else True)
        root.addWidget(self.adaptive_chk)

        self.robots_chk = QCheckBox("Respect robots.txt (recommended)")
        self.robots_chk.setChecked(profile.respect_robots_txt if profile else True)
        root.addWidget(self.robots_chk)

        ext_lbl = QLabel("Allowed File Extensions (optional, comma-separated, e.g. .zip, .iso, .chd)")
        ext_lbl.setObjectName("mutedLabel")
        self.ext_input = QLineEdit(", ".join(profile.file_extensions) if profile else "")
        self.ext_input.setPlaceholderText("Leave blank to allow all known game & archive extensions")
        root.addWidget(ext_lbl)
        root.addWidget(self.ext_input)

        pat_row = QHBoxLayout()
        pat_row.setSpacing(10)
        inc_col = QVBoxLayout()
        inc_lbl = QLabel("Include URL Patterns (one per line)")
        inc_lbl.setObjectName("mutedLabel")
        self.include_edit = QPlainTextEdit("\n".join(profile.include_patterns) if profile else "")
        self.include_edit.setMaximumHeight(68)
        inc_col.addWidget(inc_lbl)
        inc_col.addWidget(self.include_edit)

        exc_col = QVBoxLayout()
        exc_lbl = QLabel("Exclude URL Patterns (one per line)")
        exc_lbl.setObjectName("mutedLabel")
        self.exclude_edit = QPlainTextEdit("\n".join(profile.exclude_patterns) if profile else "")
        self.exclude_edit.setMaximumHeight(68)
        exc_col.addWidget(exc_lbl)
        exc_col.addWidget(self.exclude_edit)
        pat_row.addLayout(inc_col, 1)
        pat_row.addLayout(exc_col, 1)
        root.addLayout(pat_row)

        hdr_lbl = QLabel("Optional Custom Headers (Header-Name: Value per line; User-Agent cannot be overridden)")
        hdr_lbl.setObjectName("mutedLabel")
        hdr_lines = [f"{k}: {v}" for k, v in (profile.headers.items() if profile else ())]
        self.headers_edit = QPlainTextEdit("\n".join(hdr_lines))
        self.headers_edit.setMaximumHeight(62)
        root.addWidget(hdr_lbl)
        root.addWidget(self.headers_edit)

        cookie_lbl = QLabel("Optional Cookies (encrypted at rest with Windows DPAPI — never stored in plain text)")
        cookie_lbl.setObjectName("mutedLabel")
        cookie_row = QHBoxLayout()
        cookie_row.setSpacing(6)
        self.cookies_input = QLineEdit(profile.cookies if profile else "")
        self.cookies_input.setEchoMode(QLineEdit.Password)
        self.cookies_input.setPlaceholderText("Optional Cookie header value (e.g. session=abc; token=xyz)")
        self.cookie_eye_btn = QPushButton("Show")
        self.cookie_eye_btn.setCursor(Qt.PointingHandCursor)
        self.cookie_eye_btn.clicked.connect(self._toggle_cookie_echo)
        cookie_row.addWidget(self.cookies_input, 1)
        cookie_row.addWidget(self.cookie_eye_btn)
        root.addWidget(cookie_lbl)
        root.addLayout(cookie_row)

        btns = QHBoxLayout()
        btns.setSpacing(8)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setCursor(Qt.PointingHandCursor)
        cancel_btn.clicked.connect(self.reject)
        save_btn = QPushButton("Save Site Profile")
        save_btn.setObjectName("primaryBtn")
        save_btn.setCursor(Qt.PointingHandCursor)
        save_btn.clicked.connect(self._on_save)
        btns.addStretch(1)
        btns.addWidget(cancel_btn)
        btns.addWidget(save_btn)
        root.addLayout(btns)

    def _toggle_cookie_echo(self) -> None:
        self._cookie_revealed = not self._cookie_revealed
        self.cookies_input.setEchoMode(QLineEdit.Normal if self._cookie_revealed else QLineEdit.Password)
        self.cookie_eye_btn.setText("Hide" if self._cookie_revealed else "Show")

    def _on_save(self) -> None:
        host = normalize_host(self.host_input.text())
        if not host:
            QMessageBox.warning(self, "Invalid Hostname", "Enter a valid hostname such as archive.org or example.org.")
            return

        headers: dict[str, str] = {}
        for line in self.headers_edit.toPlainText().splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if k and v and k.lower() not in ("user-agent", "cookie"):
                headers[k] = v

        exts = [tok.strip() for tok in self.ext_input.text().split(",") if tok.strip()]
        includes = [ln.strip() for ln in self.include_edit.toPlainText().splitlines() if ln.strip()]
        excludes = [ln.strip() for ln in self.exclude_edit.toPlainText().splitlines() if ln.strip()]

        self.result_profile = SiteProfile(
            host=host,
            max_concurrent_downloads=self.concurrency_spin.value(),
            request_delay_ms=self.delay_spin.value(),
            max_retries=self.retries_spin.value(),
            backoff_base_ms=self.backoff_spin.value(),
            timeout_s=self.timeout_spin.value(),
            max_crawl_depth=self.depth_spin.value(),
            include_patterns=includes,
            exclude_patterns=excludes,
            file_extensions=exts,
            headers=headers,
            cookies=self.cookies_input.text().strip(),
            adaptive_mode=self.adaptive_chk.isChecked(),
            respect_robots_txt=self.robots_chk.isChecked(),
            builtin=self._editing_builtin,
        )
        self.accept()


class UpdateDialog(QDialog):
    def __init__(self, info: UpdateInfo, parent: QWidget, app_icon: QIcon) -> None:
        super().__init__(parent)
        self.info = info
        self.asset = info.preferred_asset()
        self.dl_worker: Optional[UpdateDownloadWorker] = None
        self.installer_launched = False
        self.skip_requested = False

        self.setWindowTitle(f"Update Available — {APP_NAME} v{info.latest_version}")
        self.setMinimumWidth(520)
        if not app_icon.isNull():
            self.setWindowIcon(app_icon)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon_lbl = QLabel()
        icon_path = get_assets_dir() / "icon_64.png"
        if icon_path.exists():
            icon_lbl.setPixmap(QPixmap(str(icon_path)).scaled(44, 44, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        elif not app_icon.isNull():
            icon_lbl.setPixmap(app_icon.pixmap(44, 44))

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_lbl = QLabel(f"{APP_NAME} v{info.latest_version} is available")
        tfont = QFont()
        tfont.setPointSize(13)
        tfont.setWeight(QFont.Bold)
        title_lbl.setFont(tfont)
        sub_lbl = QLabel(f"Installed: v{info.current_version}  →  Latest: v{info.latest_version}")
        sub_lbl.setObjectName("mutedLabel")
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        header.addWidget(icon_lbl)
        header.addLayout(title_col, 1)
        root.addLayout(header)

        notes_lbl = QLabel("Release Notes")
        notes_lbl.setObjectName("sectionTitle")
        root.addWidget(notes_lbl)

        self.notes_view = QPlainTextEdit()
        self.notes_view.setReadOnly(True)
        self.notes_view.setMinimumHeight(160)
        self.notes_view.setPlainText(info.notes or f"See full release details at:\n{info.html_url}")
        root.addWidget(self.notes_view, 1)

        if self.asset is not None:
            size_mb = f"{self.asset.size / (1024 * 1024):.1f} MB" if self.asset.size > 0 else "Size unknown"
            verify_txt = "SHA-256 verified" if self.asset.sha256 else "HTTPS GitHub Release"
            asset_txt = f"Package: {self.asset.name}  ·  {size_mb}  ·  {verify_txt}"
        else:
            asset_txt = "No Windows binary asset attached — open the GitHub Release page to download manually."
        self.asset_lbl = QLabel(asset_txt)
        self.asset_lbl.setObjectName("mutedLabel")
        self.asset_lbl.setWordWrap(True)
        root.addWidget(self.asset_lbl)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.status_lbl = QLabel("")
        self.status_lbl.setObjectName("mutedLabel")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setVisible(False)
        root.addWidget(self.status_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.skip_btn = QPushButton("Skip This Version")
        self.skip_btn.setCursor(Qt.PointingHandCursor)
        self.skip_btn.clicked.connect(self._on_skip_clicked)

        self.open_page_btn = QPushButton("Release Page")
        self.open_page_btn.setCursor(Qt.PointingHandCursor)
        self.open_page_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(self.info.html_url)))

        self.later_btn = QPushButton("Later")
        self.later_btn.setCursor(Qt.PointingHandCursor)
        self.later_btn.clicked.connect(self._on_cancel_or_later)

        if self.asset is not None and self.asset.name.lower().endswith(".zip"):
            install_label = "Download Portable ZIP"
        else:
            install_label = "Download && Install"

        self.install_btn = QPushButton(install_label)
        self.install_btn.setObjectName("successBtn")
        self.install_btn.setCursor(Qt.PointingHandCursor)
        self.install_btn.setEnabled(self.asset is not None)
        self.install_btn.clicked.connect(self._start_download)

        btn_row.addWidget(self.skip_btn)
        btn_row.addWidget(self.open_page_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.later_btn)
        btn_row.addWidget(self.install_btn)
        root.addLayout(btn_row)

    def _on_skip_clicked(self) -> None:
        self.skip_requested = True
        self.reject()

    def _on_cancel_or_later(self) -> None:
        if self.dl_worker and self.dl_worker.isRunning():
            self.dl_worker.cancel()
            self.status_lbl.setText("Cancelling download...")
            self.later_btn.setEnabled(False)
            return
        self.reject()

    def _start_download(self) -> None:
        if self.asset is None or (self.dl_worker and self.dl_worker.isRunning()):
            return
        self.install_btn.setEnabled(False)
        self.skip_btn.setEnabled(False)
        self.later_btn.setText("Cancel")
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 100 if self.asset.size > 0 else 0)
        self.progress_bar.setValue(0)
        self.status_lbl.setVisible(True)
        self.status_lbl.setText(f"Connecting to GitHub Releases for {self.asset.name}...")

        self.dl_worker = UpdateDownloadWorker(self.asset)
        self.dl_worker.progress.connect(self._on_progress)
        self.dl_worker.finished_download.connect(self._on_download_finished)
        self.dl_worker.failed.connect(self._on_download_failed)
        self.dl_worker.start()

    def _on_progress(self, downloaded: int, total: int, status: str) -> None:
        if total > 0:
            pct = max(0, min(100, int((downloaded / total) * 100)))
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(pct)
            self.status_lbl.setText(
                f"{status}  {pct}% ({downloaded / (1024 * 1024):.1f} / {total / (1024 * 1024):.1f} MB)"
            )
        else:
            self.progress_bar.setRange(0, 0)
            self.status_lbl.setText(f"{status}  ({downloaded / (1024 * 1024):.1f} MB)")

    def _on_download_finished(self, file_path: str, sha256: str) -> None:
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        self.status_lbl.setText(f"Verified SHA-256 ({sha256[:16]}...). Launching update...")
        try:
            outcome = launch_downloaded_update(Path(file_path))
        except Exception as exc:
            self._on_download_failed(f"Downloaded to {file_path}, but failed to launch: {exc}")
            return

        if outcome == "installer_launched":
            self.installer_launched = True
            self.accept()
        else:
            QMessageBox.information(
                self,
                "Portable Update Downloaded",
                f"Verified update archive saved to:\n{file_path}\n\n"
                "Explorer has been opened to the archive so you can extract it cleanly.",
            )
            self.accept()

    def _on_download_failed(self, err: str) -> None:
        self.progress_bar.setRange(0, 100)
        self.status_lbl.setText(err)
        self.install_btn.setEnabled(self.asset is not None)
        self.skip_btn.setEnabled(True)
        self.later_btn.setEnabled(True)
        self.later_btn.setText("Later")
        if "cancelled" not in err.lower():
            QMessageBox.warning(self, "Update Download Failed", err)

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self.dl_worker and self.dl_worker.isRunning():
            self.dl_worker.cancel()
            self.dl_worker.wait(3000)
        super().closeEvent(event)


class SortPreviewDialog(QDialog):
    """Dry-run preview table shown before anything moves into roms\\<system>."""

    def __init__(
        self,
        parent: QWidget,
        target: Path,
        rom_root: Path,
        manifest_dir: Path,
        better_on_pc_list: list[str],
        initial_system: str = "",
        verified_fingerprints: Optional[dict[str, str]] = None,
        app_icon: Optional[QIcon] = None,
    ) -> None:
        super().__init__(parent)
        self.target = Path(target)
        self.rom_root = Path(rom_root)
        self.manifest_dir = Path(manifest_dir)
        self.better_on_pc_list = list(better_on_pc_list)
        self.verified_fingerprints = verified_fingerprints
        self.plan: Optional[SortPlan] = None
        self.exec_result: Optional[SortExecutionResult] = None
        self._row_combos: list[tuple[int, QComboBox]] = []
        self._worker: Optional[LibraryTaskWorker] = None
        self._applying = False

        self.setWindowTitle(f"Sort into Library (Dry-Run Preview) — {self.target.name}")
        self.setMinimumSize(860, 520)
        if app_icon and not app_icon.isNull():
            self.setWindowIcon(app_icon)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        top_info = QLabel(
            f"Source: {self.target}\n"
            f"ROM Root: {self.rom_root} (multi-disc sets use ES-DE <Title>.m3u\\ directory-as-file except 3do; "
            "media junctions are never touched; deletes go to Recycle Bin only)"
        )
        top_info.setObjectName("mutedLabel")
        top_info.setWordWrap(True)
        root.addWidget(top_info)

        sys_row = QHBoxLayout()
        sys_row.setSpacing(8)
        sys_row.addWidget(QLabel("Target System:"))
        self.sys_combo = QComboBox()
        self.sys_combo.setMinimumWidth(260)
        for sid, label in SORTABLE_SYSTEMS:
            self.sys_combo.addItem(label, sid)

        detected = initial_system or detect_system_for_path(self.target)
        if detected:
            idx = self.sys_combo.findData(detected)
            if idx >= 0:
                self.sys_combo.setCurrentIndex(idx)
            else:
                self.sys_combo.addItem(f"{detected} ({detected})", detected)
                self.sys_combo.setCurrentIndex(self.sys_combo.count() - 1)
        self.sys_combo.currentIndexChanged.connect(self._rebuild_plan)
        sys_row.addWidget(self.sys_combo)
        sys_row.addStretch(1)
        self.summary_lbl = QLabel("")
        self.summary_lbl.setObjectName("mutedLabel")
        sys_row.addWidget(self.summary_lbl)
        root.addLayout(sys_row)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Source", "Destination", "Rule Applied", "Action"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        # ResizeToContents ignores cell widgets, which squeezed the action dropdowns until their text vanished
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 210)
        self.table.setColumnWidth(3, 215)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(50)
        root.addWidget(self.table, 1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setCursor(Qt.PointingHandCursor)
        self.cancel_btn.clicked.connect(self.reject)
        self.apply_btn = QPushButton("Apply Sort")
        self.apply_btn.setObjectName("successBtn")
        self.apply_btn.setCursor(Qt.PointingHandCursor)
        self.apply_btn.clicked.connect(self._apply_sort)
        btn_row.addStretch(1)
        btn_row.addWidget(self.cancel_btn)
        btn_row.addWidget(self.apply_btn)
        root.addLayout(btn_row)

        self._rebuild_plan()

    def _rebuild_plan(self) -> None:
        sys_id = str(self.sys_combo.currentData() or "")
        self._row_combos.clear()
        self.plan = None
        self.table.setRowCount(0)
        self.summary_lbl.setText("Checking files...")
        self._start_worker(
            LibraryTaskWorker(
                lambda _progress: build_sort_plan(
                    target=self.target,
                    rom_root=self.rom_root,
                    system_id=sys_id,
                    better_on_pc_list=self.better_on_pc_list,
                    audit_passed=True,
                    verified_fingerprints=self.verified_fingerprints,
                ),
                cancellable=True,
            ),
            self._on_plan_finished,
        )

    def _start_worker(self, worker: LibraryTaskWorker, on_finished: Callable[[LibraryTaskWorker], None]) -> None:
        self._worker = worker
        self.sys_combo.setEnabled(False)
        self.table.setEnabled(False)
        self.apply_btn.setEnabled(False)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)
        worker.items_changed.connect(self._on_items_progress)
        worker.hashed_changed.connect(self._on_hashed_progress)
        worker.finished.connect(lambda: self._on_worker_finished(worker, on_finished))
        worker.start()

    def _on_worker_finished(
        self, worker: LibraryTaskWorker, on_finished: Callable[[LibraryTaskWorker], None]
    ) -> None:
        worker.wait()
        if worker is not self._worker:
            return
        self._worker = None
        self.sys_combo.setEnabled(True)
        self.table.setEnabled(True)
        self.progress_bar.setVisible(False)
        on_finished(worker)

    def _on_items_progress(self, done: int, total: int, name: str) -> None:
        self.progress_bar.setRange(0, max(1, total))
        self.progress_bar.setValue(done)
        self.summary_lbl.setText(f"File {min(done + 1, total)} of {total}: {name}")

    def _on_hashed_progress(self, hashed: int) -> None:
        if not self._applying:
            self.summary_lbl.setText(f"Checking files... {_format_bytes(hashed)} read")

    def reject(self) -> None:
        # While files are moving the dialog stays open; a plan still being built is simply cancelled.
        if self._applying:
            return
        worker, self._worker = self._worker, None
        if worker is not None:
            worker.cancel()
            worker.wait()
        super().reject()

    def _on_plan_finished(self, worker: LibraryTaskWorker) -> None:
        if not isinstance(worker.result, SortPlan):
            self.summary_lbl.setText(f"Plan error: {worker.error}")
            return
        self.plan = worker.result

        items = self.plan.items
        self.table.setRowCount(len(items))
        for r, item in enumerate(items):
            src_txt = "(generated playlist)" if item.action == "create_m3u" else item.source.name
            dst_txt = str(item.destination) if item.destination else "—"
            src_cell = QTableWidgetItem(src_txt)
            src_cell.setToolTip(str(item.source))
            dst_cell = QTableWidgetItem(dst_txt)
            dst_cell.setToolTip(dst_txt)
            rule_cell = QTableWidgetItem(item.rule)
            rule_cell.setToolTip(item.rule)

            self.table.setItem(r, 0, src_cell)
            self.table.setItem(r, 1, dst_cell)
            self.table.setItem(r, 2, rule_cell)

            combo = QComboBox()
            if item.action == "skip_duplicate":
                combo.addItem("Skip (Duplicate)", "skip")
                combo.setEnabled(False)
            elif item.action == "flag_cue_conflict":
                combo.addItem("Skip (CUE/BIN Conflict)", "skip")
                combo.setEnabled(False)
            elif item.action == "create_m3u":
                combo.addItem("Create .m3u", "sort")
                combo.addItem("Skip", "skip")
            elif item.action == "skip_better_on_pc":
                combo.addItem("Skip (Better on PC)", "skip")
                combo.addItem("Sort Anyway", "sort")
                combo.addItem("Recycle Bin", "recycle")
            elif item.action == "flag_non_game":
                combo.addItem("Skip (Non-game)", "skip")
                combo.addItem("Recycle Bin", "recycle")
                combo.addItem("Sort Anyway", "sort")
            else:
                combo.addItem("Sort", "sort")
                combo.addItem("Skip", "skip")
                combo.addItem("Recycle Bin", "recycle")

            choice_idx = combo.findData(item.user_choice)
            if choice_idx >= 0:
                combo.setCurrentIndex(choice_idx)
            combo.currentIndexChanged.connect(lambda _idx, row=r, cb=combo: self._on_choice_changed(row, cb))
            self.table.setCellWidget(r, 3, combo)
            self._row_combos.append((r, combo))

        self.apply_btn.setEnabled(bool(items))
        self._refresh_summary()

    def _on_choice_changed(self, row: int, combo: QComboBox) -> None:
        if self.plan and 0 <= row < len(self.plan.items):
            self.plan.items[row].user_choice = str(combo.currentData() or "skip")
            self._refresh_summary()

    def _refresh_summary(self) -> None:
        if not self.plan:
            return
        sort_cnt = sum(1 for it in self.plan.items if it.user_choice == "sort" and it.action != "create_m3u")
        m3u_cnt = sum(1 for it in self.plan.items if it.user_choice == "sort" and it.action == "create_m3u")
        rec_cnt = sum(1 for it in self.plan.items if it.user_choice == "recycle")
        skip_cnt = sum(1 for it in self.plan.items if it.user_choice == "skip")
        self.summary_lbl.setText(
            f"Preview: {sort_cnt} move · {m3u_cnt} .m3u · {rec_cnt} recycle · {skip_cnt} skip"
        )

    def _apply_sort(self) -> None:
        if not self.plan:
            return
        plan = self.plan
        self._applying = True
        self.cancel_btn.setEnabled(False)
        self.summary_lbl.setText("Sorting...")
        self._start_worker(
            LibraryTaskWorker(
                lambda progress: execute_sort_plan(plan, manifest_dir=self.manifest_dir, progress_cb=progress)
            ),
            self._on_apply_finished,
        )

    def _on_apply_finished(self, worker: LibraryTaskWorker) -> None:
        self._applying = False
        self.cancel_btn.setEnabled(True)
        if not isinstance(worker.result, SortExecutionResult):
            # Some files may already have moved, so this plan is stale: rebuild it from disk.
            QMessageBox.warning(self, "Sort Failed", worker.error)
            self._rebuild_plan()
            return
        self.exec_result = worker.result
        self.accept()


class GameVaultScoutWindow(QMainWindow):
    def __init__(self, initial_audit_path: Optional[str] = None, persist_state: bool = True) -> None:
        super().__init__()
        self._persist_state = persist_state
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} — Universal Game Scraper, Downloader & Security Auditor")
        self.setMinimumSize(980, 640)
        self.setAcceptDrops(True)

        self._chrome_applied_once = False
        self._app_icon = _load_app_icon()
        if not self._app_icon.isNull():
            self.setWindowIcon(self._app_icon)

        self.config_path = get_config_path()
        self.config = self._load_config()
        self.site_profiles = SiteProfileManager.from_config_dict(self.config.get("site_profiles"))
        self.crawl_controller = AdaptiveHostController()
        self.robots_cache = RobotsPolicyCache()
        self.legal_registry: Optional[SourceRegistry] = None
        self.legal_registry_error: Optional[str] = None
        self.legal_registry, self.legal_registry_error = try_load_registry()
        self.legal_gate: Optional[AllowlistGate] = (
            AllowlistGate(self.legal_registry) if self.legal_registry is not None else None
        )
        self.legal_session: Optional[GatedSession] = (
            GatedSession(
                self.legal_gate,
                site_profiles=self.site_profiles,
                controller=self.crawl_controller,
            )
            if self.legal_gate is not None
            else None
        )
        self.legal_queue: Optional[SourceDownloadQueue] = (
            SourceDownloadQueue(
                self.legal_registry,
                self.legal_session,
                Path(self.config["quarantine_dir"]),
                auto_extract=bool(self.config.get("auto_extract", True)),
                run_defender=bool(self.config.get("run_defender", True)),
                vt_api_key=str(self.config.get("vt_api_key", "")),
            )
            if self.legal_registry is not None and self.legal_session is not None
            else None
        )
        self._legal_results: list[SourceItem] = []
        self._legal_audit_reports: dict[str, AuditReport] = {}
        self._legal_fetch_worker: Optional[LegalSourceFetchWorker] = None
        self._legal_resolve_worker: Optional[LegalSourceResolveWorker] = None
        self._legal_queue_worker: Optional[LegalQueueWorker] = None
        self._legal_import_worker: Optional[LegalImportWorker] = None
        w = max(980, min(3840, int(self.config.get("window_width", 1240))))
        h = max(640, min(2160, int(self.config.get("window_height", 800))))
        self.resize(w, h)

        self._theme_mode: str = str(self.config.get("theme_mode", "system") or "system")
        self._palette: ThemePalette = resolve_theme(self._theme_mode)

        self.scraped_items: list[ScrapedItem] = []
        self.last_report: Optional[AuditReport] = None
        self.scrape_worker: Optional[ScrapeWorker] = None
        self.dl_worker: Optional[DownloadAndAuditWorker] = None
        self.audit_worker: Optional[StandaloneAuditWorker] = None
        self.update_check_worker: Optional[UpdateCheckWorker] = None
        self._latest_update_info: Optional[UpdateInfo] = None
        self._verified_audit_records: dict[str, tuple[str, dict[str, str]]] = {}
        self._last_bios_report: Optional[BiosScanReport] = None
        self._library_task_active = False
        self.tray_icon: Optional[QSystemTrayIcon] = None

        self._quarantine_entries: list[VaultEntry] = []
        self._library_entries: list[VaultEntry] = []
        self._vault_demo_mode = False
        self._dl_start_time = 0.0
        self._dl_last_bytes = 0
        self._dl_last_time = 0.0
        self._dl_speed_bps = 0.0
        self._vt_revealed = False

        self.game_launcher = GameLauncher(self.config, self._write_config_file, self._toast, self)

        # Core shell: Left NavRail + Right Stacked Pages
        central = QWidget()
        shell_layout = QHBoxLayout(central)
        shell_layout.setContentsMargins(0, 0, 0, 0)
        shell_layout.setSpacing(0)

        self.nav_rail = NavRail()
        self.nav_rail.page_selected.connect(self._switch_page)
        self.nav_rail.theme_selected.connect(lambda mode: self.apply_theme(mode, save=True))

        self.pages = QStackedWidget()
        shell_layout.addWidget(self.nav_rail)
        shell_layout.addWidget(self.pages, 1)
        self.setCentralWidget(central)

        self._build_menu_bar()
        self._build_scout_page()
        self._build_auditor_page()
        self._build_vault_page()
        self._build_bios_page()
        self._build_legal_sources_page()
        self._build_games_page()
        self._build_mods_page()
        self._build_settings_page()
        self._install_shortcuts()
        self._setup_tray_icon()

        self.toast = ToastManager(self)
        self.drop_overlay = DropOverlay(self)

        self.apply_theme(self._theme_mode, save=False)
        self._refresh_runtime_status_card()
        self._refresh_vault_view(silent=True)
        self._update_scout_action_states()
        self._update_auditor_action_states()

        if initial_audit_path:
            self._load_audit_target(initial_audit_path)

        if self._persist_state and bool(self.config.get("auto_check_updates", True)):
            QTimer.singleShot(2500, lambda: self._check_for_updates(manual=False))
            QTimer.singleShot(6000, self.mods_page.check_if_due)

    # ------------------------------------------------------------------
    # Qt Lifecycle Events
    # ------------------------------------------------------------------
    def showEvent(self, event) -> None:  # type: ignore[override]
        super().showEvent(event)
        if not self._chrome_applied_once:
            self._chrome_applied_once = True
            apply_windows_chrome(int(self.winId()), self._palette)
        self.toast.reposition()
        self.drop_overlay.sync_geometry(self)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()
        if hasattr(self, "drop_overlay"):
            self.drop_overlay.sync_geometry(self)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # type: ignore[override]
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile():
                    self.drop_overlay.sync_geometry(self)
                    self.drop_overlay.setVisible(True)
                    self.drop_overlay.raise_()
                    event.acceptProposedAction()
                    return
        event.ignore()

    def dragLeaveEvent(self, event) -> None:  # type: ignore[override]
        self.drop_overlay.setVisible(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:  # type: ignore[override]
        self.drop_overlay.setVisible(False)
        for url in event.mimeData().urls():
            if url.isLocalFile():
                local_path = url.toLocalFile()
                if local_path:
                    self._load_audit_target(local_path)
                    event.acceptProposedAction()
                    return
        event.ignore()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        # Reachable from the tray's Quit while a sort or undo dialog is open.
        if self._library_task_active:
            self.toast.show_toast("Finish or close the sort window before exiting", tone="warning")
            event.ignore()
            return

        if self.dl_worker and self.dl_worker.isRunning():
            ans = QMessageBox.question(
                self,
                "Download In Progress",
                "A download is currently active in Quarantine. Cancel it and exit?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                event.ignore()
                return
            self.dl_worker.cancel()

        if self._legal_queue_worker and self._legal_queue_worker.isRunning():
            self._legal_queue_worker.request_stop()
            if self.legal_queue is not None:
                for ent in self.legal_queue.list_entries():
                    if ent.state == STATE_DOWNLOADING:
                        self.legal_queue.pause(ent.entry_id)

        for worker in (
            self.dl_worker,
            self.scrape_worker,
            self.audit_worker,
            self.update_check_worker,
            self._legal_fetch_worker,
            self._legal_resolve_worker,
            self._legal_queue_worker,
            self._legal_import_worker,
        ):
            if worker and worker.isRunning():
                worker.wait(3000)

        self.games_page.stop()
        self.mods_page.stop()

        if self._persist_state:
            self._save_window_state()

        if self.tray_icon is not None:
            self.tray_icon.hide()

        super().closeEvent(event)

    # ------------------------------------------------------------------
    # Theme Engine
    # ------------------------------------------------------------------
    def apply_theme(self, mode: str, save: bool = True) -> None:
        norm = (mode or "system").strip().lower()
        if norm not in ("system", "dark", "light"):
            norm = "system"
        self._theme_mode = norm
        self._palette = resolve_theme(norm)
        p = self._palette

        qt_app = QApplication.instance()
        if qt_app is not None:
            style = qt_app.style()
            if isinstance(style, AppProxyStyle):
                style.set_palette_tokens(p)
            qt_app.setStyleSheet(build_stylesheet(p))

        if self.isVisible():
            apply_windows_chrome(int(self.winId()), p)

        # Navigation & Overlays
        self.nav_rail.apply_theme(p, norm)
        self.toast.apply_palette(p)
        self.drop_overlay.apply_palette(p)

        # Menu theme radio sync
        for m, act in self.theme_menu_actions.items():
            act.setChecked(m == norm)

        # Scout icons & delegates
        self.scout_badge_delegate.set_palette(p)
        self.paste_url_btn.setIcon(get_icon("clipboard", p.text_secondary, 16))
        self.recent_url_btn.setIcon(get_icon("clock", p.text_secondary, 16))
        self.scrape_btn.setIcon(get_icon("search", "#ffffff", 15))
        self.scout_empty_state.apply_palette(p)
        self.scout_empty_cta.setIcon(get_icon("clipboard", "#ffffff", 15))
        self.dl_btn.setIcon(get_icon("download", "#ffffff", 15))
        self.open_page_btn.setIcon(get_icon("layers", p.text_primary, 15))
        self.copy_url_btn.setIcon(get_icon("copy", p.text_primary, 15))
        self.browser_btn.setIcon(get_icon("external_link", p.text_primary, 15))
        self.download_banner.apply_palette(p)

        # Auditor icons & delegates
        self.audit_badge_delegate.set_palette(p)
        self.export_report_btn.setIcon(get_icon("file_export", p.text_primary, 15))
        self.browse_folder_btn.setIcon(get_icon("folder", p.text_primary, 15))
        self.browse_file_btn.setIcon(get_icon("file", p.text_primary, 15))
        self.run_audit_btn.setIcon(get_icon("shield", "#ffffff", 15))
        self.audit_empty_state.apply_palette(p)
        self.audit_empty_folder_btn.setIcon(get_icon("folder", "#ffffff", 15))
        self.audit_empty_file_btn.setIcon(get_icon("file", p.text_primary, 15))
        self.re_audit_btn.setIcon(get_icon("refresh", p.text_primary, 14))
        self.clean_junk_btn.setIcon(get_icon("broom", p.text_primary, 15))
        self.approve_move_btn.setIcon(get_icon("check", "#ffffff", 15))
        self.audit_sort_btn.setIcon(get_icon("arrow_right", "#ffffff", 15))
        self.nuke_btn.setIcon(get_icon("trash", "#ffffff", 15))

        if self.last_report is not None:
            self._update_verdict_banner(self.last_report)
            self.security_layers_bar.update_from_report(self.last_report, p)
        else:
            self.security_layers_bar.reset(p)

        # Vault icons
        self.refresh_vault_btn.setIcon(get_icon("refresh", p.text_primary, 15))
        self.vault_open_quar_btn.setIcon(get_icon("folder", p.text_primary, 14))
        self.vault_open_lib_btn.setIcon(get_icon("folder", p.text_primary, 14))
        self.vault_empty_state.apply_palette(p)
        self.vault_audit_btn.setIcon(get_icon("shield", "#ffffff", 15))
        self.vault_sort_btn.setIcon(get_icon("arrow_right", "#ffffff", 15))
        self.vault_undo_sort_btn.setIcon(get_icon("refresh", p.text_primary, 15))
        self.vault_open_btn.setIcon(get_icon("external_link", p.text_primary, 15))
        self.vault_delete_btn.setIcon(get_icon("trash", "#ffffff", 15))

        # BIOS Checker icons & delegate
        self.bios_badge_delegate.set_palette(p)
        self.bios_scan_btn.setIcon(get_icon("refresh", "#ffffff", 15))
        self.bios_install_btn.setIcon(get_icon("download", "#ffffff", 15))
        self.bios_copy_missing_btn.setIcon(get_icon("copy", p.text_primary, 14))
        self.bios_export_csv_btn.setIcon(get_icon("file_export", p.text_primary, 14))
        self.bios_open_dir_btn.setIcon(get_icon("folder", p.text_primary, 14))

        # Legal Sources icons & delegates
        if hasattr(self, "legal_results_badge_delegate"):
            self.legal_results_badge_delegate.set_palette(p)
        if hasattr(self, "legal_queue_badge_delegate"):
            self.legal_queue_badge_delegate.set_palette(p)
        if hasattr(self, "legal_search_btn"):
            self.legal_search_btn.setIcon(get_icon("search", "#ffffff", 15))
            self.legal_browse_btn.setIcon(get_icon("layers", p.text_primary, 15))
            self.legal_queue_dl_btn.setIcon(get_icon("download", "#ffffff", 15))
            self.legal_open_itch_btn.setIcon(get_icon("external_link", "#ffffff", 15))
            self.legal_import_btn.setIcon(get_icon("file", p.text_primary, 15))

        self.games_page.apply_palette(p)
        self.mods_page.apply_palette(p)

        # Settings icons & appearance segmented buttons
        self.lib_browse_btn.setIcon(get_icon("folder", p.text_primary, 14))
        self.lib_open_btn.setIcon(get_icon("external_link", p.text_primary, 14))
        self.quar_browse_btn.setIcon(get_icon("folder", p.text_primary, 14))
        self.quar_open_btn.setIcon(get_icon("external_link", p.text_primary, 14))
        self.vt_eye_btn.setIcon(get_icon("eye_off" if self._vt_revealed else "eye", p.text_secondary, 16))
        self.save_settings_btn.setIcon(get_icon("check", "#ffffff", 15))
        self.check_updates_btn.setIcon(get_icon("refresh", "#ffffff", 14))
        self.open_releases_btn.setIcon(get_icon("external_link", p.text_primary, 14))
        self.refresh_tools_btn.setIcon(get_icon("refresh", p.text_primary, 14))
        self.open_logs_btn.setIcon(get_icon("folder", p.text_primary, 14))

        icons = {"system": "monitor", "dark": "moon", "light": "sun"}
        for m, btn in self.settings_theme_buttons.items():
            is_act = m == norm
            btn.setProperty("active", "true" if is_act else "false")
            col = "#ffffff" if is_act else p.text_secondary
            btn.setIcon(get_icon(icons[m], col, 15))
            _repolish(btn)

        # Repaint delegates & tables while preserving selection and scroll state
        self.results_table.viewport().update()
        self.findings_table.viewport().update()
        self.vault_table.viewport().update()
        if hasattr(self, "sites_table"):
            self.sites_table.viewport().update()
        if hasattr(self, "bios_table"):
            self.bios_table.viewport().update()
        if hasattr(self, "legal_results_table"):
            self.legal_results_table.viewport().update()
        if hasattr(self, "legal_queue_table"):
            self.legal_queue_table.viewport().update()

        if save and self._persist_state:
            self.config["theme_mode"] = norm
            self._write_config_file()

    # ------------------------------------------------------------------
    # Navigation, Menu Bar, Shortcuts & Tray Icon
    # ------------------------------------------------------------------
    def _switch_page(self, idx: int) -> None:
        if 0 <= idx < self.pages.count():
            self.pages.setCurrentIndex(idx)
            self.nav_rail.set_active_index(idx)
            if idx == 2 and not self._vault_demo_mode:
                self._refresh_vault_view(silent=True)
            elif idx == 3 and self._last_bios_report is None:
                self._scan_bios_folder(silent=True)

    def _build_menu_bar(self) -> None:
        menu_bar = self.menuBar()

        # File
        file_menu = menu_bar.addMenu("&File")
        act_open_folder = QAction("Open Folder to Audit...", self)
        act_open_folder.setShortcut(QKeySequence("Ctrl+O"))
        act_open_folder.triggered.connect(self._menu_open_folder)
        file_menu.addAction(act_open_folder)

        act_open_file = QAction("Open File to Audit...", self)
        act_open_file.setShortcut(QKeySequence("Ctrl+Shift+O"))
        act_open_file.triggered.connect(self._menu_open_file)
        file_menu.addAction(act_open_file)

        self.act_export_report = QAction("Export Audit Report...", self)
        self.act_export_report.setShortcut(QKeySequence("Ctrl+E"))
        self.act_export_report.setEnabled(False)
        self.act_export_report.triggered.connect(self._export_audit_report)
        file_menu.addAction(self.act_export_report)

        file_menu.addSeparator()

        act_open_lib = QAction("Open Library Folder", self)
        act_open_lib.triggered.connect(self._open_library_folder)
        file_menu.addAction(act_open_lib)

        act_open_quar = QAction("Open Quarantine Folder", self)
        act_open_quar.triggered.connect(self._open_quarantine_folder)
        file_menu.addAction(act_open_quar)

        act_open_logs = QAction("Open Logs Folder", self)
        act_open_logs.triggered.connect(self._open_logs_folder)
        file_menu.addAction(act_open_logs)

        file_menu.addSeparator()

        act_exit = QAction("E&xit", self)
        act_exit.setShortcut(QKeySequence("Ctrl+Q"))
        act_exit.triggered.connect(self.close)
        file_menu.addAction(act_exit)

        # View
        view_menu = menu_bar.addMenu("&View")
        for idx, (_icon, label) in enumerate(NAV_PAGES):
            act = QAction(label.replace("&", "&&"), self)
            act.setShortcut(QKeySequence(f"Ctrl+{idx + 1}"))
            act.triggered.connect(lambda _=False, i=idx: self._switch_page(i))
            view_menu.addAction(act)

        view_menu.addSeparator()
        theme_menu = view_menu.addMenu("Theme")
        theme_group = QActionGroup(self)
        theme_group.setExclusive(True)
        self.theme_menu_actions: dict[str, QAction] = {}
        for mode, label in (
            ("system", "System Auto"),
            ("dark", "Obsidian Dark"),
            ("light", "Daylight Light"),
        ):
            tact = QAction(label, self)
            tact.setCheckable(True)
            tact.triggered.connect(lambda _=False, m=mode: self.apply_theme(m, save=True))
            theme_group.addAction(tact)
            theme_menu.addAction(tact)
            self.theme_menu_actions[mode] = tact

        # Tools
        tools_menu = menu_bar.addMenu("&Tools")
        act_refresh_vault = QAction("Refresh Vault", self)
        act_refresh_vault.setShortcut(QKeySequence("F5"))
        act_refresh_vault.triggered.connect(lambda: self._refresh_vault_view(silent=False))
        tools_menu.addAction(act_refresh_vault)

        act_check_tools = QAction("Check Security Tools Status", self)
        act_check_tools.triggered.connect(self._show_tools_status)
        tools_menu.addAction(act_check_tools)

        tools_menu.addSeparator()
        act_settings = QAction("&Settings", self)
        act_settings.setShortcut(QKeySequence("Ctrl+,"))
        act_settings.triggered.connect(lambda: self._switch_page(PAGE_SETTINGS))
        tools_menu.addAction(act_settings)

        # Help
        help_menu = menu_bar.addMenu("&Help")
        act_check_updates = QAction("Check for &Updates...", self)
        act_check_updates.triggered.connect(lambda: self._check_for_updates(manual=True))
        help_menu.addAction(act_check_updates)
        help_menu.addSeparator()

        act_shortcuts = QAction("Keyboard Shortcuts", self)
        act_shortcuts.triggered.connect(self._show_shortcuts_dialog)
        help_menu.addAction(act_shortcuts)

        act_changelog = QAction("View Changelog", self)
        act_changelog.triggered.connect(self._open_changelog)
        help_menu.addAction(act_changelog)

        act_about = QAction(f"About {APP_NAME}", self)
        act_about.triggered.connect(self._show_about_dialog)
        help_menu.addAction(act_about)

    def _install_shortcuts(self) -> None:
        sc_url = QShortcut(QKeySequence("Ctrl+L"), self)
        sc_url.activated.connect(self._focus_url_input)

        sc_filter = QShortcut(QKeySequence("Ctrl+F"), self)
        sc_filter.activated.connect(self._focus_active_filter)

    def _focus_url_input(self) -> None:
        self._switch_page(0)
        self.url_input.setFocus()
        self.url_input.selectAll()

    def _focus_active_filter(self) -> None:
        cur = self.pages.currentIndex()
        if cur == 0:
            self.filter_input.setFocus()
            self.filter_input.selectAll()
        elif cur == 1:
            self.audit_filter_input.setFocus()
            self.audit_filter_input.selectAll()
        elif cur == 2:
            self.vault_filter_input.setFocus()
            self.vault_filter_input.selectAll()
        elif cur == 3:
            self.bios_filter_input.setFocus()
            self.bios_filter_input.selectAll()
        elif cur == 4:
            self.legal_query_input.setFocus()
            self.legal_query_input.selectAll()

    def _setup_tray_icon(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable() or self._app_icon.isNull():
            return
        tray = QSystemTrayIcon(self._app_icon, self)
        tray.setToolTip(f"{APP_NAME} v{APP_VERSION}")

        menu = QMenu(self)
        act_show = QAction(f"Show {APP_NAME}", self)
        act_show.triggered.connect(self._restore_from_tray)
        menu.addAction(act_show)

        act_lib = QAction("Open Library", self)
        act_lib.triggered.connect(self._open_library_folder)
        menu.addAction(act_lib)

        act_quar = QAction("Open Quarantine", self)
        act_quar.triggered.connect(self._open_quarantine_folder)
        menu.addAction(act_quar)

        menu.addSeparator()

        act_quit = QAction("Quit", self)
        act_quit.triggered.connect(self.close)
        menu.addAction(act_quit)

        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        tray.show()
        self.tray_icon = tray

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.DoubleClick, QSystemTrayIcon.Trigger):
            self._restore_from_tray()

    def _notify_user(self, title: str, message: str) -> None:
        if (
            self.tray_icon is not None
            and hasattr(self, "notify_chk")
            and self.notify_chk.isChecked()
            and QSystemTrayIcon.supportsMessages()
        ):
            self.tray_icon.showMessage(title, message, QSystemTrayIcon.Information, 5000)

    # ------------------------------------------------------------------
    # Config & Recent URLs
    # ------------------------------------------------------------------
    def _load_config(self) -> dict:
        defaults = {
            "library_dir": str(Path.home() / "Games" / "GameVault"),
            "quarantine_dir": str(Path.home() / "Games" / "GameVault" / "_quarantine"),
            "vt_api_key": "",
            "run_defender": True,
            "auto_extract": True,
            "desktop_notifications": True,
            "auto_check_updates": True,
            "skipped_update_version": "",
            "site_profiles": {},
            "rom_root": DEFAULT_ROM_ROOT,
            "bios_dir": DEFAULT_BIOS_DIR,
            "mods_dir": "",
            "accepted_source_terms": [],
            "emulators": {},
            "sort_manifest_dir": DEFAULT_MANIFEST_DIR,
            "auto_sort_verified": False,
            "better_on_pc_list": list(DEFAULT_BETTER_ON_PC_TITLES),
            "theme_mode": "system",
            "window_width": 1240,
            "window_height": 800,
            "recent_urls": [],
        }
        if self.config_path.exists():
            try:
                loaded = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    defaults.update(loaded)
            except Exception:
                pass
        return defaults

    def _write_config_file(self) -> None:
        if not self._persist_state:
            return
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(json.dumps(self.config, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _save_window_state(self) -> None:
        self.config["window_width"] = self.width()
        self.config["window_height"] = self.height()
        self.config["theme_mode"] = self._theme_mode
        if self.legal_queue is not None:
            self.legal_queue.quarantine_root = Path(self.config["quarantine_dir"])
            self.legal_queue.auto_extract = bool(self.config["auto_extract"])
            self.legal_queue.run_defender = bool(self.config["run_defender"])
            self.legal_queue.vt_api_key = str(self.config["vt_api_key"])
        self._write_config_file()

    def _save_config(self) -> None:
        self.config["library_dir"] = self.lib_dir_input.text().strip()
        self.config["quarantine_dir"] = self.quar_dir_input.text().strip()
        self.config["vt_api_key"] = self.vt_key_input.text().strip()
        self.config["run_defender"] = self.defender_chk.isChecked()
        self.config["auto_extract"] = self.extract_chk.isChecked()
        self.config["desktop_notifications"] = self.notify_chk.isChecked()
        self.config["auto_check_updates"] = self.auto_update_chk.isChecked()
        self.config["rom_root"] = self.rom_root_input.text().strip() or DEFAULT_ROM_ROOT
        self.config["mods_dir"] = self.mods_dir_input.text().strip()
        self.config["bios_dir"] = self.bios_dir_input.text().strip() or DEFAULT_BIOS_DIR
        self.config["sort_manifest_dir"] = self.manifest_dir_input.text().strip() or DEFAULT_MANIFEST_DIR
        self.config["auto_sort_verified"] = self.auto_sort_chk.isChecked()
        self.config["better_on_pc_list"] = [
            ln.strip() for ln in self.better_on_pc_edit.toPlainText().splitlines() if ln.strip()
        ]
        self.config["theme_mode"] = self._theme_mode
        if self.legal_queue is not None:
            self.legal_queue.quarantine_root = Path(self.config["quarantine_dir"])
            self.legal_queue.auto_extract = bool(self.config["auto_extract"])
            self.legal_queue.run_defender = bool(self.config["run_defender"])
            self.legal_queue.vt_api_key = str(self.config["vt_api_key"])
        self._write_config_file()
        self.games_page.set_rom_root(self._rom_root())
        mods = self.mods_page
        if not mods.busy and (mods.library.rom_root, mods.library.mods_dir) != (self._rom_root(), self._mods_dir()):
            mods.set_library(ModLibrary(self._mods_dir(), self._rom_root()))
        self._refresh_vault_view(silent=True)
        self.toast.show_toast("Settings saved successfully", tone="success")

    def _record_recent_url(self, url: str) -> None:
        urls = list(self.config.get("recent_urls") or [])
        if url in urls:
            urls.remove(url)
        urls.insert(0, url)
        self.config["recent_urls"] = urls[:10]
        self._write_config_file()

    # ------------------------------------------------------------------
    # Page Helpers
    # ------------------------------------------------------------------
    def _toast(self, message: str, tone: str = "info") -> None:
        self.toast.show_toast(message, tone=tone, duration_ms=6000 if tone in ("danger", "warning") else 3600)

    @staticmethod
    def _make_page_header(title: str, subtitle: str) -> tuple[QHBoxLayout, QLabel]:
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 2)
        col = QVBoxLayout()
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(3)
        t = QLabel(title)
        t.setObjectName("pageTitle")
        s = QLabel(subtitle)
        s.setObjectName("pageSubtitle")
        col.addWidget(t)
        col.addWidget(s)
        row.addLayout(col, 1)
        return row, t

    @staticmethod
    def _setup_click_sorting(table: QTableWidget) -> None:
        header = table.horizontalHeader()
        header.setSortIndicatorShown(False)
        sort_state = {"col": -1, "order": Qt.AscendingOrder}

        def _on_header_clicked(col: int) -> None:
            if sort_state["col"] == col:
                sort_state["order"] = Qt.DescendingOrder if sort_state["order"] == Qt.AscendingOrder else Qt.AscendingOrder
            else:
                sort_state["col"] = col
                sort_state["order"] = Qt.AscendingOrder
            header.setSortIndicatorShown(True)
            header.setSortIndicator(col, sort_state["order"])
            table.sortItems(col, sort_state["order"])

        header.sectionClicked.connect(_on_header_clicked)

    # ------------------------------------------------------------------
    # Page 0: Scout & Download
    # ------------------------------------------------------------------
    def _build_scout_page(self) -> None:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(14)

        header_row, _ = self._make_page_header(
            "Scout & Download",
            "Scrape direct ROM/game archives and hoster mirrors into an isolated Quarantine sandbox.",
        )
        self.scout_summary_lbl = QLabel("Ready")
        self.scout_summary_lbl.setObjectName("mutedLabel")
        header_row.addWidget(self.scout_summary_lbl, 0, Qt.AlignBottom)
        layout.addLayout(header_row)

        # Command Bar Panel
        cmd_panel = QFrame()
        cmd_panel.setObjectName("panel")
        cmd_layout = QHBoxLayout(cmd_panel)
        cmd_layout.setContentsMargins(12, 10, 12, 10)
        cmd_layout.setSpacing(8)

        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("Paste any game site, ROM directory index, or direct mirror URL (Ctrl+L)...")
        self.url_input.setClearButtonEnabled(True)
        self.url_input.returnPressed.connect(self._start_scrape)

        self.paste_url_btn = QPushButton()
        self.paste_url_btn.setObjectName("iconBtn")
        self.paste_url_btn.setToolTip("Paste URL from clipboard")
        self.paste_url_btn.setCursor(Qt.PointingHandCursor)
        self.paste_url_btn.clicked.connect(self._paste_url_from_clipboard)

        self.recent_url_btn = QPushButton()
        self.recent_url_btn.setObjectName("iconBtn")
        self.recent_url_btn.setToolTip("Recent scraped URLs")
        self.recent_url_btn.setCursor(Qt.PointingHandCursor)
        self.recent_url_btn.clicked.connect(self._show_recent_urls_menu)

        self.scrape_system_combo = QComboBox()
        self.scrape_system_combo.setMinimumWidth(190)
        self.scrape_system_combo.addItem("Auto-Detect System", "auto")
        for sid, prof in SYSTEM_PROFILES.items():
            self.scrape_system_combo.addItem(prof.name, sid)

        self.scrape_btn = QPushButton("Scrape URL")
        self.scrape_btn.setObjectName("primaryBtn")
        self.scrape_btn.setCursor(Qt.PointingHandCursor)
        self.scrape_btn.clicked.connect(self._start_scrape)

        cmd_layout.addWidget(self.url_input, 1)
        cmd_layout.addWidget(self.paste_url_btn)
        cmd_layout.addWidget(self.recent_url_btn)
        cmd_layout.addWidget(self.scrape_system_combo)
        cmd_layout.addWidget(self.scrape_btn)
        layout.addWidget(cmd_panel)

        # Filter & Search Row
        filter_row = QHBoxLayout()
        filter_row.setSpacing(12)
        self.scout_filter_chips = FilterChipBar()
        self.scout_filter_chips.set_items([
            ("all", "All"),
            ("direct", "Direct Ready"),
            ("page", "Game Pages"),
            ("browser", "Browser Mirrors"),
        ])
        self.scout_filter_chips.filter_changed.connect(lambda _k: self._render_scrape_table())

        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter results...")
        self.filter_input.setClearButtonEnabled(True)
        self.filter_input.setMinimumWidth(220)
        self.filter_input.setMaximumWidth(280)
        self.filter_input.textChanged.connect(self._render_scrape_table)

        filter_row.addWidget(self.scout_filter_chips, 1)
        filter_row.addWidget(self.filter_input)
        layout.addLayout(filter_row)

        # Content Stack (Empty State vs Results Table)
        self.scout_content_stack = QStackedWidget()

        self.scout_empty_state = EmptyStateWidget(
            "compass",
            "Ready to Scout Any Site",
            "Paste a category page, Myrient/Archive.org directory, or game mirror page above. "
            "Pixeldrain, Gofile, MediaFire, GitHub, HuggingFace, and direct files stream straight to Quarantine.",
        )
        self.scout_empty_cta = QPushButton("Paste URL && Scrape")
        self.scout_empty_cta.setObjectName("primaryBtn")
        self.scout_empty_cta.setCursor(Qt.PointingHandCursor)
        self.scout_empty_cta.clicked.connect(self._paste_and_scrape)
        self.scout_empty_state.add_action_button(self.scout_empty_cta)

        self.results_table = QTableWidget(0, 6)
        self.results_table.setHorizontalHeaderLabels(["Title / Link", "Kind", "Hoster", "Download Mode", "System", "Size"])
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 6):
            self.results_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.results_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.results_table.setSelectionMode(QTableWidget.SingleSelection)
        self.results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setShowGrid(False)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.verticalHeader().setDefaultSectionSize(40)
        self._setup_click_sorting(self.results_table)
        self.results_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.results_table.customContextMenuRequested.connect(self._show_scout_context_menu)
        self.results_table.cellDoubleClicked.connect(self._on_row_double_click)
        self.results_table.itemSelectionChanged.connect(self._update_scout_action_states)

        self.scout_badge_delegate = StatusBadgeDelegate(self.results_table)
        self.results_table.setItemDelegateForColumn(3, self.scout_badge_delegate)

        self.scout_content_stack.addWidget(self.scout_empty_state)
        self.scout_content_stack.addWidget(self.results_table)
        layout.addWidget(self.scout_content_stack, 1)

        # Action Row
        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        self.dl_btn = QPushButton("Download to Quarantine && Audit")
        self.dl_btn.setObjectName("successBtn")
        self.dl_btn.setCursor(Qt.PointingHandCursor)
        self.dl_btn.clicked.connect(self._start_download_selected)

        self.open_page_btn = QPushButton("Scrape Selected Page")
        self.open_page_btn.setCursor(Qt.PointingHandCursor)
        self.open_page_btn.clicked.connect(self._scrape_selected_subpage)

        self.copy_url_btn = QPushButton("Copy URL")
        self.copy_url_btn.setCursor(Qt.PointingHandCursor)
        self.copy_url_btn.clicked.connect(self._copy_selected_url)

        self.browser_btn = QPushButton("Open in Browser")
        self.browser_btn.setCursor(Qt.PointingHandCursor)
        self.browser_btn.clicked.connect(self._open_selected_in_browser)

        action_row.addWidget(self.dl_btn)
        action_row.addWidget(self.open_page_btn)
        action_row.addWidget(self.copy_url_btn)
        action_row.addWidget(self.browser_btn)
        action_row.addStretch(1)
        layout.addLayout(action_row)

        status_bar_row = QHBoxLayout()
        status_bar_row.setSpacing(12)
        self.scrape_status = QLabel("Paste any URL and click Scrape URL.")
        self.scrape_status.setObjectName("mutedLabel")
        self.scout_crawl_status = QLabel(f"UA: {HONEST_USER_AGENT} · Adaptive backoff ready")
        self.scout_crawl_status.setObjectName("mutedLabel")
        status_bar_row.addWidget(self.scrape_status, 1)
        status_bar_row.addWidget(self.scout_crawl_status, 0, Qt.AlignRight)
        layout.addLayout(status_bar_row)

        # Download Telemetry Banner
        self.download_banner = DownloadTelemetryBar()
        self.download_banner.cancel_requested.connect(self._cancel_download)
        layout.addWidget(self.download_banner)

        self.pages.addWidget(page)

    # ------------------------------------------------------------------
    # Page 1: Security Auditor
    # ------------------------------------------------------------------
    def _build_auditor_page(self) -> None:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(14)

        header_row, _ = self._make_page_header(
            "Security Auditor",
            "Multi-layer malware inspection: Windows Defender, PE magic-bytes, heuristics, and folder layouts.",
        )
        self.export_report_btn = QPushButton("Export Report...")
        self.export_report_btn.setCursor(Qt.PointingHandCursor)
        self.export_report_btn.setEnabled(False)
        self.export_report_btn.clicked.connect(self._export_audit_report)
        header_row.addWidget(self.export_report_btn, 0, Qt.AlignBottom)
        layout.addLayout(header_row)

        # Path Bar Panel
        path_panel = QFrame()
        path_panel.setObjectName("panel")
        top = QHBoxLayout(path_panel)
        top.setContentsMargins(12, 10, 12, 10)
        top.setSpacing(8)

        self.audit_path_input = QLineEdit()
        self.audit_path_input.setPlaceholderText("Select or drag & drop any downloaded game folder or file to inspect...")
        self.audit_path_input.setClearButtonEnabled(True)

        self.browse_folder_btn = QPushButton("Folder...")
        self.browse_folder_btn.setCursor(Qt.PointingHandCursor)
        self.browse_folder_btn.clicked.connect(self._browse_audit_folder)

        self.browse_file_btn = QPushButton("File...")
        self.browse_file_btn.setCursor(Qt.PointingHandCursor)
        self.browse_file_btn.clicked.connect(self._browse_audit_file)

        self.audit_system_combo = QComboBox()
        self.audit_system_combo.setMinimumWidth(190)
        for sid, prof in SYSTEM_PROFILES.items():
            self.audit_system_combo.addItem(prof.name, sid)

        self.run_audit_btn = QPushButton("Run Full Audit")
        self.run_audit_btn.setObjectName("primaryBtn")
        self.run_audit_btn.setCursor(Qt.PointingHandCursor)
        self.run_audit_btn.clicked.connect(self._start_standalone_audit)

        top.addWidget(self.audit_path_input, 1)
        top.addWidget(self.browse_folder_btn)
        top.addWidget(self.browse_file_btn)
        top.addWidget(self.audit_system_combo)
        top.addWidget(self.run_audit_btn)
        layout.addWidget(path_panel)

        # Stack: Empty drop state vs Report view
        self.audit_content_stack = QStackedWidget()

        self.audit_empty_state = EmptyStateWidget(
            "upload",
            "Drop Any Game Folder or File Here",
            "Drag and drop onto GameVault Scout from Windows Explorer, or choose a target above to check PE headers, "
            "double extensions, suspicious scripts, and authentic console directory structures.",
            dashed_border=True,
        )
        self.audit_empty_folder_btn = QPushButton("Browse Folder...")
        self.audit_empty_folder_btn.setObjectName("primaryBtn")
        self.audit_empty_folder_btn.setCursor(Qt.PointingHandCursor)
        self.audit_empty_folder_btn.clicked.connect(self._browse_audit_folder)

        self.audit_empty_file_btn = QPushButton("Browse File...")
        self.audit_empty_file_btn.setCursor(Qt.PointingHandCursor)
        self.audit_empty_file_btn.clicked.connect(self._browse_audit_file)

        self.audit_empty_state.add_action_button(self.audit_empty_folder_btn)
        self.audit_empty_state.add_action_button(self.audit_empty_file_btn)
        self.audit_content_stack.addWidget(self.audit_empty_state)

        # Report container
        report_view = QWidget()
        report_view.setObjectName("pageContainer")
        rv_layout = QVBoxLayout(report_view)
        rv_layout.setContentsMargins(0, 0, 0, 0)
        rv_layout.setSpacing(12)

        # Verdict Banner
        self.verdict_banner = QFrame()
        self.verdict_banner.setObjectName("verdictBanner")
        vb_layout = QHBoxLayout(self.verdict_banner)
        vb_layout.setContentsMargins(16, 12, 16, 12)
        vb_layout.setSpacing(12)

        self.verdict_icon_lbl = QLabel()
        self.verdict_icon_lbl.setFixedSize(28, 28)

        vb_text = QVBoxLayout()
        vb_text.setContentsMargins(0, 0, 0, 0)
        vb_text.setSpacing(2)
        self.verdict_label = QLabel("VERDICT: —")
        vfont = QFont()
        vfont.setPointSize(12)
        vfont.setWeight(QFont.Bold)
        self.verdict_label.setFont(vfont)

        self.meta_label = QLabel("Ready")
        self.meta_label.setObjectName("mutedLabel")
        vb_text.addWidget(self.verdict_label)
        vb_text.addWidget(self.meta_label)

        self.re_audit_btn = QPushButton("Re-Audit")
        self.re_audit_btn.setCursor(Qt.PointingHandCursor)
        self.re_audit_btn.clicked.connect(self._start_standalone_audit)

        vb_layout.addWidget(self.verdict_icon_lbl)
        vb_layout.addLayout(vb_text, 1)
        vb_layout.addWidget(self.re_audit_btn)
        rv_layout.addWidget(self.verdict_banner)

        # 4-layer tiles strip
        self.security_layers_bar = SecurityLayersBar()
        rv_layout.addWidget(self.security_layers_bar)

        # Findings Filter Row
        af_row = QHBoxLayout()
        af_row.setSpacing(12)
        self.audit_filter_chips = FilterChipBar()
        self.audit_filter_chips.set_items([
            ("all", "All"),
            ("CRITICAL", "Critical"),
            ("WARNING", "Warning"),
            ("PASS", "Pass"),
            ("INFO", "Info"),
        ])
        self.audit_filter_chips.filter_changed.connect(lambda _k: self._render_findings_table())

        self.audit_filter_input = QLineEdit()
        self.audit_filter_input.setPlaceholderText("Filter findings...")
        self.audit_filter_input.setClearButtonEnabled(True)
        self.audit_filter_input.setMinimumWidth(220)
        self.audit_filter_input.setMaximumWidth(280)
        self.audit_filter_input.textChanged.connect(self._render_findings_table)

        af_row.addWidget(self.audit_filter_chips, 1)
        af_row.addWidget(self.audit_filter_input)
        rv_layout.addLayout(af_row)

        # Findings Table
        self.findings_table = QTableWidget(0, 4)
        self.findings_table.setHorizontalHeaderLabels(["Severity", "Category", "Finding", "File"])
        self.findings_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.findings_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.findings_table.setColumnWidth(3, 210)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.findings_table.setSelectionMode(QTableWidget.SingleSelection)
        self.findings_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.setShowGrid(False)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.verticalHeader().setDefaultSectionSize(40)
        self.findings_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.findings_table.customContextMenuRequested.connect(self._show_findings_context_menu)

        self.audit_badge_delegate = StatusBadgeDelegate(self.findings_table)
        self.findings_table.setItemDelegateForColumn(0, self.audit_badge_delegate)
        rv_layout.addWidget(self.findings_table, 1)

        # Post-Audit Action Row
        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self.clean_junk_btn = QPushButton("Clean Junk Files")
        self.clean_junk_btn.setCursor(Qt.PointingHandCursor)
        self.clean_junk_btn.clicked.connect(self._delete_junk_files)

        self.approve_move_btn = QPushButton("Approve && Move to Clean Library")
        self.approve_move_btn.setObjectName("successBtn")
        self.approve_move_btn.setCursor(Qt.PointingHandCursor)
        self.approve_move_btn.clicked.connect(self._approve_and_move)

        self.audit_sort_btn = QPushButton("Sort into Library...")
        self.audit_sort_btn.setObjectName("primaryBtn")
        self.audit_sort_btn.setCursor(Qt.PointingHandCursor)
        self.audit_sort_btn.clicked.connect(self._sort_audited_target)

        self.nuke_btn = QPushButton("Recycle Target")
        self.nuke_btn.setObjectName("dangerBtn")
        self.nuke_btn.setCursor(Qt.PointingHandCursor)
        self.nuke_btn.clicked.connect(self._delete_audited_target)

        act_row.addWidget(self.clean_junk_btn)
        act_row.addWidget(self.approve_move_btn)
        act_row.addWidget(self.audit_sort_btn)
        act_row.addStretch(1)
        act_row.addWidget(self.nuke_btn)
        rv_layout.addLayout(act_row)

        self.audit_content_stack.addWidget(report_view)
        layout.addWidget(self.audit_content_stack, 1)

        self.audit_status = QLabel("Ready to audit any folder or game file.")
        self.audit_status.setObjectName("mutedLabel")
        layout.addWidget(self.audit_status)

        self.pages.addWidget(page)

    # ------------------------------------------------------------------
    # Page 2: Vault & Quarantine
    # ------------------------------------------------------------------
    def _build_vault_page(self) -> None:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(14)

        header_row, _ = self._make_page_header(
            "Vault & Quarantine",
            "Inspect staged Quarantine downloads before approval and browse verified titles in your Clean Library.",
        )
        self.refresh_vault_btn = QPushButton("Refresh")
        self.refresh_vault_btn.setCursor(Qt.PointingHandCursor)
        self.refresh_vault_btn.clicked.connect(lambda: self._refresh_vault_view(silent=False))
        header_row.addWidget(self.refresh_vault_btn, 0, Qt.AlignBottom)
        layout.addLayout(header_row)

        # Two summary strip cards
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)

        quar_card = QFrame()
        quar_card.setObjectName("summaryCard")
        ql = QHBoxLayout(quar_card)
        ql.setContentsMargins(16, 14, 16, 14)
        q_col = QVBoxLayout()
        q_col.setSpacing(2)
        q_lbl = QLabel("Quarantine Staging")
        q_lbl.setObjectName("mutedLabel")
        self.vault_quar_stat = QLabel("0 items")
        self.vault_quar_stat.setObjectName("statValue")
        self.vault_quar_sub = QLabel("0 B staged for inspection")
        self.vault_quar_sub.setObjectName("subtleLabel")
        q_col.addWidget(q_lbl)
        q_col.addWidget(self.vault_quar_stat)
        q_col.addWidget(self.vault_quar_sub)
        self.vault_open_quar_btn = QPushButton("Open Folder")
        self.vault_open_quar_btn.setCursor(Qt.PointingHandCursor)
        self.vault_open_quar_btn.clicked.connect(self._open_quarantine_folder)
        ql.addLayout(q_col, 1)
        ql.addWidget(self.vault_open_quar_btn, 0, Qt.AlignVCenter)

        lib_card = QFrame()
        lib_card.setObjectName("summaryCard")
        ll = QHBoxLayout(lib_card)
        ll.setContentsMargins(16, 14, 16, 14)
        l_col = QVBoxLayout()
        l_col.setSpacing(2)
        l_lbl = QLabel("Clean Game Library")
        l_lbl.setObjectName("mutedLabel")
        self.vault_lib_stat = QLabel("0 games")
        self.vault_lib_stat.setObjectName("statValue")
        self.vault_lib_sub = QLabel("0 systems · 0 B total")
        self.vault_lib_sub.setObjectName("subtleLabel")
        l_col.addWidget(l_lbl)
        l_col.addWidget(self.vault_lib_stat)
        l_col.addWidget(self.vault_lib_sub)
        self.vault_open_lib_btn = QPushButton("Open Folder")
        self.vault_open_lib_btn.setCursor(Qt.PointingHandCursor)
        self.vault_open_lib_btn.clicked.connect(self._open_library_folder)
        ll.addLayout(l_col, 1)
        ll.addWidget(self.vault_open_lib_btn, 0, Qt.AlignVCenter)

        stats_row.addWidget(quar_card, 1)
        stats_row.addWidget(lib_card, 1)
        layout.addLayout(stats_row)

        # Switcher & Search
        sw_row = QHBoxLayout()
        sw_row.setSpacing(12)
        self.vault_switch_chips = FilterChipBar()
        self.vault_switch_chips.set_items([
            ("quarantine", "Quarantine Staging"),
            ("library", "Clean Library"),
        ])
        self.vault_switch_chips.filter_changed.connect(lambda _k: self._render_vault_table())

        self.vault_filter_input = QLineEdit()
        self.vault_filter_input.setPlaceholderText("Filter vault...")
        self.vault_filter_input.setClearButtonEnabled(True)
        self.vault_filter_input.setMinimumWidth(220)
        self.vault_filter_input.setMaximumWidth(280)
        self.vault_filter_input.textChanged.connect(self._render_vault_table)

        sw_row.addWidget(self.vault_switch_chips, 1)
        sw_row.addWidget(self.vault_filter_input)
        layout.addLayout(sw_row)

        # Stack: Empty vs Vault Table
        self.vault_content_stack = QStackedWidget()
        self.vault_empty_state = EmptyStateWidget(
            "hard_drive",
            "Quarantine Staging is Empty",
            "Downloads fetched via Scout & Download appear here first for automated inspection before moving to your Clean Library.",
        )

        self.vault_table = QTableWidget(0, 5)
        self.vault_table.setHorizontalHeaderLabels(["Item Name", "Location / System", "Files", "Size", "Modified"])
        self.vault_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 5):
            self.vault_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.vault_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.vault_table.setSelectionMode(QTableWidget.SingleSelection)
        self.vault_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.vault_table.setAlternatingRowColors(True)
        self.vault_table.setShowGrid(False)
        self.vault_table.verticalHeader().setVisible(False)
        self.vault_table.verticalHeader().setDefaultSectionSize(40)
        self._setup_click_sorting(self.vault_table)
        self.vault_table.cellDoubleClicked.connect(self._on_vault_double_click)
        self.vault_table.itemSelectionChanged.connect(self._update_vault_action_states)

        self.vault_content_stack.addWidget(self.vault_empty_state)
        self.vault_content_stack.addWidget(self.vault_table)
        layout.addWidget(self.vault_content_stack, 1)

        # Action Row
        v_actions = QHBoxLayout()
        v_actions.setSpacing(8)
        self.vault_audit_btn = QPushButton("Audit Selected")
        self.vault_audit_btn.setObjectName("primaryBtn")
        self.vault_audit_btn.setCursor(Qt.PointingHandCursor)
        self.vault_audit_btn.clicked.connect(self._audit_selected_vault_item)

        self.vault_sort_btn = QPushButton("Sort into Library...")
        self.vault_sort_btn.setObjectName("successBtn")
        self.vault_sort_btn.setCursor(Qt.PointingHandCursor)
        self.vault_sort_btn.clicked.connect(self._sort_selected_vault_item)

        self.vault_undo_sort_btn = QPushButton("Undo Last Sort")
        self.vault_undo_sort_btn.setCursor(Qt.PointingHandCursor)
        self.vault_undo_sort_btn.clicked.connect(self._undo_last_sort)

        self.vault_open_btn = QPushButton("Open in Explorer")
        self.vault_open_btn.setCursor(Qt.PointingHandCursor)
        self.vault_open_btn.clicked.connect(self._open_selected_vault_item)

        self.vault_delete_btn = QPushButton("Recycle Selected")
        self.vault_delete_btn.setObjectName("dangerBtn")
        self.vault_delete_btn.setCursor(Qt.PointingHandCursor)
        self.vault_delete_btn.clicked.connect(self._delete_selected_vault_item)

        v_actions.addWidget(self.vault_audit_btn)
        v_actions.addWidget(self.vault_sort_btn)
        v_actions.addWidget(self.vault_undo_sort_btn)
        v_actions.addWidget(self.vault_open_btn)
        v_actions.addStretch(1)
        v_actions.addWidget(self.vault_delete_btn)
        layout.addLayout(v_actions)

        self.pages.addWidget(page)

    # ------------------------------------------------------------------
    # Page 3: BIOS Checker
    # ------------------------------------------------------------------
    def _build_bios_page(self) -> None:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(14)

        header_row, _ = self._make_page_header(
            "BIOS Checker",
            "Verify local BIOS files by MD5 against EmuDeck & Libretro tables. Never downloads BIOS files.",
        )
        self.bios_scan_btn = QPushButton("Scan BIOS Folder")
        self.bios_scan_btn.setObjectName("primaryBtn")
        self.bios_scan_btn.setCursor(Qt.PointingHandCursor)
        self.bios_scan_btn.clicked.connect(lambda: self._scan_bios_folder(silent=False))
        header_row.addWidget(self.bios_scan_btn, 0, Qt.AlignBottom)
        layout.addLayout(header_row)

        # Summary & Filter Row
        bar = QHBoxLayout()
        bar.setSpacing(12)
        self.bios_summary_lbl = QLabel("Click 'Scan BIOS Folder' to check your BIOS files.")
        self.bios_summary_lbl.setObjectName("mutedLabel")
        self.bios_only_problems_chk = QCheckBox("Only problems")
        self.bios_only_problems_chk.toggled.connect(self._render_bios_table)
        self.bios_filter_input = QLineEdit()
        self.bios_filter_input.setPlaceholderText("Filter systems, filenames, MD5s...")
        self.bios_filter_input.setClearButtonEnabled(True)
        self.bios_filter_input.setMinimumWidth(220)
        self.bios_filter_input.setMaximumWidth(280)
        self.bios_filter_input.textChanged.connect(self._render_bios_table)

        bar.addWidget(self.bios_summary_lbl, 1)
        bar.addWidget(self.bios_only_problems_chk)
        bar.addWidget(self.bios_filter_input)
        layout.addLayout(bar)

        # Grouped BIOS Table
        self.bios_table = QTableWidget(0, 6)
        self.bios_table.setHorizontalHeaderLabels(
            ["System / Filename", "Status", "Required", "Emulator", "Expected MD5", "Actual MD5"]
        )
        self.bios_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.bios_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.bios_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.bios_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.bios_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.bios_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Interactive)
        self.bios_table.setColumnWidth(3, 190)
        self.bios_table.setColumnWidth(4, 210)
        self.bios_table.setColumnWidth(5, 210)
        self.bios_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.bios_table.setSelectionMode(QTableWidget.SingleSelection)
        self.bios_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.bios_table.setAlternatingRowColors(True)
        self.bios_table.setShowGrid(False)
        self.bios_table.verticalHeader().setVisible(False)
        self.bios_table.verticalHeader().setDefaultSectionSize(36)
        self.bios_badge_delegate = StatusBadgeDelegate(self.bios_table)
        self.bios_table.setItemDelegateForColumn(1, self.bios_badge_delegate)
        layout.addWidget(self.bios_table, 1)

        # Action Row
        b_actions = QHBoxLayout()
        b_actions.setSpacing(8)
        self.bios_install_btn = QPushButton("Install BIOS File / ZIP...")
        self.bios_install_btn.setObjectName("successBtn")
        self.bios_install_btn.setCursor(Qt.PointingHandCursor)
        self.bios_install_btn.clicked.connect(self._install_bios_from_dialog)

        self.bios_copy_missing_btn = QPushButton("Copy Missing List (Text)")
        self.bios_copy_missing_btn.setCursor(Qt.PointingHandCursor)
        self.bios_copy_missing_btn.clicked.connect(self._copy_missing_bios_text)

        self.bios_export_csv_btn = QPushButton("Export Missing CSV...")
        self.bios_export_csv_btn.setCursor(Qt.PointingHandCursor)
        self.bios_export_csv_btn.clicked.connect(self._export_missing_bios_csv)

        self.bios_open_dir_btn = QPushButton("Open BIOS Folder")
        self.bios_open_dir_btn.setCursor(Qt.PointingHandCursor)
        self.bios_open_dir_btn.clicked.connect(self._open_bios_folder)

        b_actions.addWidget(self.bios_install_btn)
        b_actions.addWidget(self.bios_copy_missing_btn)
        b_actions.addWidget(self.bios_export_csv_btn)
        b_actions.addStretch(1)
        b_actions.addWidget(self.bios_open_dir_btn)
        layout.addLayout(b_actions)

        self.pages.addWidget(page)

    # ------------------------------------------------------------------
    # Page 4: Legal Sources (Bundled Read-Only Allowlist)
    # ------------------------------------------------------------------
    @staticmethod
    def _describe_source_policy(spec: SourceSpec) -> str:
        hosts_txt = ", ".join(spec.hosts)
        if spec.host_patterns:
            hosts_txt += f" (+ {len(spec.host_patterns)} anchored pattern)"
        if spec.kind == "api_json":
            policy = "Openly licensed only (CC / CC0 / PD Mark); re-verified at download time"
        elif spec.kind == "html_index":
            policy = "Homebrew only via pdroms.de /?__df= links; local filtering (no site search)"
        elif spec.kind == "homebrew_hub":
            policy = "Games with a licence can be downloaded; the rest open in your browser. No ROM hacks or paid games"
        elif spec.kind == "mame_free_roms":
            policy = "Free for non-commercial use only; one request every 5 seconds"
        elif spec.kind == "github_releases":
            policy = "A short bundled list of homebrew, from each author's own releases"
        else:
            policy = "Discovery & browser import only — free creator-hosted projects; no automated download"
        return (
            f"Hosts: {hosts_txt}  ·  Policy: {policy}  ·  "
            f"robots.txt: enforced  ·  Rate: {spec.rate.requests_per_second:g} req/s"
        )

    def _build_legal_sources_page(self) -> None:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)

        header_row, _ = self._make_page_header(
            "Legal Sources",
            "Bundled, read-only allowlisted sources with enforced robots.txt, rate limits, checksums, and Quarantine audit.",
        )
        layout.addLayout(header_row)

        # Disabled / integrity error banner if bundled sources.yaml failed verification
        self.legal_error_banner = QLabel("")
        self.legal_error_banner.setWordWrap(True)
        self.legal_error_banner.setObjectName("mutedLabel")
        self.legal_error_banner.setVisible(False)
        layout.addWidget(self.legal_error_banner)

        # Source Picker & Read-Only Policy Card (NO add / edit / import source controls)
        picker_card = QFrame()
        picker_card.setObjectName("settingSection")
        pc_layout = QVBoxLayout(picker_card)
        pc_layout.setContentsMargins(14, 10, 14, 10)
        pc_layout.setSpacing(8)

        src_row = QHBoxLayout()
        src_row.setSpacing(10)
        src_lbl = QLabel("Source (Bundled, Read-Only):")
        self.legal_source_combo = QComboBox()
        self.legal_source_combo.setMinimumWidth(320)
        if self.legal_registry is not None:
            for spec in self.legal_registry.enabled_sources():
                self.legal_source_combo.addItem(spec.name, spec.id)
        self.legal_source_combo.currentIndexChanged.connect(self._on_legal_source_changed)

        src_row.addWidget(src_lbl)
        src_row.addWidget(self.legal_source_combo)
        src_row.addStretch(1)
        pc_layout.addLayout(src_row)

        self.legal_policy_lbl = QLabel("")
        self.legal_policy_lbl.setObjectName("mutedLabel")
        self.legal_policy_lbl.setWordWrap(True)
        self.legal_policy_lbl.setToolTip(f"Identifies itself to every site as {LEGAL_SOURCES_USER_AGENT}")
        pc_layout.addWidget(self.legal_policy_lbl)

        # Search / Browse controls row
        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)
        self.legal_query_input = QLineEdit()
        self.legal_query_input.setPlaceholderText("Search query or local filter...")
        self.legal_query_input.setClearButtonEnabled(True)
        self.legal_query_input.returnPressed.connect(lambda: self._start_legal_fetch(mode="search"))

        self.legal_system_combo = QComboBox()
        self.legal_system_combo.setMinimumWidth(190)

        self.legal_page_spin = QSpinBox()
        self.legal_page_spin.setRange(1, 99)
        self.legal_page_spin.setPrefix("Page ")
        self.legal_page_spin.setValue(1)

        self.legal_search_btn = QPushButton("Search")
        self.legal_search_btn.setObjectName("primaryBtn")
        self.legal_search_btn.setCursor(Qt.PointingHandCursor)
        self.legal_search_btn.clicked.connect(lambda: self._start_legal_fetch(mode="search"))

        self.legal_browse_btn = QPushButton("Browse")
        self.legal_browse_btn.setCursor(Qt.PointingHandCursor)
        self.legal_browse_btn.clicked.connect(lambda: self._start_legal_fetch(mode="browse"))

        ctrl_row.addWidget(self.legal_query_input, 1)
        ctrl_row.addWidget(self.legal_system_combo)
        ctrl_row.addWidget(self.legal_page_spin)
        ctrl_row.addWidget(self.legal_search_btn)
        ctrl_row.addWidget(self.legal_browse_btn)
        pc_layout.addLayout(ctrl_row)

        self.legal_status_lbl = QLabel("Select a bundled legal source and click Search or Browse.")
        self.legal_status_lbl.setObjectName("mutedLabel")
        pc_layout.addWidget(self.legal_status_lbl)
        layout.addWidget(picker_card)

        # Results Table
        self.legal_results_table = QTableWidget(0, 5)
        self.legal_results_table.setHorizontalHeaderLabels(
            ["Title", "Source / Author", "System / Platforms", "License / Policy", "Mode"]
        )
        self.legal_results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.legal_results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.legal_results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.legal_results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.legal_results_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.legal_results_table.setColumnWidth(3, 190)
        self.legal_results_table.setMinimumHeight(110)
        self.legal_results_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.legal_results_table.setSelectionMode(QTableWidget.SingleSelection)
        self.legal_results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.legal_results_table.setAlternatingRowColors(True)
        self.legal_results_table.setShowGrid(False)
        self.legal_results_table.verticalHeader().setVisible(False)
        self.legal_results_table.verticalHeader().setDefaultSectionSize(34)
        self.legal_results_badge_delegate = StatusBadgeDelegate(self.legal_results_table)
        self.legal_results_table.setItemDelegateForColumn(4, self.legal_results_badge_delegate)
        self.legal_results_table.itemSelectionChanged.connect(self._update_legal_action_states)
        layout.addWidget(self.legal_results_table, 2)

        # Results Action Row
        res_actions = QHBoxLayout()
        res_actions.setSpacing(8)
        self.legal_queue_dl_btn = QPushButton("Queue Download")
        self.legal_queue_dl_btn.setObjectName("primaryBtn")
        self.legal_queue_dl_btn.setCursor(Qt.PointingHandCursor)
        self.legal_queue_dl_btn.clicked.connect(self._queue_selected_legal_item)

        self.legal_open_itch_btn = QPushButton("Open Page")
        self.legal_open_itch_btn.setObjectName("primaryBtn")
        self.legal_open_itch_btn.setCursor(Qt.PointingHandCursor)
        self.legal_open_itch_btn.clicked.connect(self._open_selected_legal_item_in_browser)

        self.legal_import_btn = QPushButton("Import Downloaded File...")
        self.legal_import_btn.setCursor(Qt.PointingHandCursor)
        self.legal_import_btn.clicked.connect(self._import_downloaded_legal_file)

        res_actions.addWidget(self.legal_queue_dl_btn)
        res_actions.addWidget(self.legal_open_itch_btn)
        res_actions.addWidget(self.legal_import_btn)
        res_actions.addStretch(1)
        layout.addLayout(res_actions)

        # Persistent Download Queue Panel
        q_header = QLabel("Download Queue (Persisted · HTTP Range Resume · Quarantine + Audit)")
        q_header.setObjectName("sectionTitle")
        layout.addWidget(q_header)

        self.legal_queue_table = QTableWidget(0, 5)
        self.legal_queue_table.setHorizontalHeaderLabels(
            ["Title / File", "Source", "State", "Progress", "Audit / Details"]
        )
        self.legal_queue_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.legal_queue_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.legal_queue_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.legal_queue_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.legal_queue_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.legal_queue_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.legal_queue_table.setSelectionMode(QTableWidget.SingleSelection)
        self.legal_queue_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.legal_queue_table.setAlternatingRowColors(True)
        self.legal_queue_table.setShowGrid(False)
        self.legal_queue_table.verticalHeader().setVisible(False)
        self.legal_queue_table.verticalHeader().setDefaultSectionSize(32)
        self.legal_queue_table.setMinimumHeight(96)
        self.legal_queue_badge_delegate = StatusBadgeDelegate(self.legal_queue_table)
        self.legal_queue_table.setItemDelegateForColumn(2, self.legal_queue_badge_delegate)
        self.legal_queue_table.itemSelectionChanged.connect(self._update_legal_queue_buttons)
        layout.addWidget(self.legal_queue_table, 1)

        q_actions = QHBoxLayout()
        q_actions.setSpacing(8)
        self.legal_q_resume_btn = QPushButton("Start / Resume")
        self.legal_q_resume_btn.setObjectName("primaryBtn")
        self.legal_q_resume_btn.setCursor(Qt.PointingHandCursor)
        self.legal_q_resume_btn.clicked.connect(self._resume_selected_queue_entry)

        self.legal_q_pause_btn = QPushButton("Pause")
        self.legal_q_pause_btn.setCursor(Qt.PointingHandCursor)
        self.legal_q_pause_btn.clicked.connect(self._pause_selected_queue_entry)

        self.legal_q_cancel_btn = QPushButton("Cancel")
        self.legal_q_cancel_btn.setCursor(Qt.PointingHandCursor)
        self.legal_q_cancel_btn.clicked.connect(self._cancel_selected_queue_entry)

        self.legal_q_open_audit_btn = QPushButton("Open Audit Report")
        self.legal_q_open_audit_btn.setCursor(Qt.PointingHandCursor)
        self.legal_q_open_audit_btn.clicked.connect(self._open_selected_queue_audit)

        q_actions.addWidget(self.legal_q_resume_btn)
        q_actions.addWidget(self.legal_q_pause_btn)
        q_actions.addWidget(self.legal_q_cancel_btn)
        q_actions.addStretch(1)
        q_actions.addWidget(self.legal_q_open_audit_btn)
        layout.addLayout(q_actions)

        if self.legal_registry is None:
            err_msg = self.legal_registry_error or "Bundled sources.yaml failed verification."
            self.legal_error_banner.setText(f"Legal Sources Engine Disabled: {err_msg}")
            self.legal_error_banner.setVisible(True)
            for w in (
                self.legal_source_combo,
                self.legal_query_input,
                self.legal_system_combo,
                self.legal_page_spin,
                self.legal_search_btn,
                self.legal_browse_btn,
                self.legal_queue_dl_btn,
                self.legal_open_itch_btn,
                self.legal_import_btn,
                self.legal_q_resume_btn,
                self.legal_q_pause_btn,
                self.legal_q_cancel_btn,
                self.legal_q_open_audit_btn,
            ):
                w.setEnabled(False)
        else:
            self._on_legal_source_changed()
            self._render_legal_queue_table()

        self.pages.addWidget(page)

    def _current_legal_spec(self) -> Optional[SourceSpec]:
        if self.legal_registry is None:
            return None
        sid = str(self.legal_source_combo.currentData() or "")
        return self.legal_registry.get(sid)

    def _on_legal_source_changed(self) -> None:
        spec = self._current_legal_spec()
        if spec is None:
            return
        self.legal_policy_lbl.setText(self._describe_source_policy(spec))
        self.legal_system_combo.clear()
        if spec.kind == "html_index" and spec.index:
            systems = spec.index.get("systems") or {}
            for slug, label in systems.items():
                self.legal_system_combo.addItem(str(label), str(slug))
            self.legal_system_combo.setVisible(True)
            self.legal_page_spin.setVisible(True)
            self.legal_query_input.setPlaceholderText("Local filter over fetched PDRoms page (no site search)...")
        elif spec.kind == "feed_discovery_only":
            self.legal_system_combo.addItem("All Free Feeds", "")
            for feed_url in spec.feeds:
                tag = Path(feed_url).stem
                self.legal_system_combo.addItem(tag, tag)
            self.legal_system_combo.setVisible(True)
            self.legal_page_spin.setVisible(False)
            self.legal_query_input.setPlaceholderText("Filter free itch.io feed items locally...")
        elif spec.kind == "homebrew_hub" and spec.index:
            for platform, label in spec.index["systems"].items():
                self.legal_system_combo.addItem(str(label), str(platform))
            self.legal_system_combo.setVisible(True)
            self.legal_page_spin.setVisible(True)
            self.legal_query_input.setPlaceholderText("Search Homebrew Hub by title...")
        elif spec.kind in ("mame_free_roms", "github_releases"):
            self.legal_system_combo.setVisible(False)
            self.legal_page_spin.setVisible(False)
            self.legal_query_input.setPlaceholderText("Filter this list by title...")
        else:
            self.legal_system_combo.setVisible(False)
            self.legal_page_spin.setVisible(True)
            self.legal_query_input.setPlaceholderText("Search openly licensed Internet Archive software...")
        self._update_legal_action_states()

    def _start_legal_fetch(self, *, mode: str) -> None:
        spec = self._current_legal_spec()
        if spec is None or self.legal_session is None:
            return
        if self._legal_fetch_worker and self._legal_fetch_worker.isRunning():
            return
        src = ConfigurableSource(spec, self.legal_session)
        query = self.legal_query_input.text().strip()
        system = str(self.legal_system_combo.currentData() or "")
        page = self.legal_page_spin.value()

        self.legal_search_btn.setEnabled(False)
        self.legal_browse_btn.setEnabled(False)
        self.legal_status_lbl.setText(f"Fetching {spec.name}...")

        self._legal_fetch_worker = LegalSourceFetchWorker(
            src,
            mode=mode,
            query=query,
            system=system,
            page=page,
        )
        self._legal_fetch_worker.finished_items.connect(self._on_legal_fetch_done)
        self._legal_fetch_worker.failed.connect(self._on_legal_fetch_failed)
        self._legal_fetch_worker.start()

    def _on_legal_fetch_done(self, items: list) -> None:
        self.legal_search_btn.setEnabled(True)
        self.legal_browse_btn.setEnabled(True)
        self._legal_results = list(items)
        self._render_legal_results_table()
        self.legal_status_lbl.setText(f"Loaded {len(self._legal_results)} allowed item(s).")

    def _on_legal_fetch_failed(self, err: str) -> None:
        self.legal_search_btn.setEnabled(True)
        self.legal_browse_btn.setEnabled(True)
        self.legal_status_lbl.setText(f"Fetch failed: {err}")
        QMessageBox.warning(self, "Legal Source Fetch Error", err)

    def _render_legal_results_table(self) -> None:
        self.legal_results_table.setRowCount(len(self._legal_results))
        for r, item in enumerate(self._legal_results):
            t_cell = QTableWidgetItem(item.title)
            t_cell.setToolTip(item.item_url)
            self.legal_results_table.setItem(r, 0, t_cell)
            self.legal_results_table.setItem(r, 1, QTableWidgetItem(item.author or item.source_id))
            self.legal_results_table.setItem(r, 2, QTableWidgetItem(item.system or "—"))
            lic_text = item.note or item.license_url or (
                item.price if item.source_id == "itch_io" else "Bundled Homebrew"
            )
            lic_cell = QTableWidgetItem(lic_text)
            lic_cell.setToolTip(lic_text)
            self.legal_results_table.setItem(r, 3, lic_cell)
            mode_lbl = "Direct Queue" if item.downloadable else "Browser + Import"
            m_cell = QTableWidgetItem(mode_lbl)
            m_cell.setData(Qt.UserRole + 1, "success" if item.downloadable else "warning")
            self.legal_results_table.setItem(r, 4, m_cell)
        self._update_legal_action_states()

    def _selected_legal_item(self) -> Optional[SourceItem]:
        row = self.legal_results_table.currentRow()
        if 0 <= row < len(self._legal_results):
            return self._legal_results[row]
        return None

    def _update_legal_action_states(self) -> None:
        spec = self._current_legal_spec()
        item = self._selected_legal_item()
        is_discovery_only = bool(
            (spec and (spec.kind == "feed_discovery_only" or not spec.allow_automated_download))
            or (item and not item.downloadable)
        )
        self.legal_queue_dl_btn.setVisible(not is_discovery_only)
        self.legal_open_itch_btn.setVisible(is_discovery_only)
        self.legal_import_btn.setVisible(is_discovery_only)

        self.legal_queue_dl_btn.setEnabled(bool(item and item.downloadable and not is_discovery_only))
        self.legal_open_itch_btn.setEnabled(bool(item and is_discovery_only))
        self.legal_import_btn.setEnabled(bool(item and is_discovery_only))

    def _accept_source_terms(self, spec: SourceSpec) -> bool:
        """Show a source's conditions before its first download, and remember a yes."""
        accepted = list(self.config.get("accepted_source_terms") or [])
        if not spec.terms or spec.id in accepted:
            return True
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Question)
        box.setWindowTitle(spec.name)
        box.setText(spec.terms)
        box.setInformativeText("Will you use these games for non-commercial use only?")
        yes = box.addButton("Yes, I agree", QMessageBox.AcceptRole)
        box.addButton("Cancel", QMessageBox.RejectRole)
        box.exec()
        if box.clickedButton() is not yes:
            return False
        self.config["accepted_source_terms"] = accepted + [spec.id]
        self._write_config_file()
        return True

    def _queue_selected_legal_item(self) -> None:
        item = self._selected_legal_item()
        spec = self._current_legal_spec()
        if item is None or spec is None or self.legal_session is None or self.legal_queue is None:
            return
        if self._legal_resolve_worker and self._legal_resolve_worker.isRunning():
            return
        if not self._accept_source_terms(spec):
            return
        self.legal_status_lbl.setText(f"Resolving files for '{item.title}'...")
        self.legal_queue_dl_btn.setEnabled(False)
        src = ConfigurableSource(spec, self.legal_session)
        self._legal_resolve_worker = LegalSourceResolveWorker(src, item)
        self._legal_resolve_worker.resolved_files.connect(self._on_legal_resolved)
        self._legal_resolve_worker.failed.connect(self._on_legal_resolve_failed)
        self._legal_resolve_worker.start()

    def _on_legal_resolved(self, item: SourceItem, files: list) -> None:
        self._update_legal_action_states()
        if not files or self.legal_queue is None:
            self.legal_status_lbl.setText(f"No downloadable files passed filters for '{item.title}'.")
            QMessageBox.information(
                self,
                "No Downloadable Files",
                f"'{item.title}' did not produce any downloadable files that pass the source license/legality filters.",
            )
            return
        # Queue the primary resolved file (or first archive/game file)
        chosen: DownloadableFile = files[0]
        for cand in files:
            if Path(cand.filename).suffix.lower() in {".zip", ".7z", ".rar", ".rom", ".gba", ".gb", ".gbc", ".nes", ".sfc", ".nds", ".iso", ".chd"}:
                chosen = cand
                break
        sys_guess = (
            chosen.system_id
            or detect_system_from_text(f"{chosen.title} {chosen.filename} {chosen.system}")
            or "generic"
        )
        try:
            self.legal_queue.enqueue(chosen, system_id=sys_guess)
        except Exception as exc:
            QMessageBox.warning(self, "Could Not Queue Download", str(exc))
            return
        self._render_legal_queue_table()
        self.legal_status_lbl.setText(f"Queued '{chosen.filename}' for download & audit.")
        self.toast.show_toast(f"Queued: {chosen.filename}", tone="info")
        self._ensure_legal_queue_running()

    def _on_legal_resolve_failed(self, err: str) -> None:
        self._update_legal_action_states()
        self.legal_status_lbl.setText(f"Resolve failed: {err}")
        QMessageBox.warning(self, "Resolve Error", err)

    def _open_selected_legal_item_in_browser(self) -> None:
        item = self._selected_legal_item()
        if item is None or self.legal_gate is None:
            return
        try:
            self.legal_gate.check(item.item_url, item.source_id)
        except Exception as exc:
            QMessageBox.warning(self, "Blocked URL", str(exc))
            return
        QDesktopServices.openUrl(QUrl(item.item_url))
        self.legal_status_lbl.setText(
            f"Opened '{item.title}' in browser. After downloading, click 'Import Downloaded File...' to quarantine & audit it."
        )

    def _import_downloaded_legal_file(self) -> None:
        item = self._selected_legal_item()
        if item is None:
            return
        if self._legal_import_worker and self._legal_import_worker.isRunning():
            return
        chosen_path, _ = QFileDialog.getOpenFileName(
            self,
            f"Select Downloaded File for '{item.title}'",
            str(Path.home() / "Downloads"),
        )
        if not chosen_path:
            return
        sys_guess = (
            item.system_id or detect_system_from_text(f"{item.title} {chosen_path} {item.system}") or "generic"
        )
        self.legal_status_lbl.setText(f"Importing '{Path(chosen_path).name}' into quarantine & auditing...")
        self.legal_import_btn.setEnabled(False)
        self._legal_import_worker = LegalImportWorker(
            Path(chosen_path),
            item,
            Path(self.config["quarantine_dir"]),
            gate=self.legal_gate,
            system_id=sys_guess,
            auto_extract=bool(self.config.get("auto_extract", True)),
            run_defender=bool(self.config.get("run_defender", True)),
            vt_api_key=str(self.config.get("vt_api_key", "")),
        )
        self._legal_import_worker.status_changed.connect(self.legal_status_lbl.setText)
        self._legal_import_worker.import_ready.connect(self._on_legal_import_done)
        self._legal_import_worker.failed.connect(self._on_legal_import_failed)
        self._legal_import_worker.start()

    def _on_legal_import_done(self, report: AuditReport) -> None:
        self._update_legal_action_states()
        self.legal_status_lbl.setText(f"Imported & audited: {report.verdict}")
        self._display_audit_report(report)
        self._refresh_vault_view(silent=True)
        self._switch_page(1)
        tone = "success" if report.verdict == "PASS" else ("warning" if report.verdict == "WARN" else "danger")
        self.toast.show_toast(f"Imported & audited: {report.verdict}", tone=tone)

    def _on_legal_import_failed(self, err: str) -> None:
        self._update_legal_action_states()
        self.legal_status_lbl.setText(f"Import failed: {err}")
        QMessageBox.warning(self, "Import Error", err)

    def _ensure_legal_queue_running(self) -> None:
        if self.legal_queue is None:
            return
        if self._legal_queue_worker and self._legal_queue_worker.isRunning():
            return
        if self.legal_queue.next_queued_entry() is None:
            return
        self._legal_queue_worker = LegalQueueWorker(self.legal_queue)
        self._legal_queue_worker.entry_progress.connect(self._on_legal_queue_progress)
        self._legal_queue_worker.entry_status.connect(self._on_legal_queue_status)
        self._legal_queue_worker.queue_changed.connect(self._render_legal_queue_table)
        self._legal_queue_worker.audit_ready.connect(self._on_legal_queue_audit_ready)
        self._legal_queue_worker.entry_failed.connect(self._on_legal_queue_entry_failed)
        self._legal_queue_worker.start()

    def _on_legal_queue_progress(self, _entry_id: str, _done: int, _total: int) -> None:
        self._render_legal_queue_table()

    def _on_legal_queue_status(self, _entry_id: str, msg: str) -> None:
        self.legal_status_lbl.setText(msg)

    def _on_legal_queue_audit_ready(self, entry_id: str, report: AuditReport) -> None:
        self._legal_audit_reports[entry_id] = report
        self._refresh_vault_view(silent=True)
        self._render_legal_queue_table()
        tone = "success" if report.verdict == "PASS" else ("warning" if report.verdict == "WARN" else "danger")
        self.toast.show_toast(f"Legal download audited: {report.verdict}", tone=tone)

    def _on_legal_queue_entry_failed(self, _entry_id: str, err: str) -> None:
        self.legal_status_lbl.setText(f"Queue item failed: {err}")
        self._render_legal_queue_table()

    def _render_legal_queue_table(self) -> None:
        if self.legal_queue is None:
            return
        entries = self.legal_queue.list_entries()
        sel_id = self._selected_queue_entry_id()
        self.legal_queue_table.setRowCount(len(entries))
        tone_map = {
            STATE_DONE: "success",
            STATE_FAILED: "danger",
            STATE_PAUSED: "warning",
            STATE_DOWNLOADING: "accent",
            STATE_VERIFYING: "accent",
            STATE_QUEUED: "muted",
        }
        restore_row = -1
        for r, ent in enumerate(entries):
            if ent.entry_id == sel_id:
                restore_row = r
            name_cell = QTableWidgetItem(f"{ent.title} ({ent.filename})")
            name_cell.setData(Qt.UserRole, ent.entry_id)
            self.legal_queue_table.setItem(r, 0, name_cell)
            self.legal_queue_table.setItem(r, 1, QTableWidgetItem(ent.source_id))
            st_cell = QTableWidgetItem(ent.state.upper())
            st_cell.setData(Qt.UserRole + 1, tone_map.get(ent.state, "muted"))
            self.legal_queue_table.setItem(r, 2, st_cell)
            if ent.total_bytes > 0:
                pct = min(100, int(ent.bytes_downloaded * 100 / ent.total_bytes))
                prog_txt = f"{pct}% ({_format_bytes(ent.bytes_downloaded)} / {_format_bytes(ent.total_bytes)})"
            elif ent.bytes_downloaded > 0:
                prog_txt = _format_bytes(ent.bytes_downloaded)
            else:
                prog_txt = "—"
            self.legal_queue_table.setItem(r, 3, QTableWidgetItem(prog_txt))
            info_txt = ent.error if ent.error else (f"Audit: {ent.audit_verdict}" if ent.audit_verdict else ent.license_url)
            self.legal_queue_table.setItem(r, 4, QTableWidgetItem(info_txt))
        if restore_row >= 0:
            self.legal_queue_table.selectRow(restore_row)
        self._update_legal_queue_buttons()

    def _selected_queue_entry_id(self) -> Optional[str]:
        row = self.legal_queue_table.currentRow()
        if row < 0:
            return None
        cell = self.legal_queue_table.item(row, 0)
        return str(cell.data(Qt.UserRole)) if cell else None

    def _update_legal_queue_buttons(self) -> None:
        eid = self._selected_queue_entry_id()
        ent = self.legal_queue.get_entry(eid) if (eid and self.legal_queue) else None
        has_sel = ent is not None
        self.legal_q_pause_btn.setEnabled(bool(ent and ent.state in (STATE_QUEUED, STATE_DOWNLOADING)))
        self.legal_q_resume_btn.setEnabled(
            bool(
                (ent and ent.state in (STATE_PAUSED, STATE_FAILED, STATE_QUEUED))
                or (self.legal_queue and self.legal_queue.next_queued_entry() is not None)
            )
        )
        self.legal_q_cancel_btn.setEnabled(has_sel)
        self.legal_q_open_audit_btn.setEnabled(bool(eid and eid in self._legal_audit_reports))

    def _pause_selected_queue_entry(self) -> None:
        eid = self._selected_queue_entry_id()
        if eid and self.legal_queue:
            self.legal_queue.pause(eid)
            self._render_legal_queue_table()

    def _resume_selected_queue_entry(self) -> None:
        if not self.legal_queue:
            return
        eid = self._selected_queue_entry_id()
        if eid:
            self.legal_queue.resume(eid)
        self._render_legal_queue_table()
        self._ensure_legal_queue_running()

    def _cancel_selected_queue_entry(self) -> None:
        eid = self._selected_queue_entry_id()
        if eid and self.legal_queue:
            self.legal_queue.cancel(eid)
            self._legal_audit_reports.pop(eid, None)
            self._render_legal_queue_table()

    def _open_selected_queue_audit(self) -> None:
        eid = self._selected_queue_entry_id()
        if eid and eid in self._legal_audit_reports:
            self._display_audit_report(self._legal_audit_reports[eid])
            self._switch_page(1)

    # ------------------------------------------------------------------
    # Page 5: Settings
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # Mods
    # ------------------------------------------------------------------
    def _mods_dir(self) -> Path:
        chosen = str(self.config.get("mods_dir") or "").strip()
        return Path(chosen) if chosen else self._rom_root().parent / "mods"

    def _rom_root(self) -> Path:
        return Path(str(self.config.get("rom_root") or DEFAULT_ROM_ROOT))

    def _build_games_page(self) -> None:
        header, _title = self._make_page_header("My Games", "The games in your ROM folder. Double-click one to play.")
        self.games_page = GamesPage(
            self._rom_root(),
            get_data_dir() / "art",
            self.game_launcher,
            self._open_local_dir,
            self._toast,
            header,
        )
        self.pages.addWidget(self.games_page)

    def _build_mods_page(self) -> None:
        header, _title = self._make_page_header(
            "Mods", "Patch your own games. The originals stay as they are."
        )
        host = ModsHost(
            notify=self._toast,
            play=self.game_launcher.play,
            save_dirs=lambda system: [*self.game_launcher.save_dirs(system), *default_save_dirs(system)],
            seven_zip=lambda: find_7z_executable() or "",
            scan=self._scan_mod_download,
            open_folder=self._open_local_dir,
            disc_tool=self.game_launcher.disc_tool,
        )
        self.mods_page = ModsPage(ModLibrary(self._mods_dir(), self._rom_root()), host, header)
        self.mods_page.updates_changed.connect(self._on_mod_updates)
        self.pages.addWidget(self.mods_page)

    def _on_mod_updates(self, count: int) -> None:
        self.nav_rail.set_badge(PAGE_MODS, str(count) if count else "", tone="warning" if count else "neutral")

    def _scan_mod_download(self, file: Path) -> str:
        """Runs on the mod worker's thread. Returns why the file must be refused, or an empty string."""
        if not self.config.get("run_defender", True):
            return ""
        report = AuditReport(target_path=file, system_id="")
        GameSecurityAuditor()._run_windows_defender(file, report)
        threat = next((f.message for f in report.findings if f.severity == "CRITICAL"), "")
        return f"Windows Defender flagged this download, so it was deleted. {threat}" if threat else ""

    def _build_settings_page(self) -> None:
        page = QWidget()
        page.setObjectName("pageContainer")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(14)

        header_row, _ = self._make_page_header(
            "Settings",
            "Customize theme appearance, library locations, security scanning behavior, and diagnostics.",
        )
        outer.addLayout(header_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        scroll_widget = QWidget()
        scroll_widget.setObjectName("scrollContent")
        sw_layout = QVBoxLayout(scroll_widget)
        sw_layout.setContentsMargins(0, 0, 8, 8)
        sw_layout.setSpacing(10)

        # Section 1: Appearance
        app_sec = QFrame()
        app_sec.setObjectName("settingSection")
        app_sec.setMaximumWidth(860)
        al = QVBoxLayout(app_sec)
        al.setContentsMargins(16, 12, 16, 12)
        al.setSpacing(8)
        a_title = QLabel("Appearance")
        a_title.setObjectName("sectionTitle")
        a_sub = QLabel("Sync automatically with Windows dark/light mode or lock to a preferred workspace palette.")
        a_sub.setObjectName("mutedLabel")
        al.addWidget(a_title)
        al.addWidget(a_sub)

        theme_row = QHBoxLayout()
        theme_row.setSpacing(8)
        self.settings_theme_buttons: dict[str, QPushButton] = {}
        for mode, label in (
            ("system", "System Auto"),
            ("dark", "Obsidian Dark"),
            ("light", "Daylight Light"),
        ):
            tbtn = QPushButton(f"  {label}")
            tbtn.setObjectName("chipBtn")
            tbtn.setMinimumHeight(34)
            tbtn.setCursor(Qt.PointingHandCursor)
            tbtn.clicked.connect(lambda _=False, m=mode: self.apply_theme(m, save=True))
            self.settings_theme_buttons[mode] = tbtn
            theme_row.addWidget(tbtn)
        theme_row.addStretch(1)
        al.addLayout(theme_row)
        sw_layout.addWidget(app_sec)

        # Section 2: Storage Paths
        path_sec = QFrame()
        path_sec.setObjectName("settingSection")
        path_sec.setMaximumWidth(860)
        pl = QVBoxLayout(path_sec)
        pl.setContentsMargins(16, 12, 16, 12)
        pl.setSpacing(7)
        p_title = QLabel("Storage Folders")
        p_title.setObjectName("sectionTitle")
        pl.addWidget(p_title)

        lib_lbl = QLabel("Clean Game Library Folder")
        lib_lbl.setObjectName("mutedLabel")
        self.lib_dir_input = QLineEdit(self.config["library_dir"])
        lib_row = QHBoxLayout()
        lib_row.setSpacing(8)
        self.lib_browse_btn = QPushButton("Browse...")
        self.lib_browse_btn.setCursor(Qt.PointingHandCursor)
        self.lib_browse_btn.clicked.connect(lambda: self._browse_dir_into(self.lib_dir_input, "Select Clean Game Library Folder"))
        self.lib_open_btn = QPushButton("Open")
        self.lib_open_btn.setCursor(Qt.PointingHandCursor)
        self.lib_open_btn.clicked.connect(self._open_library_folder)
        lib_row.addWidget(self.lib_dir_input, 1)
        lib_row.addWidget(self.lib_browse_btn)
        lib_row.addWidget(self.lib_open_btn)

        quar_lbl = QLabel("Quarantine Staging Folder (downloads land here first before auditing)")
        quar_lbl.setObjectName("mutedLabel")
        self.quar_dir_input = QLineEdit(self.config["quarantine_dir"])
        quar_row = QHBoxLayout()
        quar_row.setSpacing(8)
        self.quar_browse_btn = QPushButton("Browse...")
        self.quar_browse_btn.setCursor(Qt.PointingHandCursor)
        self.quar_browse_btn.clicked.connect(lambda: self._browse_dir_into(self.quar_dir_input, "Select Quarantine Staging Folder"))
        self.quar_open_btn = QPushButton("Open")
        self.quar_open_btn.setCursor(Qt.PointingHandCursor)
        self.quar_open_btn.clicked.connect(self._open_quarantine_folder)
        quar_row.addWidget(self.quar_dir_input, 1)
        quar_row.addWidget(self.quar_browse_btn)
        quar_row.addWidget(self.quar_open_btn)

        pl.addWidget(lib_lbl)
        pl.addLayout(lib_row)
        pl.addSpacing(2)
        pl.addWidget(quar_lbl)
        pl.addLayout(quar_row)
        sw_layout.addWidget(path_sec)

        # Section 2b: Library Sorting Rules
        sort_sec = QFrame()
        sort_sec.setObjectName("settingSection")
        sort_sec.setMaximumWidth(860)
        srl = QVBoxLayout(sort_sec)
        srl.setContentsMargins(16, 12, 16, 12)
        srl.setSpacing(7)
        sr_title = QLabel("Library Sorting")
        sr_title.setObjectName("sectionTitle")
        sr_sub = QLabel(
            "Sort audit-verified downloads into <ROM root>\\<system> using No-Intro/Redump rules. "
            "Never writes into roms\\<system>\\media; deletions use Recycle Bin only."
        )
        sr_sub.setObjectName("mutedLabel")
        sr_sub.setWordWrap(True)
        srl.addWidget(sr_title)
        srl.addWidget(sr_sub)

        rom_lbl = QLabel("ROM Root Folder (default: C:\\Emulation\\roms)")
        rom_lbl.setObjectName("mutedLabel")
        self.rom_root_input = QLineEdit(str(self.config.get("rom_root") or DEFAULT_ROM_ROOT))
        rom_row = QHBoxLayout()
        rom_row.setSpacing(8)
        self.rom_browse_btn = QPushButton("Browse...")
        self.rom_browse_btn.setCursor(Qt.PointingHandCursor)
        self.rom_browse_btn.clicked.connect(lambda: self._browse_dir_into(self.rom_root_input, "Select ROM Root Folder"))
        rom_row.addWidget(self.rom_root_input, 1)
        rom_row.addWidget(self.rom_browse_btn)

        bios_lbl = QLabel("BIOS Folder (default: C:\\Emulation\\bios)")
        bios_lbl.setObjectName("mutedLabel")
        self.bios_dir_input = QLineEdit(str(self.config.get("bios_dir") or DEFAULT_BIOS_DIR))
        bios_row = QHBoxLayout()
        bios_row.setSpacing(8)
        self.bios_browse_btn = QPushButton("Browse...")
        self.bios_browse_btn.setCursor(Qt.PointingHandCursor)
        self.bios_browse_btn.clicked.connect(lambda: self._browse_dir_into(self.bios_dir_input, "Select BIOS Folder"))
        bios_row.addWidget(self.bios_dir_input, 1)
        bios_row.addWidget(self.bios_browse_btn)

        man_lbl = QLabel("Sort Manifest CSV Folder (default: C:\\Emulation\\tools)")
        man_lbl.setObjectName("mutedLabel")
        self.manifest_dir_input = QLineEdit(str(self.config.get("sort_manifest_dir") or DEFAULT_MANIFEST_DIR))
        man_row = QHBoxLayout()
        man_row.setSpacing(8)
        self.manifest_browse_btn = QPushButton("Browse...")
        self.manifest_browse_btn.setCursor(Qt.PointingHandCursor)
        self.manifest_browse_btn.clicked.connect(
            lambda: self._browse_dir_into(self.manifest_dir_input, "Select Manifest Folder")
        )
        man_row.addWidget(self.manifest_dir_input, 1)
        man_row.addWidget(self.manifest_browse_btn)

        self.auto_sort_chk = QCheckBox(
            "Auto-sort after verified download (opens dry-run preview automatically when audit verdict is PASS)"
        )
        self.auto_sort_chk.setChecked(bool(self.config.get("auto_sort_verified", False)))

        bpc_lbl = QLabel('"Better on PC" Skip List (one title per line — flagged and not sorted by default)')
        bpc_lbl.setObjectName("mutedLabel")
        bpc_items = list(self.config.get("better_on_pc_list") or DEFAULT_BETTER_ON_PC_TITLES)
        self.better_on_pc_edit = QPlainTextEdit("\n".join(bpc_items))
        self.better_on_pc_edit.setMaximumHeight(110)

        sr_btns = QHBoxLayout()
        sr_btns.setSpacing(8)
        self.reset_bpc_btn = QPushButton("Reset Seed List")
        self.reset_bpc_btn.setCursor(Qt.PointingHandCursor)
        self.reset_bpc_btn.clicked.connect(self._reset_better_on_pc_seed)
        self.settings_undo_sort_btn = QPushButton("Undo Last Sort")
        self.settings_undo_sort_btn.setCursor(Qt.PointingHandCursor)
        self.settings_undo_sort_btn.clicked.connect(self._undo_last_sort)
        sr_btns.addWidget(self.reset_bpc_btn)
        sr_btns.addWidget(self.settings_undo_sort_btn)
        sr_btns.addStretch(1)

        mods_lbl = QLabel("Mods Folder (patches, earlier versions and save backups)")
        mods_lbl.setObjectName("mutedLabel")
        self.mods_dir_input = QLineEdit(str(self.config.get("mods_dir") or ""))
        self.mods_dir_input.setPlaceholderText("Empty: a \"mods\" folder next to the ROM root folder")
        mods_row = QHBoxLayout()
        mods_row.setSpacing(8)
        self.mods_browse_btn = QPushButton("Browse...")
        self.mods_browse_btn.setCursor(Qt.PointingHandCursor)
        self.mods_browse_btn.clicked.connect(lambda: self._browse_dir_into(self.mods_dir_input, "Select Mods Folder"))
        mods_row.addWidget(self.mods_dir_input, 1)
        mods_row.addWidget(self.mods_browse_btn)

        srl.addWidget(rom_lbl)
        srl.addLayout(rom_row)
        srl.addWidget(mods_lbl)
        srl.addLayout(mods_row)
        srl.addWidget(bios_lbl)
        srl.addLayout(bios_row)
        srl.addWidget(man_lbl)
        srl.addLayout(man_row)
        srl.addWidget(self.auto_sort_chk)
        srl.addWidget(bpc_lbl)
        srl.addWidget(self.better_on_pc_edit)
        srl.addLayout(sr_btns)
        sw_layout.addWidget(sort_sec)

        self.emulator_settings = EmulatorSettings(self.game_launcher)
        sw_layout.addWidget(self.emulator_settings)

        # Section 3: Security & Extraction
        sec_sec = QFrame()
        sec_sec.setObjectName("settingSection")
        sec_sec.setMaximumWidth(860)
        sl = QVBoxLayout(sec_sec)
        sl.setContentsMargins(16, 12, 16, 12)
        sl.setSpacing(7)
        s_title = QLabel("Security Engine & Notifications")
        s_title.setObjectName("sectionTitle")
        sl.addWidget(s_title)

        self.defender_chk = QCheckBox("Run Windows Defender CLI scan (MpCmdRun.exe) on every audit")
        self.defender_chk.setChecked(bool(self.config["run_defender"]))

        self.extract_chk = QCheckBox("Automatically extract .zip / .7z / .rar inside Quarantine before auditing")
        self.extract_chk.setChecked(bool(self.config["auto_extract"]))

        self.notify_chk = QCheckBox("Show Windows desktop notification when download && audit finishes")
        self.notify_chk.setChecked(bool(self.config.get("desktop_notifications", True)))

        vt_lbl = QLabel("VirusTotal v3 API Key (optional — hash-only SHA-256 lookups, never uploads files)")
        vt_lbl.setObjectName("mutedLabel")
        vt_row = QHBoxLayout()
        vt_row.setSpacing(8)
        self.vt_key_input = QLineEdit(self.config["vt_api_key"])
        self.vt_key_input.setEchoMode(QLineEdit.Password)
        self.vt_key_input.setPlaceholderText("Enter optional VirusTotal API key...")
        self.vt_eye_btn = QPushButton()
        self.vt_eye_btn.setObjectName("iconBtn")
        self.vt_eye_btn.setToolTip("Show / hide API key")
        self.vt_eye_btn.setCursor(Qt.PointingHandCursor)
        self.vt_eye_btn.clicked.connect(self._toggle_vt_visibility)
        vt_row.addWidget(self.vt_key_input, 1)
        vt_row.addWidget(self.vt_eye_btn)

        save_row = QHBoxLayout()
        self.save_settings_btn = QPushButton("Save Settings")
        self.save_settings_btn.setObjectName("primaryBtn")
        self.save_settings_btn.setCursor(Qt.PointingHandCursor)
        self.save_settings_btn.clicked.connect(self._save_config)
        save_row.addWidget(self.save_settings_btn)
        save_row.addStretch(1)

        sl.addWidget(self.defender_chk)
        sl.addWidget(self.extract_chk)
        sl.addWidget(self.notify_chk)
        sl.addSpacing(2)
        sl.addWidget(vt_lbl)
        sl.addLayout(vt_row)
        sl.addSpacing(4)
        sl.addLayout(save_row)
        sw_layout.addWidget(sec_sec)

        # Section 4: Sites (Per-site crawl profiles)
        sites_sec = QFrame()
        sites_sec.setObjectName("settingSection")
        sites_sec.setMaximumWidth(860)
        stl = QVBoxLayout(sites_sec)
        stl.setContentsMargins(16, 12, 16, 12)
        stl.setSpacing(8)
        st_title = QLabel("Sites")
        st_title.setObjectName("sectionTitle")
        st_sub = QLabel(
            f"Per-site crawl settings matched by hostname & subdomains. "
            f"Honest User-Agent: {HONEST_USER_AGENT}. Cookies are stored encrypted with Windows DPAPI."
        )
        st_sub.setObjectName("mutedLabel")
        st_sub.setWordWrap(True)
        stl.addWidget(st_title)
        stl.addWidget(st_sub)

        self.sites_table = QTableWidget(0, 8)
        self.sites_table.setHorizontalHeaderLabels(
            ["Host", "Concurrency", "Delay (ms)", "Retries", "Timeout", "Depth", "Adaptive", "robots.txt"]
        )
        self.sites_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 8):
            self.sites_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.sites_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.sites_table.setSelectionMode(QTableWidget.SingleSelection)
        self.sites_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.sites_table.setAlternatingRowColors(True)
        self.sites_table.setShowGrid(False)
        self.sites_table.verticalHeader().setVisible(False)
        self.sites_table.verticalHeader().setDefaultSectionSize(34)
        self.sites_table.setMinimumHeight(140)
        self.sites_table.cellDoubleClicked.connect(lambda _r, _c: self._edit_selected_site_profile())
        self.sites_table.itemSelectionChanged.connect(self._update_site_buttons_state)
        stl.addWidget(self.sites_table)

        st_btns = QHBoxLayout()
        st_btns.setSpacing(8)
        self.add_site_btn = QPushButton("Add Site...")
        self.add_site_btn.setObjectName("primaryBtn")
        self.add_site_btn.setCursor(Qt.PointingHandCursor)
        self.add_site_btn.clicked.connect(self._add_site_profile)

        self.edit_site_btn = QPushButton("Edit Site...")
        self.edit_site_btn.setCursor(Qt.PointingHandCursor)
        self.edit_site_btn.clicked.connect(self._edit_selected_site_profile)

        self.remove_site_btn = QPushButton("Remove / Reset")
        self.remove_site_btn.setCursor(Qt.PointingHandCursor)
        self.remove_site_btn.clicked.connect(self._remove_selected_site_profile)

        st_btns.addWidget(self.add_site_btn)
        st_btns.addWidget(self.edit_site_btn)
        st_btns.addWidget(self.remove_site_btn)
        st_btns.addStretch(1)
        stl.addLayout(st_btns)
        sw_layout.addWidget(sites_sec)
        self._render_sites_table()

        # Section 5: Automatic Updates
        upd_sec = QFrame()
        upd_sec.setObjectName("settingSection")
        upd_sec.setMaximumWidth(860)
        ul = QVBoxLayout(upd_sec)
        ul.setContentsMargins(16, 12, 16, 12)
        ul.setSpacing(7)
        u_title = QLabel("Automatic Updates")
        u_title.setObjectName("sectionTitle")
        ul.addWidget(u_title)

        self.auto_update_chk = QCheckBox("Automatically check GitHub Releases for updates on startup")
        self.auto_update_chk.setChecked(bool(self.config.get("auto_check_updates", True)))
        self.auto_update_chk.toggled.connect(self._on_auto_update_toggled)
        ul.addWidget(self.auto_update_chk)

        self.update_status_lbl = QLabel(f"Installed version: v{APP_VERSION} · Not checked yet this session")
        self.update_status_lbl.setObjectName("mutedLabel")
        self.update_status_lbl.setWordWrap(True)
        ul.addWidget(self.update_status_lbl)

        u_btns = QHBoxLayout()
        u_btns.setSpacing(8)
        self.check_updates_btn = QPushButton("Check for Updates Now")
        self.check_updates_btn.setObjectName("primaryBtn")
        self.check_updates_btn.setCursor(Qt.PointingHandCursor)
        self.check_updates_btn.clicked.connect(lambda: self._check_for_updates(manual=True))
        self.open_releases_btn = QPushButton("View Releases on GitHub")
        self.open_releases_btn.setCursor(Qt.PointingHandCursor)
        self.open_releases_btn.clicked.connect(self._open_releases_page)
        u_btns.addWidget(self.check_updates_btn)
        u_btns.addWidget(self.open_releases_btn)
        u_btns.addStretch(1)
        ul.addLayout(u_btns)
        sw_layout.addWidget(upd_sec)

        # Section 5: Runtime & Tools Diagnostics
        diag_sec = QFrame()
        diag_sec.setObjectName("settingSection")
        diag_sec.setMaximumWidth(860)
        dl = QVBoxLayout(diag_sec)
        dl.setContentsMargins(16, 12, 16, 12)
        dl.setSpacing(7)
        d_title = QLabel("Runtime & Tools Diagnostics")
        d_title.setObjectName("sectionTitle")
        dl.addWidget(d_title)

        self.diag_grid = QGridLayout()
        self.diag_grid.setHorizontalSpacing(18)
        self.diag_grid.setVerticalSpacing(4)
        self.diag_values: dict[str, QLabel] = {}
        diag_fields = [
            ("mode", "Run Mode"),
            ("runtime", "Python / PySide6"),
            ("config", "Config Path"),
            ("logs", "Logs Folder"),
            ("defender", "Windows Defender CLI"),
            ("sevenzip", "7-Zip CLI"),
        ]
        for row_idx, (key, title_txt) in enumerate(diag_fields):
            k_lbl = QLabel(f"{title_txt}:")
            k_lbl.setObjectName("mutedLabel")
            v_lbl = QLabel("—")
            v_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            v_lbl.setWordWrap(True)
            self.diag_grid.addWidget(k_lbl, row_idx, 0, Qt.AlignTop)
            self.diag_grid.addWidget(v_lbl, row_idx, 1)
            self.diag_values[key] = v_lbl
        self.diag_grid.setColumnStretch(1, 1)
        dl.addLayout(self.diag_grid)

        d_btns = QHBoxLayout()
        d_btns.setSpacing(8)
        self.refresh_tools_btn = QPushButton("Refresh Tool Detection")
        self.refresh_tools_btn.setCursor(Qt.PointingHandCursor)
        self.refresh_tools_btn.clicked.connect(lambda: self._refresh_runtime_status_card(notify=True))
        self.open_logs_btn = QPushButton("Open Logs Folder")
        self.open_logs_btn.setCursor(Qt.PointingHandCursor)
        self.open_logs_btn.clicked.connect(self._open_logs_folder)
        d_btns.addWidget(self.refresh_tools_btn)
        d_btns.addWidget(self.open_logs_btn)
        d_btns.addStretch(1)
        dl.addLayout(d_btns)
        sw_layout.addWidget(diag_sec)
        sw_layout.addStretch(1)

        scroll.setWidget(scroll_widget)
        outer.addWidget(scroll, 1)
        self.pages.addWidget(page)

    def _toggle_vt_visibility(self) -> None:
        self._vt_revealed = not self._vt_revealed
        self.vt_key_input.setEchoMode(QLineEdit.Normal if self._vt_revealed else QLineEdit.Password)
        self.vt_eye_btn.setIcon(get_icon("eye_off" if self._vt_revealed else "eye", self._palette.text_secondary, 16))

    # ------------------------------------------------------------------
    # Settings -> Sites Table Handlers
    # ------------------------------------------------------------------
    def _is_managed_legal_host(self, host_or_url: str) -> bool:
        if self.legal_registry is not None and self.legal_registry.matches_any_managed_host(host_or_url):
            return True
        norm = normalize_host(host_or_url)
        for protected in ("archive.org", "pdroms.de", "itch.io"):
            if norm == protected or norm.endswith("." + protected):
                return True
        return False

    def _persist_site_profiles(self) -> None:
        try:
            self.config["site_profiles"] = self.site_profiles.to_config_dict()
        except Exception as exc:
            QMessageBox.warning(self, "Could Not Save Site Profiles", str(exc))
            return
        self._write_config_file()
        self._render_sites_table()

    def _render_sites_table(self) -> None:
        # Settings -> Sites must never display or edit bundled Legal Sources hosts
        profiles = [p for p in self.site_profiles.list_profiles() if not self._is_managed_legal_host(p.host)]
        self.sites_table.setRowCount(len(profiles))
        for r, prof in enumerate(profiles):
            host_label = f"{prof.host} (built-in)" if prof.builtin else prof.host
            host_item = QTableWidgetItem(host_label)
            host_item.setData(Qt.UserRole, prof.host)
            cookie_txt = "DPAPI encrypted" if prof.cookies else "None"
            host_item.setToolTip(
                f"Host: {prof.host}\n"
                f"Include patterns: {len(prof.include_patterns)} · Exclude patterns: {len(prof.exclude_patterns)}\n"
                f"Extensions: {', '.join(prof.file_extensions) or 'All known'}\n"
                f"Custom headers: {len(prof.headers)} · Cookies: {cookie_txt}"
            )
            self.sites_table.setItem(r, 0, host_item)
            self.sites_table.setItem(r, 1, QTableWidgetItem(str(prof.max_concurrent_downloads)))
            self.sites_table.setItem(r, 2, QTableWidgetItem(str(prof.request_delay_ms)))
            self.sites_table.setItem(r, 3, QTableWidgetItem(str(prof.max_retries)))
            self.sites_table.setItem(r, 4, QTableWidgetItem(f"{prof.timeout_s}s"))
            self.sites_table.setItem(r, 5, QTableWidgetItem(str(prof.max_crawl_depth)))
            self.sites_table.setItem(r, 6, QTableWidgetItem("On" if prof.adaptive_mode else "Off"))
            self.sites_table.setItem(r, 7, QTableWidgetItem("On" if prof.respect_robots_txt else "Off"))
        self._update_site_buttons_state()

    def _selected_site_host(self) -> Optional[str]:
        row = self.sites_table.currentRow()
        if row < 0:
            return None
        cell = self.sites_table.item(row, 0)
        return str(cell.data(Qt.UserRole)) if cell else None

    def _update_site_buttons_state(self) -> None:
        host = self._selected_site_host()
        has_sel = bool(host)
        self.edit_site_btn.setEnabled(has_sel)
        self.remove_site_btn.setEnabled(has_sel)
        if host:
            prof = self.site_profiles.get_exact(host)
            self.remove_site_btn.setText("Reset to Default" if (prof and prof.builtin) else "Remove Site")

    def _add_site_profile(self) -> None:
        dlg = SiteProfileDialog(self, profile=None, app_icon=self._app_icon)
        if dlg.exec() == QDialog.Accepted and dlg.result_profile is not None:
            if self._is_managed_legal_host(dlg.result_profile.host):
                QMessageBox.warning(
                    self,
                    "Managed Legal Source",
                    f"'{dlg.result_profile.host}' is managed by the bundled read-only Legal Sources allowlist. "
                    "Its robots.txt, cookies, and headers cannot be configured here.",
                )
                return
            self.site_profiles.set_profile(dlg.result_profile)
            self._persist_site_profiles()
            self.toast.show_toast(f"Saved crawl profile for {dlg.result_profile.host}", tone="success")

    def _edit_selected_site_profile(self) -> None:
        host = self._selected_site_host()
        if not host or self._is_managed_legal_host(host):
            return
        prof = self.site_profiles.get_exact(host)
        if prof is None:
            return
        dlg = SiteProfileDialog(self, profile=prof, app_icon=self._app_icon)
        if dlg.exec() == QDialog.Accepted and dlg.result_profile is not None:
            if self._is_managed_legal_host(dlg.result_profile.host):
                QMessageBox.warning(
                    self,
                    "Managed Legal Source",
                    f"'{dlg.result_profile.host}' is managed by the bundled read-only Legal Sources allowlist.",
                )
                return
            self.site_profiles.set_profile(dlg.result_profile)
            self._persist_site_profiles()
            self.toast.show_toast(f"Updated crawl profile for {dlg.result_profile.host}", tone="success")

    def _remove_selected_site_profile(self) -> None:
        host = self._selected_site_host()
        if not host:
            return
        prof = self.site_profiles.get_exact(host)
        action = "Reset built-in profile" if (prof and prof.builtin) else "Remove site profile"
        ans = QMessageBox.question(
            self,
            action,
            f"{action} for '{host}'?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        self.site_profiles.remove_profile(host)
        self._persist_site_profiles()
        self.toast.show_toast(f"{action}: {host}", tone="info")

    def _refresh_runtime_status_card(self, notify: bool = False) -> None:
        mode = "Portable (data/)" if is_portable_mode() else "Installed (AppData)"
        defender_path = GameSecurityAuditor.find_mpcmdrun()
        seven_zip_path = find_7z_executable()
        defender_str = str(defender_path) if defender_path else "Not found (built-in heuristics & PE checks active)"
        seven_zip_str = str(seven_zip_path) if seven_zip_path else "Not found (.zip built-in; install 7-Zip for .7z/.rar)"

        self.diag_values["mode"].setText(mode)
        self.diag_values["runtime"].setText(f"Python {platform.python_version()} ({platform.architecture()[0]}) · PySide6 {PySide6.__version__}")
        self.diag_values["config"].setText(str(self.config_path))
        self.diag_values["logs"].setText(str(get_log_dir()))
        self.diag_values["defender"].setText(defender_str)
        self.diag_values["sevenzip"].setText(seven_zip_str)

        self.nav_rail.set_defender_ready(defender_path is not None)
        if notify:
            self.toast.show_toast("Tool detection refreshed", tone="info")

    # ------------------------------------------------------------------
    # Menu & Utility Handlers
    # ------------------------------------------------------------------
    def _load_audit_target(self, target_path: str) -> None:
        self._switch_page(1)
        self.audit_path_input.setText(target_path)
        self.audit_path_input.setCursorPosition(0)
        self.audit_path_input.setToolTip(target_path)
        guess = detect_system_from_text(target_path)
        if guess:
            idx = self.audit_system_combo.findData(guess)
            if idx >= 0:
                self.audit_system_combo.setCurrentIndex(idx)
        self.audit_status.setText(f"Loaded target for audit: {target_path}")
        self.toast.show_toast(f"Loaded '{Path(target_path).name}' — click Run Full Audit", tone="info")

    def _menu_open_folder(self) -> None:
        self._switch_page(1)
        self._browse_audit_folder()

    def _menu_open_file(self) -> None:
        self._switch_page(1)
        self._browse_audit_file()

    def _browse_dir_into(self, target_input: QLineEdit, title: str) -> None:
        start_dir = target_input.text().strip() or str(Path.home())
        path = QFileDialog.getExistingDirectory(self, title, start_dir)
        if path:
            target_input.setText(path)

    def _open_local_dir(self, path: Path) -> None:
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def _open_library_folder(self) -> None:
        self._open_local_dir(Path(self.lib_dir_input.text().strip()))

    def _open_quarantine_folder(self) -> None:
        self._open_local_dir(Path(self.quar_dir_input.text().strip()))

    def _open_logs_folder(self) -> None:
        self._open_local_dir(get_log_dir())

    def _show_tools_status(self) -> None:
        self._refresh_runtime_status_card()
        defender_path = GameSecurityAuditor.find_mpcmdrun()
        seven_zip_path = find_7z_executable()
        msg = (
            f"Windows Defender CLI (MpCmdRun.exe):\n  {defender_path or 'Not found'}\n\n"
            f"7-Zip CLI (7z.exe):\n  {seven_zip_path or 'Not found (.zip built-in; install 7-Zip for .7z/.rar)'}"
        )
        QMessageBox.information(self, "Security Tools Status", msg)

    def _show_shortcuts_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Keyboard Shortcuts")
        dlg.setMinimumWidth(420)
        root = QVBoxLayout(dlg)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        title = QLabel("Keyboard Shortcuts")
        title.setObjectName("sectionTitle")
        root.addWidget(title)

        card = QFrame()
        card.setObjectName("panel")
        grid = QGridLayout(card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(8)
        shortcuts = [
            (f"Ctrl + 1..{len(NAV_PAGES)}", "Switch pages, in the order of the sidebar"),
            ("Ctrl + L", "Jump to Scout & focus URL input"),
            ("Ctrl + F", "Focus search/filter bar on current view"),
            ("Ctrl + O", "Open folder in Security Auditor"),
            ("Ctrl + Shift + O", "Open single file in Security Auditor"),
            ("Ctrl + E", "Export last Security Audit report"),
            ("F5", "Refresh Vault & Quarantine listing"),
            ("Ctrl + ,", "Open Settings"),
            ("Ctrl + Q", "Exit application"),
        ]
        for r, (keys, desc) in enumerate(shortcuts):
            kl = QLabel(keys)
            kf = QFont()
            kf.setWeight(QFont.DemiBold)
            kl.setFont(kf)
            dl = QLabel(desc)
            dl.setObjectName("mutedLabel")
            grid.addWidget(kl, r, 0)
            grid.addWidget(dl, r, 1)
        root.addWidget(card)

        close_btn = QPushButton("Close")
        close_btn.setObjectName("primaryBtn")
        close_btn.clicked.connect(dlg.accept)
        root.addWidget(close_btn, 0, Qt.AlignRight)
        dlg.exec()

    def _open_changelog(self) -> None:
        for cand in (get_app_root() / "changelog.html", APP_DIR.parent / "changelog.html"):
            if cand.exists():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(cand)))
                return
        self.toast.show_toast("Bundled changelog.html was not found", tone="warning")

    def _show_about_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle(f"About {APP_NAME}")
        dlg.setMinimumWidth(470)
        if not self._app_icon.isNull():
            dlg.setWindowIcon(self._app_icon)

        root_layout = QVBoxLayout(dlg)
        root_layout.setContentsMargins(20, 18, 20, 18)
        root_layout.setSpacing(14)

        header_row = QHBoxLayout()
        header_row.setSpacing(14)
        icon_lbl = QLabel()
        icon_path = get_assets_dir() / "icon_64.png"
        if icon_path.exists():
            icon_lbl.setPixmap(QPixmap(str(icon_path)).scaled(56, 56, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        elif not self._app_icon.isNull():
            icon_lbl.setPixmap(self._app_icon.pixmap(56, 56))

        title_col = QVBoxLayout()
        title_col.setSpacing(3)
        title_lbl = QLabel(f"{APP_NAME} v{APP_VERSION}")
        tfont = QFont()
        tfont.setPointSize(14)
        tfont.setWeight(QFont.Bold)
        title_lbl.setFont(tfont)
        sub_lbl = QLabel("Universal Game Scraper, Quarantine Downloader & Security Auditor")
        sub_lbl.setObjectName("mutedLabel")
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)

        header_row.addWidget(icon_lbl)
        header_row.addLayout(title_col, 1)
        root_layout.addLayout(header_row)

        mode = "Portable" if is_portable_mode() else "Installed"
        info_card = QFrame()
        info_card.setObjectName("panel")
        info_layout = QVBoxLayout(info_card)
        info_layout.setContentsMargins(14, 12, 14, 12)
        details = QLabel(
            f"Run Mode: {mode}\n"
            f"Python: {platform.python_version()} ({platform.architecture()[0]})\n"
            f"PySide6: {PySide6.__version__}\n"
            f"Theme: {self._palette.name.title()} ({self._theme_mode})\n"
            f"Config: {self.config_path}\n"
            f"Logs: {get_log_dir()}"
        )
        details.setTextInteractionFlags(Qt.TextSelectableByMouse)
        details.setWordWrap(True)
        info_layout.addWidget(details)
        root_layout.addWidget(info_card)

        about_btns = QHBoxLayout()
        about_btns.setSpacing(8)
        about_upd_btn = QPushButton("Check for Updates")
        about_upd_btn.setCursor(Qt.PointingHandCursor)
        about_upd_btn.clicked.connect(lambda: (dlg.accept(), self._check_for_updates(manual=True)))
        close_btn = QPushButton("Close")
        close_btn.setObjectName("primaryBtn")
        close_btn.clicked.connect(dlg.accept)
        about_btns.addWidget(about_upd_btn)
        about_btns.addStretch(1)
        about_btns.addWidget(close_btn)
        root_layout.addLayout(about_btns)

        dlg.exec()

    # ------------------------------------------------------------------
    # Auto-Update Handlers
    # ------------------------------------------------------------------
    def _on_auto_update_toggled(self, checked: bool) -> None:
        self.config["auto_check_updates"] = bool(checked)
        self._write_config_file()

    def _open_releases_page(self) -> None:
        QDesktopServices.openUrl(QUrl(GITHUB_RELEASES_URL))

    def _check_for_updates(self, manual: bool = False) -> None:
        if self.update_check_worker and self.update_check_worker.isRunning():
            if manual:
                self.toast.show_toast("Already checking for updates...", tone="info")
            return

        self.check_updates_btn.setEnabled(False)
        self.update_status_lbl.setText(f"Installed version: v{APP_VERSION} · Checking GitHub Releases...")
        if manual:
            self.toast.show_toast("Checking GitHub Releases for updates...", tone="info")

        self.update_check_worker = UpdateCheckWorker(manual=manual, current_version=APP_VERSION)
        self.update_check_worker.update_checked.connect(self._on_update_checked)
        self.update_check_worker.check_failed.connect(self._on_update_check_failed)
        self.update_check_worker.start()

    def _on_update_checked(self, info: UpdateInfo, manual: bool) -> None:
        self.check_updates_btn.setEnabled(True)
        self._latest_update_info = info
        checked_at = datetime.now().strftime("%H:%M")

        if info.has_update:
            self.update_status_lbl.setText(
                f"Update available: v{info.latest_version} (installed: v{info.current_version}) · Checked at {checked_at}"
            )
            skipped = str(self.config.get("skipped_update_version") or "").strip()
            if not manual and skipped and skipped == info.latest_version:
                return
            self._notify_user(
                f"{APP_NAME} Update Available",
                f"Version v{info.latest_version} is ready to install.",
            )
            self._open_update_dialog(info)
        else:
            self.update_status_lbl.setText(
                f"Up to date: v{info.current_version} (latest: v{info.latest_version}) · Checked at {checked_at}"
            )
            if manual:
                self.toast.show_toast(f"{APP_NAME} v{info.current_version} is up to date", tone="success")

    def _on_update_check_failed(self, err: str, manual: bool) -> None:
        self.check_updates_btn.setEnabled(True)
        self.update_status_lbl.setText(f"Installed version: v{APP_VERSION} · Update check failed")
        if manual:
            self.toast.show_toast("Could not check for updates", tone="warning")
            QMessageBox.warning(self, "Update Check Failed", err)

    def _open_update_dialog(self, info: UpdateInfo) -> None:
        dlg = UpdateDialog(info, self, self._app_icon)
        dlg.exec()
        if dlg.skip_requested:
            self.config["skipped_update_version"] = info.latest_version
            self._write_config_file()
            self.toast.show_toast(f"Skipped update v{info.latest_version}", tone="info")
        elif dlg.installer_launched:
            self.toast.show_toast("Installer launched — closing app to complete update...", tone="success")
            QTimer.singleShot(300, self.close)

    # ------------------------------------------------------------------
    # Scrape Handlers
    # ------------------------------------------------------------------
    def _paste_url_from_clipboard(self) -> None:
        clip = QApplication.clipboard().text().strip()
        if not clip:
            self.toast.show_toast("Clipboard is empty", tone="warning")
            return
        self.url_input.setText(clip)
        self.url_input.setFocus()

    def _paste_and_scrape(self) -> None:
        clip = QApplication.clipboard().text().strip()
        if clip:
            self.url_input.setText(clip)
            self._start_scrape()
        else:
            self.url_input.setFocus()
            self.toast.show_toast("Copy a URL to your clipboard or type one above", tone="info")

    def _show_recent_urls_menu(self) -> None:
        urls = list(self.config.get("recent_urls") or [])
        menu = QMenu(self)
        if not urls:
            empty_act = QAction("No recent URLs yet", self)
            empty_act.setEnabled(False)
            menu.addAction(empty_act)
        else:
            for u in urls:
                label = u if len(u) <= 72 else u[:69] + "..."
                act = QAction(label, self)
                act.setToolTip(u)
                act.triggered.connect(lambda _=False, target=u: self._load_recent_url(target))
                menu.addAction(act)
            menu.addSeparator()
            clr = QAction("Clear Recent History", self)
            clr.triggered.connect(self._clear_recent_urls)
            menu.addAction(clr)
        pos = self.recent_url_btn.mapToGlobal(QPoint(0, self.recent_url_btn.height() + 4))
        menu.exec(pos)

    def _load_recent_url(self, url: str) -> None:
        self.url_input.setText(url)
        self._start_scrape()

    def _clear_recent_urls(self) -> None:
        self.config["recent_urls"] = []
        self._write_config_file()
        self.toast.show_toast("Recent URL history cleared", tone="info")

    def _start_scrape(self) -> None:
        url = self.url_input.text().strip()
        if not url:
            self.toast.show_toast("Enter a URL to scrape first", tone="warning")
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
            self.url_input.setText(url)

        self._record_recent_url(url)
        matched_prof = self.site_profiles.get_profile_for_url(url)
        self.scout_crawl_status.setText(self.crawl_controller.format_status(url, matched_prof))
        self.scrape_btn.setEnabled(False)
        self.scrape_status.setText(f"Scraping {url} ...")
        self.scout_summary_lbl.setText("Scraping...")
        self.scrape_worker = ScrapeWorker(
            url,
            site_profiles=self.site_profiles,
            controller=self.crawl_controller,
            robots_cache=self.robots_cache,
        )
        self.scrape_worker.crawl_status.connect(self._on_crawl_status_update)
        self.scrape_worker.finished_items.connect(self._on_scrape_done)
        self.scrape_worker.failed.connect(self._on_scrape_failed)
        self.scrape_worker.start()

    def _on_crawl_status_update(self, status_text: str) -> None:
        self.scout_crawl_status.setText(status_text)

    def _on_scrape_done(self, items: list[ScrapedItem]) -> None:
        self.scrape_btn.setEnabled(True)
        self.scraped_items = items
        self.scout_filter_chips.set_current("all")
        self._render_scrape_table()
        direct_cnt = sum(1 for i in items if i.direct_supported)
        self.scrape_status.setText(
            f"Found {len(items)} link(s) ({direct_cnt} direct-ready). Double-click a row to download or drill into a page."
        )
        if not items:
            self.toast.show_toast("No downloadable links or game pages matched that URL", tone="warning")

    def _on_scrape_failed(self, err: str) -> None:
        self.scrape_btn.setEnabled(True)
        self.scrape_status.setText(f"Scrape failed: {err}")
        self.scout_summary_lbl.setText("Error")
        QMessageBox.warning(self, "Scrape Error", err)

    def _render_scrape_table(self) -> None:
        counts = {
            "all": len(self.scraped_items),
            "direct": sum(1 for i in self.scraped_items if i.direct_supported),
            "page": sum(1 for i in self.scraped_items if i.item_type == "game_page"),
            "browser": sum(1 for i in self.scraped_items if i.item_type != "game_page" and not i.direct_supported),
        }
        self.scout_filter_chips.set_counts(counts)
        self.scout_summary_lbl.setText(
            f"{counts['all']} links · {counts['direct']} direct" if counts["all"] else "Ready"
        )

        if not self.scraped_items:
            self.results_table.setRowCount(0)
            self.scout_content_stack.setCurrentIndex(0)
            self._update_scout_action_states()
            return

        self.scout_content_stack.setCurrentIndex(1)
        chip = self.scout_filter_chips.current_key()
        q = self.filter_input.text().strip().lower()

        filtered: list[ScrapedItem] = []
        for it in self.scraped_items:
            if chip == "direct" and not it.direct_supported:
                continue
            elif chip == "page" and it.item_type != "game_page":
                continue
            elif chip == "browser" and (it.item_type == "game_page" or it.direct_supported):
                continue

            if q and not (
                q in it.title.lower()
                or q in it.hoster.lower()
                or q in it.detected_system.lower()
                or q in it.file_kind.lower()
            ):
                continue
            filtered.append(it)

        was_sorting = self.results_table.isSortingEnabled()
        self.results_table.setSortingEnabled(False)
        self.results_table.setRowCount(len(filtered))

        for r, it in enumerate(filtered):
            title_item = QTableWidgetItem(it.title)
            title_item.setData(Qt.UserRole, it)
            title_item.setToolTip(f"{it.title}\n{it.url}")
            tfont = QFont()
            tfont.setWeight(QFont.DemiBold)
            title_item.setFont(tfont)

            kind_item = QTableWidgetItem(it.file_kind or it.item_type)
            hoster_item = QTableWidgetItem(it.hoster.upper())

            if it.direct_supported:
                mode_text, mode_tone = "Direct Download", "success"
            elif it.item_type == "game_page":
                mode_text, mode_tone = "Subpage", "accent"
            else:
                mode_text, mode_tone = "Browser / Captcha", "warning"

            mode_item = QTableWidgetItem(mode_text)
            mode_item.setData(Qt.UserRole + 1, mode_tone)

            sys_label = SYSTEM_PROFILES[it.detected_system].name if it.detected_system in SYSTEM_PROFILES else "Auto / Unknown"
            sys_item = QTableWidgetItem(sys_label)
            size_item = QTableWidgetItem(it.size_hint or "—")

            self.results_table.setItem(r, 0, title_item)
            self.results_table.setItem(r, 1, kind_item)
            self.results_table.setItem(r, 2, hoster_item)
            self.results_table.setItem(r, 3, mode_item)
            self.results_table.setItem(r, 4, sys_item)
            self.results_table.setItem(r, 5, size_item)

        self.results_table.setSortingEnabled(was_sorting)
        self._update_scout_action_states()

    def _selected_item(self) -> Optional[ScrapedItem]:
        row = self.results_table.currentRow()
        if row < 0:
            return None
        cell = self.results_table.item(row, 0)
        return cell.data(Qt.UserRole) if cell else None

    def _update_scout_action_states(self) -> None:
        item = self._selected_item()
        busy = bool(self.dl_worker and self.dl_worker.isRunning())
        has_sel = item is not None
        self.dl_btn.setEnabled(has_sel and not busy)
        self.open_page_btn.setEnabled(has_sel and not busy)
        self.copy_url_btn.setEnabled(has_sel)
        self.browser_btn.setEnabled(has_sel)

    def _show_scout_context_menu(self, pos: QPoint) -> None:
        item = self._selected_item()
        if not item:
            return
        menu = QMenu(self)
        act_dl = QAction("Download to Quarantine & Audit", self)
        act_dl.triggered.connect(self._start_download_selected)
        menu.addAction(act_dl)

        act_sub = QAction("Scrape Selected Page", self)
        act_sub.triggered.connect(self._scrape_selected_subpage)
        menu.addAction(act_sub)

        menu.addSeparator()
        act_copy = QAction("Copy URL", self)
        act_copy.triggered.connect(self._copy_selected_url)
        menu.addAction(act_copy)

        act_open = QAction("Open in Browser", self)
        act_open.triggered.connect(self._open_selected_in_browser)
        menu.addAction(act_open)

        menu.exec(self.results_table.viewport().mapToGlobal(pos))

    def _on_row_double_click(self, _row: int, _col: int) -> None:
        item = self._selected_item()
        if not item:
            return
        if item.item_type == "game_page":
            self.url_input.setText(item.url)
            self._start_scrape()
        elif item.direct_supported:
            self._start_download_selected()
        else:
            QDesktopServices.openUrl(QUrl(item.url))

    def _scrape_selected_subpage(self) -> None:
        item = self._selected_item()
        if not item:
            return
        self.url_input.setText(item.url)
        self._start_scrape()

    def _copy_selected_url(self) -> None:
        item = self._selected_item()
        if not item:
            return
        QApplication.clipboard().setText(item.url)
        self.toast.show_toast("Copied link URL to clipboard", tone="info")

    def _open_selected_in_browser(self) -> None:
        item = self._selected_item()
        if item:
            QDesktopServices.openUrl(QUrl(item.url))

    # ------------------------------------------------------------------
    # Download & Auto-Audit
    # ------------------------------------------------------------------
    def _start_download_selected(self) -> None:
        item = self._selected_item()
        if not item:
            self.toast.show_toast("Select a downloadable row first", tone="warning")
            return
        if item.item_type == "game_page":
            self.url_input.setText(item.url)
            self._start_scrape()
            return
        if not item.direct_supported:
            QMessageBox.information(
                self,
                "Browser Verification Needed",
                f"'{item.hoster}' uses a captcha or countdown timer. Opening it in your browser — "
                "once downloaded, inspect it in Security Auditor.",
            )
            QDesktopServices.openUrl(QUrl(item.url))
            return

        chosen_sys = self.scrape_system_combo.currentData()
        if chosen_sys == "auto":
            chosen_sys = item.detected_system or detect_system_from_text(item.title + " " + item.url) or "switch"

        now = time.monotonic()
        self._dl_start_time = now
        self._dl_last_time = now
        self._dl_last_bytes = 0
        self._dl_speed_bps = 0.0

        self.download_banner.start(f"Downloading {item.title}")
        self.dl_worker = DownloadAndAuditWorker(
            item=item,
            quarantine_root=Path(self.quar_dir_input.text().strip()),
            system_id=chosen_sys,
            vt_api_key=self.vt_key_input.text().strip(),
            run_defender=self.defender_chk.isChecked(),
            auto_extract=self.extract_chk.isChecked(),
            site_profiles=self.site_profiles,
            controller=self.crawl_controller,
            robots_cache=self.robots_cache,
        )
        self.dl_worker.status_changed.connect(self._on_dl_status)
        self.dl_worker.crawl_status_changed.connect(self._on_crawl_status_update)
        self.dl_worker.progress_changed.connect(self._on_dl_progress)
        self.dl_worker.audit_ready.connect(self._on_dl_and_audit_done)
        self.dl_worker.failed.connect(self._on_dl_failed)
        self.dl_worker.start()
        self._update_scout_action_states()

    def _on_dl_status(self, msg: str) -> None:
        self.scrape_status.setText(msg)
        self.download_banner.update_status(msg)

    def _cancel_download(self) -> None:
        if self.dl_worker:
            self.dl_worker.cancel()
            self.download_banner.cancel_btn.setEnabled(False)
            self.download_banner.update_status("Cancelling download...")

    def _on_dl_progress(self, done: int, total: int) -> None:
        now = time.monotonic()
        dt = now - self._dl_last_time
        if dt >= 0.4:
            inst_bps = max(0.0, (done - self._dl_last_bytes) / dt)
            self._dl_speed_bps = inst_bps if self._dl_speed_bps <= 0 else (self._dl_speed_bps * 0.65 + inst_bps * 0.35)
            self._dl_last_bytes = done
            self._dl_last_time = now

        speed_txt = f"{self._dl_speed_bps / (1024 * 1024):.1f} MB/s" if self._dl_speed_bps > 0 else "Calculating..."
        if total > 0:
            pct = min(100, int((done / total) * 100))
            eta_txt = ""
            if self._dl_speed_bps > 1024 and total > done:
                eta_sec = (total - done) / self._dl_speed_bps
                eta_txt = f" · ~{_format_duration(eta_sec)} left"
            metrics = f"{pct}% · {_format_bytes(done)} / {_format_bytes(total)} · {speed_txt}{eta_txt}"
            self.download_banner.update_progress(pct, metrics, indeterminate=False)
            self.scrape_status.setText(f"Downloading to Quarantine ({pct}%) — {speed_txt}")
        else:
            metrics = f"{_format_bytes(done)} · {speed_txt}"
            self.download_banner.update_progress(0, metrics, indeterminate=True)
            self.scrape_status.setText(f"Downloading to Quarantine ({_format_bytes(done)})")

    def _on_dl_and_audit_done(self, report: AuditReport) -> None:
        self.download_banner.finish()
        self.scrape_status.setText(f"Download & audit finished: {report.verdict}")
        self._display_audit_report(report)
        self._refresh_vault_view(silent=True)
        self._update_scout_action_states()
        self._switch_page(1)
        tone = "success" if report.verdict == "PASS" else ("warning" if report.verdict == "WARN" else "danger")
        self.toast.show_toast(f"Download & audit complete: {report.verdict}", tone=tone)
        self._notify_user(
            f"{APP_NAME} — Audit {report.verdict}",
            f"{report.target_path.name}: {report.structure_matched or report.verdict}",
        )
        if report.verdict == "PASS" and bool(self.config.get("auto_sort_verified", False)):
            self._open_sort_preview(
                report.target_path,
                initial_system=report.system_id,
                verified_fingerprints=report.fingerprints,
            )

    def _on_dl_failed(self, err: str) -> None:
        self.download_banner.finish()
        self.scrape_status.setText(f"Download failed: {err}")
        self._update_scout_action_states()
        if "cancel" in err.lower():
            self.toast.show_toast("Download cancelled", tone="info")
        else:
            QMessageBox.warning(self, "Download Error", err)

    # ------------------------------------------------------------------
    # Standalone Auditor
    # ------------------------------------------------------------------
    def _browse_audit_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select Game Folder to Audit")
        if path:
            self._load_audit_target(path)

    def _browse_audit_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Game File to Audit")
        if path:
            self._load_audit_target(path)

    def _start_standalone_audit(self) -> None:
        target = self.audit_path_input.text().strip()
        if not target:
            self.toast.show_toast("Select or drop a folder/file to audit first", tone="warning")
            return
        sys_id = self.audit_system_combo.currentData()
        self.run_audit_btn.setEnabled(False)
        self.re_audit_btn.setEnabled(False)
        self.audit_status.setText("Running multi-layer malware & structure audit...")
        self.audit_worker = StandaloneAuditWorker(
            target=Path(target),
            system_id=sys_id,
            vt_api_key=self.vt_key_input.text().strip(),
            run_defender=self.defender_chk.isChecked(),
        )
        self.audit_worker.status_changed.connect(self.audit_status.setText)
        self.audit_worker.audit_ready.connect(self._on_standalone_audit_done)
        self.audit_worker.failed.connect(self._on_standalone_audit_failed)
        self.audit_worker.start()

    def _on_standalone_audit_done(self, report: AuditReport) -> None:
        self.run_audit_btn.setEnabled(True)
        self.re_audit_btn.setEnabled(True)
        self._display_audit_report(report)
        tone = "success" if report.verdict == "PASS" else ("warning" if report.verdict == "WARN" else "danger")
        self.toast.show_toast(f"Audit complete: {report.verdict}", tone=tone)

    def _on_standalone_audit_failed(self, err: str) -> None:
        self.run_audit_btn.setEnabled(True)
        self.re_audit_btn.setEnabled(True)
        self.audit_status.setText(f"Audit error: {err}")
        QMessageBox.warning(self, "Audit Error", err)

    def _update_verdict_banner(self, report: AuditReport) -> None:
        p = self._palette
        verdict_map = {
            "PASS": ("pass", "shield_check", p.success, "SAFE TO APPROVE — PASSED ALL SECURITY CHECKS"),
            "WARN": ("warn", "shield_alert", p.warning, "WARNINGS DETECTED — REVIEW BEFORE APPROVING"),
            "BLOCK": ("block", "shield_x", p.danger, "BLOCKED — CRITICAL THREATS OR LAYOUT MISMATCH"),
        }
        prop, icon_name, fg_col, heading = verdict_map.get(
            report.verdict, ("pass", "shield", p.text_primary, f"VERDICT: {report.verdict}")
        )
        self.verdict_banner.setProperty("verdict", prop)
        _repolish(self.verdict_banner)
        self.verdict_icon_lbl.setPixmap(get_pixmap(icon_name, fg_col, 26))
        self.verdict_label.setText(heading)
        self.verdict_label.setStyleSheet(f"color: {fg_col}; background: transparent;")
        sys_name = SYSTEM_PROFILES[report.system_id].name if report.system_id in SYSTEM_PROFILES else report.system_id
        self.meta_label.setText(
            f"{report.target_path.name}  ·  {sys_name}  ·  {report.total_files} file(s) ({_format_bytes(report.total_bytes)})"
        )

    def _display_audit_report(self, report: AuditReport) -> None:
        self.last_report = report
        if report.verdict == "PASS":
            self._verified_audit_records[str(report.target_path.resolve())] = (
                report.system_id,
                report.fingerprints,
            )
        self.audit_path_input.setText(str(report.target_path))
        self.audit_path_input.setCursorPosition(0)
        self.audit_path_input.setToolTip(str(report.target_path))
        idx = self.audit_system_combo.findData(report.system_id)
        if idx >= 0:
            self.audit_system_combo.setCurrentIndex(idx)

        self.audit_content_stack.setCurrentIndex(1)
        self._update_verdict_banner(report)
        self.security_layers_bar.update_from_report(report, self._palette)
        self.audit_filter_chips.set_current("all")
        self._render_findings_table()
        self._update_auditor_action_states()
        self.audit_status.setText(f"Audit complete for {report.target_path}")

    def _render_findings_table(self) -> None:
        if not self.last_report:
            self.findings_table.setRowCount(0)
            return

        findings = self.last_report.findings
        counts = {
            "all": len(findings),
            "CRITICAL": sum(1 for f in findings if f.severity == "CRITICAL"),
            "WARNING": sum(1 for f in findings if f.severity == "WARNING"),
            "PASS": sum(1 for f in findings if f.severity == "PASS"),
            "INFO": sum(1 for f in findings if f.severity == "INFO"),
        }
        self.audit_filter_chips.set_counts(counts)

        sev_filter = self.audit_filter_chips.current_key()
        q = self.audit_filter_input.text().strip().lower()
        filtered = [
            f for f in findings
            if (sev_filter == "all" or f.severity == sev_filter)
            and (not q or q in f.message.lower() or q in f.category.lower() or q in f.file_path.lower())
        ]

        tone_map = {
            "CRITICAL": "danger",
            "WARNING": "warning",
            "PASS": "success",
            "INFO": "muted",
        }
        self.findings_table.setRowCount(len(filtered))
        for r, f in enumerate(filtered):
            s_item = QTableWidgetItem(f.severity)
            s_item.setData(Qt.UserRole + 1, tone_map.get(f.severity, "muted"))
            s_item.setData(Qt.UserRole, f)

            cat_item = QTableWidgetItem(f.category)
            msg_item = QTableWidgetItem(f.message)
            msg_item.setToolTip(f.message)

            file_item = QTableWidgetItem(f.file_path or "—")
            if f.file_path:
                file_item.setToolTip(f.file_path)

            self.findings_table.setItem(r, 0, s_item)
            self.findings_table.setItem(r, 1, cat_item)
            self.findings_table.setItem(r, 2, msg_item)
            self.findings_table.setItem(r, 3, file_item)

    def _update_auditor_action_states(self) -> None:
        rep = self.last_report
        has_rep = rep is not None
        self.export_report_btn.setEnabled(has_rep)
        self.act_export_report.setEnabled(has_rep)
        junk_cnt = len(rep.junk_files) if rep else 0
        self.clean_junk_btn.setText(f"Clean Junk Files ({junk_cnt})" if junk_cnt else "Clean Junk Files")
        self.clean_junk_btn.setEnabled(has_rep and junk_cnt > 0)
        self.approve_move_btn.setEnabled(has_rep)
        self.audit_sort_btn.setEnabled(has_rep and rep is not None and rep.verdict == "PASS")
        self.nuke_btn.setEnabled(has_rep)

    def _show_findings_context_menu(self, pos: QPoint) -> None:
        row = self.findings_table.currentRow()
        if row < 0:
            return
        msg_item = self.findings_table.item(row, 2)
        file_item = self.findings_table.item(row, 3)
        menu = QMenu(self)
        if msg_item and msg_item.text():
            act_copy_msg = QAction("Copy Finding Details", self)
            act_copy_msg.triggered.connect(lambda: self._copy_text_toast(msg_item.text(), "Copied finding text"))
            menu.addAction(act_copy_msg)
        if file_item and file_item.text() and file_item.text() != "—":
            act_copy_file = QAction("Copy File Path", self)
            act_copy_file.triggered.connect(lambda: self._copy_text_toast(file_item.text(), "Copied file path"))
            menu.addAction(act_copy_file)
        if menu.actions():
            menu.exec(self.findings_table.viewport().mapToGlobal(pos))

    def _copy_text_toast(self, text: str, toast_msg: str) -> None:
        QApplication.clipboard().setText(text)
        self.toast.show_toast(toast_msg, tone="info")

    def _export_audit_report(self) -> None:
        if not self.last_report:
            return
        rep = self.last_report
        default_name = f"{rep.target_path.name}_audit_report.html"
        out_path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Security Audit Report",
            str(Path.home() / default_name),
            "HTML Report (*.html);;JSON Report (*.json)",
        )
        if not out_path:
            return
        dest = Path(out_path)
        is_json = dest.suffix.lower() == ".json" or "JSON" in selected_filter
        if is_json and dest.suffix.lower() != ".json":
            dest = dest.with_suffix(".json")
        elif not is_json and dest.suffix.lower() not in (".html", ".htm"):
            dest = dest.with_suffix(".html")

        try:
            if is_json:
                payload = {
                    "app": APP_NAME,
                    "version": APP_VERSION,
                    "exported_at": datetime.now().isoformat(timespec="seconds"),
                    "target_path": str(rep.target_path),
                    "system_id": rep.system_id,
                    "verdict": rep.verdict,
                    "defender_status": rep.defender_status,
                    "vt_status": rep.vt_status,
                    "structure_matched": rep.structure_matched,
                    "total_files": rep.total_files,
                    "total_bytes": rep.total_bytes,
                    "junk_files": [str(p) for p in rep.junk_files],
                    "findings": [
                        {
                            "severity": f.severity,
                            "category": f.category,
                            "message": f.message,
                            "file_path": f.file_path,
                        }
                        for f in rep.findings
                    ],
                }
                dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            else:
                rows_html = "\n".join(
                    f"<tr><td class='sev-{html.escape(f.severity)}'>{html.escape(f.severity)}</td>"
                    f"<td>{html.escape(f.category)}</td>"
                    f"<td>{html.escape(f.message)}</td>"
                    f"<td><code>{html.escape(f.file_path or '—')}</code></td></tr>"
                    for f in rep.findings
                )
                doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>GameVault Scout Audit Report — {html.escape(rep.target_path.name)}</title>
<style>
  body {{ background: #0b0f14; color: #edf2f7; font-family: "Segoe UI", Inter, sans-serif; margin: 0; padding: 36px 24px; }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  .banner {{ background: #141a23; border: 1px solid #222c3a; border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; }}
  .verdict {{ font-size: 20px; font-weight: 700; margin-bottom: 6px; }}
  .v-PASS {{ color: #3fb950; }} .v-WARN {{ color: #e3b341; }} .v-BLOCK {{ color: #f85149; }}
  .meta {{ color: #94a3b8; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; background: #141a23; border: 1px solid #222c3a; border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #222c3a; font-size: 13px; }}
  th {{ background: #1a222e; color: #94a3b8; font-weight: 700; }}
  .sev-CRITICAL {{ color: #f85149; font-weight: 700; }}
  .sev-WARNING {{ color: #e3b341; font-weight: 700; }}
  .sev-PASS {{ color: #3fb950; font-weight: 700; }}
  .sev-INFO {{ color: #94a3b8; font-weight: 700; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="banner">
      <div class="verdict v-{html.escape(rep.verdict)}">VERDICT: {html.escape(rep.verdict)}</div>
      <div class="meta">Target: <code>{html.escape(str(rep.target_path))}</code> &middot; System: {html.escape(rep.system_id)} &middot; Files: {rep.total_files} ({html.escape(_format_bytes(rep.total_bytes))})</div>
      <div class="meta">Defender: {html.escape(rep.defender_status)} &middot; Structure: {html.escape(rep.structure_matched)} &middot; VirusTotal: {html.escape(rep.vt_status)}</div>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>File</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>
"""
                dest.write_text(doc, encoding="utf-8")
            self.toast.show_toast(f"Report exported to {dest.name}", tone="success")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))

    # ------------------------------------------------------------------
    # Post-Audit Actions
    # ------------------------------------------------------------------
    def _delete_junk_files(self) -> None:
        if not self.last_report or not self.last_report.junk_files:
            self.toast.show_toast("No junk files were flagged in the last audit", tone="info")
            return
        removed = 0
        for fp in self.last_report.junk_files:
            try:
                if fp.exists():
                    send_to_recycle_bin(fp)
                    removed += 1
            except Exception:
                pass
        self.toast.show_toast(f"Sent {removed} junk file(s) to Recycle Bin — click Re-Audit to refresh", tone="success")

    def _approve_and_move(self) -> None:
        if not self.last_report:
            return
        if self.last_report.verdict == "BLOCK":
            ans = QMessageBox.warning(
                self,
                "Blocked Download!",
                "This folder has CRITICAL security or structure failures. Move it anyway?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                return

        lib_root = Path(self.lib_dir_input.text().strip()) / self.last_report.system_id
        lib_root.mkdir(parents=True, exist_ok=True)
        src = self.last_report.target_path
        dest = lib_root / src.name
        if src.resolve() == dest.resolve():
            self.toast.show_toast("Target is already in your Clean Library", tone="info")
            return

        if dest.exists():
            ans = QMessageBox.question(
                self,
                "Destination Exists",
                f"'{dest.name}' already exists in your library:\n{dest}\n\nOverwrite existing destination?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                return
            try:
                if dest.is_dir():
                    shutil.rmtree(dest)
                else:
                    dest.unlink()
            except Exception as exc:
                QMessageBox.warning(self, "Overwrite Failed", str(exc))
                return

        try:
            shutil.move(str(src), str(dest))
            self.audit_path_input.setText(str(dest))
            self._refresh_vault_view(silent=True)
            self.toast.show_toast(f"Moved '{dest.name}' to Clean Library", tone="success")
        except Exception as exc:
            QMessageBox.warning(self, "Move Failed", str(exc))

    def _delete_audited_target(self) -> None:
        if not self.last_report:
            return
        src = self.last_report.target_path
        ans = QMessageBox.question(
            self,
            "Send to Recycle Bin",
            f"Send to the Windows Recycle Bin:\n{src}?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            if src.exists():
                send_to_recycle_bin(src)
            self.last_report = None
            self.findings_table.setRowCount(0)
            self.audit_content_stack.setCurrentIndex(0)
            self._update_auditor_action_states()
            self._refresh_vault_view(silent=True)
            self.toast.show_toast("Sent quarantined target to Recycle Bin", tone="info")
        except Exception as exc:
            QMessageBox.warning(self, "Recycle Failed", str(exc))

    # ------------------------------------------------------------------
    # Library Sorter Handlers (Dry-Run Preview & Undo)
    # ------------------------------------------------------------------
    def _reset_better_on_pc_seed(self) -> None:
        self.better_on_pc_edit.setPlainText("\n".join(DEFAULT_BETTER_ON_PC_TITLES))
        self.config["better_on_pc_list"] = list(DEFAULT_BETTER_ON_PC_TITLES)
        self._write_config_file()
        self.toast.show_toast('Reset "Better on PC" skip list to seed titles', tone="info")

    def _current_better_on_pc_list(self) -> list[str]:
        if hasattr(self, "better_on_pc_edit"):
            return [ln.strip() for ln in self.better_on_pc_edit.toPlainText().splitlines() if ln.strip()]
        return list(self.config.get("better_on_pc_list") or DEFAULT_BETTER_ON_PC_TITLES)

    def _open_sort_preview(
        self,
        target: Path,
        initial_system: str = "",
        verified_fingerprints: Optional[dict[str, str]] = None,
    ) -> None:
        rom_root = Path(self.rom_root_input.text().strip() or DEFAULT_ROM_ROOT)
        manifest_dir = Path(self.manifest_dir_input.text().strip() or DEFAULT_MANIFEST_DIR)
        dlg = SortPreviewDialog(
            parent=self,
            target=target,
            rom_root=rom_root,
            manifest_dir=manifest_dir,
            better_on_pc_list=self._current_better_on_pc_list(),
            initial_system=initial_system,
            verified_fingerprints=verified_fingerprints,
            app_icon=self._app_icon,
        )
        self._library_task_active = True
        try:
            accepted = dlg.exec() == QDialog.Accepted
        finally:
            self._library_task_active = False
        if accepted and dlg.exec_result is not None:
            res = dlg.exec_result
            self._refresh_vault_view(silent=True)
            msg = (
                f"Sorted: {res.moved} moved, {res.m3u_created} .m3u, "
                f"{res.recycled} recycled, {res.skipped} skipped"
            )
            if res.conflicts_kept:
                msg += f" ({res.conflicts_kept} hash conflict(s) kept both)"
            if res.errors:
                QMessageBox.warning(self, "Sort Completed with Errors", msg + "\n\n" + "\n".join(res.errors))
            else:
                self.toast.show_toast(msg, tone="success")

    def _sort_audited_target(self) -> None:
        if not self.last_report or self.last_report.verdict != "PASS":
            QMessageBox.warning(
                self,
                "Audit Verification Required",
                "Only files that passed the security audit (verdict PASS) can be sorted into the library.",
            )
            return
        self._open_sort_preview(
            self.last_report.target_path,
            initial_system=self.last_report.system_id,
            verified_fingerprints=self.last_report.fingerprints,
        )

    def _sort_selected_vault_item(self) -> None:
        entry = self._selected_vault_entry()
        if not entry:
            return
        resolved = str(entry.path.resolve())
        rec = self._verified_audit_records.get(resolved)
        if rec is None:
            QMessageBox.information(
                self,
                "Audit Verification Required",
                f"'{entry.name}' has not passed the security audit in this session.\n\n"
                "Run 'Audit Selected' first — only files with verdict PASS can be sorted into the library.",
            )
            return
        verified_sys, fingerprints = rec
        self._open_sort_preview(entry.path, initial_system=verified_sys, verified_fingerprints=fingerprints)

    def _undo_last_sort(self) -> None:
        manifest_dir = Path(self.manifest_dir_input.text().strip() or DEFAULT_MANIFEST_DIR)
        worker = LibraryTaskWorker(lambda progress: undo_last_sort(manifest_dir=manifest_dir, progress_cb=progress))
        self._library_task_active = True
        try:
            LibraryTaskDialog(self, "Undo Last Sort", worker).run_task()
        finally:
            self._library_task_active = False
        self._refresh_vault_view(silent=True)
        res = worker.result
        if not isinstance(res, UndoResult):
            QMessageBox.warning(self, "Undo Failed", worker.error)
            return
        if res.errors and res.restored_moves == 0 and res.recycled_m3u == 0 and not res.recycled_notes:
            QMessageBox.information(self, "Undo Last Sort", "\n".join(res.errors))
            return
        lines = [
            f"Replayed batch {res.batch_timestamp}:",
            f"  Restored moved files: {res.restored_moves}",
            f"  Recycled generated .m3u files: {res.recycled_m3u}",
            f"  Skipped due to SHA-256 mismatch: {res.skipped_mismatches}",
        ]
        if res.recycled_notes:
            lines.append("")
            lines.extend(res.recycled_notes)
        if res.errors:
            lines.append("\nNotes / Errors:")
            lines.extend(res.errors)
        QMessageBox.information(self, "Undo Last Sort Complete", "\n".join(lines))
        self.toast.show_toast(f"Undid last sort ({res.restored_moves} restored)", tone="info")

    # ------------------------------------------------------------------
    # Vault & Quarantine Handlers
    # ------------------------------------------------------------------
    @staticmethod
    def _inspect_path_stats(entry_path: Path) -> tuple[int, int, float]:
        try:
            mtime = entry_path.stat().st_mtime
            if entry_path.is_file():
                return 1, entry_path.stat().st_size, mtime
            count = 0
            total = 0
            for f in entry_path.rglob("*"):
                if f.is_file():
                    count += 1
                    try:
                        total += f.stat().st_size
                    except OSError:
                        pass
            return count, total, mtime
        except OSError:
            return 0, 0, 0.0

    def _refresh_vault_view(self, silent: bool = True) -> None:
        self._vault_demo_mode = False
        quar_dir = Path(self.quar_dir_input.text().strip())
        lib_dir = Path(self.lib_dir_input.text().strip())

        q_entries: list[VaultEntry] = []
        if quar_dir.is_dir():
            for child in sorted(quar_dir.iterdir(), key=lambda p: p.name.lower()):
                if child.name.startswith("."):
                    continue
                fc, sz, mt = self._inspect_path_stats(child)
                sys_guess = detect_system_from_text(child.name) or ""
                q_entries.append(
                    VaultEntry(
                        name=child.name,
                        location_label="Quarantine Staging",
                        path=child,
                        file_count=fc,
                        total_bytes=sz,
                        modified_ts=mt,
                        system_id=sys_guess,
                        kind="quarantine",
                    )
                )

        l_entries: list[VaultEntry] = []
        if lib_dir.is_dir():
            for sys_dir in sorted(lib_dir.iterdir(), key=lambda p: p.name.lower()):
                if not sys_dir.is_dir() or sys_dir.name == "_quarantine":
                    continue
                if sys_dir.resolve() == quar_dir.resolve():
                    continue
                sys_name = SYSTEM_PROFILES[sys_dir.name].name if sys_dir.name in SYSTEM_PROFILES else sys_dir.name
                for game_item in sorted(sys_dir.iterdir(), key=lambda p: p.name.lower()):
                    if game_item.name.startswith("."):
                        continue
                    fc, sz, mt = self._inspect_path_stats(game_item)
                    l_entries.append(
                        VaultEntry(
                            name=game_item.name,
                            location_label=sys_name,
                            path=game_item,
                            file_count=fc,
                            total_bytes=sz,
                            modified_ts=mt,
                            system_id=sys_dir.name,
                            kind="library",
                        )
                    )

        self._quarantine_entries = q_entries
        self._library_entries = l_entries
        self._render_vault_table()
        if not silent:
            self.toast.show_toast("Vault & Quarantine refreshed", tone="info")

    def _render_vault_table(self) -> None:
        q_bytes = sum(e.total_bytes for e in self._quarantine_entries)
        l_bytes = sum(e.total_bytes for e in self._library_entries)
        l_systems = len({e.location_label for e in self._library_entries})

        self.vault_quar_stat.setText(f"{len(self._quarantine_entries)} item(s)")
        self.vault_quar_sub.setText(f"{_format_bytes(q_bytes)} staged for inspection")
        self.vault_lib_stat.setText(f"{len(self._library_entries)} game(s)")
        self.vault_lib_sub.setText(f"{l_systems} system(s) · {_format_bytes(l_bytes)} total")

        self.vault_switch_chips.set_counts({
            "quarantine": len(self._quarantine_entries),
            "library": len(self._library_entries),
        })
        if self._quarantine_entries:
            self.nav_rail.set_badge(2, str(len(self._quarantine_entries)), tone="warning")
        else:
            self.nav_rail.set_badge(2, "", tone="neutral")

        active_kind = self.vault_switch_chips.current_key() or "quarantine"
        source = self._quarantine_entries if active_kind == "quarantine" else self._library_entries

        if not source:
            self.vault_table.setRowCount(0)
            self.vault_content_stack.setCurrentIndex(0)
            self._update_vault_action_states()
            return

        self.vault_content_stack.setCurrentIndex(1)
        q = self.vault_filter_input.text().strip().lower()
        filtered = [
            e for e in source
            if not q or q in e.name.lower() or q in e.location_label.lower()
        ]

        was_sorting = self.vault_table.isSortingEnabled()
        self.vault_table.setSortingEnabled(False)
        self.vault_table.setRowCount(len(filtered))

        for r, e in enumerate(filtered):
            n_item = QTableWidgetItem(e.name)
            n_item.setData(Qt.UserRole, e)
            n_item.setToolTip(str(e.path))
            nf = QFont()
            nf.setWeight(QFont.DemiBold)
            n_item.setFont(nf)

            loc_item = QTableWidgetItem(e.location_label)
            fc_item = QTableWidgetItem(f"{e.file_count} file(s)")
            sz_item = QTableWidgetItem(_format_bytes(e.total_bytes))
            dt_str = datetime.fromtimestamp(e.modified_ts).strftime("%Y-%m-%d %H:%M") if e.modified_ts > 0 else "—"
            dt_item = QTableWidgetItem(dt_str)

            self.vault_table.setItem(r, 0, n_item)
            self.vault_table.setItem(r, 1, loc_item)
            self.vault_table.setItem(r, 2, fc_item)
            self.vault_table.setItem(r, 3, sz_item)
            self.vault_table.setItem(r, 4, dt_item)

        self.vault_table.setSortingEnabled(was_sorting)
        self._update_vault_action_states()

    def _selected_vault_entry(self) -> Optional[VaultEntry]:
        row = self.vault_table.currentRow()
        if row < 0:
            return None
        cell = self.vault_table.item(row, 0)
        return cell.data(Qt.UserRole) if cell else None

    def _update_vault_action_states(self) -> None:
        has_sel = self._selected_vault_entry() is not None
        self.vault_audit_btn.setEnabled(has_sel)
        self.vault_sort_btn.setEnabled(has_sel)
        self.vault_open_btn.setEnabled(has_sel)
        self.vault_delete_btn.setEnabled(has_sel)

    def _on_vault_double_click(self, _row: int, _col: int) -> None:
        self._audit_selected_vault_item()

    def _audit_selected_vault_item(self) -> None:
        entry = self._selected_vault_entry()
        if not entry:
            return
        self._load_audit_target(str(entry.path))
        if entry.system_id:
            idx = self.audit_system_combo.findData(entry.system_id)
            if idx >= 0:
                self.audit_system_combo.setCurrentIndex(idx)
        self._start_standalone_audit()

    def _open_selected_vault_item(self) -> None:
        entry = self._selected_vault_entry()
        if not entry:
            return
        target = entry.path if entry.path.is_dir() else entry.path.parent
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    def _delete_selected_vault_item(self) -> None:
        entry = self._selected_vault_entry()
        if not entry:
            return
        ans = QMessageBox.question(
            self,
            "Send to Recycle Bin",
            f"Send to the Windows Recycle Bin:\n{entry.path}?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            if entry.path.exists():
                send_to_recycle_bin(entry.path)
            self._refresh_vault_view(silent=True)
            self.toast.show_toast(f"Sent '{entry.name}' to Recycle Bin", tone="info")
        except Exception as exc:
            QMessageBox.warning(self, "Recycle Failed", str(exc))

    # ------------------------------------------------------------------
    # BIOS Checker Handlers
    # ------------------------------------------------------------------
    def _current_bios_dir(self) -> Path:
        if hasattr(self, "bios_dir_input"):
            return Path(self.bios_dir_input.text().strip() or DEFAULT_BIOS_DIR)
        return Path(str(self.config.get("bios_dir") or DEFAULT_BIOS_DIR))

    def _open_bios_folder(self) -> None:
        self._open_local_dir(self._current_bios_dir())

    def _scan_bios_folder(self, silent: bool = False) -> None:
        bios_dir = self._current_bios_dir()
        try:
            report = scan_bios_directory(bios_dir)
        except Exception as exc:
            QMessageBox.warning(self, "BIOS Scan Error", str(exc))
            return
        self._last_bios_report = report
        self._render_bios_table()
        counts = report.summary_counts()
        if not silent:
            tone = "success" if counts["problems"] == 0 else "info"
            self.toast.show_toast(
                f"BIOS scan complete: {counts['ok']} OK · {counts['missing']} Missing · {counts['wrong_hash']} Wrong hash",
                tone=tone,
            )

    def _render_bios_table(self) -> None:
        report = self._last_bios_report
        if report is None:
            self.bios_table.setRowCount(0)
            return

        counts = report.summary_counts()
        self.bios_summary_lbl.setText(
            f"{report.bios_dir}  ·  {counts['ok']} OK · {counts['missing']} Missing · "
            f"{counts['wrong_hash']} Wrong hash · {counts['unknown_extra']} Unknown extra"
        )

        only_problems = self.bios_only_problems_chk.isChecked()
        q = self.bios_filter_input.text().strip()
        groups = report.grouped_by_system(only_problems=only_problems, query=q)

        total_rows = sum(1 + len(entries) for _sid, _sname, entries in groups)
        self.bios_table.setRowCount(total_rows)

        tone_map = {
            STATUS_OK: "success",
            STATUS_PRESENT_UNVERIFIABLE: "accent",
            STATUS_WRONG_HASH: "danger",
            STATUS_MISSING: "warning",
            STATUS_UNKNOWN_EXTRA: "accent",
        }

        row_idx = 0
        for _sid, sname, entries in groups:
            ok_in_grp = sum(1 for e in entries if e.status == STATUS_OK)
            hdr = QTableWidgetItem(f"{sname} ({ok_in_grp}/{len(entries)} OK)")
            hfont = QFont()
            hfont.setWeight(QFont.Bold)
            hdr.setFont(hfont)
            self.bios_table.setItem(row_idx, 0, hdr)
            for c in range(1, 6):
                blank = QTableWidgetItem("")
                self.bios_table.setItem(row_idx, c, blank)
            self.bios_table.setSpan(row_idx, 0, 1, 6)
            row_idx += 1

            for e in entries:
                self.bios_table.setSpan(row_idx, 0, 1, 1)
                fn_item = QTableWidgetItem(f"    {e.filename}")
                fn_item.setToolTip(f"{e.filename}\n{e.description}")
                st_item = QTableWidgetItem(e.status)
                st_item.setData(Qt.UserRole + 1, tone_map.get(e.status, "muted"))
                req_txt = "—" if e.required is None else ("Required" if e.required else "Optional")
                req_item = QTableWidgetItem(req_txt)
                emu_item = QTableWidgetItem(e.emulator)
                exp_item = QTableWidgetItem(e.expected_md5)
                exp_item.setToolTip(e.expected_md5)
                act_item = QTableWidgetItem(e.actual_md5 or "—")
                act_item.setToolTip(str(e.actual_path or e.actual_md5 or ""))

                self.bios_table.setItem(row_idx, 0, fn_item)
                self.bios_table.setItem(row_idx, 1, st_item)
                self.bios_table.setItem(row_idx, 2, req_item)
                self.bios_table.setItem(row_idx, 3, emu_item)
                self.bios_table.setItem(row_idx, 4, exp_item)
                self.bios_table.setItem(row_idx, 5, act_item)
                row_idx += 1

    def _install_bios_from_dialog(self) -> None:
        src_str, _ = QFileDialog.getOpenFileName(
            self,
            "Select Local BIOS File or ZIP Archive",
            str(Path.home() / "Downloads"),
            "BIOS Files & Archives (*.zip *.bin *.rom *.img *.pce);;All Files (*.*)",
        )
        if not src_str:
            return
        src = Path(src_str)
        bios_dir = self._current_bios_dir()
        manifest_dir = Path(self.manifest_dir_input.text().strip() or DEFAULT_MANIFEST_DIR)

        try:
            candidates = inspect_bios_source(src)
        except Exception as exc:
            QMessageBox.warning(self, "BIOS Inspection Error", str(exc))
            return

        mismatches = [c for c in candidates if c.status == "mismatch" and c.requirement is not None]
        allow_override = False
        allow_replace_verified_ok = False
        if mismatches:
            details = "\n".join(
                f"  - {c.source_label} -> {c.requirement.filename}\n"
                f"    Expected MD5: {c.requirement.expected_md5_display()}\n"
                f"    Actual MD5:   {c.actual_md5}"
                for c in mismatches
                if c.requirement is not None
            )
            ans = QMessageBox.warning(
                self,
                "BIOS MD5 Hash Mismatch",
                "The following BIOS file(s) failed MD5 verification BEFORE copying:\n\n"
                f"{details}\n\n"
                "Refuse mismatched files (recommended), or click Yes to override and install them anyway?\n"
                "(Any existing BIOS file will be backed up as <name>.bak-YYYYMMDD-HHMMSS first.)",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            allow_override = ans == QMessageBox.Yes

            if allow_override:
                verified_conflicts = []
                for c in mismatches:
                    if c.requirement is None or c.requirement.md5_varies:
                        continue
                    existing = bios_dir / Path(c.requirement.filename)
                    if existing.is_file() and c.requirement.matches_md5(md5_file(existing)):
                        verified_conflicts.append(c.requirement.filename)
                if verified_conflicts:
                    ans2 = QMessageBox.warning(
                        self,
                        "Confirm Replacing Verified Good BIOS",
                        "The following existing BIOS file(s) CURRENTLY VERIFY AS OK:\n\n"
                        + "\n".join(f"  - {fn}" for fn in verified_conflicts)
                        + "\n\nAre you sure you want to back them up and replace them with mismatched files?",
                        QMessageBox.Yes | QMessageBox.No,
                        QMessageBox.No,
                    )
                    allow_replace_verified_ok = ans2 == QMessageBox.Yes

        res = install_bios_from_source(
            source_path=src,
            bios_dir=bios_dir,
            allow_mismatch_override=allow_override,
            allow_replace_verified_ok=allow_replace_verified_ok,
            manifest_dir=manifest_dir,
        )

        # Immediately update UI with re-scanned BIOS report
        if res.updated_report is not None:
            self._last_bios_report = res.updated_report
            self._render_bios_table()

        if res.installed and res.source_in_downloads:
            if res.source_fully_installed:
                prompt_text = (
                    f"Installed {len(res.installed)} BIOS file(s) from your Downloads folder:\n{src}\n\n"
                    "Send the source file in Downloads to the Windows Recycle Bin (logged in manifest CSV)?"
                )
            else:
                leftover = []
                if res.refused_mismatches or res.refused_verified_overwrite:
                    leftover.append(
                        f"{len(res.refused_mismatches) + len(res.refused_verified_overwrite)} refused mismatch(es)"
                    )
                if res.unrecognized:
                    leftover.append(f"{len(res.unrecognized)} unrecognized member(s)")
                if res.skipped_oversized:
                    leftover.append(f"{len(res.skipped_oversized)} oversized member(s)")
                prompt_text = (
                    f"Installed {len(res.installed)} BIOS file(s) from:\n{src}\n\n"
                    f"Note: this archive still contains {', '.join(leftover)} that were NOT installed.\n"
                    "Send the entire source archive in Downloads to the Windows Recycle Bin anyway?"
                )
            ans = QMessageBox.question(
                self,
                "Recycle Source File?",
                prompt_text,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if ans == QMessageBox.Yes:
                try:
                    recycle_bios_source(src, manifest_dir=manifest_dir)
                except Exception as exc:
                    QMessageBox.warning(self, "Recycle Failed", str(exc))

        missing_left = len(res.updated_report.missing_entries()) if res.updated_report else 0
        summary = (
            f"Installed: {len(res.installed)} · Backed up: {len(res.backups)} · "
            f"Skipped identical: {len(res.skipped_existing)} · "
            f"Refused mismatches: {len(res.refused_mismatches) + len(res.refused_verified_overwrite)} · "
            f"Remaining missing/wrong: {missing_left}"
        )
        if res.errors:
            QMessageBox.warning(self, "BIOS Install Finished with Errors", summary + "\n\n" + "\n".join(res.errors))
        elif not res.installed and not res.refused_mismatches:
            QMessageBox.information(self, "No Matching BIOS Found", f"No recognized BIOS files were found in:\n{src}")
        else:
            self.toast.show_toast(summary, tone="success" if res.installed else "warning")

    def _copy_missing_bios_text(self) -> None:
        if self._last_bios_report is None:
            self._scan_bios_folder(silent=True)
        if self._last_bios_report is None:
            return
        text = export_missing_text(self._last_bios_report)
        QApplication.clipboard().setText(text)
        self.toast.show_toast("Copied missing BIOS list to clipboard", tone="success")

    def _export_missing_bios_csv(self) -> None:
        if self._last_bios_report is None:
            self._scan_bios_folder(silent=True)
        if self._last_bios_report is None:
            return
        default_name = f"gamevault-missing-bios-{datetime.now().strftime('%Y%m%d')}.csv"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Missing BIOS List (CSV)",
            str(Path.home() / default_name),
            "CSV Files (*.csv);;All Files (*.*)",
        )
        if not out_path:
            return
        try:
            Path(out_path).write_text(export_missing_csv(self._last_bios_report), encoding="utf-8")
            self.toast.show_toast(f"Exported missing BIOS CSV to {Path(out_path).name}", tone="success")
        except OSError as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))

    # ------------------------------------------------------------------
    # Visual QA Demo Showcase Loader (--screenshot only)
    # ------------------------------------------------------------------
    def load_demo_showcase(self) -> None:
        """Populate representative in-memory UI state for visual QA without touching config or disk."""
        self.url_input.setText("https://myrient.erista.me/files/No-Intro/Nintendo%20-%20Switch/")
        self.scraped_items = [
            ScrapedItem(
                title="Super Mario Bros. Wonder (USA) (v1.0.1).nsp",
                url="https://example.invalid/files/SuperMarioWonder.nsp",
                item_type="direct_file",
                hoster="direct",
                direct_supported=True,
                detected_system="switch",
                file_kind="Base / File",
                size_hint="3.42 GB",
            ),
            ScrapedItem(
                title="Mario Kart 8 Deluxe (Update v3.0.3).nsp",
                url="https://pixeldrain.com/u/DemoUpdate1",
                item_type="hoster_mirror",
                hoster="pixeldrain",
                direct_supported=True,
                detected_system="switch",
                file_kind="Update",
                size_hint="1.18 GB",
            ),
            ScrapedItem(
                title="The Legend of Zelda - Tears of the Kingdom (NSP)",
                url="https://example.invalid/games/zelda-totk/",
                item_type="game_page",
                hoster="page",
                direct_supported=False,
                detected_system="switch",
                file_kind="Game Page",
                size_hint="—",
            ),
            ScrapedItem(
                title="Metroid Dread - Booster Course Archive.zip",
                url="https://gofile.io/d/DemoGofile1",
                item_type="hoster_mirror",
                hoster="gofile",
                direct_supported=True,
                detected_system="switch",
                file_kind="Archive",
                size_hint="4.15 GB",
            ),
            ScrapedItem(
                title="Xenoblade Chronicles 3 - DLC Pack (1Fichier Mirror)",
                url="https://1fichier.com/?demomirror",
                item_type="hoster_mirror",
                hoster="1fichier",
                direct_supported=False,
                detected_system="switch",
                file_kind="DLC",
                size_hint="2.04 GB",
            ),
            ScrapedItem(
                title="Demon's Souls (USA) (PS3).pkg",
                url="https://archive.org/download/demo/DemonsSouls.pkg",
                item_type="hoster_mirror",
                hoster="archive.org",
                direct_supported=True,
                detected_system="ps3",
                file_kind="Base / File",
                size_hint="7.84 GB",
            ),
        ]
        self._render_scrape_table()
        if self.results_table.rowCount() > 0:
            self.results_table.selectRow(0)
        self.scrape_status.setText("Found 6 link(s) (4 direct-ready). Double-click a row to download or drill into a page.")
        self.download_banner.start("Downloading Super Mario Bros. Wonder (USA) (v1.0.1).nsp")
        self.download_banner.update_progress(64, "64% · 2.19 GB / 3.42 GB · 28.4 MB/s · ~44s left", indeterminate=False)

        demo_report = AuditReport(
            target_path=Path(r"C:\Games\GameVault\_quarantine\Super_Mario_Bros_Wonder"),
            system_id="switch",
            verdict="WARN",
            defender_status="Clean (0 threats)",
            vt_status="Checked 2 file(s), 0 flagged",
            structure_matched="Direct Nintendo Switch file(s)",
            junk_files=[Path(r"C:\Games\GameVault\_quarantine\Super_Mario_Bros_Wonder\Visit_Site.url")],
            total_files=4,
            total_bytes=3_672_004_608,
            findings=[
                AuditFinding("PASS", "Malware", "Windows Defender scan completed: 0 threats detected.", "Super_Mario_Bros_Wonder"),
                AuditFinding("PASS", "Header", "Authentic PFS0 magic signature verified at offset 0x0000.", "SuperMarioWonder.nsp"),
                AuditFinding("PASS", "Structure", "Found 2 valid Nintendo Switch file(s) (largest: SuperMarioWonder.nsp, 3,420.0 MB).", "SuperMarioWonder.nsp"),
                AuditFinding("WARNING", "Junk", "Site spam / shortcut file ('Visit_Site.url') — not part of the game.", "Visit_Site.url"),
                AuditFinding("INFO", "Malware", "VirusTotal: 0 / 72 engines flagged SHA-256 hash.", "SuperMarioWonder.nsp"),
            ],
        )
        self._display_audit_report(demo_report)

        self._vault_demo_mode = True
        now_ts = time.time()
        self._quarantine_entries = [
            VaultEntry("Super_Mario_Bros_Wonder", "Quarantine Staging", Path("C:/Games/GameVault/_quarantine/Super_Mario_Bros_Wonder"), 4, 3_672_004_608, now_ts - 300, "switch", "quarantine"),
            VaultEntry("Metroid_Prime_Remastered", "Quarantine Staging", Path("C:/Games/GameVault/_quarantine/Metroid_Prime_Remastered"), 2, 7_194_070_220, now_ts - 3600, "switch", "quarantine"),
            VaultEntry("Burnout_3_Takedown", "Quarantine Staging", Path("C:/Games/GameVault/_quarantine/Burnout_3_Takedown"), 3, 2_899_102_924, now_ts - 7200, "ps2", "quarantine"),
        ]
        self._library_entries = [
            VaultEntry("Zelda_Tears_of_the_Kingdom", "Nintendo Switch", Path("C:/Games/GameVault/switch/Zelda_Tears_of_the_Kingdom"), 3, 17_482_100_000, now_ts - 86400, "switch", "library"),
            VaultEntry("Gran_Turismo_4", "PlayStation 2", Path("C:/Games/GameVault/ps2/Gran_Turismo_4"), 1, 5_153_960_755, now_ts - 172800, "ps2", "library"),
            VaultEntry("Mario_Kart_8_Deluxe", "Nintendo Switch", Path("C:/Games/GameVault/switch/Mario_Kart_8_Deluxe"), 2, 11_489_000_000, now_ts - 259200, "switch", "library"),
        ]
        self._render_vault_table()
        if self.vault_table.rowCount() > 0:
            self.vault_table.selectRow(0)


def main(initial_audit_path: Optional[str] = None) -> int:
    _set_windows_app_id()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyle(AppProxyStyle())
    _apply_app_metadata_and_icon(app)
    win = GameVaultScoutWindow(initial_audit_path=initial_audit_path, persist_state=True)
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
