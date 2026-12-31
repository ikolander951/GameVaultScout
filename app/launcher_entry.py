from __future__ import annotations

import argparse
import ctypes
import os
import sys
import tempfile
import traceback
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from app_paths import APP_NAME, APP_VERSION, get_app_root, get_log_dir  # noqa: E402


def _ensure_qt_plugin_path() -> None:
    if os.environ.get("QT_PLUGIN_PATH"):
        return
    plugins_dir = get_app_root() / "runtime" / "Lib" / "site-packages" / "PySide6" / "plugins"
    if plugins_dir.is_dir():
        os.environ["QT_PLUGIN_PATH"] = str(plugins_dir)


def _setup_safe_streams_and_log() -> Path:
    log_dir = get_log_dir()
    log_file = log_dir / "app.log"
    try:
        if log_file.exists() and log_file.stat().st_size > 2 * 1024 * 1024:
            log_file.write_text("", encoding="utf-8")
    except OSError:
        pass

    if sys.stdout is None or sys.stderr is None:
        try:
            stream = open(log_file, "a", encoding="utf-8", buffering=1)
            if sys.stdout is None:
                sys.stdout = stream
            if sys.stderr is None:
                sys.stderr = stream
        except OSError:
            pass
    return log_file


def _show_native_error(title: str, message: str) -> None:
    if os.name == "nt":
        try:
            ctypes.windll.user32.MessageBoxW(None, message, title, 0x10)
            return
        except Exception:
            pass
    sys.stderr.write(f"{title}: {message}\n")


def _install_excepthook(log_file: Path) -> None:
    def _hook(exc_type, exc_value, exc_tb) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        try:
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write("\n--- Unhandled Exception ---\n")
                fh.write(tb_text)
        except OSError:
            pass
        _show_native_error(
            f"{APP_NAME} Error",
            f"An unexpected error occurred:\n\n{exc_value}\n\nDetails were saved to:\n{log_file}",
        )

    sys.excepthook = _hook


def _run_self_test() -> int:
    # 1. Verify all required runtime & UI imports
    import hashlib  # noqa: F401
    import ssl  # noqa: F401
    import urllib.request  # noqa: F401

    import PySide6.QtCore  # noqa: F401
    import PySide6.QtGui  # noqa: F401
    import PySide6.QtWidgets  # noqa: F401
    import bs4  # noqa: F401
    import certifi
    import curl_cffi  # noqa: F401
    import curl_cffi.requests
    import darkdetect  # noqa: F401

    import app
    import downloader  # noqa: F401
    import scraper  # noqa: F401
    import security_audit
    import system_profiles  # noqa: F401
    import ui_icons  # noqa: F401
    import ui_theme  # noqa: F401
    import ui_widgets

    # 2. Verify certifi CA bundle exists
    ca_path = Path(certifi.where())
    assert ca_path.is_file(), f"Missing certifi CA bundle: {ca_path}"

    # 3. Verify curl_cffi impersonated Session initialization & teardown
    sess = curl_cffi.requests.Session(impersonate="chrome")
    sess.close()

    # 4. Verify GameSecurityAuditor on spoofed PE and valid Switch NSP
    auditor = security_audit.GameSecurityAuditor()
    with tempfile.TemporaryDirectory(prefix="gvs_selftest_") as tmp:
        tmp_dir = Path(tmp)

        bad_dir = tmp_dir / "bad_game"
        bad_dir.mkdir()
        spoof_file = bad_dir / "game.nsp.exe"
        spoof_file.write_bytes(b"MZ\x90\x00" + b"\x00" * 1024)
        bad_report = auditor.audit(bad_dir, system_id="switch", run_defender=False)
        assert bad_report.verdict == "BLOCK", f"Expected BLOCK verdict, got {bad_report.verdict}"
        assert any(f.severity == "CRITICAL" for f in bad_report.findings), "Expected CRITICAL finding on spoofed PE"

        good_dir = tmp_dir / "good_game"
        good_dir.mkdir()
        valid_nsp = good_dir / "SampleGame.nsp"
        valid_nsp.write_bytes(b"PFS0" + b"\x00" * (2 * 1024 * 1024 + 512))
        good_report = auditor.audit(good_dir, system_id="switch", run_defender=False)
        assert good_report.verdict == "PASS", f"Expected PASS verdict, got {good_report.verdict}: {good_report.findings}"

    # 5. Verify the parts the Mods, My Games and Legal Sources pages need survived the build
    import lzma  # noqa: F401

    from PySide6.QtGui import QImageReader

    from mods import catalogue
    from sources import registry

    pictures = {bytes(fmt.data()).decode() for fmt in QImageReader.supportedImageFormats()}
    assert {"png", "jpg", "webp"} <= pictures, f"Missing picture formats, got {sorted(pictures)}"
    assert catalogue.load_catalogue()[0], "Mod catalogue is empty"
    registry.load_registry()  # raises if the source list is missing or was changed

    # 6. Verify Qt GUI window initialization, icon, every page, NavRail, themes, and demo showcase
    from PySide6.QtWidgets import QApplication

    qt_app = QApplication.instance() or QApplication(["GameVaultScout"])
    qt_app.setStyle(ui_widgets.AppProxyStyle())
    app._apply_app_metadata_and_icon(qt_app)
    win = app.GameVaultScoutWindow(persist_state=False)
    assert APP_NAME in win.windowTitle(), f"Unexpected window title: {win.windowTitle()}"
    assert not win.windowIcon().isNull(), "Window icon must not be null"
    expected_pages = len(ui_widgets.NAV_PAGES)
    assert win.pages.count() == expected_pages, f"Expected {expected_pages} pages, got {win.pages.count()}"
    assert win.nav_rail is not None, "NavRail must exist"
    assert win.menuBar() is not None and len(win.menuBar().actions()) >= 4, "Menu bar missing expected menus"

    win.apply_theme("dark", save=False)
    qt_app.processEvents()
    win.apply_theme("light", save=False)
    qt_app.processEvents()
    for index in range(expected_pages):
        win._switch_page(index)
        qt_app.processEvents()
    win.load_demo_showcase()
    assert win.results_table.rowCount() >= 5, "Demo showcase must populate Scout table"
    assert win.findings_table.rowCount() >= 4, "Demo showcase must populate Auditor findings"
    assert win.vault_table.rowCount() >= 2, "Demo showcase must populate Vault table"

    qt_app.processEvents()
    win.close()
    qt_app.processEvents()

    print("SELF_TEST_OK", flush=True)
    return 0


def _run_screenshot_capture(out_dir: Path) -> int:
    from PySide6.QtCore import QEventLoop, QTimer
    from PySide6.QtWidgets import QApplication

    import app
    import ui_widgets

    out_dir.mkdir(parents=True, exist_ok=True)
    qt_app = QApplication.instance() or QApplication(["GameVaultScout"])
    qt_app.setStyle(ui_widgets.AppProxyStyle())
    app._apply_app_metadata_and_icon(qt_app)

    def _pump(ms: int = 160) -> None:
        loop = QEventLoop()
        QTimer.singleShot(ms, loop.quit)
        loop.exec()
        qt_app.processEvents()

    win = app.GameVaultScoutWindow(persist_state=False)
    win.resize(1240, 800)
    win.load_demo_showcase()
    win.show()
    _pump(220)

    names = [title.lower().replace("&", "and").replace(" ", "_") for _icon, title in ui_widgets.NAV_PAGES]
    captures = [
        (theme, index, f"{number:02d}_{names[index]}_{theme}.png")
        for number, (theme, index) in enumerate(
            ((theme, index) for theme in ("dark", "light") for index in range(len(names))), start=1
        )
    ]
    current_theme = None
    for theme_mode, page_idx, fname in captures:
        if theme_mode != current_theme:
            win.apply_theme(theme_mode, save=False)
            current_theme = theme_mode
            _pump(180)
        win._switch_page(page_idx)
        _pump(180)
        pm = win.grab()
        pm.save(str(out_dir / fname), "PNG")

    win.close()
    qt_app.processEvents()
    print("SCREENSHOTS_OK", flush=True)
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="GameVaultScout", add_help=True)
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test suite and exit")
    parser.add_argument("--screenshot", dest="screenshot_dir", default="", help="Render UI screenshots to folder and exit")
    parser.add_argument("--audit", dest="audit_path", default="", help="Open Auditor tab pre-loaded with a folder or file")
    parser.add_argument("target", nargs="?", default="", help="Optional folder or file to audit")
    return parser.parse_args(argv)


def main_entry(argv: list[str] | None = None) -> int:
    _ensure_qt_plugin_path()
    log_file = _setup_safe_streams_and_log()
    _install_excepthook(log_file)

    args = parse_args(sys.argv[1:] if argv is None else argv)

    if args.version:
        print(f"{APP_NAME} {APP_VERSION}", flush=True)
        return 0

    if args.self_test:
        try:
            return _run_self_test()
        except Exception as exc:
            tb_text = traceback.format_exc()
            try:
                with open(log_file, "a", encoding="utf-8") as fh:
                    fh.write("\n--- Self-Test Failure ---\n")
                    fh.write(tb_text)
            except OSError:
                pass
            sys.stderr.write(f"SELF_TEST_FAILED: {exc}\n{tb_text}\n")
            return 1

    if args.screenshot_dir:
        try:
            return _run_screenshot_capture(Path(args.screenshot_dir))
        except Exception as exc:
            tb_text = traceback.format_exc()
            sys.stderr.write(f"SCREENSHOT_FAILED: {exc}\n{tb_text}\n")
            return 1

    initial_audit = args.audit_path or args.target or None

    try:
        import app
        return app.main(initial_audit_path=initial_audit)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
    except Exception as exc:
        tb_text = traceback.format_exc()
        try:
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write("\n--- Startup Failure ---\n")
                fh.write(tb_text)
        except OSError:
            pass
        _show_native_error(
            f"{APP_NAME} Failed to Start",
            f"{exc}\n\nCheck log file for details:\n{log_file}",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main_entry())
