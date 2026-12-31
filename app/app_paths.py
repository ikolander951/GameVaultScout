from __future__ import annotations

import os
import shutil
from pathlib import Path

APP_NAME = "GameVault Scout"
APP_VERSION = "2.3.0"
APP_USER_MODEL_ID = "GameVault.Scout.2"
GITHUB_REPO = "ikolander951/GameVaultScout"
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASES_URL = f"https://github.com/{GITHUB_REPO}/releases"


def get_app_root() -> Path:
    env_root = os.environ.get("GAMEVAULT_APP_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    app_dir = Path(__file__).resolve().parent
    parent = app_dir.parent
    if (parent / "assets").exists() or (parent / "GameVaultScout.exe").exists():
        return parent
    return app_dir


def get_assets_dir() -> Path:
    return get_app_root() / "assets"


def program_on_path(name: str) -> str:
    """
    Full path of a program on PATH, or "". On Windows `shutil.which` looks in the current folder first,
    so a stray exe there could run in its place. This only looks in PATH's own full folders.
    """
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if folder and Path(folder).is_absolute():
            found = shutil.which(str(Path(folder) / name))
            if found:
                return found
    return ""


def is_portable_mode() -> bool:
    return (get_app_root() / "portable.flag").exists()


def _windows_roaming_dir() -> Path:
    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        return Path(appdata) / "GameVaultScout"
    return Path.home() / "AppData" / "Roaming" / "GameVaultScout"


def _windows_local_dir() -> Path:
    localappdata = os.environ.get("LOCALAPPDATA", "").strip()
    if localappdata:
        return Path(localappdata) / "GameVaultScout"
    return _windows_roaming_dir()


def get_data_dir() -> Path:
    if is_portable_mode():
        portable_data = get_app_root() / "data"
        try:
            portable_data.mkdir(parents=True, exist_ok=True)
            probe = portable_data / ".write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return portable_data
        except OSError:
            pass

    if os.name == "nt":
        data_dir = _windows_roaming_dir()
    else:
        data_dir = Path.home() / ".config" / "GameVaultScout"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def get_config_path() -> Path:
    data_dir = get_data_dir()
    cfg_path = data_dir / "config.json"
    if not cfg_path.exists():
        app_root = get_app_root()
        legacy_candidates = [
            app_root / "config.json",
            Path(__file__).resolve().parent / "config.json",
        ]
        for legacy in legacy_candidates:
            if legacy.exists() and legacy.resolve() != cfg_path.resolve():
                try:
                    shutil.copy2(legacy, cfg_path)
                except OSError:
                    pass
                break
    return cfg_path


def get_log_dir() -> Path:
    if is_portable_mode():
        log_dir = get_data_dir() / "logs"
    elif os.name == "nt":
        log_dir = _windows_local_dir() / "logs"
    else:
        log_dir = get_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir


def get_updates_dir() -> Path:
    if is_portable_mode():
        upd_dir = get_data_dir() / "updates"
    elif os.name == "nt":
        upd_dir = _windows_local_dir() / "updates"
    else:
        upd_dir = get_data_dir() / "updates"
    upd_dir.mkdir(parents=True, exist_ok=True)
    return upd_dir
