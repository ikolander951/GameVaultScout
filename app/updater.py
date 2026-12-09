from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

try:
    from PySide6.QtCore import QThread, Signal
except ImportError:  # pragma: no cover - allows pure-Python unit testing without Qt
    QThread = object  # type: ignore[misc,assignment]

    def Signal(*_args, **_kwargs):  # type: ignore[no-redef]
        return None

from app_paths import (
    APP_NAME,
    APP_VERSION,
    GITHUB_RELEASES_API,
    GITHUB_RELEASES_URL,
    get_updates_dir,
    is_portable_mode,
)

TRUSTED_DOWNLOAD_HOSTS = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}

_VERSION_RE = re.compile(r"^\s*[vV]?(\d+(?:\.\d+)*)(?:[-+._]([0-9A-Za-z.\-]+))?\s*$")
_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")


@dataclass(frozen=True)
class ReleaseAsset:
    name: str
    download_url: str
    size: int = 0
    sha256: str = ""
    content_type: str = ""


@dataclass(frozen=True)
class UpdateInfo:
    current_version: str
    latest_version: str
    tag_name: str
    title: str
    notes: str
    html_url: str
    published_at: str
    installer_asset: Optional[ReleaseAsset]
    portable_asset: Optional[ReleaseAsset]
    has_update: bool

    def preferred_asset(self, portable: Optional[bool] = None) -> Optional[ReleaseAsset]:
        use_portable = is_portable_mode() if portable is None else portable
        if use_portable and self.portable_asset is not None:
            return self.portable_asset
        return self.installer_asset or self.portable_asset


def parse_version(version_str: str) -> tuple[tuple[int, ...], bool, str]:
    """Parse a version tag into (numeric_parts, is_prerelease, prerelease_tag)."""
    cleaned = (version_str or "").strip()
    m = _VERSION_RE.match(cleaned)
    if not m:
        nums = tuple(int(p) for p in re.findall(r"\d+", cleaned))
        return (nums or (0,), False, "")
    nums = tuple(int(p) for p in m.group(1).split("."))
    pre = (m.group(2) or "").strip().lower()
    return (nums, bool(pre), pre)


def _version_sort_key(version_str: str) -> tuple[tuple[int, ...], int, str]:
    nums, is_pre, pre = parse_version(version_str)
    # Trim trailing zeros so 2.1 == 2.1.0
    trimmed = list(nums)
    while len(trimmed) > 1 and trimmed[-1] == 0:
        trimmed.pop()
    # Stable release (1) sorts higher than prerelease (0) for the same numeric version
    return (tuple(trimmed), 0 if is_pre else 1, pre)


def is_newer_version(latest: str, current: str = APP_VERSION) -> bool:
    """Return True if `latest` represents a strictly newer release than `current`."""
    lat_nums, lat_stable, lat_pre = _version_sort_key(latest)
    cur_nums, cur_stable, cur_pre = _version_sort_key(current)
    max_len = max(len(lat_nums), len(cur_nums))
    lat_pad = lat_nums + (0,) * (max_len - len(lat_nums))
    cur_pad = cur_nums + (0,) * (max_len - len(cur_nums))
    if lat_pad != cur_pad:
        return lat_pad > cur_pad
    if lat_stable != cur_stable:
        return lat_stable > cur_stable
    return lat_pre > cur_pre


def is_trusted_download_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host in TRUSTED_DOWNLOAD_HOSTS


def _extract_sha256_from_asset(asset_dict: dict, release_body: str = "") -> str:
    digest = str(asset_dict.get("digest") or "").strip()
    if digest.lower().startswith("sha256:"):
        cand = digest.split(":", 1)[1].strip().lower()
        if len(cand) == 64 and all(c in "0123456789abcdef" for c in cand):
            return cand

    asset_name = str(asset_dict.get("name") or "")
    if asset_name and release_body:
        for line in release_body.splitlines():
            if asset_name.lower() in line.lower():
                m = _SHA256_RE.search(line)
                if m:
                    return m.group(1).lower()
    return ""


def parse_github_release(payload: dict, current_version: str = APP_VERSION) -> UpdateInfo:
    """Parse a GitHub Releases API JSON response into an UpdateInfo object."""
    tag_name = str(payload.get("tag_name") or "").strip()
    latest_version = tag_name.lstrip("vV") or str(payload.get("name") or "").strip()
    title = str(payload.get("name") or tag_name or f"{APP_NAME} Update").strip()
    notes = str(payload.get("body") or "").strip()
    html_url = str(payload.get("html_url") or GITHUB_RELEASES_URL).strip()
    published_at = str(payload.get("published_at") or "").strip()

    installer_asset: Optional[ReleaseAsset] = None
    portable_asset: Optional[ReleaseAsset] = None

    raw_assets = payload.get("assets") or []
    if isinstance(raw_assets, list):
        for item in raw_assets:
            if not isinstance(item, dict):
                continue
            name = Path(str(item.get("name") or "")).name
            dl_url = str(item.get("browser_download_url") or "").strip()
            if not name or not dl_url or not is_trusted_download_url(dl_url):
                continue
            asset = ReleaseAsset(
                name=name,
                download_url=dl_url,
                size=int(item.get("size") or 0),
                sha256=_extract_sha256_from_asset(item, notes),
                content_type=str(item.get("content_type") or ""),
            )
            low = name.lower()
            if low.endswith(".exe"):
                if installer_asset is None or "setup" in low:
                    installer_asset = asset
            elif low.endswith(".zip") and "portable" in low:
                portable_asset = asset

    has_update = bool(latest_version) and is_newer_version(latest_version, current_version)
    return UpdateInfo(
        current_version=current_version,
        latest_version=latest_version,
        tag_name=tag_name or f"v{latest_version}",
        title=title,
        notes=notes,
        html_url=html_url,
        published_at=published_at,
        installer_asset=installer_asset,
        portable_asset=portable_asset,
        has_update=has_update,
    )


def _http_get_json(url: str, timeout: int = 15) -> dict:
    headers = {
        "User-Agent": f"GameVaultScout/{APP_VERSION}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RuntimeError("No published releases found on GitHub yet.") from exc
        if exc.code == 403:
            raise RuntimeError("GitHub API rate limit reached. Try again later.") from exc
        raise RuntimeError(f"GitHub returned HTTP {exc.code} while checking for updates.") from exc
    except Exception as primary_exc:
        # Fallback to curl_cffi if available (handles environments with custom Windows TLS stores)
        try:
            from curl_cffi import requests as cffi_requests

            resp = cffi_requests.get(url, headers=headers, timeout=timeout, impersonate="chrome")
            if resp.status_code == 404:
                raise RuntimeError("No published releases found on GitHub yet.")
            if resp.status_code == 403:
                raise RuntimeError("GitHub API rate limit reached. Try again later.")
            if resp.status_code >= 400:
                raise RuntimeError(f"GitHub returned HTTP {resp.status_code} while checking for updates.")
            return resp.json()
        except Exception:
            raise RuntimeError(f"Could not reach GitHub Releases: {primary_exc}") from primary_exc


def check_for_updates(
    current_version: str = APP_VERSION,
    api_url: str = GITHUB_RELEASES_API,
    timeout: int = 15,
) -> UpdateInfo:
    payload = _http_get_json(api_url, timeout=timeout)
    if not isinstance(payload, dict):
        raise RuntimeError("Unexpected response from GitHub Releases API.")
    return parse_github_release(payload, current_version=current_version)


def download_release_asset(
    asset: ReleaseAsset,
    dest_dir: Optional[Path] = None,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    timeout: int = 30,
) -> tuple[Path, str]:
    """Download a GitHub release asset safely and verify its SHA-256 checksum if known."""
    if not is_trusted_download_url(asset.download_url):
        raise RuntimeError(f"Blocked untrusted update download URL: {asset.download_url}")
    if not asset.sha256:
        raise RuntimeError(
            "Update has no published SHA-256 checksum, so it cannot be verified. "
            "Download it manually from GitHub Releases instead."
        )

    target_dir = Path(dest_dir) if dest_dir is not None else get_updates_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(asset.name).name
    final_path = target_dir / safe_name
    part_path = target_dir / f"{safe_name}.part"

    headers = {
        "User-Agent": f"GameVaultScout/{APP_VERSION}",
        "Accept": "application/octet-stream",
    }
    req = urllib.request.Request(asset.download_url, headers=headers, method="GET")

    hasher = hashlib.sha256()
    downloaded = 0
    total = asset.size

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            if final_url and not is_trusted_download_url(final_url):
                raise RuntimeError(f"Blocked redirect to untrusted host: {final_url}")
            cl_header = resp.headers.get("Content-Length")
            if cl_header and cl_header.isdigit():
                total = int(cl_header)

            with open(part_path, "wb") as out_f:
                while True:
                    if is_cancelled and is_cancelled():
                        raise InterruptedError("Update download cancelled.")
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    hasher.update(chunk)
                    downloaded += len(chunk)
                    if progress_cb:
                        progress_cb(downloaded, total, f"Downloading {safe_name}...")
    except Exception:
        part_path.unlink(missing_ok=True)
        raise

    computed_sha256 = hasher.hexdigest().lower()
    if not asset.sha256:
        part_path.unlink(missing_ok=True)
        raise RuntimeError(
            "Update has no published SHA-256 checksum, so it cannot be verified. "
            "Download it manually from GitHub Releases instead."
        )
    if computed_sha256 != asset.sha256.lower():
        part_path.unlink(missing_ok=True)
        raise RuntimeError(
            "Downloaded update failed SHA-256 integrity verification.\n"
            f"Expected: {asset.sha256.lower()}\n"
            f"Actual:   {computed_sha256}"
        )

    os.replace(part_path, final_path)
    if progress_cb:
        progress_cb(downloaded, total or downloaded, f"Verified {safe_name}")
    return final_path, computed_sha256


def launch_downloaded_update(file_path: Path) -> str:
    """Launch a downloaded Windows Setup installer or reveal a Portable ZIP in Explorer."""
    target = Path(file_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Downloaded update not found: {target}")

    if target.suffix.lower() == ".exe":
        if os.name == "nt":
            # os.startfile uses ShellExecuteW("open"), properly prompting Windows UAC for NSIS installers.
            os.startfile(str(target))  # type: ignore[attr-defined]
            return "installer_launched"
        subprocess.Popen([str(target)])
        return "installer_launched"

    # Portable ZIP or other archive: reveal in Explorer / file manager
    if os.name == "nt":
        subprocess.Popen(["explorer.exe", f"/select,{target}"])
    return "archive_revealed"


class UpdateCheckWorker(QThread):
    update_checked = Signal(object, bool)  # (UpdateInfo, manual)
    check_failed = Signal(str, bool)       # (error_message, manual)

    def __init__(self, manual: bool = False, current_version: str = APP_VERSION) -> None:
        super().__init__()
        self.manual = manual
        self.current_version = current_version

    def run(self) -> None:
        try:
            info = check_for_updates(current_version=self.current_version)
            self.update_checked.emit(info, self.manual)
        except Exception as exc:
            self.check_failed.emit(str(exc), self.manual)


class UpdateDownloadWorker(QThread):
    progress = Signal(int, int, str)       # (downloaded_bytes, total_bytes, status)
    finished_download = Signal(str, str)   # (file_path, sha256)
    failed = Signal(str)

    def __init__(self, asset: ReleaseAsset) -> None:
        super().__init__()
        self.asset = asset
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        try:
            file_path, digest = download_release_asset(
                self.asset,
                progress_cb=lambda dl, tot, msg: self.progress.emit(dl, tot, msg),
                is_cancelled=lambda: self._cancelled,
            )
            self.finished_download.emit(str(file_path), digest)
        except InterruptedError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            self.failed.emit(str(exc))
