from __future__ import annotations

import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import unquote, urlparse

from PySide6.QtCore import QThread, Signal

from app_paths import get_app_root, program_on_path
from scraper import ScrapedItem, UniversalGameScraper
from security_audit import AuditReport, GameSecurityAuditor
from site_profiles import AdaptiveHostController, RobotsPolicyCache, SiteProfileManager


def safe_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return cleaned or "download.bin"


def find_7z_executable() -> Optional[str]:
    """Locate 7z CLI binary across PATH, bundled tools, and standard Windows install paths."""
    on_path = program_on_path("7z")
    if on_path:
        return on_path
    candidates = [
        get_app_root() / "tools" / "7z.exe",
        Path(r"C:\Program Files\7-Zip\7z.exe"),
        Path(r"C:\Program Files (x86)\7-Zip\7z.exe"),
    ]
    for cand in candidates:
        if cand.exists():
            return str(cand)
    return None


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> Path:
    """Extract a ZIP archive while strictly blocking Zip-Slip path traversal."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            target_path = (dest_resolved / member.filename).resolve()
            if not target_path.is_relative_to(dest_resolved):
                raise RuntimeError(f"Blocked Zip-Slip path traversal in archive: {member.filename}")
        zf.extractall(dest_resolved)
    return dest_resolved


def try_extract_archive(archive_path: Path, dest_dir: Path) -> Optional[Path]:
    """Extract .zip natively, or .7z/.rar via 7z.exe if available on the system."""
    ext = archive_path.suffix.lower()
    if ext == ".zip":
        return safe_extract_zip(archive_path, dest_dir)

    if ext in {".7z", ".rar"}:
        seven_zip = find_7z_executable()
        if seven_zip:
            dest_dir.mkdir(parents=True, exist_ok=True)
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(
                [seven_zip, "x", "-y", f"-o{dest_dir}", str(archive_path)],
                check=True,
                capture_output=True,
                creationflags=creationflags,
            )
            return dest_dir
    return None


class DownloadAndAuditWorker(QThread):
    """
    Background worker that:
      1. Resolves direct URL
      2. Streams file into isolated _quarantine/<game>/ with HTTP Range resume
      3. Safely extracts archives (if zip / 7z available)
      4. Runs GameSecurityAuditor (Defender + Heuristics + Magic Bytes + System Structure)
    """

    status_changed = Signal(str)
    crawl_status_changed = Signal(str)
    progress_changed = Signal("qlonglong", "qlonglong")  # downloaded_bytes, total_bytes (int is 32-bit)
    audit_ready = Signal(object)         # AuditReport
    failed = Signal(str)

    def __init__(
        self,
        item: ScrapedItem,
        quarantine_root: Path,
        system_id: str,
        vt_api_key: str = "",
        run_defender: bool = True,
        auto_extract: bool = True,
        site_profiles: Optional[SiteProfileManager] = None,
        controller: Optional[AdaptiveHostController] = None,
        robots_cache: Optional[RobotsPolicyCache] = None,
    ) -> None:
        super().__init__()
        self.item = item
        self.quarantine_root = Path(quarantine_root)
        self.system_id = system_id
        self.vt_api_key = vt_api_key
        self.run_defender = run_defender
        self.auto_extract = auto_extract
        self.site_profiles = site_profiles or SiteProfileManager()
        self.controller = controller or AdaptiveHostController()
        self.robots_cache = robots_cache or RobotsPolicyCache()
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        scraper = UniversalGameScraper(
            site_profiles=self.site_profiles,
            controller=self.controller,
            robots_cache=self.robots_cache,
            status_cb=lambda msg: self.crawl_status_changed.emit(msg),
        )
        try:
            self.status_changed.emit(f"Resolving {self.item.hoster} link...")
            direct_url, extra_headers = scraper.resolve_direct_url(self.item)
            dl_profile = self.site_profiles.get_profile_for_url(direct_url)
            self.crawl_status_changed.emit(self.controller.format_status(direct_url, dl_profile))

            folder_name = safe_filename(Path(self.item.title).stem or self.item.title)[:80]
            stage_dir = self.quarantine_root / folder_name
            stage_dir.mkdir(parents=True, exist_ok=True)

            part_path = stage_dir / (safe_filename(self.item.title) + ".part")
            existing = part_path.stat().st_size if part_path.exists() else 0
            headers = dict(extra_headers or {})
            if existing > 0:
                headers["Range"] = f"bytes={existing}-"

            self.status_changed.emit("Downloading to quarantine...")
            with self.controller.acquire_download_slot(direct_url, dl_profile):
                resp = scraper.get(direct_url, stream=True, extra_headers=headers)

                final_name = self._resolve_filename(resp, direct_url, self.item.title)
                final_path = stage_dir / final_name

                resumed = resp.status_code == 206
                mode = "ab" if resumed else "wb"
                done = existing if resumed else 0
                clen = int(resp.headers.get("Content-Length", 0))
                total = (done + clen) if resumed else clen

                with open(part_path, mode) as f:
                    for chunk in resp.iter_content(chunk_size=256 * 1024):
                        if self._cancelled:
                            raise RuntimeError("Download cancelled.")
                        if not chunk:
                            continue
                        f.write(chunk)
                        done += len(chunk)
                        self.progress_changed.emit(done, total)

            os.replace(part_path, final_path)

            audit_target = stage_dir
            if self.auto_extract and final_path.suffix.lower() in {".zip", ".7z", ".rar"}:
                self.status_changed.emit(f"Safely extracting {final_path.name} in quarantine...")
                extracted = try_extract_archive(final_path, stage_dir / "extracted")
                if extracted:
                    audit_target = extracted

            self.status_changed.emit("Running Malware & System Structure Audit...")
            auditor = GameSecurityAuditor(vt_api_key=self.vt_api_key)
            report: AuditReport = auditor.audit(
                target=audit_target,
                system_id=self.system_id,
                run_defender=self.run_defender,
                log_cb=lambda msg: self.status_changed.emit(msg),
            )
            self.audit_ready.emit(report)

        except Exception as exc:
            self.failed.emit(str(exc))

    @staticmethod
    def _resolve_filename(resp, url: str, fallback: str) -> str:
        cd = resp.headers.get("Content-Disposition", "")
        m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', cd, re.IGNORECASE)
        if m:
            return safe_filename(unquote(m.group(1)))
        url_name = Path(urlparse(url).path).name
        if url_name and "." in url_name:
            return safe_filename(unquote(url_name))
        return safe_filename(fallback)


class StandaloneAuditWorker(QThread):
    status_changed = Signal(str)
    audit_ready = Signal(object)
    failed = Signal(str)

    def __init__(self, target: Path, system_id: str, vt_api_key: str = "", run_defender: bool = True) -> None:
        super().__init__()
        self.target = Path(target)
        self.system_id = system_id
        self.vt_api_key = vt_api_key
        self.run_defender = run_defender

    def run(self) -> None:
        try:
            auditor = GameSecurityAuditor(vt_api_key=self.vt_api_key)
            report = auditor.audit(
                target=self.target,
                system_id=self.system_id,
                run_defender=self.run_defender,
                log_cb=lambda msg: self.status_changed.emit(msg),
            )
            self.audit_ready.emit(report)
        except Exception as exc:
            self.failed.emit(str(exc))
