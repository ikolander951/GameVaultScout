from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import threading
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from app_paths import get_data_dir
from downloader import safe_filename, try_extract_archive
from library_sorter import PROVENANCE_FILENAME
from security_audit import AuditReport, GameSecurityAuditor

from .configurable import ConfigurableSource, DownloadableFile, SourceItem
from .gate import AllowlistGate, DownloadNotPermitted, GatedSession, SourceNotAllowedError
from .registry import SourceRegistry

STATE_QUEUED = "queued"
STATE_DOWNLOADING = "downloading"
STATE_PAUSED = "paused"
STATE_VERIFYING = "verifying"
STATE_DONE = "done"
STATE_FAILED = "failed"

VALID_QUEUE_STATES = frozenset({
    STATE_QUEUED,
    STATE_DOWNLOADING,
    STATE_PAUSED,
    STATE_VERIFYING,
    STATE_DONE,
    STATE_FAILED,
})

_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)
_CD_FILENAME_RE = re.compile(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', re.IGNORECASE)


class DownloadVerificationError(RuntimeError):
    """Raised when a downloaded file fails checksum, content-type, or size checks."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _get_header_ci(headers: Optional[Mapping[str, str]], key: str) -> str:
    if not headers:
        return ""
    target = key.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return ""


def _close_response(resp: object) -> None:
    close_fn = getattr(resp, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _parse_content_range(header_value: str) -> Optional[tuple[int, int, Optional[int]]]:
    m = _CONTENT_RANGE_RE.match((header_value or "").strip())
    if not m:
        return None
    start = int(m.group(1))
    end = int(m.group(2))
    total = None if m.group(3) == "*" else int(m.group(3))
    if end < start:
        return None
    return start, end, total


def _is_html_content_type(content_type: str) -> bool:
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    return mime in ("text/html", "application/xhtml+xml")


def _resolve_download_filename(resp: object, final_url: str, fallback: str) -> str:
    headers = getattr(resp, "headers", {}) or {}
    cd = _get_header_ci(headers, "Content-Disposition")
    m = _CD_FILENAME_RE.search(cd)
    if m:
        return safe_filename(urllib.parse.unquote(m.group(1)))
    url_name = Path(urllib.parse.urlsplit(final_url).path).name
    if url_name and "." in url_name:
        return safe_filename(urllib.parse.unquote(url_name))
    return safe_filename(fallback)


def _hash_existing_file(path: Path, hashers: dict[str, Any]) -> int:
    total = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            total += len(chunk)
            for h in hashers.values():
                h.update(chunk)
    return total


def _write_provenance_json(
    stage_dir: Path,
    *,
    source_id: str,
    item_id: str,
    title: str,
    item_url: str,
    file_url: str,
    final_url: str,
    license_url: str,
    filename: str,
    size_bytes: int,
    sha256: str,
    checksums: Mapping[str, str],
    extra: Optional[Mapping[str, Any]] = None,
) -> Path:
    prov_path = stage_dir / PROVENANCE_FILENAME
    record: dict[str, Any] = {
        "source_id": source_id,
        "item_id": item_id,
        "title": title,
        "item_url": item_url,
        "file_url": file_url,
        "final_url": final_url,
        "license_url": license_url,
        "filename": filename,
        "size_bytes": int(size_bytes),
        "sha256": sha256,
        "checksums": dict(checksums),
        "timestamp": _utc_now_iso(),
    }
    if extra:
        record.update(dict(extra))
    tmp_path = prov_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp_path, prov_path)
    return prov_path


@dataclass
class QueueEntry:
    entry_id: str
    source_id: str
    item_id: str
    title: str
    item_url: str
    filename: str
    download_url: str
    license_url: str = ""
    expected_checksums: dict[str, str] = field(default_factory=dict)
    size_bytes: int = 0
    system_id: str = "generic"
    state: str = STATE_QUEUED
    bytes_downloaded: int = 0
    total_bytes: int = 0
    final_url: str = ""
    sha256: str = ""
    quarantine_path: str = ""
    provenance_path: str = ""
    audit_verdict: str = ""
    error: str = ""
    created_at: str = field(default_factory=_utc_now_iso)
    updated_at: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "source_id": self.source_id,
            "item_id": self.item_id,
            "title": self.title,
            "item_url": self.item_url,
            "filename": self.filename,
            "download_url": self.download_url,
            "license_url": self.license_url,
            "expected_checksums": dict(self.expected_checksums),
            "size_bytes": int(self.size_bytes),
            "system_id": self.system_id,
            "state": self.state,
            "bytes_downloaded": int(self.bytes_downloaded),
            "total_bytes": int(self.total_bytes),
            "final_url": self.final_url,
            "sha256": self.sha256,
            "quarantine_path": self.quarantine_path,
            "provenance_path": self.provenance_path,
            "audit_verdict": self.audit_verdict,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "QueueEntry":
        state = str(raw.get("state") or STATE_QUEUED)
        if state not in VALID_QUEUE_STATES:
            state = STATE_QUEUED
        # Any in-flight download interrupted by app exit resumes as queued
        if state in (STATE_DOWNLOADING, STATE_VERIFYING):
            state = STATE_QUEUED
        return cls(
            entry_id=str(raw.get("entry_id") or uuid.uuid4().hex[:12]),
            source_id=str(raw.get("source_id") or ""),
            item_id=str(raw.get("item_id") or ""),
            title=str(raw.get("title") or ""),
            item_url=str(raw.get("item_url") or ""),
            filename=str(raw.get("filename") or ""),
            download_url=str(raw.get("download_url") or ""),
            license_url=str(raw.get("license_url") or ""),
            expected_checksums={
                str(k).lower(): str(v).lower()
                for k, v in (raw.get("expected_checksums") or {}).items()
                if k and v
            },
            size_bytes=int(raw.get("size_bytes") or 0),
            system_id=str(raw.get("system_id") or "generic"),
            state=state,
            bytes_downloaded=int(raw.get("bytes_downloaded") or 0),
            total_bytes=int(raw.get("total_bytes") or 0),
            final_url=str(raw.get("final_url") or ""),
            sha256=str(raw.get("sha256") or ""),
            quarantine_path=str(raw.get("quarantine_path") or ""),
            provenance_path=str(raw.get("provenance_path") or ""),
            audit_verdict=str(raw.get("audit_verdict") or ""),
            error=str(raw.get("error") or ""),
            created_at=str(raw.get("created_at") or _utc_now_iso()),
            updated_at=str(raw.get("updated_at") or _utc_now_iso()),
        )


def get_default_queue_path() -> Path:
    return get_data_dir() / "source_queue.json"


class SourceDownloadQueue:
    """
    Persistent legal-source download queue.

    - Stores queue entries ONLY in source_queue.json (never source definitions).
    - Re-gates and re-filters every entry against the bundled registry at download start.
    - Streams into quarantine_dir/<safe title>/ with HTTP Range resume, SHA-256 + source-hash
      verification, size caps, text/html refusal, source.json provenance, extraction, and audit.
    """

    def __init__(
        self,
        registry: SourceRegistry,
        session: GatedSession,
        quarantine_root: Path,
        *,
        queue_path: Optional[Path] = None,
        auto_extract: bool = True,
        run_defender: bool = True,
        vt_api_key: str = "",
        auditor_factory: Optional[Callable[[str], GameSecurityAuditor]] = None,
    ) -> None:
        if not isinstance(session, GatedSession):
            raise TypeError("SourceDownloadQueue requires a GatedSession.")
        self.registry = registry
        self.session = session
        self.quarantine_root = Path(quarantine_root)
        self.queue_path = Path(queue_path) if queue_path is not None else get_default_queue_path()
        self.auto_extract = auto_extract
        self.run_defender = run_defender
        self.vt_api_key = vt_api_key
        self._auditor_factory = auditor_factory or (lambda key: GameSecurityAuditor(vt_api_key=key))

        self._lock = threading.RLock()
        self._pause_flags: dict[str, threading.Event] = {}
        self._cancel_flags: dict[str, threading.Event] = {}
        self._entries: list[QueueEntry] = []
        self._load()

    def _load(self) -> None:
        with self._lock:
            self._entries = []
            if not self.queue_path.is_file():
                return
            try:
                raw = json.loads(self.queue_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("entries"), list):
                    for item in raw["entries"]:
                        if isinstance(item, Mapping):
                            self._entries.append(QueueEntry.from_dict(item))
            except Exception:
                # Corrupted queue file should not crash startup
                self._entries = []

    def save(self) -> None:
        with self._lock:
            self.queue_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": 1,
                "entries": [e.to_dict() for e in self._entries],
            }
            tmp_path = self.queue_path.with_suffix(".json.tmp")
            tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp_path, self.queue_path)

    def list_entries(self) -> list[QueueEntry]:
        with self._lock:
            return [QueueEntry.from_dict(e.to_dict()) if False else e for e in list(self._entries)]

    def get_entry(self, entry_id: str) -> Optional[QueueEntry]:
        with self._lock:
            for e in self._entries:
                if e.entry_id == entry_id:
                    return e
            return None

    def enqueue(self, dl_file: DownloadableFile, *, system_id: str = "generic") -> QueueEntry:
        spec = self.registry.get(dl_file.source_id)
        if spec is None or not spec.enabled:
            raise SourceNotAllowedError(f"Source '{dl_file.source_id}' is unavailable or disabled.")
        if spec.kind == "feed_discovery_only" or not spec.allow_automated_download:
            raise DownloadNotPermitted(f"Source '{spec.id}' does not permit automated downloads.")
        # Gate before queueing
        self.session.gate.check(dl_file.item_url, spec.id)
        self.session.gate.check(dl_file.download_url, spec.id)

        entry = QueueEntry(
            entry_id=uuid.uuid4().hex[:12],
            source_id=dl_file.source_id,
            item_id=dl_file.item_id,
            title=dl_file.title,
            item_url=dl_file.item_url,
            filename=dl_file.filename,
            download_url=dl_file.download_url,
            license_url=dl_file.license_url,
            expected_checksums=dict(dl_file.checksums),
            size_bytes=int(dl_file.size_bytes),
            total_bytes=int(dl_file.size_bytes),
            system_id=system_id or "generic",
            state=STATE_QUEUED,
        )
        with self._lock:
            self._entries.append(entry)
            self.save()
        return entry

    def pause(self, entry_id: str) -> bool:
        with self._lock:
            entry = self.get_entry(entry_id)
            if entry is None:
                return False
            ev = self._pause_flags.setdefault(entry_id, threading.Event())
            ev.set()
            if entry.state in (STATE_QUEUED, STATE_DOWNLOADING):
                entry.state = STATE_PAUSED
                entry.updated_at = _utc_now_iso()
                self.save()
            return True

    def resume(self, entry_id: str) -> bool:
        with self._lock:
            entry = self.get_entry(entry_id)
            if entry is None:
                return False
            ev = self._pause_flags.get(entry_id)
            if ev is not None:
                ev.clear()
            if entry.state in (STATE_PAUSED, STATE_FAILED):
                entry.state = STATE_QUEUED
                entry.error = ""
                entry.updated_at = _utc_now_iso()
                self.save()
            return True

    def cancel(self, entry_id: str, *, delete_part: bool = True) -> bool:
        with self._lock:
            entry = self.get_entry(entry_id)
            if entry is None:
                return False
            ev = self._cancel_flags.setdefault(entry_id, threading.Event())
            ev.set()
            if delete_part:
                part_path = self._part_path_for(entry)
                if part_path.exists():
                    try:
                        part_path.unlink()
                    except OSError:
                        pass
            self._entries = [e for e in self._entries if e.entry_id != entry_id]
            self.save()
            return True

    def next_queued_entry(self) -> Optional[QueueEntry]:
        with self._lock:
            for e in self._entries:
                if e.state == STATE_QUEUED:
                    return e
            return None

    def _stage_dir_for(self, entry: QueueEntry) -> Path:
        folder_name = safe_filename(Path(entry.title).stem or entry.title or entry.item_id)[:80]
        return self.quarantine_root / folder_name

    def _part_path_for(self, entry: QueueEntry) -> Path:
        stage_dir = self._stage_dir_for(entry)
        base_name = safe_filename(entry.filename or entry.title or entry.item_id)
        return stage_dir / (base_name + ".part")

    def _reverify_before_download(self, entry: QueueEntry) -> DownloadableFile:
        """
        Re-gate and re-filter an entry at download start so a stale queue cannot
        bypass a later config change or revoked license.
        """
        spec = self.registry.get(entry.source_id)
        if spec is None or not spec.enabled:
            raise SourceNotAllowedError(f"Source '{entry.source_id}' is disabled or not in bundled registry.")
        if spec.kind == "feed_discovery_only" or not spec.allow_automated_download:
            raise DownloadNotPermitted(f"Source '{spec.id}' does not permit automated downloads.")

        self.session.gate.check(entry.item_url, spec.id)
        self.session.gate.check(entry.download_url, spec.id)

        source = ConfigurableSource(spec, self.session)
        recheck_item = SourceItem(
            source_id=spec.id,
            item_id=entry.item_id,
            title=entry.title,
            item_url=entry.item_url,
            license_url=entry.license_url,
            downloadable=True,
        )
        fresh_files = source.resolve(recheck_item)
        if not fresh_files:
            raise DownloadVerificationError(
                f"Item '{entry.title}' failed re-verification/license filter for '{spec.id}' at download time."
            )

        for candidate in fresh_files:
            if candidate.download_url == entry.download_url or candidate.filename == entry.filename:
                return candidate
        # For rotating tokenized links (e.g. PDRoms /?__df=), match when a single file is resolved
        if len(fresh_files) == 1:
            return fresh_files[0]
        raise DownloadVerificationError(
            f"Requested file '{entry.filename}' is no longer available in '{entry.title}'."
        )

    def process_entry(
        self,
        entry_id: str,
        *,
        progress_cb: Optional[Callable[[str, int, int], None]] = None,
        status_cb: Optional[Callable[[str, str], None]] = None,
    ) -> tuple[QueueEntry, Optional[AuditReport]]:
        """
        Execute download + verification + provenance + extraction + audit for one entry.
        """
        entry = self.get_entry(entry_id)
        if entry is None:
            raise KeyError(f"Queue entry not found: {entry_id}")

        with self._lock:
            pause_ev = self._pause_flags.setdefault(entry_id, threading.Event())
            cancel_ev = self._cancel_flags.setdefault(entry_id, threading.Event())
            pause_ev.clear()
            cancel_ev.clear()
            entry.state = STATE_DOWNLOADING
            entry.error = ""
            entry.updated_at = _utc_now_iso()
            self.save()

        part_path = self._part_path_for(entry)
        stage_dir = self._stage_dir_for(entry)

        try:
            if status_cb:
                status_cb(entry_id, "Re-verifying source policy & license...")
            fresh = self._reverify_before_download(entry)
            spec = self.registry.get(entry.source_id)
            assert spec is not None

            # Update authoritative fields from fresh resolve
            with self._lock:
                entry.download_url = fresh.download_url
                entry.license_url = fresh.license_url
                entry.expected_checksums = dict(fresh.checksums)
                if fresh.size_bytes > 0:
                    entry.size_bytes = fresh.size_bytes
                entry.updated_at = _utc_now_iso()
                self.save()

            if spec.max_file_size_bytes > 0 and fresh.size_bytes > spec.max_file_size_bytes:
                raise DownloadVerificationError(
                    f"File size ({fresh.size_bytes} bytes) exceeds cap ({spec.max_file_size_bytes} bytes) for '{spec.id}'."
                )

            stage_dir.mkdir(parents=True, exist_ok=True)
            profile = self.session.effective_profile(spec, fresh.download_url)

            final_url = fresh.download_url
            final_name = safe_filename(fresh.filename or entry.filename)
            computed_hashes: dict[str, str] = {}
            total_written = 0

            with self.session.controller.acquire_download_slot(fresh.download_url, profile):
                if status_cb:
                    status_cb(entry_id, "Streaming download to quarantine...")
                final_url, final_name, total_written, computed_hashes = self._stream_with_resume(
                    entry=entry,
                    download_url=fresh.download_url,
                    fallback_name=fresh.filename or entry.filename,
                    part_path=part_path,
                    max_file_size_bytes=spec.max_file_size_bytes,
                    expected_checksums=fresh.checksums,
                    request_headers=fresh.headers,
                    pause_ev=pause_ev,
                    cancel_ev=cancel_ev,
                    progress_cb=progress_cb,
                )

            # Check if paused or cancelled cleanly
            if cancel_ev.is_set():
                if part_path.exists():
                    part_path.unlink(missing_ok=True)
                return entry, None
            if pause_ev.is_set():
                with self._lock:
                    entry.state = STATE_PAUSED
                    entry.bytes_downloaded = total_written
                    entry.updated_at = _utc_now_iso()
                    self.save()
                return entry, None

            # Verify hashes
            with self._lock:
                entry.state = STATE_VERIFYING
                entry.updated_at = _utc_now_iso()
                self.save()

            if status_cb:
                status_cb(entry_id, "Verifying file integrity & checksums...")

            for algo, expected_hex in fresh.checksums.items():
                actual_hex = computed_hashes.get(algo.lower(), "")
                if not actual_hex or not hmac.compare_digest(actual_hex.lower(), expected_hex.lower()):
                    part_path.unlink(missing_ok=True)
                    raise DownloadVerificationError(
                        f"Checksum mismatch ({algo}): expected {expected_hex}, got {actual_hex or '<missing>'}. "
                        "Partial file deleted."
                    )

            sha256_hex = computed_hashes["sha256"]
            final_path = stage_dir / final_name
            os.replace(part_path, final_path)

            prov_path = _write_provenance_json(
                stage_dir,
                source_id=spec.id,
                item_id=entry.item_id,
                title=entry.title,
                item_url=entry.item_url,
                file_url=fresh.download_url,
                final_url=final_url,
                license_url=fresh.license_url,
                filename=final_path.name,
                size_bytes=total_written,
                sha256=sha256_hex,
                checksums={k: computed_hashes[k] for k in computed_hashes if k != "sha256"},
            )

            audit_target: Path = stage_dir
            # An arcade game is its zip: MAME reads it whole, so it stays packed
            if self.auto_extract and entry.system_id != "arcade" and final_path.suffix.lower() in {".zip", ".7z", ".rar"}:
                if status_cb:
                    status_cb(entry_id, f"Extracting {final_path.name} inside quarantine...")
                extracted = try_extract_archive(final_path, stage_dir / "extracted")
                if extracted is not None:
                    audit_target = extracted

            if status_cb:
                status_cb(entry_id, "Running security audit...")
            auditor = self._auditor_factory(self.vt_api_key)
            report = auditor.audit(
                target=audit_target,
                system_id=entry.system_id,
                run_defender=self.run_defender,
                log_cb=(lambda msg: status_cb(entry_id, msg)) if status_cb else None,
            )

            with self._lock:
                entry.state = STATE_DONE
                entry.filename = final_path.name
                entry.bytes_downloaded = total_written
                entry.total_bytes = total_written
                entry.final_url = final_url
                entry.sha256 = sha256_hex
                entry.quarantine_path = str(final_path)
                entry.provenance_path = str(prov_path)
                entry.audit_verdict = report.verdict
                entry.error = ""
                entry.updated_at = _utc_now_iso()
                self.save()
            return entry, report

        except Exception as exc:
            with self._lock:
                entry.state = STATE_FAILED
                entry.error = str(exc)
                entry.updated_at = _utc_now_iso()
                self.save()
            raise

    def _stream_with_resume(
        self,
        *,
        entry: QueueEntry,
        download_url: str,
        fallback_name: str,
        part_path: Path,
        max_file_size_bytes: int,
        expected_checksums: Mapping[str, str],
        request_headers: Mapping[str, str],
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        progress_cb: Optional[Callable[[str, int, int], None]],
    ) -> tuple[str, str, int, dict[str, str]]:
        existing = part_path.stat().st_size if part_path.exists() else 0
        extra_headers: dict[str, str] = dict(request_headers)
        if existing > 0:
            extra_headers["Range"] = f"bytes={existing}-"

        resp = self.session.get(
            download_url,
            entry.source_id,
            extra_headers=extra_headers or None,
            stream=True,
        )

        try:
            status_code = int(getattr(resp, "status_code", 200))
            headers = getattr(resp, "headers", {}) or {}
            final_url = str(getattr(resp, "url", "") or download_url)

            # Refuse HTML responses (login/interstitial/error pages masquerading as downloads)
            ctype = _get_header_ci(headers, "Content-Type")
            if _is_html_content_type(ctype):
                raise DownloadVerificationError(
                    f"Refused download response with Content-Type '{ctype}' (possible login or interstitial page)."
                )

            resumed = False
            if existing > 0 and status_code == 206:
                cr = _parse_content_range(_get_header_ci(headers, "Content-Range"))
                if cr is not None and cr[0] == existing:
                    resumed = True
                else:
                    # Invalid or mismatched Content-Range start -> restart cleanly from 0
                    _close_response(resp)
                    part_path.unlink(missing_ok=True)
                    return self._stream_with_resume(
                        entry=entry,
                        download_url=download_url,
                        fallback_name=fallback_name,
                        part_path=part_path,
                        max_file_size_bytes=max_file_size_bytes,
                        expected_checksums=expected_checksums,
                        request_headers=request_headers,
                        pause_ev=pause_ev,
                        cancel_ev=cancel_ev,
                        progress_cb=progress_cb,
                    )
            elif existing > 0 and status_code == 200:
                # Server ignored Range header -> restart cleanly from byte 0
                resumed = False
            elif status_code not in (200, 206):
                raise RuntimeError(f"Unexpected HTTP status {status_code} while downloading {download_url}")

            clen_str = _get_header_ci(headers, "Content-Length")
            try:
                clen = int(clen_str) if clen_str else 0
            except ValueError:
                clen = 0

            done = existing if resumed else 0
            if resumed:
                cr = _parse_content_range(_get_header_ci(headers, "Content-Range"))
                if cr is not None and cr[2] is not None:
                    total = cr[2]
                else:
                    total = (done + clen) if clen > 0 else 0
            else:
                total = clen

            if max_file_size_bytes > 0 and total > max_file_size_bytes:
                part_path.unlink(missing_ok=True)
                raise DownloadVerificationError(
                    f"Declared file size ({total} bytes) exceeds cap ({max_file_size_bytes} bytes)."
                )

            final_name = _resolve_download_filename(resp, final_url, fallback_name)

            # Initialize streaming hashers (always SHA-256 + any source-provided checksum algos)
            hashers: dict[str, Any] = {"sha256": hashlib.sha256()}
            for algo in expected_checksums:
                low = algo.lower()
                if low in ("md5", "sha1", "sha256") and low not in hashers:
                    hashers[low] = hashlib.new(low)

            if resumed and existing > 0:
                _hash_existing_file(part_path, hashers)

            mode = "ab" if resumed else "wb"
            with open(part_path, mode) as out_f:
                for chunk in resp.iter_content(chunk_size=256 * 1024):
                    if cancel_ev.is_set() or pause_ev.is_set():
                        break
                    if not chunk:
                        continue
                    done += len(chunk)
                    if max_file_size_bytes > 0 and done > max_file_size_bytes:
                        out_f.close()
                        part_path.unlink(missing_ok=True)
                        raise DownloadVerificationError(
                            f"Download exceeded configured size cap ({max_file_size_bytes} bytes); partial file deleted."
                        )
                    out_f.write(chunk)
                    for h in hashers.values():
                        h.update(chunk)
                    with self._lock:
                        entry.bytes_downloaded = done
                        entry.total_bytes = max(total, done)
                    if progress_cb:
                        progress_cb(entry.entry_id, done, max(total, done))

            digests = {algo: h.hexdigest().lower() for algo, h in hashers.items()}
            return final_url, final_name, done, digests
        finally:
            _close_response(resp)


def import_downloaded_file(
    local_file: Path,
    item: SourceItem,
    quarantine_root: Path,
    *,
    gate: Optional[AllowlistGate] = None,
    system_id: str = "generic",
    auto_extract: bool = True,
    run_defender: bool = True,
    vt_api_key: str = "",
    auditor_factory: Optional[Callable[[str], GameSecurityAuditor]] = None,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Path, Path, Path, AuditReport]:
    """
    Import a user-downloaded file (e.g. from itch.io browser download) into quarantine,
    record source.json provenance, extract if archive, and run GameSecurityAuditor.
    """
    src_file = Path(local_file).resolve()
    if not src_file.is_file():
        raise FileNotFoundError(f"Selected file does not exist: {src_file}")

    if gate is not None:
        gate.check(item.item_url, item.source_id)

    folder_name = safe_filename(Path(item.title).stem or item.title or item.item_id)[:80]
    stage_dir = Path(quarantine_root) / folder_name
    stage_dir.mkdir(parents=True, exist_ok=True)

    dest_file = stage_dir / safe_filename(src_file.name)
    if src_file != dest_file.resolve():
        shutil.copy2(src_file, dest_file)

    sha = hashlib.sha256()
    size_bytes = 0
    with open(dest_file, "rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            size_bytes += len(chunk)
            sha.update(chunk)

    prov_path = _write_provenance_json(
        stage_dir,
        source_id=item.source_id,
        item_id=item.item_id,
        title=item.title,
        item_url=item.item_url,
        file_url="",
        final_url=item.item_url,
        license_url=item.license_url,
        filename=dest_file.name,
        size_bytes=size_bytes,
        sha256=sha.hexdigest().lower(),
        checksums={},
        extra={"import_method": "browser_manual_import"},
    )

    audit_target: Path = stage_dir
    if auto_extract and system_id != "arcade" and dest_file.suffix.lower() in {".zip", ".7z", ".rar"}:
        if log_cb:
            log_cb(f"Extracting {dest_file.name} inside quarantine...")
        extracted = try_extract_archive(dest_file, stage_dir / "extracted")
        if extracted is not None:
            audit_target = extracted

    auditor = (auditor_factory or (lambda key: GameSecurityAuditor(vt_api_key=key)))(vt_api_key)
    report = auditor.audit(
        target=audit_target,
        system_id=system_id or "generic",
        run_defender=run_defender,
        log_cb=log_cb,
    )
    return stage_dir, dest_file, prov_path, report
