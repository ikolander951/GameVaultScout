from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app_paths import get_app_root
from library_sorter import (
    DEFAULT_MANIFEST_DIR,
    _verified_move_no_overwrite,
    append_manifest_row,
    get_manifest_path,
    send_to_recycle_bin,
    sha256_file,
)

DEFAULT_BIOS_DIR = r"C:\Emulation\bios"
MAX_BIOS_FILE_BYTES = 64 * 1024 * 1024  # 64 MB cap per candidate file / zip member

STATUS_OK = "OK"
STATUS_PRESENT_UNVERIFIABLE = "Present (not verifiable)"
STATUS_WRONG_HASH = "Wrong hash"
STATUS_MISSING = "Missing"
STATUS_UNKNOWN_EXTRA = "Unknown extra"

_IGNORED_OS_FILES = frozenset({"thumbs.db", ".ds_store", "desktop.ini"})


@dataclass(frozen=True)
class BiosRequirement:
    system_id: str
    system_name: str
    filename: str
    md5s: tuple[str, ...]
    required: bool
    emulator: str
    description: str = ""
    aliases: tuple[str, ...] = ()
    md5_varies: bool = False

    def matches_md5(self, digest: str) -> bool:
        if self.md5_varies:
            return True
        norm = (digest or "").strip().lower()
        return bool(norm) and norm in self.md5s

    def expected_md5_display(self) -> str:
        if self.md5_varies:
            return "(varies per dump)"
        return " / ".join(self.md5s)


@dataclass(frozen=True)
class BiosCatalog:
    schema_version: int
    verified_date: str
    sources: tuple[str, ...]
    notes: str
    requirements: tuple[BiosRequirement, ...]


@dataclass(frozen=True)
class BiosScanEntry:
    system_id: str
    system_name: str
    filename: str
    status: str  # "OK" | "Wrong hash" | "Missing" | "Unknown extra"
    required: Optional[bool]
    emulator: str
    expected_md5: str
    actual_md5: str = ""
    actual_path: Optional[Path] = None
    description: str = ""

    @property
    def is_problem(self) -> bool:
        return self.status not in (STATUS_OK, STATUS_PRESENT_UNVERIFIABLE)


@dataclass
class BiosScanReport:
    bios_dir: Path
    catalog: BiosCatalog
    entries: list[BiosScanEntry] = field(default_factory=list)

    def entries_filtered(self, only_problems: bool = False, query: str = "") -> list[BiosScanEntry]:
        q = (query or "").strip().lower()
        out: list[BiosScanEntry] = []
        for entry in self.entries:
            if only_problems and not entry.is_problem:
                continue
            if q and not (
                q in entry.system_name.lower()
                or q in entry.system_id.lower()
                or q in entry.filename.lower()
                or q in entry.emulator.lower()
                or q in entry.status.lower()
                or q in entry.expected_md5.lower()
                or q in entry.actual_md5.lower()
            ):
                continue
            out.append(entry)
        return out

    def grouped_by_system(
        self,
        only_problems: bool = False,
        query: str = "",
    ) -> list[tuple[str, str, list[BiosScanEntry]]]:
        order: list[tuple[str, str]] = []
        buckets: dict[str, list[BiosScanEntry]] = {}
        for entry in self.entries_filtered(only_problems=only_problems, query=query):
            if entry.system_id not in buckets:
                order.append((entry.system_id, entry.system_name))
                buckets[entry.system_id] = []
            buckets[entry.system_id].append(entry)
        return [(sid, sname, buckets[sid]) for sid, sname in order]

    def missing_entries(self, include_wrong_hash: bool = True) -> list[BiosScanEntry]:
        wanted = {STATUS_MISSING, STATUS_WRONG_HASH} if include_wrong_hash else {STATUS_MISSING}
        return [e for e in self.entries if e.status in wanted]

    def summary_counts(self) -> dict[str, int]:
        return {
            "ok": sum(1 for e in self.entries if e.status == STATUS_OK),
            "present_unverifiable": sum(1 for e in self.entries if e.status == STATUS_PRESENT_UNVERIFIABLE),
            "wrong_hash": sum(1 for e in self.entries if e.status == STATUS_WRONG_HASH),
            "missing": sum(1 for e in self.entries if e.status == STATUS_MISSING),
            "unknown_extra": sum(1 for e in self.entries if e.status == STATUS_UNKNOWN_EXTRA),
            "problems": sum(1 for e in self.entries if e.is_problem),
            "total": len(self.entries),
        }


@dataclass(frozen=True)
class BiosCandidate:
    source_label: str
    archive_member: Optional[str]  # None for plain file, member path inside .zip for zip entries
    requirement: Optional[BiosRequirement]
    actual_md5: str
    size_bytes: int
    status: str  # "ok" | "mismatch" | "unrecognized" | "oversized"


@dataclass
class BiosInstallResult:
    source_path: Path
    installed: list[tuple[BiosRequirement, Path, str]] = field(default_factory=list)
    backups: list[tuple[BiosRequirement, Path, Path]] = field(default_factory=list)
    skipped_existing: list[tuple[BiosRequirement, Path]] = field(default_factory=list)
    refused_mismatches: list[BiosCandidate] = field(default_factory=list)
    refused_verified_overwrite: list[BiosCandidate] = field(default_factory=list)
    skipped_oversized: list[BiosCandidate] = field(default_factory=list)
    unrecognized: list[BiosCandidate] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    source_in_downloads: bool = False
    source_fully_installed: bool = False
    updated_report: Optional[BiosScanReport] = None


def get_bios_requirements_path() -> Path:
    here = Path(__file__).resolve().parent / "data" / "bios_requirements.json"
    if here.is_file():
        return here
    alt = get_app_root() / "app" / "data" / "bios_requirements.json"
    if alt.is_file():
        return alt
    return here


def load_bios_catalog(json_path: Optional[Path] = None) -> BiosCatalog:
    path = Path(json_path) if json_path is not None else get_bios_requirements_path()
    raw = json.loads(path.read_text(encoding="utf-8"))

    reqs: list[BiosRequirement] = []
    for sys_obj in raw.get("systems") or []:
        sys_id = str(sys_obj.get("system_id") or "").strip().lower()
        sys_name = str(sys_obj.get("system_name") or sys_id).strip()
        for fobj in sys_obj.get("files") or []:
            fname = str(fobj.get("filename") or "").strip().replace("\\", "/")
            if not fname:
                continue
            md5_list = tuple(str(h).strip().lower() for h in (fobj.get("md5") or []) if str(h).strip())
            aliases = tuple(str(a).strip().replace("\\", "/") for a in (fobj.get("aliases") or []) if str(a).strip())
            reqs.append(
                BiosRequirement(
                    system_id=sys_id,
                    system_name=sys_name,
                    filename=fname,
                    md5s=md5_list,
                    required=bool(fobj.get("required", True)),
                    emulator=str(fobj.get("emulator") or "").strip(),
                    description=str(fobj.get("description") or "").strip(),
                    aliases=aliases,
                    md5_varies=bool(fobj.get("md5_varies", False)),
                )
            )

    return BiosCatalog(
        schema_version=int(raw.get("schema_version", 1)),
        verified_date=str(raw.get("verified_date") or "").strip(),
        sources=tuple(str(s).strip() for s in (raw.get("sources") or []) if str(s).strip()),
        notes=str(raw.get("notes") or "").strip(),
        requirements=tuple(reqs),
    )


def md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest().lower()


def md5_file(path: Path) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _norm_rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix().lower()


def scan_bios_directory(
    bios_dir: Path,
    catalog: Optional[BiosCatalog] = None,
) -> BiosScanReport:
    """Scan `bios_dir` and classify every BIOS file as OK, Wrong hash, Missing, or Unknown extra."""
    cat = catalog or load_bios_catalog()
    root = Path(bios_dir)

    disk_files_exact: dict[str, Path] = {}
    disk_files_lower: dict[str, list[str]] = {}
    if root.is_dir():
        for fp in sorted(root.rglob("*")):
            if not fp.is_file():
                continue
            if fp.name.lower() in _IGNORED_OS_FILES:
                continue
            exact_rel = fp.relative_to(root).as_posix()
            disk_files_exact[exact_rel] = fp
            disk_files_lower.setdefault(exact_rel.lower(), []).append(exact_rel)

    matched_exact_rels: set[str] = set()
    entries: list[BiosScanEntry] = []

    for req in cat.requirements:
        candidate_rels = [req.filename, *req.aliases]
        found_exact: Optional[str] = None
        for cand in candidate_rels:
            if cand in disk_files_exact:
                found_exact = cand
                break
            low_matches = disk_files_lower.get(cand.lower())
            if low_matches:
                found_exact = low_matches[0]
                break

        if found_exact is not None:
            matched_exact_rels.add(found_exact)
            fp = disk_files_exact[found_exact]
            actual = md5_file(fp)
            if req.md5_varies:
                status = STATUS_PRESENT_UNVERIFIABLE
            else:
                status = STATUS_OK if req.matches_md5(actual) else STATUS_WRONG_HASH
            entries.append(
                BiosScanEntry(
                    system_id=req.system_id,
                    system_name=req.system_name,
                    filename=req.filename,
                    status=status,
                    required=req.required,
                    emulator=req.emulator,
                    expected_md5=req.expected_md5_display(),
                    actual_md5=actual,
                    actual_path=fp,
                    description=req.description,
                )
            )
        else:
            entries.append(
                BiosScanEntry(
                    system_id=req.system_id,
                    system_name=req.system_name,
                    filename=req.filename,
                    status=STATUS_MISSING,
                    required=req.required,
                    emulator=req.emulator,
                    expected_md5=req.expected_md5_display(),
                    actual_md5="",
                    actual_path=None,
                    description=req.description,
                )
            )

    # Anything left on disk is Unknown extra (preserve exact case so two case-distinct files never collide)
    for exact_rel in sorted(disk_files_exact.keys()):
        if exact_rel in matched_exact_rels:
            continue
        fp = disk_files_exact[exact_rel]
        actual = md5_file(fp)
        entries.append(
            BiosScanEntry(
                system_id="extra",
                system_name="Unknown / Extra Files",
                filename=exact_rel,
                status=STATUS_UNKNOWN_EXTRA,
                required=None,
                emulator="—",
                expected_md5="—",
                actual_md5=actual,
                actual_path=fp,
                description="File in BIOS directory not listed in bios_requirements.json",
            )
        )

    return BiosScanReport(bios_dir=root, catalog=cat, entries=entries)


# ---------------------------------------------------------------------------
# Export Missing List (Plain Text & CSV)
# ---------------------------------------------------------------------------

def export_missing_text(report: BiosScanReport, include_wrong_hash: bool = True) -> str:
    missing = report.missing_entries(include_wrong_hash=include_wrong_hash)
    if not missing:
        return f"All BIOS files in {report.bios_dir} are OK (0 missing or mismatched)."

    lines: list[str] = [
        f"GameVault Scout — Missing / Problem BIOS List ({report.bios_dir})",
        f"Catalog verified: {report.catalog.verified_date}",
        "",
    ]
    current_sys = ""
    for e in missing:
        if e.system_name != current_sys:
            current_sys = e.system_name
            lines.append(f"[{e.system_name}]")
        req_tag = "Required" if e.required else "Optional"
        hash_info = f"Expected MD5: {e.expected_md5}"
        if e.status == STATUS_WRONG_HASH and e.actual_md5:
            hash_info += f" | Found MD5: {e.actual_md5}"
        lines.append(f"  - {e.filename} ({e.status}, {req_tag}) — {e.emulator} — {hash_info}")
    return "\n".join(lines) + "\n"


def export_missing_csv(report: BiosScanReport, include_wrong_hash: bool = True) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["system_id", "system_name", "filename", "status", "required", "expected_md5", "actual_md5", "emulator", "description"])
    for e in report.missing_entries(include_wrong_hash=include_wrong_hash):
        writer.writerow([
            e.system_id,
            e.system_name,
            e.filename,
            e.status,
            "required" if e.required else "optional",
            e.expected_md5,
            e.actual_md5,
            e.emulator,
            e.description,
        ])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Local File / ZIP BIOS Installer (verify MD5 BEFORE copying; never downloads)
# ---------------------------------------------------------------------------

def _match_requirement_for_candidate(
    candidate_name: str,
    actual_md5: str,
    catalog: BiosCatalog,
) -> tuple[Optional[BiosRequirement], str]:
    norm_path = candidate_name.replace("\\", "/").strip("/").lower()
    base_name = Path(norm_path).name.lower()

    # 1. Exact relative path / filename / alias match
    for req in catalog.requirements:
        targets = {
            req.filename.lower(),
            Path(req.filename).name.lower(),
            *(a.lower() for a in req.aliases),
            *(Path(a).name.lower() for a in req.aliases),
        }
        if norm_path in targets or base_name in targets:
            if req.matches_md5(actual_md5):
                return req, "ok"
            return req, "mismatch"

    # 2. Exact verified MD5 match (even if renamed by the user)
    for req in catalog.requirements:
        if not req.md5_varies and actual_md5 in req.md5s:
            return req, "ok"

    return None, "unrecognized"


def _is_safe_zip_member(member_name: str) -> bool:
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return False
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        return False
    if parts and parts[0].lower() == "__macosx":
        return False
    return True


def inspect_bios_source(
    source_path: Path,
    catalog: Optional[BiosCatalog] = None,
    max_file_bytes: int = MAX_BIOS_FILE_BYTES,
) -> list[BiosCandidate]:
    """Inspect a local file or .zip archive and verify MD5 hashes BEFORE copying anything."""
    cat = catalog or load_bios_catalog()
    src = Path(source_path)
    if not src.is_file():
        raise FileNotFoundError(f"BIOS source file not found: {src}")

    candidates: list[BiosCandidate] = []
    if src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if not _is_safe_zip_member(info.filename):
                    raise RuntimeError(f"Blocked unsafe path inside BIOS zip: {info.filename}")
                if Path(info.filename).name.lower() in _IGNORED_OS_FILES:
                    continue
                if info.file_size > max_file_bytes:
                    candidates.append(
                        BiosCandidate(
                            source_label=info.filename,
                            archive_member=info.filename,
                            requirement=None,
                            actual_md5="",
                            size_bytes=info.file_size,
                            status="oversized",
                        )
                    )
                    continue
                data = zf.read(info)
                digest = md5_bytes(data)
                req, status = _match_requirement_for_candidate(info.filename, digest, cat)
                candidates.append(
                    BiosCandidate(
                        source_label=info.filename,
                        archive_member=info.filename,
                        requirement=req,
                        actual_md5=digest,
                        size_bytes=len(data),
                        status=status,
                    )
                )
    else:
        file_size = src.stat().st_size
        if file_size > max_file_bytes:
            candidates.append(
                BiosCandidate(
                    source_label=src.name,
                    archive_member=None,
                    requirement=None,
                    actual_md5="",
                    size_bytes=file_size,
                    status="oversized",
                )
            )
        else:
            digest = md5_file(src)
            req, status = _match_requirement_for_candidate(src.name, digest, cat)
            candidates.append(
                BiosCandidate(
                    source_label=src.name,
                    archive_member=None,
                    requirement=req,
                    actual_md5=digest,
                    size_bytes=file_size,
                    status=status,
                )
            )
    return candidates


def get_user_downloads_dir() -> Path:
    userprofile = os.environ.get("USERPROFILE", "").strip()
    if userprofile:
        return Path(userprofile) / "Downloads"
    return Path.home() / "Downloads"


def is_in_downloads_folder(path: Path, downloads_dir: Optional[Path] = None) -> bool:
    dl_root = (Path(downloads_dir) if downloads_dir is not None else get_user_downloads_dir()).resolve()
    try:
        return Path(path).resolve().is_relative_to(dl_root)
    except Exception:
        return False


def _make_backup_path(dest: Path, now: datetime) -> Path:
    stamp = now.strftime("%Y%m%d-%H%M%S")
    base = dest.with_name(f"{dest.name}.bak-{stamp}")
    if not base.exists():
        return base
    counter = 2
    while True:
        cand = dest.with_name(f"{dest.name}.bak-{stamp}-{counter}")
        if not cand.exists():
            return cand
        counter += 1


def _write_bytes_no_overwrite(dest: Path, data: bytes) -> None:
    """Atomically create a new binary file without ever overwriting an existing destination."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(dest), flags, 0o644)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except Exception:
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def install_bios_from_source(
    source_path: Path,
    bios_dir: Path,
    catalog: Optional[BiosCatalog] = None,
    allow_mismatch_override: bool = False,
    allow_replace_verified_ok: bool = False,
    manifest_dir: Optional[Path] = Path(DEFAULT_MANIFEST_DIR),
    downloads_dir: Optional[Path] = None,
    now: Optional[datetime] = None,
    max_file_bytes: int = MAX_BIOS_FILE_BYTES,
) -> BiosInstallResult:
    """
    Verify MD5 hashes BEFORE copying BIOS files from a local file or .zip into `bios_dir`.
    - Refuses hash mismatches unless `allow_mismatch_override=True`.
    - Never silently overwrites an existing BIOS file:
      * Same MD5 -> skip.
      * Existing file currently verifies OK & incoming is a mismatch -> refuse unless `allow_replace_verified_ok=True`.
      * Otherwise back up existing file as `<name>.bak-YYYYMMDD-HHMMSS` and log `bios_backup` in the manifest CSV
        before writing the new file.
    - Immediately re-scans `bios_dir` and attaches `updated_report`.
    """
    cat = catalog or load_bios_catalog()
    src = Path(source_path)
    target_root = Path(bios_dir)
    result = BiosInstallResult(
        source_path=src,
        source_in_downloads=is_in_downloads_folder(src, downloads_dir=downloads_dir),
    )

    candidates = inspect_bios_source(src, catalog=cat, max_file_bytes=max_file_bytes)
    dt = now or datetime.now(timezone.utc)
    batch_ts = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    manifest_path = get_manifest_path(Path(manifest_dir), now=dt) if manifest_dir is not None else None

    zf_ctx = zipfile.ZipFile(src, "r") if src.suffix.lower() == ".zip" else None
    try:
        for cand in candidates:
            if cand.status == "oversized":
                result.skipped_oversized.append(cand)
                continue
            if cand.status == "unrecognized" or cand.requirement is None:
                result.unrecognized.append(cand)
                continue
            if cand.status == "mismatch" and not allow_mismatch_override:
                result.refused_mismatches.append(cand)
                continue

            req = cand.requirement
            dest = (target_root / Path(req.filename)).resolve()
            if not dest.is_relative_to(target_root.resolve()):
                result.errors.append(f"Refused unsafe destination path for {req.filename}")
                continue

            try:
                if zf_ctx is not None and cand.archive_member is not None:
                    info = zf_ctx.getinfo(cand.archive_member)
                    if info.file_size > max_file_bytes:
                        result.skipped_oversized.append(cand)
                        continue
                    raw = zf_ctx.read(info)
                    src_desc = f"{src}!{cand.archive_member}"
                else:
                    if src.stat().st_size > max_file_bytes:
                        result.skipped_oversized.append(cand)
                        continue
                    raw = src.read_bytes()
                    src_desc = str(src)

                # Double-check MD5 right before writing
                verify_md5 = md5_bytes(raw)
                incoming_matches = req.matches_md5(verify_md5)
                if not incoming_matches and not allow_mismatch_override:
                    result.refused_mismatches.append(cand)
                    continue

                # Never silently overwrite an existing BIOS file
                if dest.exists():
                    existing_md5 = md5_file(dest)
                    if existing_md5 == verify_md5:
                        result.skipped_existing.append((req, dest))
                        continue
                    existing_is_verified_ok = (not req.md5_varies) and req.matches_md5(existing_md5)
                    if existing_is_verified_ok and not incoming_matches and not allow_replace_verified_ok:
                        result.refused_verified_overwrite.append(cand)
                        continue

                    # Back up the existing file first and log it in the manifest CSV
                    existing_sha256 = sha256_file(dest)
                    backup_path = _make_backup_path(dest, dt)
                    _verified_move_no_overwrite(dest, backup_path, expected_sha256=existing_sha256)
                    if manifest_path is not None:
                        append_manifest_row(
                            manifest_path,
                            batch_ts,
                            "bios_backup",
                            str(dest),
                            str(backup_path),
                            existing_sha256,
                        )
                    result.backups.append((req, dest, backup_path))

                _write_bytes_no_overwrite(dest, raw)
                sha256_hex = hashlib.sha256(raw).hexdigest().lower()
                if manifest_path is not None:
                    append_manifest_row(
                        manifest_path,
                        batch_ts,
                        "bios_install",
                        src_desc,
                        str(dest),
                        sha256_hex,
                    )
                result.installed.append((req, dest, verify_md5))
            except Exception as exc:
                result.errors.append(f"Failed installing {req.filename}: {exc}")
    finally:
        if zf_ctx is not None:
            zf_ctx.close()

    result.source_fully_installed = bool(
        (result.installed or result.skipped_existing)
        and not result.refused_mismatches
        and not result.refused_verified_overwrite
        and not result.unrecognized
        and not result.skipped_oversized
        and not result.errors
    )

    # Immediately re-scan BIOS folder so callers have the up-to-date missing list
    result.updated_report = scan_bios_directory(target_root, catalog=cat)
    return result


def recycle_bios_source(
    source_path: Path,
    manifest_dir: Path = Path(DEFAULT_MANIFEST_DIR),
    recycle_fn: Callable[[Path], None] = send_to_recycle_bin,
    now: Optional[datetime] = None,
) -> Path:
    """Send a local BIOS source file/zip to the Windows Recycle Bin and log a manifest CSV row."""
    src = Path(source_path)
    digest = sha256_file(src) if src.is_file() else ""
    recycle_fn(src)
    dt = now or datetime.now(timezone.utc)
    ts = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    manifest_path = get_manifest_path(Path(manifest_dir), now=dt)
    append_manifest_row(manifest_path, ts, "recycle", str(src), "", digest)
    return manifest_path
