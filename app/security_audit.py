from __future__ import annotations

import hashlib
import math
import os
import re
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

try:
    from curl_cffi import requests
except ImportError:
    import requests

from library_sorter import compute_target_fingerprints
from system_profiles import ARCHIVE_EXTENSIONS, SystemProfile, get_profile


DANGEROUS_EXTENSIONS: set[str] = {
    ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".scr", ".pif", ".com", ".cpl", ".reg", ".lnk",
    ".inf", ".sct", ".jar", ".dll", ".sys", ".ocx", ".drv", ".ahk",
}

ALWAYS_SUSPICIOUS_EXTENSIONS: set[str] = {
    ".vbs", ".vbe", ".hta", ".scr", ".pif", ".lnk", ".reg", ".sct", ".jse", ".wsf", ".wsh",
}

JUNK_EXTENSIONS: set[str] = {
    ".url", ".webloc", ".website", ".nfo", ".sfv", ".torrent",
}

SUSPICIOUS_FILENAMES: tuple[str, ...] = (
    "password.txt", "pass.txt", "readme_pass.txt", "get_password",
    "keygen", "activator", "crack_installer", "setup_downloader",
)


@dataclass
class AuditFinding:
    severity: str  # "CRITICAL" | "WARNING" | "INFO" | "PASS"
    category: str  # "Malware" | "Structure" | "Header" | "Heuristic" | "Junk"
    message: str
    file_path: str = ""


@dataclass
class AuditReport:
    target_path: Path
    system_id: str
    verdict: str = "PASS"  # "PASS" | "WARN" | "BLOCK"
    defender_status: str = "Not run"
    vt_status: str = "Skipped"
    structure_matched: str = ""
    findings: list[AuditFinding] = field(default_factory=list)
    junk_files: list[Path] = field(default_factory=list)
    total_files: int = 0
    total_bytes: int = 0
    # Resolved path -> SHA-256 of every audited file; filled in only when the verdict is PASS
    fingerprints: dict[str, str] = field(default_factory=dict)

    def add(self, severity: str, category: str, message: str, file_path: str = "") -> None:
        self.findings.append(AuditFinding(severity, category, message, file_path))

    def finalize(self) -> None:
        severities = {f.severity for f in self.findings}
        if "CRITICAL" in severities:
            self.verdict = "BLOCK"
        elif "WARNING" in severities:
            self.verdict = "WARN"
        else:
            self.verdict = "PASS"


class GameSecurityAuditor:
    """
    Multi-layer game download & folder auditor:
      1. Windows Defender CLI scan (MpCmdRun.exe -Scan -ScanType 3 -DisableRemediation)
      2. Optional VirusTotal SHA-256 hash reputation lookup (no file upload)
      3. Heuristic malware / double-extension / magic-byte spoofing checks
      4. System-specific folder & file structure validation
    """

    def __init__(self, vt_api_key: str = "") -> None:
        self.vt_api_key = vt_api_key.strip()

    def audit(
        self,
        target: Path,
        system_id: str,
        run_defender: bool = True,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> AuditReport:
        target = Path(target).resolve()
        profile = get_profile(system_id)
        report = AuditReport(target_path=target, system_id=system_id)

        if not target.exists():
            report.add("CRITICAL", "Structure", f"Target path does not exist: {target}")
            report.finalize()
            return report

        files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]
        report.total_files = len(files)
        report.total_bytes = sum(p.stat().st_size for p in files if p.exists())

        if not files:
            report.add("CRITICAL", "Structure", "Folder is completely empty — no game files found.")
            report.finalize()
            return report

        if log_cb:
            log_cb(f"Scanning {len(files)} file(s) against '{profile.name}' profile...")

        # Layer 1: Windows Defender
        if run_defender:
            self._run_windows_defender(target, report, log_cb)

        # Layer 2: Heuristics, double extensions, magic bytes, hidden traps
        self._run_heuristics(target, files, profile, report)

        # Layer 3: System folder structure validation
        self._validate_system_structure(target, files, profile, report)

        # Layer 4: Optional VirusTotal hash lookup on executables or flagged files
        if self.vt_api_key:
            self._run_virustotal_hashes(files, report, log_cb)

        report.finalize()
        if report.verdict == "PASS":
            if log_cb:
                log_cb("Recording SHA-256 of audited files...")
            report.fingerprints = compute_target_fingerprints(target)
        return report

    # ------------------------------------------------------------------
    # Layer 1: Windows Defender CLI
    # ------------------------------------------------------------------
    @staticmethod
    def find_mpcmdrun() -> Optional[Path]:
        if os.name != "nt":
            return None
        program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        platform_dir = program_data / "Microsoft" / "Windows Defender" / "Platform"
        if platform_dir.exists():
            versions = sorted(
                [p for p in platform_dir.iterdir() if p.is_dir()],
                key=lambda p: p.name,
                reverse=True,
            )
            for ver in versions:
                exe = ver / "MpCmdRun.exe"
                if exe.exists():
                    return exe
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        fallback = pf / "Windows Defender" / "MpCmdRun.exe"
        return fallback if fallback.exists() else None

    def _run_windows_defender(
        self,
        target: Path,
        report: AuditReport,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> None:
        mp = self.find_mpcmdrun()
        if not mp:
            report.defender_status = "Unavailable (MpCmdRun.exe not found)"
            report.add("INFO", "Malware", "Windows Defender CLI not found on this machine; relying on heuristic + header checks.")
            return

        if log_cb:
            log_cb("Running Windows Defender custom scan...")

        cmd = [str(mp), "-Scan", "-ScanType", "3", "-File", str(target), "-DisableRemediation"]
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                creationflags=creationflags,
            )
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 0:
                report.defender_status = "Clean (0 threats)"
                report.add("PASS", "Malware", "Windows Defender scan completed: 0 threats detected.")
            elif proc.returncode == 2:
                # Extract threat lines if present
                threats = [
                    line.strip()
                    for line in output.splitlines()
                    if any(k in line.lower() for k in ("threat", "detected", "list of", "found"))
                ]
                detail = " | ".join(threats[:5]) if threats else output.strip()[:300]
                report.defender_status = "THREAT DETECTED"
                report.add("CRITICAL", "Malware", f"Windows Defender flagged malware! {detail}", str(target))
            else:
                report.defender_status = f"Exit code {proc.returncode}"
                report.add("WARNING", "Malware", f"Windows Defender returned exit code {proc.returncode}: {output.strip()[:200]}")
        except subprocess.TimeoutExpired:
            report.defender_status = "Timed out"
            report.add("WARNING", "Malware", "Windows Defender scan timed out after 5 minutes.")
        except Exception as exc:
            report.defender_status = f"Error: {exc}"
            report.add("WARNING", "Malware", f"Could not run Windows Defender scan: {exc}")

    # ------------------------------------------------------------------
    # Layer 2: Heuristics, Double Extensions & Magic Bytes
    # ------------------------------------------------------------------
    def _run_heuristics(
        self,
        root: Path,
        files: list[Path],
        profile: SystemProfile,
        report: AuditReport,
    ) -> None:
        for fp in files:
            rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
            name_low = fp.name.lower()
            ext = fp.suffix.lower()
            suffixes = [s.lower() for s in fp.suffixes]
            size = fp.stat().st_size

            # 1. Double-extension spoof check (e.g., game.nsp.exe or readme.txt.vbs)
            if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_EXTENSIONS:
                prev_ext = suffixes[-2]
                if prev_ext not in {".part", ".tmp"}:
                    report.add(
                        "CRITICAL",
                        "Heuristic",
                        f"Double-extension disguise detected ('{''.join(suffixes[-2:])}') — classic malware trick.",
                        rel,
                    )

            # 2. Dangerous executable/script files inside console ROM folders
            if not profile.allow_windows_executables and ext in DANGEROUS_EXTENSIONS:
                report.add(
                    "CRITICAL",
                    "Heuristic",
                    f"Windows executable/script ('{ext}') inside a {profile.name} folder — console games NEVER need this.",
                    rel,
                )
            elif profile.allow_windows_executables and ext in ALWAYS_SUSPICIOUS_EXTENSIONS:
                report.add(
                    "CRITICAL",
                    "Heuristic",
                    f"High-risk script/shortcut ('{ext}') inside PC game folder.",
                    rel,
                )

            # 3. Suspicious password/dropper filenames
            if any(tok in name_low for tok in SUSPICIOUS_FILENAMES):
                report.add(
                    "WARNING",
                    "Heuristic",
                    f"Suspicious filename ('{fp.name}') commonly bundled with fake/password-locked malware archives.",
                    rel,
                )

            # 4. Junk / ad-link files
            if ext in JUNK_EXTENSIONS:
                report.junk_files.append(fp)
                report.add(
                    "WARNING",
                    "Junk",
                    f"Site spam / shortcut file ('{fp.name}') — not part of the game.",
                    rel,
                )

            # 5. Magic-byte spoofing check (PE executable disguised as a ROM/archive!)
            header = self._read_header(fp, 0x9000)
            if header.startswith(b"MZ") and ext not in {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv"}:
                report.add(
                    "CRITICAL",
                    "Header",
                    f"File claims to be '{ext}' but its raw header is a Windows PE executable (MZ)!",
                    rel,
                )
            if header.startswith((b"#!/", b"@echo off", b"powershell", b"WScript.")):
                report.add(
                    "CRITICAL",
                    "Header",
                    f"File '{fp.name}' contains an embedded shell/PowerShell/WScript payload.",
                    rel,
                )

            # 6. Verify authentic console magic headers where defined
            if ext in profile.magic_headers and size >= 512:
                checks = profile.magic_headers[ext]
                matched_any = False
                for offset, magic in checks:
                    if len(header) >= offset + len(magic) and header[offset : offset + len(magic)] == magic:
                        matched_any = True
                        break
                if not matched_any:
                    report.add(
                        "WARNING",
                        "Header",
                        f"'{fp.name}' does not match expected {profile.name} binary header for '{ext}' (may be corrupted, encrypted, or fake).",
                        rel,
                    )

            # An arcade set stays zipped, so look at the names inside it here
            if profile.id == "arcade" and ext == ".zip":
                self._check_arcade_zip(fp, rel, report)

            # 7. High-entropy check on unexpected scripts/small executables
            if profile.allow_windows_executables and ext == ".exe" and 0 < size < 5 * 1024 * 1024:
                ent = self._shannon_entropy(header[:4096])
                if ent > 7.4:
                    report.add(
                        "WARNING",
                        "Heuristic",
                        f"Small .exe ({size // 1024} KB) has very high entropy ({ent:.2f}) — possibly packed/obfuscated.",
                        rel,
                    )

    @staticmethod
    def _check_arcade_zip(fp: Path, rel: str, report: AuditReport) -> None:
        try:
            with zipfile.ZipFile(fp) as archive:
                names = [info.filename for info in archive.infolist() if not info.is_dir()]
                broken = archive.testzip()
        except (OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
            report.add("CRITICAL", "Structure", f"'{fp.name}' is not a readable zip ({exc}).", rel)
            return
        if broken:
            report.add("CRITICAL", "Structure", f"'{fp.name}' is damaged: '{broken}' fails its checksum.", rel)
        for name in names:
            if Path(name).suffix.lower() in DANGEROUS_EXTENSIONS:
                report.add(
                    "CRITICAL",
                    "Heuristic",
                    f"Windows executable/script ('{name}') inside an arcade game: arcade games never need this.",
                    rel,
                )

    # ------------------------------------------------------------------
    # Layer 3: System-Specific Folder Structure Validation
    # ------------------------------------------------------------------
    def _validate_system_structure(
        self,
        root: Path,
        files: list[Path],
        profile: SystemProfile,
        report: AuditReport,
    ) -> None:
        valid_game_files = [f for f in files if f.suffix.lower() in profile.valid_extensions]
        archive_files = [f for f in files if f.suffix.lower() in ARCHIVE_EXTENSIONS]

        # Check unpacked folder layouts first (e.g., PS3 JB Folder, Wii U Loadiine/WUP)
        matched_layout_name = ""
        if root.is_dir() and profile.folder_layouts:
            # Support one nested game subfolder inside root (e.g. root/BLUS30443/PS3_GAME/...)
            candidate_roots = [root] + [d for d in root.iterdir() if d.is_dir()]
            for cand in candidate_roots:
                for layout in profile.folder_layouts:
                    req_paths = layout.get("required_paths", ())
                    if all((cand / rp).exists() for rp in req_paths):
                        ok = True
                        if "required_ext_in_dir" in layout:
                            subdir, exts = layout["required_ext_in_dir"]
                            sub_path = cand / subdir
                            if not any(p.suffix.lower() in exts for p in sub_path.rglob("*") if p.is_file()):
                                ok = False
                        if "required_ext_any" in layout:
                            exts = layout["required_ext_any"]
                            if not any(p.suffix.lower() in exts for p in cand.rglob("*") if p.is_file()):
                                ok = False
                        if ok:
                            matched_layout_name = layout["name"]
                            break
                if matched_layout_name:
                    break

        if matched_layout_name:
            report.structure_matched = matched_layout_name
            report.add("PASS", "Structure", f"Matches authentic '{matched_layout_name}' directory layout.")
        elif valid_game_files:
            report.structure_matched = f"Direct {profile.name} file(s)"
            # Check realistic size for main ROM file
            largest = max(valid_game_files, key=lambda p: p.stat().st_size)
            largest_size = largest.stat().st_size
            if largest_size < profile.min_rom_bytes:
                report.add(
                    "WARNING",
                    "Structure",
                    f"Largest game file '{largest.name}' is only {largest_size / 1024:.1f} KB — unusually small for {profile.name} (possible fake/corrupt file).",
                    largest.name,
                )
            else:
                report.add(
                    "PASS",
                    "Structure",
                    f"Found {len(valid_game_files)} valid {profile.name} file(s) (largest: {largest.name}, {largest_size / (1024*1024):.1f} MB).",
                )
        elif archive_files:
            report.structure_matched = "Compressed Archive (needs extraction)"
            report.add(
                "WARNING",
                "Structure",
                f"Only compressed archive(s) found ({', '.join(a.name for a in archive_files[:3])}). Extract and re-scan to verify inner game structure.",
            )
        else:
            report.structure_matched = "MISMATCH"
            found_exts = sorted({f.suffix.lower() or "<no ext>" for f in files})
            report.add(
                "CRITICAL",
                "Structure",
                f"Folder does NOT look like a typical {profile.name} game! Expected: {profile.expected_summary} | Found extensions: {', '.join(found_exts[:10])}",
            )

        # Extra check: PS1/PS2 .cue without matching .bin
        cue_files = [f for f in files if f.suffix.lower() == ".cue"]
        for cue in cue_files:
            try:
                cue_text = cue.read_text(errors="ignore")
                referenced = re.findall(r'FILE\s+"([^"]+)"', cue_text, re.IGNORECASE)
                for ref_bin in referenced:
                    if not (cue.parent / ref_bin).exists():
                        report.add(
                            "WARNING",
                            "Structure",
                            f"CUE sheet '{cue.name}' references missing track file '{ref_bin}'.",
                            cue.name,
                        )
            except Exception:
                pass

        # Extra check: Unexpected non-game clutter ratio in console folders
        if not profile.allow_windows_executables and not matched_layout_name and valid_game_files:
            allowed_extras = set(profile.valid_extensions) | {".txt", ".nfo", ".md", ".jpg", ".png", ".json", ".m3u"}
            weird_files = [
                f for f in files
                if f.suffix.lower() not in allowed_extras
                and f.suffix.lower() not in DANGEROUS_EXTENSIONS
                and f.suffix.lower() not in JUNK_EXTENSIONS
            ]
            if weird_files:
                sample = ", ".join(w.name for w in weird_files[:5])
                report.add(
                    "WARNING",
                    "Structure",
                    f"Found {len(weird_files)} unexpected file(s) not typical for {profile.name}: {sample}",
                )

    # ------------------------------------------------------------------
    # Layer 4: VirusTotal SHA-256 Hash Lookup (Optional)
    # ------------------------------------------------------------------
    def _run_virustotal_hashes(
        self,
        files: list[Path],
        report: AuditReport,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> None:
        # Only hash executables/scripts or small files (< 150 MB) to stay fast and within free API quota
        candidates = [
            f for f in files
            if f.suffix.lower() in DANGEROUS_EXTENSIONS or f.stat().st_size <= 50 * 1024 * 1024
        ][:4]

        if not candidates:
            report.vt_status = "No eligible small/executable files to hash"
            return

        if log_cb:
            log_cb(f"Checking {len(candidates)} file hash(es) on VirusTotal...")

        headers = {"x-apikey": self.vt_api_key}
        checked = 0
        flagged = 0
        for fp in candidates:
            sha256 = self._sha256(fp)
            try:
                r = requests.get(
                    f"https://www.virustotal.com/api/v3/files/{sha256}",
                    headers=headers,
                    timeout=15,
                )
                if r.status_code == 200:
                    checked += 1
                    stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    mal = int(stats.get("malicious", 0))
                    susp = int(stats.get("suspicious", 0))
                    if mal > 0:
                        flagged += 1
                        report.add(
                            "CRITICAL",
                            "Malware",
                            f"VirusTotal flagged '{fp.name}' ({mal} malicious, {susp} suspicious engines).",
                            fp.name,
                        )
                    elif susp > 0:
                        report.add(
                            "WARNING",
                            "Malware",
                            f"VirusTotal marked '{fp.name}' suspicious ({susp} engines).",
                            fp.name,
                        )
                elif r.status_code == 404:
                    checked += 1
                    report.add("INFO", "Malware", f"VirusTotal: no prior hash record for '{fp.name}' (unknown file).", fp.name)
                elif r.status_code in (401, 403):
                    report.vt_status = "Invalid API key"
                    report.add("WARNING", "Malware", "VirusTotal API key rejected (401/403).")
                    return
            except Exception as exc:
                report.add("INFO", "Malware", f"VirusTotal lookup skipped for '{fp.name}': {exc}")

        report.vt_status = f"Checked {checked} file(s), {flagged} flagged"

    @staticmethod
    def _read_header(path: Path, n: int) -> bytes:
        try:
            with open(path, "rb") as f:
                return f.read(n)
        except Exception:
            return b""

    @staticmethod
    def _sha256(path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        length = len(data)
        ent = 0.0
        for c in counts:
            if c:
                p = c / length
                ent -= p * math.log2(p)
        return ent
