"""Pulls just the patch files out of a downloaded zip or 7z. Nothing else is unpacked or run."""
from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

from app_paths import program_on_path
from mods.patching import PATCH_EXTENSIONS, PatchError

ARCHIVE_EXTENSIONS = (".zip", ".7z")
_TOOL_TIMEOUT = 1800


def _wanted(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return (
        path.suffix.lower() in PATCH_EXTENSIONS
        and not path.is_absolute()
        and ".." not in path.parts
        and ":" not in name
    )


def _bsdtar() -> str:
    """Windows 10 and 11 ship a tar that also reads 7z. GNU tar can't, so it isn't used."""
    built_in = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "tar.exe"
    if os.name == "nt" and built_in.exists():
        return str(built_in)
    return program_on_path("bsdtar")


def _run(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=_TOOL_TIMEOUT,
        stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise PatchError("Couldn't unpack the download. It may be damaged, or it needs a password.")
    return proc.stdout.decode("utf-8", "replace")


def extract_patches(archive: Path, dest: Path, seven_zip: str = "") -> list[Path]:
    """Unpack the patches in `archive` into the empty folder `dest`, without their sub-folders."""
    dest.mkdir(parents=True, exist_ok=True)
    out: list[Path] = []

    def free_name(member: str) -> Path:
        base = Path(PurePosixPath(member.replace("\\", "/")).name)
        target, number = dest / base, 2
        while target.exists():
            target = dest / f"{base.stem} ({number}){base.suffix}"
            number += 1
        return target

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.is_dir() or not _wanted(info.filename):
                    continue
                target = free_name(info.filename)
                with zf.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                out.append(target)
    else:
        work = dest / "_unpack"
        work.mkdir()
        try:
            if seven_zip:
                patterns = [f"*{ext}" for ext in PATCH_EXTENSIONS]
                _run([seven_zip, "x", "-y", "-r", f"-o{work}", str(archive), *patterns])
            elif tar := _bsdtar():
                names = [n for n in _run([tar, "-tf", str(archive)]).splitlines() if _wanted(n)]
                if names:
                    _run([tar, "-xf", str(archive), "-C", str(work), "--", *names])
            else:
                raise PatchError("Unpacking a .7z needs 7-Zip. Install it, or unpack the file yourself first.")
            root = work.resolve()
            for path in sorted(work.rglob("*")):
                if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
                    continue
                if path.suffix.lower() in PATCH_EXTENSIONS:
                    target = free_name(path.name)
                    os.replace(path, target)
                    out.append(target)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    if not out:
        raise PatchError("There's no patch file in that download, only other files.")
    return out
