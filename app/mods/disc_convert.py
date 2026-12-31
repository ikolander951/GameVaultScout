"""Turn an RVZ, WIA or GCZ disc into a plain ISO with DolphinTool."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Optional

from mods.patching import PatchCancelled, PatchError

_MIN_FREE = 1_600_000_000


def find_dolphin_tool(dolphin: Path) -> Optional[Path]:
    """Find DolphinTool next to `dolphin`, or return None if it is not there."""
    for name in ("DolphinTool.exe", "dolphin-tool"):
        candidate = dolphin.parent / name
        if candidate.is_file():
            return candidate
    return None


def convert_to_iso(
    tool: Path,
    source: Path,
    work_dir: Path,
    keep_going: Callable[[], bool] = lambda: True,
) -> Path:
    """
    Convert `source` to an ISO in `work_dir` with `tool`, and return the output path.

    `keep_going` is called about five times a second. When it returns False or raises, the tool is stopped.
    """
    output = work_dir / (source.stem + ".iso")
    if output.exists():
        raise PatchError(f"{output} is in the way. Move or rename it first.")
    if shutil.disk_usage(work_dir).free < _MIN_FREE:
        raise PatchError(f"Not enough free space on {work_dir.anchor} to convert this disc. It needs 1.6 GB.")
    done = False
    try:
        _run(
            [str(tool), "convert", "-i", str(source), "-o", str(output), "-f", "iso"],
            keep_going,
        )
        if not output.is_file() or output.stat().st_size == 0:
            raise PatchError("Dolphin couldn't convert this disc.")
        done = True
        return output
    finally:
        if not done:
            output.unlink(missing_ok=True)


def _run(command: list[str], keep_going: Callable[[], bool]) -> None:
    """Run the tool to its end. Its output goes to a file, because a full pipe would block it."""
    with tempfile.TemporaryFile() as log:
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as exc:
            raise PatchError("Dolphin couldn't convert this disc.") from exc
        try:
            while proc.poll() is None:
                if not keep_going():
                    raise PatchCancelled("Cancelled.")
                time.sleep(0.2)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        if proc.returncode != 0:
            raise PatchError("Dolphin couldn't convert this disc.")
