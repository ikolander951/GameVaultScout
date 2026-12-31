"""
Keeps track of the user's mods: which patch they have, what was built from it, and how to undo it.

Layout, next to the ROM folder:
    <mods dir>/library.json          state
    <mods dir>/<mod id>/patch/...    the current patch (only when it came out of a download)
    <mods dir>/<mod id>/previous/... the last built version, for rolling back
    <mods dir>/<mod id>/saves/...    save backups
Built games go to <rom root>/<system>/<mod title>.<ext>, where emulators already look.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from mods import saves as saves_mod
from mods.archives import ARCHIVE_EXTENSIONS, extract_patches
from mods.catalogue import SOURCE_FILE, SOURCE_GAMEBANANA, Mod, load_catalogue, mod_from_json, slugify
from mods.disc_convert import convert_to_iso
from mods.fetch import Release, _version_in, download, latest_release, release_from_json
from mods.games import GameCheck, check_game_file, fit_game_to_patch, identify_game
from mods.patching import PatchError, apply_patch, detect_kind, read_patch_info

# (what is happening, done, total). Raise PatchCancelled from it to stop.
Report = Callable[[str, int, int], None]

STATUS_NEEDS_PATCH = "needs_patch"
STATUS_READY = "ready"
STATUS_INSTALLED = "installed"
STATUS_UPDATE_READY = "update_ready"  # the newer patch is already here
STATUS_UPDATE_AVAILABLE = "update_available"  # a newer patch is on the mod's site


_LOCAL = "local:"


@dataclass(frozen=True)
class PatchFile:
    path: str
    version: str
    source_hash: str = ""


@dataclass(frozen=True)
class Build:
    path: str
    version: str
    built: str
    source_hash: str = ""


@dataclass(frozen=True)
class InstallResult:
    build: Build
    save_backup: Optional[Path]


def _no_report(_text: str, _done: int, _total: int) -> None:
    pass


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def version_key(version: str) -> tuple:
    return tuple((0, int(p)) if p.isdigit() else (-1 if p.lower() in ("alpha", "beta", "rc", "pre") else 1, p.lower())
                 for p in re.findall(r"\d+|[a-zA-Z]+", version))


def is_newer(version: str, than: str) -> bool:
    new, old = version_key(version), version_key(than)
    width = max(len(new), len(old))
    # Missing parts count as zero, so 1.1 equals 1.1.0 and 1.2-beta is older than 1.2.
    pad = lambda key: key + ((0, 0),) * (width - len(key))  # noqa: E731
    return pad(new) > pad(old)


def safe_title(title: str) -> str:
    cleaned = re.sub(r'\s*[<>:"/\\|?*\x00-\x1f]+\s*', " - ", title).strip(" .-")
    return cleaned[:120] or "Modded game"


class ModLibrary:
    def __init__(self, mods_dir: Path, rom_root: Path, bundled: Optional[list[Mod]] = None) -> None:
        self.mods_dir = Path(mods_dir)
        self.rom_root = Path(rom_root)
        self._bundled = load_catalogue()[0] if bundled is None else bundled
        self._custom: list[Mod] = []
        self._patches: dict[str, PatchFile] = {}
        self._builds: dict[str, Build] = {}
        self._previous: dict[str, Build] = {}
        self._games: dict[str, str] = {}
        self._latest: dict[str, Release] = {}
        self._checked: dict[str, str] = {}
        self._load()

    # -- state -------------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.mods_dir / "library.json"

    def _load(self) -> None:
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            # Keep the unreadable file so nothing is lost when a new one is written.
            try:
                os.replace(self.state_file, self.state_file.with_suffix(".damaged.json"))
            except OSError:
                pass
            return
        for raw in data.get("custom", []):
            try:
                self._custom.append(mod_from_json(raw))
            except (TypeError, ValueError):
                continue
        for name, kind in (("_patches", PatchFile), ("_builds", Build), ("_previous", Build)):
            setattr(self, name, {k: kind(**v) for k, v in data.get(name.strip("_"), {}).items()})
        self._games = dict(data.get("games", {}))
        self._latest = {k: release_from_json(v) for k, v in data.get("latest", {}).items()}
        self._checked = dict(data.get("checked", {}))

    def _save(self) -> None:
        self.mods_dir.mkdir(parents=True, exist_ok=True)
        data = {
            "version": 1,
            "custom": [m.to_json() for m in self._custom],
            "patches": {k: asdict(v) for k, v in self._patches.items()},
            "builds": {k: asdict(v) for k, v in self._builds.items()},
            "previous": {k: asdict(v) for k, v in self._previous.items()},
            "games": self._games,
            "latest": {k: v.to_json() for k, v in self._latest.items()},
            "checked": self._checked,
        }
        part = self.state_file.with_suffix(".part")
        part.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(part, self.state_file)

    # -- reading -----------------------------------------------------------

    def mods(self) -> list[Mod]:
        return [*self._bundled, *self._custom]

    def get(self, mod_id: str) -> Mod:
        return next(m for m in self.mods() if m.id == mod_id)

    def patch(self, mod: Mod) -> Optional[PatchFile]:
        patch = self._patches.get(mod.id)
        return patch if patch and Path(patch.path).is_file() else None

    def build(self, mod: Mod) -> Optional[Build]:
        build = self._builds.get(mod.id)
        return build if build and Path(build.path).is_file() else None

    def previous(self, mod: Mod) -> Optional[Build]:
        build = self._previous.get(mod.id)
        return build if build and Path(build.path).is_file() else None

    def latest(self, mod: Mod) -> Optional[Release]:
        return self._latest.get(mod.id)

    def last_checked(self, mod: Mod) -> str:
        return self._checked.get(mod.id, "")

    def game(self, mod: Mod) -> str:
        """The original game the user picked for this mod, or for another mod of the same game."""
        own = self._games.get(mod.id, "")
        if own or not mod.game_id:
            return own
        for other in self.mods():
            if other.game_id == mod.game_id and other.id in self._games:
                return self._games[other.id]
        return ""

    def newer_release(self, mod: Mod) -> Optional[Release]:
        """The site's release, when it is newer than what the user already has."""
        latest, have = self.latest(mod), self.patch(mod) or self.build(mod)
        return latest if latest and have and self._differs(latest.version, latest.hash_value, have) else None

    def status(self, mod: Mod) -> str:
        build, patch = self.build(mod), self.patch(mod)
        if build is None:
            return STATUS_READY if patch else STATUS_NEEDS_PATCH
        if self.newer_release(mod):
            return STATUS_UPDATE_AVAILABLE
        # Any other patch counts, also an older one: the user chose it, so offer to build it.
        if patch and (patch.version != build.version or patch.source_hash != build.source_hash):
            return STATUS_UPDATE_READY
        return STATUS_INSTALLED

    @staticmethod
    def _differs(version: str, source_hash: str, have: PatchFile | Build) -> bool:
        """Newer version, or the author replaced the file without changing its number."""
        if is_newer(version, have.version):
            return True
        same_version = not is_newer(have.version, version)
        comparable = have.source_hash and not have.source_hash.startswith(_LOCAL)
        return bool(same_version and source_hash and comparable and source_hash != have.source_hash)

    # -- choosing files ----------------------------------------------------

    def set_game(self, mod: Mod, path: Path) -> None:
        self._games[mod.id] = str(path)
        self._save()

    def add_custom(self, title: str, system: str, page: str = "", game_name: str = "") -> Mod:
        base = slugify(title)
        taken = {m.id for m in self.mods()}
        mod_id, number = f"my-{base}", 2
        while mod_id in taken:
            mod_id = f"my-{base}-{number}"
            number += 1
        mod = Mod(id=mod_id, title=title.strip(), system=system, page=page, source_type=SOURCE_FILE, game_name=game_name)
        self._custom.append(mod)
        self._save()
        return mod

    def remove_custom(self, mod: Mod) -> None:
        """Forget a mod the user added. Built games and save backups stay on disk."""
        self._custom = [m for m in self._custom if m.id != mod.id]
        for table in (self._patches, self._builds, self._previous, self._games, self._latest, self._checked):
            table.pop(mod.id, None)
        self._save()

    def unpack(self, mod: Mod, file: Path, seven_zip: str = "", report: Report = _no_report) -> list[Path]:
        """Patch files found in `file` (itself, if it is one). More than one means the user must choose."""
        if file.suffix.lower() in ARCHIVE_EXTENSIONS:
            report("Unpacking the patch", 0, 0)
            fresh = self._patch_dir(mod) / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            try:
                return extract_patches(file, fresh, seven_zip)
            except BaseException:
                shutil.rmtree(fresh, ignore_errors=True)
                raise
        if not detect_kind(file):
            game = identify_game(file)
            if game.game_id or game.title or game.problem:
                raise PatchError("That's a game, not a patch. The Mods tab only takes patch files.")
            raise PatchError("That isn't an IPS, UPS, BPS or xdelta patch.")
        return [file]

    def set_patch(self, mod: Mod, patch: Path, version: str = "", source_hash: str = "") -> PatchFile:
        read_patch_info(patch)
        entry = PatchFile(str(patch), version or _version_in(patch.stem), source_hash)
        self._patches[mod.id] = entry
        self._save()
        self._drop_unused_patches(mod, keep=patch)
        return entry

    @staticmethod
    def hash_for(mod: Mod, file: Path) -> str:
        """
        A fingerprint for a file the user picked.

        When it is the file the mod's site offers, this is the checksum the site publishes, so the same file
        is recognised there later. Anything else (such as a patch taken out of its archive) is marked local,
        because comparing it with the site's checksum would report an update that doesn't exist.
        """
        name = "md5" if mod.source_type == SOURCE_GAMEBANANA else "sha256"
        with open(file, "rb") as fh:
            digest = hashlib.file_digest(fh, name).hexdigest()
        from_site = mod.can_download and re.search(mod.source["file_regex"], file.name, re.IGNORECASE)
        return digest if from_site else _LOCAL + digest

    def _patch_dir(self, mod: Mod) -> Path:
        return self.mods_dir / mod.id / "patch"

    def _drop_unused_patches(self, mod: Mod, keep: Path) -> None:
        folder = self._patch_dir(mod)
        if not folder.is_dir():
            return
        for child in folder.iterdir():
            if child.is_dir() and child not in keep.parents:
                shutil.rmtree(child, ignore_errors=True)

    # -- the mod's site ----------------------------------------------------

    def check_for_update(self, mod: Mod) -> Release:
        release = latest_release(mod)
        self._latest[mod.id] = release
        self._checked[mod.id] = _now()
        self._save()
        return release

    def download(
        self,
        mod: Mod,
        release: Release,
        seven_zip: str = "",
        scan: Optional[Callable[[Path], str]] = None,
        report: Report = _no_report,
    ) -> list[Path]:
        """Download, check and unpack. Returns the patches inside. `scan` returns a reason to refuse the file."""
        folder = self.mods_dir / mod.id / "download"
        try:
            file = download(mod, release, folder, lambda d, t: report("Downloading the patch", d, t))
            if scan:
                report("Scanning the download for viruses", 0, 0)
                threat = scan(file)
                if threat:
                    raise PatchError(threat)
            if file.suffix.lower() not in ARCHIVE_EXTENSIONS:
                home = self._patch_dir(mod) / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
                home.mkdir(parents=True)
                file = Path(shutil.move(str(file), home / file.name))
            return self.unpack(mod, file, seven_zip, report)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    # -- building ----------------------------------------------------------

    def check_game(
        self, mod: Mod, path: Path, report: Report = _no_report, can_convert: bool = False
    ) -> GameCheck:
        patch = self.patch(mod)
        return check_game_file(
            path,
            system=mod.system,
            wanted_id=mod.game_id,
            wanted_name=mod.game_name,
            hashes=mod.game_hashes,
            patch=Path(patch.path) if patch else None,
            progress=lambda d, t: report("Checking your game", d, t),
            can_convert=can_convert,
        )

    @contextmanager
    def plain_disc(
        self, mod: Mod, game: Path, disc_tool: Optional[Path], report: Report = _no_report
    ) -> Iterator[Path]:
        """The game as a file patches can use. A compressed disc becomes an ISO that is deleted afterwards."""
        if disc_tool is None or not identify_game(game, mod.system).container:
            yield game
            return

        def keep_going() -> bool:
            report("Converting your game", 0, 0)
            return True

        folder = self.mods_dir / mod.id / "disc"
        shutil.rmtree(folder, ignore_errors=True)  # left behind if the app was closed halfway
        folder.mkdir(parents=True)
        try:
            yield convert_to_iso(disc_tool, game, folder, keep_going)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def back_up_saves(self, mod: Mod, save_dirs: Iterable[Path], label: str) -> Optional[Path]:
        build = self.build(mod)
        game_path = Path(build.path) if build else self._output_path(mod, ".sav")
        found = saves_mod.find_saves(mod.system, game_path, save_dirs)
        return saves_mod.back_up_saves(found, self.mods_dir / mod.id / "saves", label)

    def _output_path(self, mod: Mod, ext: str) -> Path:
        return self.rom_root / mod.system / f"{safe_title(mod.title)}{ext.lower()}"

    def install(
        self,
        mod: Mod,
        game: Path,
        save_dirs: Iterable[Path] = (),
        report: Report = _no_report,
        picked: Optional[Path] = None,
    ) -> InstallResult:
        """
        Build the modded game from the user's original, which is only read.

        The new version replaces the current one only after it is complete and checked. The current one
        moves to the "previous" folder so `roll_back` can bring it back.
        `picked` is the file the user chose, when `game` is only a temporary ISO made from it.
        """
        patch = self.patch(mod)
        if patch is None:
            raise PatchError("This mod has no patch file yet.")
        for known in (self.build(mod), self.previous(mod)):
            if known and os.path.samefile(known.path, game):
                raise PatchError("That's the modded copy. Pick your original, unmodified game.")
        patch_path = Path(patch.path)
        info = read_patch_info(patch_path)
        out_dir = self.rom_root / mod.system
        out_dir.mkdir(parents=True, exist_ok=True)
        need = max(info.target_size or 0, game.stat().st_size) + 256 * 1024 * 1024
        free = shutil.disk_usage(out_dir).free
        if free < need:
            raise PatchError(
                f"Not enough space on {out_dir.anchor}: this needs {need / 1024**3:.1f} GB "
                f"and {free / 1024**3:.1f} GB is free."
            )
        report("Checking your game", 0, 0)
        work = self.mods_dir / mod.id / "work"
        work.mkdir(parents=True, exist_ok=True)
        part = out_dir / f"{safe_title(mod.title)}.building"
        try:
            source, ext = fit_game_to_patch(patch_path, game, mod.system, work)
            output = self._output_path(mod, ext)
            current = self.build(mod)
            if output.exists() and not (current and os.path.samefile(output, current.path)):
                raise PatchError(f"{output} already exists and this app didn't make it. Move or rename it first.")
            backup = self._back_up_before(mod, save_dirs, f"before {patch.version or 'patching'}", report)
            part.unlink(missing_ok=True)
            apply_patch(patch_path, source, part, lambda d, t: report("Building the modded game", d, t))
            build = Build(str(output), patch.version, _now(), patch.source_hash)
            self._swap_in(mod, part, output, build)
        finally:
            part.unlink(missing_ok=True)
            shutil.rmtree(work, ignore_errors=True)
        self._games[mod.id] = str(picked or game)
        self._save()
        return InstallResult(build, backup)

    def _back_up_before(
        self, mod: Mod, save_dirs: Iterable[Path], label: str, report: Report
    ) -> Optional[Path]:
        report("Backing up your saves", 0, 0)
        try:
            return self.back_up_saves(mod, save_dirs, label)
        except OSError as exc:
            raise PatchError(f"Your saves couldn't be backed up, so nothing was changed. ({exc.strerror})") from exc

    def _swap_in(self, mod: Mod, new_file: Path, output: Path, build: Build) -> None:
        """Put `new_file` in place and keep the replaced version. Undoes itself if a step fails."""
        current = self.build(mod)
        moved: Optional[Build] = None
        try:
            if current:
                folder = self.mods_dir / mod.id / "previous" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
                folder.mkdir(parents=True)
                kept = folder / Path(current.path).name
                shutil.move(current.path, kept)
                moved = replace(current, path=str(kept))
            os.replace(new_file, output)
        except OSError as exc:
            if moved and current:
                shutil.move(moved.path, current.path)
            raise PatchError("Windows wouldn't let the old copy be replaced. Close the game and try again.") from exc
        older = self.previous(mod)
        self._builds[mod.id] = build
        if moved:
            self._previous[mod.id] = moved
        self._save()
        if moved and older:
            self._remove_previous(mod, Path(older.path).parent)

    def _remove_previous(self, mod: Mod, folder: Path) -> None:
        # The path comes from a file on disk, so only ever delete inside this mod's own folder.
        if folder.parent == self.mods_dir / mod.id / "previous":
            shutil.rmtree(folder, ignore_errors=True)

    def roll_back(self, mod: Mod, save_dirs: Iterable[Path] = (), report: Report = _no_report) -> InstallResult:
        """Swap the current and previous versions. Doing it twice brings the newer one back."""
        earlier = self.previous(mod)
        if earlier is None:
            raise PatchError("There's no earlier version to go back to.")
        backup = self._back_up_before(mod, save_dirs, f"before going back {earlier.version}".strip(), report)
        report("Switching versions", 0, 0)
        folder = Path(earlier.path).parent
        output = self._output_path(mod, Path(earlier.path).suffix)
        staged = output.with_suffix(".building")
        shutil.move(earlier.path, staged)
        build = replace(earlier, path=str(output))
        try:
            # The previous slot is emptied first so _swap_in doesn't treat it as an older copy to delete.
            self._previous.pop(mod.id)
            self._swap_in(mod, staged, output, build)
        except PatchError:
            shutil.move(staged, earlier.path)
            self._previous[mod.id] = earlier
            raise
        self._remove_previous(mod, folder)
        return InstallResult(build, backup)
