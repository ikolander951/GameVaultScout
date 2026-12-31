from __future__ import annotations

import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

APP_DIR = Path(__file__).resolve().parent.parent / "app"
for folder in (APP_DIR, Path(__file__).resolve().parent):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from mod_helpers import fake_disc, fake_n64, fake_snes, make_bps, make_ips, make_ups, tweak  # noqa: E402
from mods import fetch, library as lib_mod  # noqa: E402
from mods.archives import extract_patches  # noqa: E402
from mods.catalogue import Mod, load_catalogue  # noqa: E402
from mods.fetch import FetchError, Release, save_outlook  # noqa: E402
from mods.games import SYSTEMS, check_game_file, identify_game, n64_to_z64  # noqa: E402
from mods.library import (  # noqa: E402
    STATUS_INSTALLED,
    STATUS_NEEDS_PATCH,
    STATUS_READY,
    STATUS_UPDATE_AVAILABLE,
    STATUS_UPDATE_READY,
    ModLibrary,
    is_newer,
    safe_title,
)
from mods.patching import PatchError  # noqa: E402

DISC = Mod("test-disc", "Test: Disc Mod", "gc", page="https://gamebanana.com/mods/1", source_type="gamebanana",
           source={"mod_id": 1, "file_regex": r"^patch_v.*\.zip$"}, game_name="Test Game (USA)", game_id="GTSE01")


def fake_rvz(game_id: str = "GTSE01") -> bytes:
    """Only the parts of an RVZ file this app reads: the magic and the disc's first 128 bytes at 0x58."""
    return b"RVZ\x01" + bytes(0x54) + fake_disc(game_id)[:0x80] + bytes(400)


class TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def file(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path


class GameTests(TempDirCase):
    def test_compressed_disc(self) -> None:
        rvz = self.file("a.rvz", fake_rvz())
        found = identify_game(rvz)
        self.assertEqual((found.label, found.container), ("Test Game (USA, GTSE01)", "RVZ"))
        wants = {"system": "gc", "wanted_id": "GTSE01", "wanted_name": "Test Game (USA)"}
        self.assertIs(check_game_file(rvz, **wants).ok, False)
        waiting = check_game_file(rvz, can_convert=True, **wants)
        self.assertIsNone(waiting.ok)
        self.assertIn("temporary ISO", waiting.message)
        other = check_game_file(self.file("b.rvz", fake_rvz("GZZE01")), can_convert=True, **wants)
        self.assertIs(other.ok, False)
        self.assertIn("ID GTSE01", other.message)

    def test_identifies_each_console(self) -> None:
        gba = bytearray(1024)
        gba[0xA0:0xB0] = b"TESTADVANCE\0ATSE"
        for name, data, system, label in (
            ("a.iso", fake_disc(), "gc", "Test Game (USA, GTSE01)"),
            ("a.z64", fake_n64(), "n64", "TEST CART (USA, NTSE)"),
            ("a.gba", bytes(gba), "gba", "TESTADVANCE (USA, ATSE)"),
            ("a.sfc", fake_snes(), "snes", "TEST SNES"),
            ("b.smc", bytes(512) + fake_snes(), "snes", "TEST SNES"),
        ):
            game = identify_game(self.file(name, data))
            self.assertEqual((game.system, game.label, game.problem), (system, label, ""))

    def test_unusable_discs_say_what_to_do(self) -> None:
        nkit = bytearray(fake_disc())
        nkit[0x200:0x204] = b"NKIT"
        for data, word in ((b"RVZ\x01" + bytes(500), "Convert File"), (bytes(nkit), "NKit"), (b"PK\x03\x04" + bytes(99), "zip")):
            check = check_game_file(self.file("x.iso", data), system="gc")
            self.assertIs(check.ok, False)
            self.assertIn(word, check.message)

    def test_n64_byte_orders(self) -> None:
        z64 = fake_n64()
        v64 = bytes(b for i in range(0, len(z64), 2) for b in (z64[i + 1], z64[i]))
        n64 = bytes(b for i in range(0, len(z64), 4) for b in z64[i : i + 4][::-1])
        self.assertEqual(n64_to_z64(v64), z64)
        self.assertEqual(n64_to_z64(n64), z64)
        patch = self.file("p.ups", make_ups(z64, tweak(z64, count=5)))
        self.assertIs(check_game_file(self.file("a.v64", v64), system="n64", patch=patch).ok, True)

    def test_wrong_region_and_wrong_console(self) -> None:
        pal = self.file("pal.iso", fake_disc("GTSP01"))
        check = check_game_file(pal, system="gc", wanted_id="GTSE01", wanted_name="Test Game (USA)")
        self.assertIs(check.ok, False)
        self.assertIn("Europe", check.message)
        self.assertIn("Test Game (USA)", check.message)
        self.assertIn("Nintendo 64", check_game_file(self.file("a.z64", fake_n64()), system="gc").message)

    def test_checksum_from_the_list(self) -> None:
        path = self.file("a.iso", fake_disc())
        md5 = hashlib.md5(fake_disc()).hexdigest()
        self.assertIs(check_game_file(path, hashes={"md5": md5}).ok, True)
        self.assertIs(check_game_file(path, hashes={"md5": "0" * 32}).ok, False)
        self.assertIsNone(check_game_file(path).ok)


class ArchiveTests(TempDirCase):
    def _zip(self, files: dict[str, bytes]) -> Path:
        path = self.dir / "a.zip"
        with zipfile.ZipFile(path, "w") as zf:
            for name, data in files.items():
                zf.writestr(name, data)
        return path

    def test_only_patches_come_out(self) -> None:
        archive = self._zip({"mod/run me.exe": b"MZ", "mod/v1.xdelta": b"1", "x/v1.xdelta": b"2",
                             "../evil.ips": b"3", "game.iso": b"4"})
        out = extract_patches(archive, self.dir / "out")
        self.assertEqual([p.name for p in out], ["v1.xdelta", "v1 (2).xdelta"])
        self.assertEqual(sorted(p.name for p in (self.dir / "out").rglob("*")), ["v1 (2).xdelta", "v1.xdelta"])
        self.assertFalse((self.dir / "evil.ips").exists())

    def test_no_patch_inside(self) -> None:
        with self.assertRaisesRegex(PatchError, "no patch file"):
            extract_patches(self._zip({"game.iso": b"x"}), self.dir / "out")

    @unittest.skipUnless(shutil.which("7z"), "7-Zip isn't installed")
    def test_7z(self) -> None:
        import subprocess

        self.file("src/deep/v2.xdelta", b"data")
        self.file("src/tool.exe", b"MZ")
        subprocess.run(["7z", "a", str(self.dir / "a.7z"), "."], cwd=self.dir / "src", check=True, capture_output=True)
        out = extract_patches(self.dir / "a.7z", self.dir / "out", shutil.which("7z") or "")
        self.assertEqual([p.read_bytes() for p in out], [b"data"])
        self.assertEqual([p.name for p in (self.dir / "out").rglob("*")], ["v2.xdelta"])


class LibraryTests(TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.game = self.file("my game.iso", fake_disc())
        self.lib = self._open()

    def _open(self, mods: list[Mod] | None = None) -> ModLibrary:
        return ModLibrary(self.dir / "mods", self.dir / "roms", mods or [DISC])

    def _patch(self, version: str, seed: int, source_hash: str = "") -> bytes:
        new = tweak(fake_disc(), seed=seed)
        self.lib.set_patch(DISC, self.file(f"p{seed}.ups", make_ups(fake_disc(), new)), version, source_hash)
        return new

    def test_build_update_and_roll_back(self) -> None:
        card = self.file("cards/MemoryCardA.USA.raw", b"save 1")
        self.assertEqual(self.lib.status(DISC), STATUS_NEEDS_PATCH)
        one = self._patch("1.0", 1)
        self.assertEqual(self.lib.status(DISC), STATUS_READY)
        first = self.lib.install(DISC, self.game, [card.parent])
        out = self.dir / "roms" / "gc" / "Test - Disc Mod.iso"
        self.assertEqual(first.build.path, str(out))
        self.assertEqual(out.read_bytes(), one)
        self.assertEqual(self.lib.status(DISC), STATUS_INSTALLED)

        two = self._patch("1.1", 2)
        self.assertEqual(self.lib.status(DISC), STATUS_UPDATE_READY)
        second = self.lib.install(DISC, self.game, [card.parent])
        self.assertEqual(out.read_bytes(), two)
        with zipfile.ZipFile(second.save_backup) as zf:
            self.assertEqual(zf.read("01 MemoryCardA.USA.raw"), b"save 1")
            self.assertIn(str(card), zf.read("where these came from.txt").decode())

        reopened = self._open()
        self.assertEqual(reopened.previous(DISC).version, "1.0")
        reopened.roll_back(DISC)
        self.assertEqual(out.read_bytes(), one)
        self.assertEqual(reopened.status(DISC), STATUS_UPDATE_READY)
        reopened.roll_back(DISC)
        self.assertEqual(out.read_bytes(), two)
        self.assertEqual(self.game.read_bytes(), fake_disc())
        self.assertEqual(len(list((self.dir / "mods" / "test-disc" / "previous").iterdir())), 1)

    def test_a_compressed_disc_is_converted_then_cleaned_up(self) -> None:
        new = self._patch("1.0", 1)
        rvz = self.file("game.rvz", fake_rvz())
        work = self.dir / "mods" / "test-disc" / "disc"
        self.file("mods/test-disc/disc/left over.iso", b"old")

        def convert(tool, source, folder, keep_going):
            self.assertEqual((tool, source, list(folder.iterdir())), (Path("tool"), rvz, []))
            keep_going()
            out = folder / "game.iso"
            out.write_bytes(fake_disc())
            return out

        said: list[str] = []
        with mock.patch.object(lib_mod, "convert_to_iso", side_effect=convert) as run:
            with self.lib.plain_disc(DISC, rvz, Path("tool"), lambda text, d, t: said.append(text)) as disc:
                self.assertTrue(self.lib.check_game(DISC, disc).ok)
                built = self.lib.install(DISC, disc, picked=rvz).build
            with self.lib.plain_disc(DISC, self.game, Path("tool")) as disc:
                self.assertEqual(disc, self.game)
            with self.lib.plain_disc(DISC, rvz, None) as disc:
                self.assertEqual(disc, rvz)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(said, ["Converting your game"])
        self.assertEqual(Path(built.path).read_bytes(), new)
        self.assertEqual(self.lib.game(DISC), str(rvz))
        self.assertFalse(work.exists())
        self.assertEqual(rvz.read_bytes(), fake_rvz())

    def test_only_one_previous_version_is_kept(self) -> None:
        for number in range(1, 4):
            self._patch(f"1.{number}", number)
            self.lib.install(DISC, self.game)
        self.assertEqual(self.lib.previous(DISC).version, "1.2")
        self.assertEqual(len(list((self.dir / "mods" / "test-disc" / "previous").iterdir())), 1)

    def test_a_failed_update_keeps_the_working_copy(self) -> None:
        one = self._patch("1.0", 1)
        self.lib.install(DISC, self.game)
        out = self.dir / "roms" / "gc" / "Test - Disc Mod.iso"
        self._patch("1.1", 2)
        wrong = self.file("other.iso", fake_disc(seed=5))
        with self.assertRaises(PatchError):
            self.lib.install(DISC, wrong)
        with mock.patch.object(lib_mod.os, "replace", side_effect=PermissionError("in use")):
            with self.assertRaisesRegex(PatchError, "Close the game"):
                self.lib.install(DISC, self.game)
        self.assertEqual(out.read_bytes(), one)
        self.assertEqual(self.lib.build(DISC).version, "1.0")
        self.assertEqual([p.name for p in out.parent.iterdir()], [out.name])

    def test_a_failed_roll_back_changes_nothing(self) -> None:
        self._patch("1.0", 1)
        self.lib.install(DISC, self.game)
        two = self._patch("1.1", 2)
        self.lib.install(DISC, self.game)
        with mock.patch.object(lib_mod.os, "replace", side_effect=PermissionError("in use")):
            with self.assertRaises(PatchError):
                self.lib.roll_back(DISC)
        self.assertEqual(Path(self.lib.build(DISC).path).read_bytes(), two)
        self.assertEqual(self.lib.previous(DISC).version, "1.0")

    def test_never_builds_over_someone_elses_file_or_from_the_modded_copy(self) -> None:
        self._patch("1.0", 1)
        mine = self.file("roms/gc/Test - Disc Mod.iso", b"not ours")
        with self.assertRaisesRegex(PatchError, "didn't make it"):
            self.lib.install(DISC, self.game)
        self.assertEqual(mine.read_bytes(), b"not ours")
        mine.unlink()
        built = self.lib.install(DISC, self.game).build
        with self.assertRaisesRegex(PatchError, "modded copy"):
            self.lib.install(DISC, Path(built.path))

    def test_full_disk_is_caught_first(self) -> None:
        self._patch("1.0", 1)
        with mock.patch.object(lib_mod.shutil, "disk_usage", return_value=mock.Mock(free=1000)):
            with self.assertRaisesRegex(PatchError, "Not enough space"):
                self.lib.install(DISC, self.game)

    def test_cartridge_saves_and_converted_dump(self) -> None:
        z64 = fake_n64()
        v64 = bytes(b for i in range(0, len(z64), 2) for b in (z64[i + 1], z64[i]))
        mod = self.lib.add_custom("My 64 Hack", "n64")
        self.lib.set_patch(mod, self.file("h.bps", make_bps(z64, z64[:99], [("source", 99)])), "2")
        game = self.file("Test.v64", v64)
        out = Path(self.lib.install(mod, game).build.path)
        self.assertEqual((out.name, out.read_bytes()), ("My 64 Hack.z64", z64[:99]))
        self.file("roms/n64/My 64 Hack.srm", b"s")
        self.file("saves/core/My 64 Hack.sra", b"t")
        self.file("saves/core/Other.sra", b"u")
        backup = self.lib.back_up_saves(mod, [self.dir / "saves"], "test")
        with zipfile.ZipFile(backup) as zf:
            self.assertEqual(len(zf.namelist()), 3)
        self.assertEqual(game.read_bytes(), v64)

    def test_ips_on_snes(self) -> None:
        mod = self.lib.add_custom("Snes Hack", "snes")
        self.lib.set_patch(mod, self.file("h.ips", make_ips([(5, b"xyz")])))
        out = Path(self.lib.install(mod, self.file("g.sfc", fake_snes())).build.path)
        self.assertEqual(out.read_bytes()[5:8], b"xyz")

    def test_game_files_are_refused_as_patches(self) -> None:
        with self.assertRaisesRegex(PatchError, "a game, not a patch"):
            self.lib.unpack(DISC, self.game)

    def test_game_choice_is_shared_between_mods_of_the_same_game(self) -> None:
        other = Mod("other", "Other", "gc", game_id="GTSE01")
        lib = self._open([DISC, other])
        lib.set_game(DISC, self.game)
        self.assertEqual(lib.game(other), str(self.game))

    def test_damaged_state_file_is_kept(self) -> None:
        self.file("mods/library.json", b"{oops")
        self.assertEqual(self._open().mods(), [DISC])
        self.assertTrue((self.dir / "mods" / "library.damaged.json").exists())

    def test_download_then_new_release(self) -> None:
        new = tweak(fake_disc())
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as zf:
            zf.writestr("p/v1.ups", make_ups(fake_disc(), new))
        body = packed.getvalue()
        release = Release("1.0", "patch_v1.zip", "https://gamebanana.com/dl/1", len(body), "md5", hashlib.md5(body).hexdigest())
        response = mock.MagicMock()
        response.__enter__.return_value = mock.Mock(read=io.BytesIO(body).read, headers={"Content-Length": str(len(body))})
        with mock.patch.object(fetch, "_open", return_value=response) as opened:
            opened.side_effect = None
            with mock.patch.object(lib_mod, "download", lambda *a: fetch.download(*a, opener=opened)):
                found = self.lib.download(DISC, release)
        self.lib.set_patch(DISC, found[0], release.version, release.hash_value)
        self.lib.install(DISC, self.game)
        self.assertFalse((self.dir / "mods" / "test-disc" / "download").exists())
        for version, digest, want in (
            ("1.0", release.hash_value, STATUS_INSTALLED),
            ("1.0", "f" * 32, STATUS_UPDATE_AVAILABLE),
            ("1.0.1", "f" * 32, STATUS_UPDATE_AVAILABLE),
            ("0.9", "f" * 32, STATUS_INSTALLED),
        ):
            newer = Release(version, "patch_v2.zip", "https://gamebanana.com/dl/2", 1, "md5", digest)
            with mock.patch.object(lib_mod, "latest_release", return_value=newer):
                self.lib.check_for_update(DISC)
            self.assertEqual(self.lib.status(DISC), want, version)


class FetchTests(TempDirCase):
    def _gamebanana(self, **changes) -> dict:
        file = {"_sFile": "patch_v2.zip", "_nFilesize": 5, "_sMd5Checksum": "A" * 32, "_tsDateAdded": 20,
                "_sDownloadUrl": "https://gamebanana.com/dl/2", "_sAvResult": "clean", "_sVersion": "v2.0", **changes}
        return {"_sText": "<p>Old saves won&#39;t work.</p>", "_aFiles": [
            {**file, "_sFile": "patch_v1.zip", "_tsDateAdded": 10}, file, {"_sFile": "tool.exe", "_tsDateAdded": 99}]}

    def test_gamebanana_picks_the_newest_patch(self) -> None:
        release = fetch.parse_gamebanana(DISC, self._gamebanana())
        self.assertEqual((release.version, release.file_name, release.hash_value), ("2.0", "patch_v2.zip", "a" * 32))
        self.assertEqual(save_outlook(release.notes), "break")

    def test_gamebanana_refuses_files_not_marked_clean(self) -> None:
        for scan in ("infected", "", None):
            with self.assertRaisesRegex(FetchError, "virus-free"):
                fetch.parse_gamebanana(DISC, self._gamebanana(_sAvResult=scan))

    def test_github_uses_the_published_digest(self) -> None:
        mod = Mod("g", "G", "gc", source_type="github", source={"repo": "a/b", "file_regex": r"\.xdelta$"})
        release = fetch.parse_github(mod, {"tag_name": "v3.1", "body": "Notes", "assets": [
            {"name": "readme.txt"}, {"name": "x.xdelta", "size": 3, "digest": "sha256:" + "B" * 64,
                                     "browser_download_url": "https://github.com/a/b/releases/download/v3.1/x.xdelta"}]})
        self.assertEqual((release.version, release.hash_value), ("3.1", "b" * 64))

    def test_download_refusals(self) -> None:
        def opener(_url, _hosts):
            response = mock.MagicMock()
            response.__enter__.return_value = mock.Mock(read=io.BytesIO(b"data").read, headers={})
            return response

        good = hashlib.md5(b"data").hexdigest()
        for name, digest, words in (
            ("a.zip", "0" * 32, "didn't match"),
            ("a.zip", "", "no checksum"),
            ("a.iso", good, "isn't a patch"),
            ("a.exe", good, "isn't a patch"),
        ):
            release = Release("1", name, "https://gamebanana.com/dl/1", 4, "md5", digest)
            with self.assertRaisesRegex(FetchError, words):
                fetch.download(DISC, release, self.dir / "d", opener=opener)
            self.assertEqual(list(self.dir.rglob("*.*")), [])
        release = Release("1", "../../up.zip", "https://gamebanana.com/dl/1", 4, "md5", good)
        self.assertEqual(fetch.download(DISC, release, self.dir / "d", opener=opener), self.dir / "d" / "up.zip")

    def test_links_must_stay_on_the_sites_hosts(self) -> None:
        hosts = fetch.HOSTS["gamebanana"]
        for url in ("http://gamebanana.com/x", "https://gamebanana.com.evil.test/x", "https://u:p@gamebanana.com/",
                    "https://gamebanana.com:8443/", "file:///etc/passwd", "https://github.com/x"):
            with self.assertRaises(FetchError):
                fetch._check_url(url, hosts)
        handler = fetch._CheckedRedirects(hosts)
        with self.assertRaises(FetchError):
            handler.redirect_request(mock.Mock(), None, 302, "", {}, "https://evil.test/file.zip")

    def test_page_only_mods_are_never_fetched(self) -> None:
        mod = next(m for m in load_catalogue()[0] if m.id == "pokemon-xg")
        with mock.patch.object(fetch, "_open") as opened, self.assertRaises(FetchError):
            fetch.latest_release(mod)
        opened.assert_not_called()

    def test_save_outlook(self) -> None:
        for text, want in (
            ("Saves from 1.0 are fully compatible.", "keep"),
            ("Your old save files will not work with this version", "break"),
            ("This release is not compatible with old saves", "break"),
            ("You need to start a new save file.", "break"),
            ("Existing saves carry over", "keep"),
            ("Fixed the save block in Delfino Plaza", "unknown"),
            ("", "unknown"),
        ):
            self.assertEqual(save_outlook(text), want, text)


class SmallTests(unittest.TestCase):
    def test_versions(self) -> None:
        for new, old in (("1.10", "1.9"), ("1.1.1", "1.1"), ("2.0", "2.0-beta"), ("1.2b", "1.2a"), ("v2", "1.9")):
            self.assertTrue(is_newer(new, old), (new, old))
            self.assertFalse(is_newer(old, new), (new, old))
        self.assertFalse(is_newer("1.1.0", "1.1"))

    def test_safe_title(self) -> None:
        self.assertEqual(safe_title("Pokémon XG: NeXt Gen"), "Pokémon XG - NeXt Gen")
        self.assertEqual(safe_title("a/../b"), "a - .. - b")

    def test_bundled_list(self) -> None:
        mods, sites = load_catalogue()
        self.assertIn("super-mario-eclipse", [m.id for m in mods])
        self.assertTrue(sites)
        for mod in mods:
            self.assertIn(mod.system, SYSTEMS)
            self.assertNotEqual(mod.can_download, mod.source_type == "page")
        json.dumps([m.to_json() for m in mods])


if __name__ == "__main__":
    unittest.main()
