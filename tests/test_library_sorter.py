from __future__ import annotations

import csv
import ctypes
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

APP_DIR = Path(__file__).resolve().parent.parent / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import library_sorter as ls  # noqa: E402


class TagParsingTests(unittest.TestCase):
    def test_main_folder_us_and_europe_english_releases(self) -> None:
        for name in (
            "Super Mario 64 (USA).z64",
            "GoldenEye 007 (Europe).z64",
            "GoldenEye 007 (Europe) (En,Fr,De).z64",
            "Legend of Zelda, The (USA, Europe).nes",
            "Chrono Trigger (World).sfc",
        ):
            cls = ls.classify_rom_tags(name)
            self.assertEqual(cls.subfolder, "", f"Expected main folder for {name}, got {cls.subfolder}")

    def test_underscore_subfolders_from_no_intro_redump_tags(self) -> None:
        cases = [
            ("Mother 3 (Japan) [T-En by Tomato v1.3].gba", "_translations"),
            ("Final Fantasy V (Japan) (Translated En).sfc", "_translations"),
            ("Super Mario World (USA) [h1C].sfc", "_hacks"),
            ("Pokemon Radical Red (Hack).gba", "_hacks"),
            ("Super Mario RPG (Japan).sfc", "_japan"),
            ("Final Fantasy VII (France).chd", "_french"),
            ("Secret of Mana (Germany).sfc", "_german"),
            ("Terranigma (Europe) (Fr,De).sfc", "_french"),
            ("Pokemon Gold (Korea).gbc", "_korean"),
            ("Metal Gear Solid (USA) (Demo).chd", "_demos"),
            ("Resident Evil 2 (USA) (Kiosk).chd", "_demos"),
            ("Star Fox 2 (USA) (Proto).sfc", "_prototypes"),
            ("Sonic the Hedgehog (USA) (Beta 1).md", "_prototypes"),
        ]
        for filename, expected in cases:
            cls = ls.classify_rom_tags(filename)
            self.assertEqual(cls.subfolder, expected, f"Failed tag classification for {filename}")


class SkipListAndNonGameTests(unittest.TestCase):
    def test_better_on_pc_seed_titles_match_and_avoid_false_positives(self) -> None:
        seeds = ls.DEFAULT_BETTER_ON_PC_TITLES
        should_match = [
            "Final Fantasy X (USA).iso",
            "Final Fantasy X-2 (USA).iso",
            "Kingdom Hearts II (USA).chd",
            "Okami (USA).iso",
            "Ōkami (Europe) (En,Fr,De).iso",
            "Disgaea - Hour of Darkness (USA).iso",
            "Shin Megami Tensei - Nocturne (USA).chd",
            "Persona 3 FES (USA).chd",
            "Persona 3 Portable (USA).cso",
            "Final Fantasy VI (USA).sfc",
            "Final Fantasy I & II - Dawn of Souls (USA).gba",
        ]
        for name in should_match:
            self.assertIsNotNone(ls.match_better_on_pc(name, seeds), f"Expected Better-on-PC match for {name}")

        should_not_match = [
            "Final Fantasy VII (USA) (Disc 1).chd",
            "Final Fantasy IX (USA) (Disc 1).chd",
            "Final Fantasy Tactics (USA).chd",
            "Super Mario 64 (USA).z64",
            "Chrono Trigger (USA).sfc",
        ]
        for name in should_not_match:
            self.assertIsNone(ls.match_better_on_pc(name, seeds), f"Unexpected Better-on-PC match for {name}")

    def test_editable_skip_list_matches_custom_entry(self) -> None:
        self.assertEqual(ls.match_better_on_pc("Chrono Cross (USA) (Disc 1).chd", ["Chrono Cross"]), "Chrono Cross")
        self.assertIsNone(ls.match_better_on_pc("Okami (USA).iso", []))

    def test_non_game_content_flagged_while_edutainment_allowed(self) -> None:
        flagged = [
            "Karaoke Revolution Party (USA).iso",
            "Amiga Workbench 3.1 (Europe).adf",
            "Official PlayStation Magazine Coverdisc 12 (Europe).chd",
            "Encarta Encyclopedia 99 (USA).iso",
            "Mavis Beacon Teaches Typing (USA).chd",
            "DVD Player Utility Disc (USA).iso",
        ]
        for name in flagged:
            self.assertIsNotNone(ls.detect_non_game_content(name), f"Expected non-game flag for {name}")

        allowed_edutainment = [
            "The Oregon Trail (USA).gba",
            "Where in the World is Carmen Sandiego (USA).sfc",
            "Mario is Missing! (USA).sfc",
            "Brain Age - Train Your Brain in Minutes a Day (USA).nds",
        ]
        for name in allowed_edutainment:
            self.assertIsNone(ls.detect_non_game_content(name), f"Edutainment should be allowed: {name}")


class SortPlanM3UConflictAndManifestUndoTests(unittest.TestCase):
    def test_audit_gate_and_media_junction_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "quarantine" / "Super Mario 64 (USA).z64"
            src.parent.mkdir(parents=True)
            src.write_bytes(b"\x80\x37\x12\x40" + b"\x00" * 64)

            with self.assertRaises(ls.AuditNotVerifiedError):
                ls.build_sort_plan(src, root / "roms", "n64", audit_passed=False)

            with self.assertRaises(ls.MediaJunctionProtectedError):
                ls.assert_not_media_path(root / "roms", "n64", root / "roms" / "n64" / "media" / "boxart.png")

    def test_flat_single_disc_multidisc_m3u_and_no_m3u_for_3do(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"

            # 1. PS1 batch: single disc + 3-disc set + Better-on-PC + Non-game
            ps1_stage = root / "stage_ps1"
            ps1_stage.mkdir()
            (ps1_stage / "Castlevania - Symphony of the Night (USA).chd").write_bytes(b"sotn")
            (ps1_stage / "Final Fantasy VII (USA) (Disc 2).chd").write_bytes(b"ff7-d2")
            (ps1_stage / "Final Fantasy VII (USA) (Disc 1).chd").write_bytes(b"ff7-d1")
            (ps1_stage / "Final Fantasy VII (USA) (Disc 3).chd").write_bytes(b"ff7-d3")
            (ps1_stage / "Persona 3 FES (USA).chd").write_bytes(b"p3fes")
            (ps1_stage / "Official PlayStation Magazine Coverdisc 04 (USA).chd").write_bytes(b"opm4")

            plan = ls.build_sort_plan(ps1_stage, roms, "ps1", audit_passed=True)
            by_action = {it.action: [] for it in plan.items}
            for it in plan.items:
                by_action[it.action].append(it)

            self.assertEqual(len(by_action["move"]), 4)
            self.assertEqual(len(by_action["create_m3u"]), 1)
            self.assertEqual(len(by_action["skip_better_on_pc"]), 1)
            self.assertEqual(len(by_action["flag_non_game"]), 1)

            recycled: list[Path] = []
            trash_dir = root / "fake_recycle_bin"
            trash_dir.mkdir()

            def fake_recycle(p: Path) -> None:
                recycled.append(p)
                dest = trash_dir / p.name
                p.replace(dest)

            fixed_now = datetime(2026, 12, 9, 6, 30, 0, tzinfo=timezone.utc)
            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=fake_recycle, now=fixed_now)
            self.assertEqual(res.errors, [])
            self.assertEqual(res.moved, 4)
            self.assertEqual(res.m3u_created, 1)
            self.assertEqual(res.recycled, 1)
            self.assertEqual(res.skipped, 1)

            # Flat single-disc check
            self.assertTrue((roms / "ps1" / "Castlevania - Symphony of the Night (USA).chd").is_file())
            # Multi-disc folder + ordered .m3u check
            ff7_dir = roms / "ps1" / "Final Fantasy VII (USA)"
            m3u_path = ff7_dir / "Final Fantasy VII (USA).m3u"
            self.assertTrue(m3u_path.is_file())
            self.assertEqual(
                m3u_path.read_text(encoding="utf-8").splitlines(),
                [
                    "Final Fantasy VII (USA) (Disc 1).chd",
                    "Final Fantasy VII (USA) (Disc 2).chd",
                    "Final Fantasy VII (USA) (Disc 3).chd",
                ],
            )
            # Better-on-PC stayed in staging (not moved!)
            self.assertTrue((ps1_stage / "Persona 3 FES (USA).chd").is_file())
            # Non-game sent to Recycle Bin (not hard-deleted, tracked by fake_recycle)
            self.assertEqual(len(recycled), 1)
            self.assertEqual(recycled[0].name, "Official PlayStation Magazine Coverdisc 04 (USA).chd")

            # Manifest CSV schema & filename check
            expected_manifest = tools / "gamevault-sort-manifest-20261209.csv"
            self.assertEqual(res.manifest_path, expected_manifest)
            self.assertTrue(expected_manifest.is_file())
            with open(expected_manifest, "r", encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(tuple(rows[0].keys()), ls.MANIFEST_COLUMNS)
            actions = [r["action"] for r in rows]
            self.assertEqual(actions.count("move"), 4)
            self.assertEqual(actions.count("create_m3u"), 1)
            self.assertEqual(actions.count("recycle"), 1)
            self.assertTrue(all(len(r["sha256"]) == 64 for r in rows))

            # Undo last sort replays moves and recycles generated .m3u
            undo_res = ls.undo_last_sort(manifest_dir=tools, recycle_fn=fake_recycle)
            self.assertEqual(undo_res.errors, [])
            self.assertEqual(undo_res.restored_moves, 4)
            self.assertEqual(undo_res.recycled_m3u, 1)
            self.assertEqual(len(undo_res.recycled_notes), 1)
            self.assertTrue((ps1_stage / "Castlevania - Symphony of the Night (USA).chd").is_file())
            self.assertTrue((ps1_stage / "Final Fantasy VII (USA) (Disc 1).chd").is_file())
            self.assertFalse(m3u_path.exists())
            self.assertFalse(ff7_dir.exists())

            # Second undo finds nothing left to undo
            undo_again = ls.undo_last_sort(manifest_dir=tools, recycle_fn=fake_recycle)
            self.assertEqual(undo_again.restored_moves, 0)
            self.assertTrue(len(undo_again.errors) >= 1)

            # 2. 3DO multi-disc set: NEVER build a .m3u, keep flat
            tdo_stage = root / "stage_3do"
            tdo_stage.mkdir()
            (tdo_stage / "Wing Commander III (USA) (Disc 1).iso").write_bytes(b"wc3-d1")
            (tdo_stage / "Wing Commander III (USA) (Disc 2).iso").write_bytes(b"wc3-d2")

            tdo_plan = ls.build_sort_plan(tdo_stage, roms, "3do", audit_passed=True)
            self.assertFalse(any(it.action == "create_m3u" for it in tdo_plan.items))
            tdo_res = ls.execute_sort_plan(tdo_plan, manifest_dir=tools, recycle_fn=fake_recycle, now=fixed_now)
            self.assertEqual(tdo_res.m3u_created, 0)
            self.assertEqual(tdo_res.moved, 2)
            self.assertTrue((roms / "3do" / "Wing Commander III (USA) (Disc 1).iso").is_file())
            self.assertTrue((roms / "3do" / "Wing Commander III (USA) (Disc 2).iso").is_file())
            self.assertEqual(list((roms / "3do").rglob("*.m3u")), [])

    def test_never_overwrite_same_hash_skip_and_diff_hash_keep_both(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"
            dest_dir = roms / "n64"
            dest_dir.mkdir(parents=True)

            existing_same = dest_dir / "Super Mario 64 (USA).z64"
            existing_same.write_bytes(b"IDENTICAL_ROM_DATA")

            existing_diff = dest_dir / "Mario Kart 64 (USA).z64"
            existing_diff.write_bytes(b"ORIGINAL_MK64_DATA")

            stage = root / "stage"
            stage.mkdir()
            (stage / "Super Mario 64 (USA).z64").write_bytes(b"IDENTICAL_ROM_DATA")
            (stage / "Mario Kart 64 (USA).z64").write_bytes(b"DIFFERENT_MK64_DUMP")

            plan = ls.build_sort_plan(stage, roms, "n64", audit_passed=True)
            by_name = {it.source.name: it for it in plan.items}
            self.assertEqual(by_name["Super Mario 64 (USA).z64"].action, "skip_duplicate")
            self.assertEqual(by_name["Mario Kart 64 (USA).z64"].action, "move_conflict")
            self.assertTrue(by_name["Mario Kart 64 (USA).z64"].flagged)

            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res.skipped, 1)
            self.assertEqual(res.moved, 1)
            self.assertEqual(res.conflicts_kept, 1)

            # Original files untouched, conflict sibling exists alongside
            self.assertEqual(existing_same.read_bytes(), b"IDENTICAL_ROM_DATA")
            self.assertEqual(existing_diff.read_bytes(), b"ORIGINAL_MK64_DATA")
            conflict_files = [
                p for p in dest_dir.iterdir()
                if p.name.startswith("Mario Kart 64 (USA) [conflict-") and p.suffix == ".z64"
            ]
            self.assertEqual(len(conflict_files), 1)
            self.assertEqual(conflict_files[0].read_bytes(), b"DIFFERENT_MK64_DUMP")

    def test_send_to_recycle_bin_uses_shfileoperationw_with_fof_allowundo(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only SHFileOperationW check")
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "dummy.rom"
            sample.write_bytes(b"abc")
            captured: dict = {}

            def fake_shfileop(op_ptr):
                op = ctypes.cast(op_ptr, ctypes.POINTER(ls._SHFILEOPSTRUCTW)).contents
                captured["wFunc"] = op.wFunc
                captured["fFlags"] = op.fFlags
                captured["pFrom"] = op.pFrom
                return 0

            with mock.patch.object(ctypes.windll.shell32, "SHFileOperationW", side_effect=fake_shfileop):
                ls.send_to_recycle_bin(sample)

            self.assertEqual(captured["wFunc"], ls.FO_DELETE)
            self.assertTrue(captured["fFlags"] & ls.FOF_ALLOWUNDO)
            self.assertTrue(captured["pFrom"].startswith(str(sample.resolve())))


if __name__ == "__main__":
    unittest.main()
