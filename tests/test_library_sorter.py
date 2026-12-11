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
            "Kingdom Hearts (USA).iso",
            "Kingdom Hearts II (USA).chd",
            "Kingdom Hearts Re-Chain of Memories (USA).iso",
            "Okami (USA).iso",
            "Ōkami (Europe) (En,Fr,De).iso",
            "Disgaea - Hour of Darkness (USA).iso",
            "Shin Megami Tensei III - Nocturne HD Remaster (USA).nsp",
            "Persona 3 Reload (USA).nsp",
            "Final Fantasy VI Pixel Remaster (USA).nsp",
            "Final Fantasy I-VI Pixel Remaster (USA).nsp",
        ]
        for name in should_match:
            self.assertIsNotNone(ls.match_better_on_pc(name, seeds), f"Expected Better-on-PC match for {name}")

        # Tightened aliases must NOT over-match distinct classic/handheld originals
        should_not_match = [
            "Final Fantasy III (USA).sfc",
            "Final Fantasy VI (USA).sfc",
            "Final Fantasy IV Advance (USA).gba",
            "Final Fantasy I & II - Dawn of Souls (USA).gba",
            "Persona 3 FES (USA).chd",
            "Persona 3 Portable (USA).cso",
            "Shin Megami Tensei - Nocturne (USA).chd",
            "Kingdom Hearts - Chain of Memories (USA).gba",
            "Kingdom Hearts 358-2 Days (USA).nds",
            "Okamiden (USA).nds",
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
            (ps1_stage / "Final Fantasy X (USA).chd").write_bytes(b"ffx")
            (ps1_stage / "Official PlayStation Magazine Coverdisc 04 (USA).chd").write_bytes(b"opm4")

            plan = ls.build_sort_plan(ps1_stage, roms, "ps1", audit_passed=True)
            by_action = {it.action: [] for it in plan.items}
            for it in plan.items:
                by_action[it.action].append(it)

            self.assertEqual(len(by_action["move"]), 4)
            self.assertEqual(len(by_action["create_m3u"]), 1)
            self.assertEqual(len(by_action["skip_better_on_pc"]), 1)
            self.assertEqual(len(by_action["flag_non_game"]), 1)

            # Fix #5: non-game items must NOT be preselected for Recycle Bin (default skip; user must opt in)
            non_game_item = by_action["flag_non_game"][0]
            self.assertEqual(non_game_item.user_choice, "skip")
            # User explicitly opts in to recycle this non-game disc
            non_game_item.user_choice = "recycle"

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

            # Single-disc stays flat directly in roms\ps1\
            self.assertTrue((roms / "ps1" / "Castlevania - Symphony of the Night (USA).chd").is_file())
            # Multi-disc uses ES-DE directory-as-file: roms\ps1\<Title>.m3u\<Title>.m3u + discs (no loose discs in ps1\)
            m3u_dir = roms / "ps1" / "Final Fantasy VII (USA).m3u"
            self.assertTrue(m3u_dir.is_dir())
            self.assertFalse((roms / "ps1" / "Final Fantasy VII (USA) (Disc 1).chd").exists())
            self.assertTrue((m3u_dir / "Final Fantasy VII (USA) (Disc 1).chd").is_file())
            self.assertTrue((m3u_dir / "Final Fantasy VII (USA) (Disc 2).chd").is_file())
            self.assertTrue((m3u_dir / "Final Fantasy VII (USA) (Disc 3).chd").is_file())
            m3u_path = m3u_dir / "Final Fantasy VII (USA).m3u"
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
            self.assertTrue((ps1_stage / "Final Fantasy X (USA).chd").is_file())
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

            # Undo last sort verifies hashes, replays moves, recycles generated .m3u, removes empty .m3u/ dir,
            # and reports full original path for recycled items
            undo_res = ls.undo_last_sort(manifest_dir=tools, recycle_fn=fake_recycle)
            self.assertEqual(undo_res.errors, [])
            self.assertEqual(undo_res.restored_moves, 4)
            self.assertEqual(undo_res.recycled_m3u, 1)
            self.assertEqual(undo_res.skipped_mismatches, 0)
            self.assertEqual(len(undo_res.recycled_notes), 1)
            self.assertIn(str(ps1_stage / "Official PlayStation Magazine Coverdisc 04 (USA).chd"), undo_res.recycled_notes[0])
            self.assertTrue((ps1_stage / "Castlevania - Symphony of the Night (USA).chd").is_file())
            self.assertTrue((ps1_stage / "Final Fantasy VII (USA) (Disc 1).chd").is_file())
            self.assertFalse(m3u_path.exists())
            self.assertFalse(m3u_dir.exists())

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

    def test_cross_drive_verified_move_and_refuse_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src.bin"
            src.write_bytes(b"CROSS_DRIVE_ROM_BYTES")
            expected_sha = ls.sha256_file(src)
            dest = root / "dest_dir" / "dst.bin"

            # Force copy-then-delete path (simulating cross-drive move)
            actual = ls._verified_move_no_overwrite(src, dest, expected_sha256=expected_sha, force_copy=True)
            self.assertEqual(actual, expected_sha)
            self.assertTrue(dest.is_file())
            self.assertFalse(src.exists())
            self.assertEqual(dest.read_bytes(), b"CROSS_DRIVE_ROM_BYTES")
            self.assertEqual(list(dest.parent.glob("*.gvs_tmp_*")), [])

            # Refuses to overwrite existing destination
            src2 = root / "src2.bin"
            src2.write_bytes(b"NEW_DATA")
            with self.assertRaises(FileExistsError):
                ls._verified_move_no_overwrite(src2, dest, force_copy=True)
            self.assertTrue(src2.is_file())
            self.assertEqual(dest.read_bytes(), b"CROSS_DRIVE_ROM_BYTES")

            # Fails & leaves source untouched + cleans temp file on SHA-256 mismatch
            dest_bad = root / "dest_dir" / "bad.bin"
            with self.assertRaises(RuntimeError):
                ls._verified_move_no_overwrite(src2, dest_bad, expected_sha256="0" * 64, force_copy=True)
            self.assertTrue(src2.is_file())
            self.assertFalse(dest_bad.exists())
            self.assertEqual(list(dest_bad.parent.glob("*.gvs_tmp_*")), [])

    def test_m3u_never_overwrites_existing_or_conflict_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"
            ps1_dir = roms / "ps1"
            ps1_dir.mkdir(parents=True)

            stage = root / "stage"
            stage.mkdir()
            (stage / "Chrono Cross (USA) (Disc 1).chd").write_bytes(b"cc-d1")
            (stage / "Chrono Cross (USA) (Disc 2).chd").write_bytes(b"cc-d2")

            m3u_content = ls.build_m3u_content([
                "Chrono Cross (USA) (Disc 1).chd",
                "Chrono Cross (USA) (Disc 2).chd",
            ])
            import hashlib
            short = hashlib.sha256(m3u_content.encode("utf-8")).hexdigest()[:8]

            m3u_dir = ps1_dir / "Chrono Cross (USA).m3u"
            m3u_dir.mkdir(parents=True)

            # Pre-populate both the main .m3u AND the first conflict slot inside <Title>.m3u\ with different content
            existing_main = m3u_dir / "Chrono Cross (USA).m3u"
            existing_main.write_text("custom-user-playlist\n", encoding="utf-8")
            existing_c1 = m3u_dir / f"Chrono Cross (USA) [conflict-{short}].m3u"
            existing_c1.write_text("earlier-conflict\n", encoding="utf-8")

            plan = ls.build_sort_plan(stage, roms, "ps1", audit_passed=True)
            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res.errors, [])
            self.assertEqual(res.m3u_created, 1)
            self.assertEqual(res.conflicts_kept, 1)
            # Neither existing file was overwritten
            self.assertEqual(existing_main.read_text(encoding="utf-8"), "custom-user-playlist\n")
            self.assertEqual(existing_c1.read_text(encoding="utf-8"), "earlier-conflict\n")
            c2 = m3u_dir / f"Chrono Cross (USA) [conflict-{short}-2].m3u"
            self.assertTrue(c2.is_file())
            self.assertEqual(c2.read_text(encoding="utf-8"), m3u_content)

            # Also verify an existing regular FILE at ps1/<Title>.m3u is preserved (uses <Title> [conflict].m3u/)
            stage2 = root / "stage2"
            stage2.mkdir()
            (stage2 / "Xenogears (USA) (Disc 1).chd").write_bytes(b"xg-d1")
            (stage2 / "Xenogears (USA) (Disc 2).chd").write_bytes(b"xg-d2")
            legacy_file = ps1_dir / "Xenogears (USA).m3u"
            legacy_file.write_text("legacy-flat-playlist\n", encoding="utf-8")

            plan2 = ls.build_sort_plan(stage2, roms, "ps1", audit_passed=True)
            res2 = ls.execute_sort_plan(plan2, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res2.errors, [])
            self.assertEqual(res2.moved, 2)
            self.assertEqual(res2.m3u_created, 1)
            self.assertEqual(legacy_file.read_text(encoding="utf-8"), "legacy-flat-playlist\n")
            conflict_dir = ps1_dir / "Xenogears (USA) [conflict].m3u"
            self.assertTrue(conflict_dir.is_dir())
            self.assertTrue((conflict_dir / "Xenogears (USA) [conflict].m3u").is_file())
            self.assertTrue((conflict_dir / "Xenogears (USA) (Disc 1).chd").is_file())
            self.assertTrue((conflict_dir / "Xenogears (USA) (Disc 2).chd").is_file())

    def test_undo_verifies_sha256_and_skips_modified_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"
            stage = root / "stage"
            stage.mkdir()
            (stage / "Parasite Eve (USA) (Disc 1).chd").write_bytes(b"pe-d1")
            (stage / "Parasite Eve (USA) (Disc 2).chd").write_bytes(b"pe-d2")

            plan = ls.build_sort_plan(stage, roms, "ps1", audit_passed=True)
            ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)

            # Tamper with Disc 2 and the .m3u inside Parasite Eve (USA).m3u\ after sort
            pe_dir = roms / "ps1" / "Parasite Eve (USA).m3u"
            tampered_disc2 = pe_dir / "Parasite Eve (USA) (Disc 2).chd"
            tampered_disc2.write_bytes(b"USER_EDITED_OR_CORRUPTED")
            tampered_m3u = pe_dir / "Parasite Eve (USA).m3u"
            tampered_m3u.write_text("user edited playlist\n", encoding="utf-8")

            recycled: list[Path] = []
            undo_res = ls.undo_last_sort(manifest_dir=tools, recycle_fn=recycled.append)
            self.assertEqual(undo_res.restored_moves, 1)
            self.assertEqual(undo_res.recycled_m3u, 0)
            self.assertEqual(undo_res.skipped_mismatches, 2)
            self.assertTrue(any("SHA-256 mismatch" in e for e in undo_res.errors))
            # Unmodified Disc 1 restored; tampered Disc 2, .m3u, and non-empty .m3u/ dir left untouched
            self.assertTrue((stage / "Parasite Eve (USA) (Disc 1).chd").is_file())
            self.assertFalse((stage / "Parasite Eve (USA) (Disc 2).chd").exists())
            self.assertTrue(pe_dir.is_dir())
            self.assertEqual(tampered_disc2.read_bytes(), b"USER_EDITED_OR_CORRUPTED")
            self.assertEqual(tampered_m3u.read_text(encoding="utf-8"), "user edited playlist\n")
            self.assertEqual(recycled, [])

    def test_audit_fingerprint_verification_rejects_post_audit_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "stage"
            stage.mkdir()
            rom = stage / "Super Mario 64 (USA).z64"
            rom.write_bytes(b"\x80\x37\x12\x40" + b"GOOD")
            fps = ls.compute_target_fingerprints(stage)

            # Modify file after audit
            rom.write_bytes(b"\x80\x37\x12\x40" + b"TAMPERED")
            with self.assertRaises(ls.AuditNotVerifiedError):
                ls.build_sort_plan(stage, root / "roms", "n64", audit_passed=True, verified_fingerprints=fps)

    def test_cue_bin_two_disc_set_m3u_lists_only_cues_and_moves_bins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"
            stage = root / "stage"
            stage.mkdir()

            (stage / "Metal Gear Solid (USA) (Disc 1).cue").write_text(
                'FILE "Metal Gear Solid (USA) (Disc 1).bin" BINARY\n  TRACK 01 MODE2/2352\n',
                encoding="utf-8",
            )
            (stage / "Metal Gear Solid (USA) (Disc 1).bin").write_bytes(b"mgs-d1-bin")
            (stage / "Metal Gear Solid (USA) (Disc 2).cue").write_text(
                'FILE "Metal Gear Solid (USA) (Disc 2).bin" BINARY\n  TRACK 01 MODE2/2352\n',
                encoding="utf-8",
            )
            (stage / "Metal Gear Solid (USA) (Disc 2).bin").write_bytes(b"mgs-d2-bin")

            # Also verify a single-disc CUE+BIN stays flat with no .m3u
            (stage / "Crash Bandicoot (USA) (Disc 1).cue").write_text(
                'FILE "Crash Bandicoot (USA) (Disc 1).bin" BINARY\n', encoding="utf-8"
            )
            (stage / "Crash Bandicoot (USA) (Disc 1).bin").write_bytes(b"crash-bin")

            plan = ls.build_sort_plan(stage, roms, "ps1", audit_passed=True)
            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res.errors, [])
            self.assertEqual(res.moved, 6)
            self.assertEqual(res.m3u_created, 1)

            mgs_dir = roms / "ps1" / "Metal Gear Solid (USA).m3u"
            self.assertTrue(mgs_dir.is_dir())
            # Both .cue and .bin files moved into <Title>.m3u/
            self.assertTrue((mgs_dir / "Metal Gear Solid (USA) (Disc 1).cue").is_file())
            self.assertTrue((mgs_dir / "Metal Gear Solid (USA) (Disc 1).bin").is_file())
            self.assertTrue((mgs_dir / "Metal Gear Solid (USA) (Disc 2).cue").is_file())
            self.assertTrue((mgs_dir / "Metal Gear Solid (USA) (Disc 2).bin").is_file())
            # Playlist lists ONLY the 2 .cue files, NEVER the .bin files
            m3u_lines = (mgs_dir / "Metal Gear Solid (USA).m3u").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                m3u_lines,
                [
                    "Metal Gear Solid (USA) (Disc 1).cue",
                    "Metal Gear Solid (USA) (Disc 2).cue",
                ],
            )
            # Single-disc CUE+BIN stayed flat in ps1/ with no .m3u
            self.assertTrue((roms / "ps1" / "Crash Bandicoot (USA) (Disc 1).cue").is_file())
            self.assertTrue((roms / "ps1" / "Crash Bandicoot (USA) (Disc 1).bin").is_file())
            self.assertFalse((roms / "ps1" / "Crash Bandicoot (USA).m3u").exists())

            # Descriptor priority also works for .gdi over tracks and .ccd over .img/.sub
            self.assertEqual(
                ls.select_m3u_launch_entries([
                    "Shenmue (USA) (Disc 1).gdi",
                    "Shenmue (USA) (Disc 1) (Track 01).bin",
                    "Shenmue (USA) (Disc 1) (Track 02).raw",
                    "Shenmue (USA) (Disc 2).gdi",
                    "Shenmue (USA) (Disc 2) (Track 01).bin",
                ]),
                ["Shenmue (USA) (Disc 1).gdi", "Shenmue (USA) (Disc 2).gdi"],
            )
            self.assertEqual(
                ls.select_m3u_launch_entries([
                    "Policenauts (Japan) [T-En] (Disc 1).ccd",
                    "Policenauts (Japan) [T-En] (Disc 1).img",
                    "Policenauts (Japan) [T-En] (Disc 1).sub",
                    "Policenauts (Japan) [T-En] (Disc 2).ccd",
                    "Policenauts (Japan) [T-En] (Disc 2).img",
                    "Policenauts (Japan) [T-En] (Disc 2).sub",
                ]),
                [
                    "Policenauts (Japan) [T-En] (Disc 1).ccd",
                    "Policenauts (Japan) [T-En] (Disc 2).ccd",
                ],
            )

    def test_multitrack_cue_bin_disc_set_moves_all_tracks_and_lists_only_cues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"
            stage = root / "stage"
            stage.mkdir()

            (stage / "Lunar (USA) (Disc 1).cue").write_text(
                'FILE "Lunar (USA) (Disc 1) (Track 01).bin" BINARY\n'
                'FILE "Lunar (USA) (Disc 1) (Track 02).bin" BINARY\n'
                'FILE "Lunar (USA) (Disc 1) (Track 03).bin" BINARY\n',
                encoding="utf-8",
            )
            (stage / "Lunar (USA) (Disc 1) (Track 01).bin").write_bytes(b"d1t1")
            (stage / "Lunar (USA) (Disc 1) (Track 02).bin").write_bytes(b"d1t2")
            (stage / "Lunar (USA) (Disc 1) (Track 03).bin").write_bytes(b"d1t3")
            (stage / "Lunar (USA) (Disc 2).cue").write_text(
                'FILE "Lunar (USA) (Disc 2) (Track 01).bin" BINARY\n'
                'FILE "Lunar (USA) (Disc 2) (Track 02).bin" BINARY\n',
                encoding="utf-8",
            )
            (stage / "Lunar (USA) (Disc 2) (Track 01).bin").write_bytes(b"d2t1")
            (stage / "Lunar (USA) (Disc 2) (Track 02).bin").write_bytes(b"d2t2")

            plan = ls.build_sort_plan(stage, roms, "ps1", audit_passed=True)
            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res.errors, [])
            self.assertEqual(res.moved, 7)
            self.assertEqual(res.m3u_created, 1)

            lunar_dir = roms / "ps1" / "Lunar (USA).m3u"
            self.assertTrue(lunar_dir.is_dir())
            # No loose track .bin files left in roms/ps1/
            self.assertEqual(list((roms / "ps1").glob("*.bin")), [])
            self.assertTrue((lunar_dir / "Lunar (USA) (Disc 1) (Track 01).bin").is_file())
            self.assertTrue((lunar_dir / "Lunar (USA) (Disc 1) (Track 03).bin").is_file())
            self.assertTrue((lunar_dir / "Lunar (USA) (Disc 2) (Track 02).bin").is_file())

            m3u_lines = (lunar_dir / "Lunar (USA).m3u").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                m3u_lines,
                [
                    "Lunar (USA) (Disc 1).cue",
                    "Lunar (USA) (Disc 2).cue",
                ],
            )

            # Undo restores all 7 files and removes empty Lunar (USA).m3u/ dir
            trash = root / "trash"
            trash.mkdir()
            undo_res = ls.undo_last_sort(manifest_dir=tools, recycle_fn=lambda p: p.replace(trash / p.name))
            self.assertEqual(undo_res.errors, [])
            self.assertEqual(undo_res.restored_moves, 7)
            self.assertEqual(undo_res.recycled_m3u, 1)
            self.assertFalse(lunar_dir.exists())

    def test_ten_plus_disc_set_m3u_numeric_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"
            stage = root / "stage"
            stage.mkdir()

            # Create 12 discs in shuffled order
            for num in (10, 2, 12, 1, 11, 9, 3, 8, 4, 7, 5, 6):
                (stage / f"Grand Saga (USA) (Disc {num}).chd").write_bytes(f"disc-{num}".encode("ascii"))

            plan = ls.build_sort_plan(stage, roms, "ps1", audit_passed=True)
            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res.errors, [])
            self.assertEqual(res.moved, 12)
            self.assertEqual(res.m3u_created, 1)

            saga_dir = roms / "ps1" / "Grand Saga (USA).m3u"
            m3u_lines = (saga_dir / "Grand Saga (USA).m3u").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                m3u_lines,
                [f"Grand Saga (USA) (Disc {n}).chd" for n in range(1, 13)],
            )

    def test_cue_bin_hash_conflict_preserves_cue_references_as_unit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roms = root / "roms"
            tools = root / "tools"

            # Case 1: Multi-disc CUE+BIN conflict inside existing <Title>.m3u/ keeps entire incoming set intact
            existing_dir = roms / "ps1" / "Riven (USA).m3u"
            existing_dir.mkdir(parents=True)
            (existing_dir / "Riven (USA) (Disc 1).cue").write_text('FILE "Riven (USA) (Disc 1).bin" BINARY\n', encoding="utf-8")
            (existing_dir / "Riven (USA) (Disc 1).bin").write_bytes(b"ORIGINAL_DUMP_D1")

            stage_multi = root / "stage_multi"
            stage_multi.mkdir()
            (stage_multi / "Riven (USA) (Disc 1).cue").write_text('FILE "Riven (USA) (Disc 1).bin" BINARY\n', encoding="utf-8")
            (stage_multi / "Riven (USA) (Disc 1).bin").write_bytes(b"NEW_REV_DUMP_D1")
            (stage_multi / "Riven (USA) (Disc 2).cue").write_text('FILE "Riven (USA) (Disc 2).bin" BINARY\n', encoding="utf-8")
            (stage_multi / "Riven (USA) (Disc 2).bin").write_bytes(b"NEW_REV_DUMP_D2")

            plan = ls.build_sort_plan(stage_multi, roms, "ps1", audit_passed=True)
            res = ls.execute_sort_plan(plan, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res.errors, [])
            self.assertEqual(res.moved, 4)
            self.assertEqual(res.m3u_created, 1)
            # Original untouched
            self.assertEqual((existing_dir / "Riven (USA) (Disc 1).bin").read_bytes(), b"ORIGINAL_DUMP_D1")
            # Whole incoming set kept together in conflict folder with exact original filenames (no broken .cue!)
            conflict_dir = roms / "ps1" / "Riven (USA) [conflict].m3u"
            self.assertTrue(conflict_dir.is_dir())
            self.assertTrue((conflict_dir / "Riven (USA) (Disc 1).cue").is_file())
            self.assertTrue((conflict_dir / "Riven (USA) (Disc 1).bin").is_file())
            self.assertEqual(
                (conflict_dir / "Riven (USA) [conflict].m3u").read_text(encoding="utf-8").splitlines(),
                ["Riven (USA) (Disc 1).cue", "Riven (USA) (Disc 2).cue"],
            )

            # Case 2: Flat single-disc CUE+BIN conflict refuses partial rename of .bin
            (roms / "ps1" / "Tekken 3 (USA).bin").write_bytes(b"OLD_TEKKEN_BIN")
            stage_flat = root / "stage_flat"
            stage_flat.mkdir()
            (stage_flat / "Tekken 3 (USA).cue").write_text('FILE "Tekken 3 (USA).bin" BINARY\n', encoding="utf-8")
            (stage_flat / "Tekken 3 (USA).bin").write_bytes(b"NEW_TEKKEN_BIN")

            plan_flat = ls.build_sort_plan(stage_flat, roms, "ps1", audit_passed=True)
            self.assertTrue(all(it.action == "flag_cue_conflict" and it.user_choice == "skip" for it in plan_flat.items))
            res_flat = ls.execute_sort_plan(plan_flat, manifest_dir=tools, recycle_fn=lambda _p: None)
            self.assertEqual(res_flat.moved, 0)
            self.assertEqual(res_flat.skipped, 2)
            # No orphaned [conflict-xxxx].bin created; both staged and existing untouched
            self.assertEqual([p for p in (roms / "ps1").iterdir() if "Tekken 3" in p.name and "conflict" in p.name], [])
            self.assertTrue((stage_flat / "Tekken 3 (USA).cue").is_file())
            self.assertTrue((stage_flat / "Tekken 3 (USA).bin").is_file())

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
