from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import bios_checker as bc  # noqa: E402


def _make_test_catalog(tmp_dir: Path) -> tuple[bc.BiosCatalog, dict[str, bytes]]:
    payloads = {
        "scph5501.bin": b"TEST_PS1_US_BIOS_CONTENT",
        "sega_101.bin": b"TEST_SATURN_JP_BIOS_CONTENT",
        "dc/dc_boot.bin": b"TEST_DC_BOOT_BIOS_CONTENT",
        "firmware.bin": b"ANY_NDS_FIRMWARE_DUMP",
    }
    raw = {
        "schema_version": 1,
        "verified_date": "2026-12-09",
        "sources": ["Test Fixture"],
        "notes": "Temp test catalog",
        "systems": [
            {
                "system_id": "ps1",
                "system_name": "Sony PlayStation (PS1)",
                "files": [
                    {
                        "filename": "scph5501.bin",
                        "md5": [hashlib.md5(payloads["scph5501.bin"]).hexdigest()],
                        "required": True,
                        "emulator": "Beetle PSX",
                        "description": "PS1 US BIOS",
                    }
                ],
            },
            {
                "system_id": "saturn",
                "system_name": "Sega Saturn",
                "files": [
                    {
                        "filename": "sega_101.bin",
                        "md5": [hashlib.md5(payloads["sega_101.bin"]).hexdigest()],
                        "required": True,
                        "emulator": "Beetle Saturn",
                        "description": "Saturn JP BIOS",
                    }
                ],
            },
            {
                "system_id": "dreamcast",
                "system_name": "Sega Dreamcast",
                "files": [
                    {
                        "filename": "dc/dc_boot.bin",
                        "md5": [hashlib.md5(payloads["dc/dc_boot.bin"]).hexdigest()],
                        "required": False,
                        "emulator": "Flycast",
                        "description": "Dreamcast Boot BIOS",
                    }
                ],
            },
            {
                "system_id": "nds",
                "system_name": "Nintendo DS",
                "files": [
                    {
                        "filename": "firmware.bin",
                        "md5": [],
                        "md5_varies": True,
                        "required": True,
                        "emulator": "melonDS",
                        "description": "NDS Firmware",
                    }
                ],
            },
        ],
    }
    cat_path = tmp_dir / "test_bios_requirements.json"
    cat_path.write_text(json.dumps(raw), encoding="utf-8")
    return bc.load_bios_catalog(cat_path), payloads


class ShippedBiosCatalogTests(unittest.TestCase):
    def test_shipped_bios_requirements_json_has_sources_date_and_valid_md5s(self) -> None:
        cat = bc.load_bios_catalog()
        self.assertTrue(re.fullmatch(r"\d{4}-\d{2}-\d{2}", cat.verified_date))
        self.assertTrue(any("emudeck" in s.lower() for s in cat.sources))
        self.assertTrue(any("libretro" in s.lower() for s in cat.sources))
        self.assertGreaterEqual(len(cat.requirements), 20)

        by_name = {r.filename: r for r in cat.requirements}
        self.assertIn("490f666e1afb15b7362b406ed1cea246", by_name["scph5501.bin"].md5s)
        self.assertIn("8dd7d5296a650fac7319bce665a6a53c", by_name["scph5500.bin"].md5s)
        self.assertIn("32736f17079d0b2b7024407c39bd3050", by_name["scph5502.bin"].md5s)
        self.assertIn("85ec9ca47d8f6807718151cbcca8b964", by_name["sega_101.bin"].md5s)
        self.assertIn("3240872c70984b6cbfda1586cab68dbe", by_name["mpr-17933.bin"].md5s)
        self.assertIn("a860e8c0b6d573d191e4ec7db1b1e4f6", by_name["gba_bios.bin"].md5s)
        self.assertIn("e10c53c2f8b90bab96ead2d368858623", by_name["dc/dc_boot.bin"].md5s)
        self.assertIn("51f2f43ae2f3508a14d9f56597e2d3ce", by_name["panafz10.bin"].md5s)

        for req in cat.requirements:
            if req.md5_varies:
                continue
            self.assertTrue(len(req.md5s) >= 1, f"{req.filename} missing MD5")
            for digest in req.md5s:
                self.assertRegex(digest, r"^[0-9a-f]{32}$", f"Invalid MD5 in {req.filename}: {digest}")

    def test_bios_checker_never_imports_network_libraries(self) -> None:
        src = (APP_DIR / "bios_checker.py").read_text(encoding="utf-8")
        for forbidden in ("urllib", "requests", "curl_cffi", "http.client"):
            self.assertNotIn(f"import {forbidden}", src)
            self.assertNotIn(f"from {forbidden}", src)


class BiosScanAndExportTests(unittest.TestCase):
    def test_scan_classifies_ok_wrong_hash_missing_unknown_extra_and_only_problems(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat, payloads = _make_test_catalog(root)
            bios_dir = root / "bios"
            bios_dir.mkdir()

            # OK (valid MD5)
            (bios_dir / "scph5501.bin").write_bytes(payloads["scph5501.bin"])
            # Wrong hash
            (bios_dir / "sega_101.bin").write_bytes(b"CORRUPTED_SATURN_BIOS")
            # dc/dc_boot.bin is Missing
            # OK (varies per dump)
            (bios_dir / "firmware.bin").write_bytes(b"CUSTOM_USER_NDS_FIRMWARE")
            # Unknown extra
            (bios_dir / "random_extra.bin").write_bytes(b"WHO_AM_I")

            report = bc.scan_bios_directory(bios_dir, catalog=cat)
            by_file = {e.filename: e for e in report.entries}
            self.assertEqual(by_file["scph5501.bin"].status, bc.STATUS_OK)
            self.assertEqual(by_file["sega_101.bin"].status, bc.STATUS_WRONG_HASH)
            self.assertEqual(by_file["dc/dc_boot.bin"].status, bc.STATUS_MISSING)
            self.assertEqual(by_file["firmware.bin"].status, bc.STATUS_PRESENT_UNVERIFIABLE)
            self.assertFalse(by_file["firmware.bin"].is_problem)
            self.assertEqual(by_file["random_extra.bin"].status, bc.STATUS_UNKNOWN_EXTRA)

            counts = report.summary_counts()
            self.assertEqual(counts["ok"], 1)
            self.assertEqual(counts["present_unverifiable"], 1)
            self.assertEqual(counts["wrong_hash"], 1)
            self.assertEqual(counts["missing"], 1)
            self.assertEqual(counts["unknown_extra"], 1)
            self.assertEqual(counts["problems"], 3)

            # "Only problems" filter excludes OK entries
            prob_entries = report.entries_filtered(only_problems=True)
            self.assertEqual({e.filename for e in prob_entries}, {"sega_101.bin", "dc/dc_boot.bin", "random_extra.bin"})

            # Missing list generation (Text & CSV)
            missing_txt = bc.export_missing_text(report)
            self.assertIn("sega_101.bin", missing_txt)
            self.assertIn("dc/dc_boot.bin", missing_txt)
            self.assertNotIn("scph5501.bin", missing_txt)

            missing_csv = bc.export_missing_csv(report)
            rows = list(csv.DictReader(io.StringIO(missing_csv)))
            self.assertEqual({r["filename"] for r in rows}, {"sega_101.bin", "dc/dc_boot.bin"})


class BiosInstallAndZipTests(unittest.TestCase):
    def test_single_file_install_verifies_md5_before_copy_and_refuses_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat, payloads = _make_test_catalog(root)
            bios_dir = root / "bios"
            tools_dir = root / "tools"
            downloads = root / "Downloads"
            downloads.mkdir()

            # 1. Mismatched file must be REFUSED before copying
            bad_src = downloads / "scph5501.bin"
            bad_src.write_bytes(b"WRONG_BYTES")
            res_bad = bc.install_bios_from_source(
                bad_src,
                bios_dir,
                catalog=cat,
                allow_mismatch_override=False,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
            )
            self.assertEqual(len(res_bad.installed), 0)
            self.assertEqual(len(res_bad.refused_mismatches), 1)
            self.assertFalse((bios_dir / "scph5501.bin").exists())

            # 2. Override explicitly allowed -> copies file & re-scan reports Wrong hash
            res_override = bc.install_bios_from_source(
                bad_src,
                bios_dir,
                catalog=cat,
                allow_mismatch_override=True,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
            )
            self.assertEqual(len(res_override.installed), 1)
            self.assertTrue((bios_dir / "scph5501.bin").is_file())
            assert res_override.updated_report is not None
            by_file = {e.filename: e for e in res_override.updated_report.entries}
            self.assertEqual(by_file["scph5501.bin"].status, bc.STATUS_WRONG_HASH)

            # 3. Valid file replaces wrong-hash file -> backs up old file first + logs bios_backup!
            fixed_now = datetime(2026, 12, 9, 7, 15, 30, tzinfo=timezone.utc)
            good_src = downloads / "scph5501.bin"
            good_src.write_bytes(payloads["scph5501.bin"])
            res_good = bc.install_bios_from_source(
                good_src,
                bios_dir,
                catalog=cat,
                allow_mismatch_override=False,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
                now=fixed_now,
            )
            self.assertEqual(len(res_good.installed), 1)
            self.assertEqual(len(res_good.backups), 1)
            backup_path = res_good.backups[0][2]
            self.assertEqual(backup_path.name, "scph5501.bin.bak-20261209-071530")
            self.assertTrue(backup_path.is_file())
            self.assertEqual(backup_path.read_bytes(), b"WRONG_BYTES")
            self.assertTrue(res_good.source_in_downloads)
            self.assertTrue(res_good.source_fully_installed)
            assert res_good.updated_report is not None
            by_file = {e.filename: e for e in res_good.updated_report.entries}
            self.assertEqual(by_file["scph5501.bin"].status, bc.STATUS_OK)
            self.assertNotIn("scph5501.bin", [e.filename for e in res_good.updated_report.missing_entries()])

            # Verify manifest logged bios_backup + bios_install
            manifest_csv = tools_dir / "gamevault-sort-manifest-20261209.csv"
            with open(manifest_csv, "r", encoding="utf-8", newline="") as f:
                m_rows = list(csv.DictReader(f))
            self.assertTrue(any(r["action"] == "bios_backup" and r["destination"] == str(backup_path) for r in m_rows))

            # 4. Re-installing identical hash skips without creating another backup
            res_dup = bc.install_bios_from_source(
                good_src,
                bios_dir,
                catalog=cat,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
                now=fixed_now,
            )
            self.assertEqual(len(res_dup.installed), 0)
            self.assertEqual(len(res_dup.backups), 0)
            self.assertEqual(len(res_dup.skipped_existing), 1)

            # 5. Mismatch override CANNOT clobber a verified-OK BIOS without separate allow_replace_verified_ok=True
            bad_again = downloads / "scph5501.bin"
            bad_again.write_bytes(b"CORRUPT_OVERRIDE_ATTEMPT")
            res_refused_ok = bc.install_bios_from_source(
                bad_again,
                bios_dir,
                catalog=cat,
                allow_mismatch_override=True,
                allow_replace_verified_ok=False,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
                now=fixed_now,
            )
            self.assertEqual(len(res_refused_ok.installed), 0)
            self.assertEqual(len(res_refused_ok.refused_verified_overwrite), 1)
            self.assertEqual((bios_dir / "scph5501.bin").read_bytes(), payloads["scph5501.bin"])

            # 6. With BOTH explicit confirmations, backs up verified good BIOS first, logs it, then writes
            res_forced = bc.install_bios_from_source(
                bad_again,
                bios_dir,
                catalog=cat,
                allow_mismatch_override=True,
                allow_replace_verified_ok=True,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
                now=fixed_now,
            )
            self.assertEqual(len(res_forced.installed), 1)
            self.assertEqual(len(res_forced.backups), 1)
            backup2 = res_forced.backups[0][2]
            self.assertEqual(backup2.name, "scph5501.bin.bak-20261209-071530-2")
            self.assertEqual(backup2.read_bytes(), payloads["scph5501.bin"])
            self.assertEqual((bios_dir / "scph5501.bin").read_bytes(), b"CORRUPT_OVERRIDE_ATTEMPT")

    def test_zip_install_extracts_verified_refuses_mismatch_blocks_zipslip_and_recycles_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat, payloads = _make_test_catalog(root)
            bios_dir = root / "bios"
            tools_dir = root / "tools"
            downloads = root / "Downloads"
            downloads.mkdir()

            bundle_zip = downloads / "my_bios_pack.zip"
            with zipfile.ZipFile(bundle_zip, "w") as zf:
                zf.writestr("ps1/scph5501.bin", payloads["scph5501.bin"])
                zf.writestr("dc/dc_boot.bin", payloads["dc/dc_boot.bin"])
                zf.writestr("sega_101.bin", b"BAD_SATURN_HASH")
                zf.writestr("readme.txt", b"unrelated text")

            fixed_now = datetime(2026, 12, 9, 7, 0, 0, tzinfo=timezone.utc)
            res = bc.install_bios_from_source(
                bundle_zip,
                bios_dir,
                catalog=cat,
                allow_mismatch_override=False,
                manifest_dir=tools_dir,
                downloads_dir=downloads,
                now=fixed_now,
            )
            self.assertEqual(len(res.installed), 2)
            self.assertEqual(len(res.refused_mismatches), 1)
            self.assertEqual(len(res.unrecognized), 1)
            self.assertTrue(res.source_in_downloads)
            # Partial zip (has refused + unrecognized members) must NOT be flagged as fully installed
            self.assertFalse(res.source_fully_installed)
            self.assertTrue((bios_dir / "scph5501.bin").is_file())
            self.assertTrue((bios_dir / "dc" / "dc_boot.bin").is_file())
            self.assertFalse((bios_dir / "sega_101.bin").exists())

            # Re-scan immediately reflects installed files
            assert res.updated_report is not None
            missing_names = {e.filename for e in res.updated_report.missing_entries()}
            self.assertEqual(missing_names, {"sega_101.bin", "firmware.bin"})

            # Recycle source in Downloads via Recycle Bin + manifest row
            recycled_paths: list[Path] = []
            trash_dir = root / "fake_recycle"
            trash_dir.mkdir()

            def fake_recycle(p: Path) -> None:
                recycled_paths.append(p)
                p.replace(trash_dir / p.name)

            manifest_path = bc.recycle_bios_source(
                bundle_zip,
                manifest_dir=tools_dir,
                recycle_fn=fake_recycle,
                now=fixed_now,
            )
            self.assertEqual(recycled_paths, [bundle_zip])
            self.assertFalse(bundle_zip.exists())
            with open(manifest_path, "r", encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            actions = [r["action"] for r in rows]
            self.assertEqual(actions.count("bios_install"), 2)
            self.assertEqual(actions.count("recycle"), 1)

            # Zip-Slip archive must be blocked
            evil_zip = root / "evil.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../escape.bin", b"pwned")
            with self.assertRaises(RuntimeError):
                bc.inspect_bios_source(evil_zip, catalog=cat)

    def test_oversized_bios_member_skipped_before_reading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat, _ = _make_test_catalog(root)
            bios_dir = root / "bios"
            big_zip = root / "big.zip"
            with zipfile.ZipFile(big_zip, "w") as zf:
                zf.writestr("scph5501.bin", b"X" * 200)

            res = bc.install_bios_from_source(
                big_zip,
                bios_dir,
                catalog=cat,
                manifest_dir=None,
                max_file_bytes=64,
            )
            self.assertEqual(len(res.installed), 0)
            self.assertEqual(len(res.skipped_oversized), 1)
            self.assertFalse((bios_dir / "scph5501.bin").exists())


if __name__ == "__main__":
    unittest.main()
