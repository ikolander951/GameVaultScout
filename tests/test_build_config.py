from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "app"
for p in (ROOT, APP_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import app_paths  # noqa: E402
import build_windows  # noqa: E402


class BuildConfigTests(unittest.TestCase):
    def test_app_version_is_2_3_0_and_shared_with_build_script(self) -> None:
        self.assertEqual(app_paths.APP_VERSION, "2.3.0")
        self.assertEqual(build_windows.APP_VERSION, app_paths.APP_VERSION)
        self.assertEqual(build_windows.APP_VERSION_QUAD, "2.3.0.0")

    def test_build_script_declares_both_release_artifacts(self) -> None:
        self.assertEqual(
            build_windows.get_release_artifact_names(),
            (
                "GameVaultScout-2.3.0-Setup.exe",
                "GameVaultScout-2.3.0-Portable-win64.zip",
            ),
        )
        setup_path, portable_path = build_windows.get_release_artifact_paths()
        self.assertEqual(setup_path, build_windows.DIST_DIR / "GameVaultScout-2.3.0-Setup.exe")
        self.assertEqual(portable_path, build_windows.DIST_DIR / "GameVaultScout-2.3.0-Portable-win64.zip")

    def test_readme_matches_exact_build_outputs(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for artifact_name in build_windows.get_release_artifact_names():
            self.assertIn(artifact_name, readme)
        self.assertIn(f"v{app_paths.APP_VERSION}", readme)
        self.assertNotIn("2.2.0", readme)
        self.assertNotIn("2.1.0", readme)
        self.assertNotIn("LocalTrust.zip", readme)

    def test_native_windows_metadata_matches_app_version(self) -> None:
        nsi = (ROOT / "installer" / "GameVaultScout.nsi").read_text(encoding="utf-8")
        rc = (ROOT / "launcher" / "resource.rc").read_text(encoding="utf-8")
        manifest = (ROOT / "launcher" / "GameVaultScout.manifest").read_text(encoding="utf-8")

        self.assertIn('!define APP_VERSION "2.3.0"', nsi)
        self.assertIn('GameVaultScout-${APP_VERSION}-Setup.exe', nsi)
        self.assertIn("FILEVERSION     2,3,0,0", rc)
        self.assertIn("PRODUCTVERSION  2,3,0,0", rc)
        self.assertIn('"FileVersion",      "2.3.0"', rc)
        self.assertIn('"ProductVersion",   "2.3.0"', rc)
        self.assertIn('version="2.3.0.0"', manifest)

    def test_private_key_leak_guard_rejects_secret_extensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_zip = Path(tmp) / "leak.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("GameVaultScout/local-trust/secret.key", "PRIVATE KEY")
            with self.assertRaises(RuntimeError):
                build_windows._assert_no_private_keys_leaked([bad_zip])


if __name__ == "__main__":
    unittest.main()
