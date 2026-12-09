import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

from updater import ReleaseAsset, download_release_asset  # noqa: E402


class RequireSha256Test(unittest.TestCase):
    def test_refuses_asset_without_checksum(self):
        asset = ReleaseAsset(
            name="GameVaultScout-9.9.9-Setup.exe",
            download_url="https://github.com/ikolander951/GameVaultScout/releases/download/v9.9.9/GameVaultScout-9.9.9-Setup.exe",
            sha256="",
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError) as ctx:
                download_release_asset(asset, dest_dir=Path(tmp))
            self.assertIn("SHA-256", str(ctx.exception))
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
