from __future__ import annotations

import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

APP_DIR = Path(__file__).resolve().parent.parent / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import updater  # noqa: E402


class FakeHTTPResponse:
    def __init__(self, data: bytes, url: str) -> None:
        self._buf = io.BytesIO(data)
        self._url = url
        self.headers = {"Content-Length": str(len(data))}

    def geturl(self) -> str:
        return self._url

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(self, *_args) -> None:
        self._buf.close()


class UpdaterTests(unittest.TestCase):
    def test_version_comparison(self) -> None:
        self.assertTrue(updater.is_newer_version("v2.2.0", "2.1.0"))
        self.assertTrue(updater.is_newer_version("2.1.1", "2.1.0"))
        self.assertTrue(updater.is_newer_version("3.0.0", "2.9.9"))
        self.assertFalse(updater.is_newer_version("v2.1.0", "2.1.0"))
        self.assertFalse(updater.is_newer_version("2.1", "2.1.0"))
        self.assertFalse(updater.is_newer_version("2.0.9", "2.1.0"))
        # Prerelease ordering
        self.assertTrue(updater.is_newer_version("2.2.0", "2.2.0-rc.1"))
        self.assertFalse(updater.is_newer_version("2.2.0-beta.1", "2.2.0"))
        self.assertTrue(updater.is_newer_version("2.2.0-beta.1", "2.1.0"))

    def test_trusted_download_urls(self) -> None:
        self.assertTrue(
            updater.is_trusted_download_url(
                "https://github.com/ikolander951/GameVaultScout/releases/download/v2.2.0/GameVaultScout-2.2.0-Setup.exe"
            )
        )
        self.assertTrue(
            updater.is_trusted_download_url(
                "https://objects.githubusercontent.com/github-production-release-asset-123/file.exe"
            )
        )
        self.assertFalse(updater.is_trusted_download_url("http://github.com/file.exe"))
        self.assertFalse(updater.is_trusted_download_url("https://evil.example.com/Setup.exe"))
        self.assertFalse(updater.is_trusted_download_url("file:///C:/Windows/System32/calc.exe"))

    def test_parse_github_release_extracts_assets_and_sha256(self) -> None:
        sha_setup = "95abf0393c605f3af9d8d0746369d3c6ce0cd8c10b6ee613966b332d022f34b4"
        sha_port = "a" * 64
        payload = {
            "tag_name": "v2.2.0",
            "name": "GameVault Scout v2.2.0",
            "body": f"Added auto-updater.\nGameVaultScout-2.2.0-Portable-win64.zip {sha_port}",
            "html_url": "https://github.com/ikolander951/GameVaultScout/releases/tag/v2.2.0",
            "published_at": "2026-12-09T03:00:00Z",
            "assets": [
                {
                    "name": "GameVaultScout-2.2.0-Setup.exe",
                    "size": 19000000,
                    "digest": f"sha256:{sha_setup}",
                    "browser_download_url": "https://github.com/ikolander951/GameVaultScout/releases/download/v2.2.0/GameVaultScout-2.2.0-Setup.exe",
                },
                {
                    "name": "GameVaultScout-2.2.0-Portable-win64.zip",
                    "size": 21000000,
                    "browser_download_url": "https://github.com/ikolander951/GameVaultScout/releases/download/v2.2.0/GameVaultScout-2.2.0-Portable-win64.zip",
                },
                {
                    "name": "evil.exe",
                    "size": 1234,
                    "browser_download_url": "https://untrusted.example.com/evil.exe",
                },
            ],
        }
        info = updater.parse_github_release(payload, current_version="2.1.0")
        self.assertTrue(info.has_update)
        self.assertEqual(info.latest_version, "2.2.0")
        self.assertIsNotNone(info.installer_asset)
        assert info.installer_asset is not None
        self.assertEqual(info.installer_asset.name, "GameVaultScout-2.2.0-Setup.exe")
        self.assertEqual(info.installer_asset.sha256, sha_setup)
        self.assertIsNotNone(info.portable_asset)
        assert info.portable_asset is not None
        self.assertEqual(info.portable_asset.sha256, sha_port)
        self.assertEqual(info.preferred_asset(portable=False), info.installer_asset)
        self.assertEqual(info.preferred_asset(portable=True), info.portable_asset)

    def test_download_verifies_sha256_and_rejects_mismatch(self) -> None:
        content = b"MZ-fake-installer-payload" * 100
        good_sha = hashlib.sha256(content).hexdigest()
        url = "https://github.com/ikolander951/GameVaultScout/releases/download/v2.2.0/GameVaultScout-2.2.0-Setup.exe"

        with tempfile.TemporaryDirectory() as tmp:
            asset_ok = updater.ReleaseAsset(
                name="GameVaultScout-2.2.0-Setup.exe",
                download_url=url,
                size=len(content),
                sha256=good_sha,
            )
            with mock.patch("urllib.request.urlopen", return_value=FakeHTTPResponse(content, url)):
                path, digest = updater.download_release_asset(asset_ok, dest_dir=Path(tmp))
            self.assertTrue(path.exists())
            self.assertEqual(digest, good_sha)
            self.assertEqual(path.read_bytes(), content)

            asset_bad = updater.ReleaseAsset(
                name="GameVaultScout-2.2.0-Bad.exe",
                download_url=url,
                size=len(content),
                sha256="0" * 64,
            )
            with mock.patch("urllib.request.urlopen", return_value=FakeHTTPResponse(content, url)):
                with self.assertRaises(RuntimeError):
                    updater.download_release_asset(asset_bad, dest_dir=Path(tmp))
            self.assertFalse((Path(tmp) / "GameVaultScout-2.2.0-Bad.exe").exists())
            self.assertFalse((Path(tmp) / "GameVaultScout-2.2.0-Bad.exe.part").exists())


if __name__ == "__main__":
    unittest.main()
