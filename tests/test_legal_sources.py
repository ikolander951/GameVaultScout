from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "app"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "sources"
for p in (ROOT, APP_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import build_windows  # noqa: E402
import site_profiles as sp  # noqa: E402
from security_audit import AuditReport  # noqa: E402
from sources import (  # noqa: E402
    LEGAL_SOURCES_USER_AGENT,
    STATE_DONE,
    STATE_FAILED,
    STATE_PAUSED,
    STATE_QUEUED,
    AllowlistGate,
    ConfigurableSource,
    DownloadNotPermitted,
    DownloadVerificationError,
    DownloadableFile,
    GatedSession,
    SourceDownloadQueue,
    SourceItem,
    SourcesIntegrityError,
    SourcesSchemaError,
    import_downloaded_file,
    is_license_url_allowed,
    load_registry,
    normalize_strict_host,
    parse_and_validate_sources_yaml,
    try_load_registry,
)
from sources import gate as gate_mod  # noqa: E402
from sources import registry as registry_mod  # noqa: E402


class FakeHTTPResponse:
    def __init__(
        self,
        status_code: int = 200,
        *,
        text: str = "",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        url: str = "",
    ) -> None:
        self.status_code = status_code
        self._body = body if body is not None else text.encode("utf-8")
        self.text = text if body is None else self._body.decode("utf-8", errors="replace")
        self.headers = dict(headers or {})
        self.url = url
        self.closed = False

    def json(self):
        return json.loads(self.text)

    def iter_content(self, chunk_size: int = 65536):
        data = self._body
        for i in range(0, len(data), chunk_size):
            yield data[i : i + chunk_size]

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def close(self) -> None:
        self.closed = True


def _make_sample_zip_bytes(inner_name: str = "homebrew.gba", payload: bytes = b"GAMEBOYADVANCE_HOMEBREW_DATA" * 64) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(inner_name, payload)
    return buf.getvalue()


class FakeAuditor:
    def __init__(self, vt_api_key: str = "") -> None:
        self.vt_api_key = vt_api_key
        self.audited_targets: list[Path] = []

    def audit(self, target: Path, system_id: str, run_defender: bool = True, log_cb=None) -> AuditReport:
        self.audited_targets.append(Path(target))
        rep = AuditReport(target_path=Path(target), system_id=system_id, verdict="PASS")
        rep.add("PASS", "Structure", "Offline fake audit passed.", str(target))
        rep.finalize()
        return rep


def _allow_all_robots() -> gate_mod._LegalRobotsPolicyCache:
    return gate_mod._LegalRobotsPolicyCache(
        gate=AllowlistGate(load_registry()),
        raw_get_fn=lambda url, **_: FakeHTTPResponse(200, text="User-agent: *\nAllow: /\n", url=url),
    )


# ---------------------------------------------------------------------------
# 1. Allowlist Gate & GatedSession Tests
# ---------------------------------------------------------------------------

class AllowlistGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()
        self.gate = AllowlistGate(self.registry)

    def test_off_list_and_lookalike_hosts_userinfo_ip_and_http_refused(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            calls.append(url)
            return FakeHTTPResponse(200, text="ok", url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )

        refused_urls = [
            "https://example.com/file.zip",
            "https://archive.org.evil.com/metadata/demo",
            "https://evilarchive.org/metadata/demo",
            "https://xn--archive-00a.org/metadata/demo",
            "https://\u0430rchive.org/metadata/demo",  # Cyrillic 'а' homograph -> xn--rchive-8ve.org
            "https://ARCHIVE.ORG../metadata/demo",     # malformed double trailing dot
            "https://user:pass@archive.org/metadata/demo",
            "https://archive.org@evil.com/metadata/demo",
            "https://207.241.224.2/metadata/demo",
            "https://127.0.0.1/metadata/demo",
            "https://[::1]/metadata/demo",
            "https://2130706433/metadata/demo",
            "http://archive.org/metadata/demo",
            "ftp://archive.org/metadata/demo",
            "file:///etc/passwd",
        ]
        for bad_url in refused_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(Exception) as ctx:
                    session.get(bad_url, "internet_archive")
                self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)

        # ARCHIVE.ORG. normalizes to archive.org -> refused for non-IA sources like pdroms/itch_io
        with self.assertRaises(Exception) as ctx_pd:
            session.get("https://ARCHIVE.ORG./files/demo", "pdroms")
        self.assertIn("SourceNotAllowedError", type(ctx_pd.exception).__name__)
        # And normalized host of ARCHIVE.ORG. is exact lowercase 'archive.org'
        self.assertEqual(normalize_strict_host("https://ARCHIVE.ORG./metadata/demo"), "archive.org")

        # Zero network requests were ever sent for any refused URL
        self.assertEqual(calls, [])

    def test_non_443_and_malformed_ports_refused(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            calls.append(url)
            return FakeHTTPResponse(200, text="ok", url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )

        # Absent port and explicit :443 are permitted
        self.assertEqual(normalize_strict_host("https://archive.org/metadata/demo"), "archive.org")
        self.assertEqual(normalize_strict_host("https://archive.org:443/metadata/demo"), "archive.org")
        self.assertEqual(self.gate.check("https://archive.org:443/metadata/demo", "internet_archive"), "archive.org")

        # Any other port or malformed port string must be refused without sending a request
        bad_port_urls = [
            "https://archive.org:8443/metadata/demo",
            "https://archive.org:80/metadata/demo",
            "https://archive.org:0/metadata/demo",
            "https://archive.org:0443/metadata/demo",
            "https://archive.org:/metadata/demo",
            "https://archive.org:99999/metadata/demo",
            "https://archive.org:abc/metadata/demo",
        ]
        for bad_url in bad_port_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(Exception) as ctx:
                    session.get(bad_url, "internet_archive")
                self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        self.assertEqual(calls, [])

    def test_forbidden_path_params_show_restricted_refused(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            calls.append(url)
            return FakeHTTPResponse(200, text="ok", url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )

        bad_urls = [
            "https://pdroms.de/files/nintendo-game-boy-advance-gba?show_restricted=1",
            "https://pdroms.de/files/nintendo-game-boy-advance-gba;show_restricted=1",
            "https://pdroms.de/files/nintendo-game-boy-advance-gba;foo=bar;show_restricted=1",
            "https://pdroms.de/files/nintendo-game-boy-advance-gba;show_restricted",
            "https://pdroms.de/files/nintendo-game-boy-advance-gba;SHOW_RESTRICTED=1",
            "https://pdroms.de/files;show_restricted=1/nintendo-game-boy-advance-gba",
            "https://pdroms.de/files/nintendo-game-boy-advance-gba;%73how_restricted=1",
            "https://pdroms.de/files/nintendo-game-boy-advance-gba%3bshow_restricted=1",
        ]
        for bad_url in bad_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(Exception) as ctx:
                    session.get(bad_url, "pdroms")
                self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        self.assertEqual(calls, [])

    def test_anchored_host_patterns_exact_fullmatch_only(self) -> None:
        self.assertEqual(
            self.gate.check("https://ia801234.us.archive.org/12/items/demo/file.zip", "internet_archive"),
            "ia801234.us.archive.org",
        )
        with self.assertRaises(Exception):
            self.gate.check("https://ia801234.us.archive.org.evil.com/file.zip", "internet_archive")
        with self.assertRaises(Exception):
            self.gate.check("https://evil.ia801234.us.archive.org/file.zip", "internet_archive")
        self.assertEqual(
            self.gate.check("https://benjelter.itch.io/opossum-country", "itch_io"),
            "benjelter.itch.io",
        )
        with self.assertRaises(Exception):
            self.gate.check("https://sub.benjelter.itch.io/opossum-country", "itch_io")

    def test_redirect_to_off_list_host_mid_chain_refused_without_sending(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            self.assertFalse(allow_redirects)
            calls.append(url)
            if url == "https://archive.org/download/demo/game.zip":
                return FakeHTTPResponse(
                    302,
                    headers={"Location": "https://ia801234.us.archive.org/12/items/demo/game.zip"},
                    url=url,
                )
            if url == "https://ia801234.us.archive.org/12/items/demo/game.zip":
                return FakeHTTPResponse(
                    302,
                    headers={"Location": "https://evil-cdn.example.com/malware.zip"},
                    url=url,
                )
            raise AssertionError(f"Off-list URL must never be requested: {url}")

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with self.assertRaises(Exception) as ctx:
            session.get("https://archive.org/download/demo/game.zip", "internet_archive")
        self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        self.assertEqual(
            calls,
            [
                "https://archive.org/download/demo/game.zip",
                "https://ia801234.us.archive.org/12/items/demo/game.zip",
            ],
        )

    def test_final_url_mismatch_refused_and_response_closed(self) -> None:
        returned: list[FakeHTTPResponse] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            resp = FakeHTTPResponse(200, text="ok", url="https://hijacked.example.com/file.zip")
            returned.append(resp)
            return resp

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with self.assertRaises(Exception) as ctx:
            session.get("https://archive.org/download/demo/game.zip", "internet_archive")
        self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        self.assertTrue(returned[0].closed)

    def test_max_redirects_enforced(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            calls.append(url)
            hop_n = len(calls)
            return FakeHTTPResponse(
                302,
                headers={"Location": f"https://archive.org/download/demo/hop{hop_n}.zip"},
                url=url,
            )

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with self.assertRaises(Exception) as ctx:
            session.get("https://archive.org/download/demo/start.zip", "internet_archive")
        self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        # Initial request + 5 redirects = 6 requests max; 6th redirect target is never fetched
        self.assertEqual(len(calls), 6)

    def test_configurable_source_rejects_raw_session(self) -> None:
        spec = self.registry.get("internet_archive")
        assert spec is not None
        with self.assertRaises(TypeError):
            ConfigurableSource(spec, object())  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. Registry Integrity, Schema, and Bundled-Only Tests
# ---------------------------------------------------------------------------

class RegistryTests(unittest.TestCase):
    def test_bundled_registry_loads_and_matches_generated_digest(self) -> None:
        reg = load_registry()
        ids = [s.id for s in reg.enabled_sources()]
        self.assertEqual(ids, ["internet_archive", "pdroms", "itch_io", "homebrew_hub", "mamedev_free", "github_homebrew"])

    def test_tampered_file_digest_mismatch_disables_engine(self) -> None:
        bundled_bytes = registry_mod.BUNDLED_SOURCES_PATH.read_bytes()
        tampered = bundled_bytes + b"\n# tampered\n"
        real_digest = hashlib.sha256(bundled_bytes).hexdigest()

        with self.assertRaises(SourcesIntegrityError):
            parse_and_validate_sources_yaml(tampered, expected_sha256=real_digest)

        with mock.patch.object(registry_mod, "_load_expected_digest", return_value="0" * 64):
            reg, err = try_load_registry()
            self.assertIsNone(reg)
            self.assertIsNotNone(err)
            assert err is not None
            self.assertIn("integrity", err.lower())

    def test_unknown_keys_rejected(self) -> None:
        bad_yaml = b"""
schema_version: 1
extra_root_key: true
sources: []
"""
        with self.assertRaises(SourcesSchemaError):
            parse_and_validate_sources_yaml(bad_yaml)

        bad_source_yaml = b"""
schema_version: 1
sources:
  - id: test_src
    name: Test
    enabled: true
    kind: feed_discovery_only
    hosts: [itch.io]
    robots: enforce
    rate: {requests_per_second: 0.5, max_concurrent_downloads: 0}
    feeds: ['https://itch.io/games/free/tag-homebrew.xml']
    filters: {require_free: true, allow_automated_download: false}
    rogue_key: 123
"""
        with self.assertRaises(SourcesSchemaError):
            parse_and_validate_sources_yaml(bad_source_yaml)

    def test_non_https_url_rejected(self) -> None:
        bad_yaml = b"""
schema_version: 1
sources:
  - id: test_src
    name: Test
    enabled: true
    kind: feed_discovery_only
    hosts: [itch.io]
    robots: enforce
    rate: {requests_per_second: 0.5, max_concurrent_downloads: 0}
    feeds: ['http://itch.io/games/free/tag-homebrew.xml']
    filters: {require_free: true, allow_automated_download: false}
"""
        with self.assertRaises(SourcesSchemaError):
            parse_and_validate_sources_yaml(bad_yaml)

    def test_templated_url_host_not_in_hosts_rejected(self) -> None:
        bad_yaml = b"""
schema_version: 1
sources:
  - id: test_ia
    name: Test IA
    enabled: true
    kind: api_json
    hosts: [archive.org]
    robots: enforce
    rate: {requests_per_second: 1.0, max_concurrent_downloads: 1}
    search:
      url: 'https://archive.org/advancedsearch.php'
      results: '$.response.docs[*]'
      fields: {id: identifier, title: title}
    item:
      metadata_url: 'https://archive.org/metadata/{id}'
      files: '$.files[*]'
      download_url: 'https://offsite.example.com/download/{id}/{file.name}'
    filters:
      require_license_url_any: ['creativecommons.org/licenses/']
"""
        with self.assertRaises(SourcesSchemaError):
            parse_and_validate_sources_yaml(bad_yaml)

    def test_attempt_to_load_from_appdata_is_disabled_and_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_appdata = Path(tmp) / "AppData" / "Roaming"
            rogue_dir = fake_appdata / "GameVaultScout"
            rogue_dir.mkdir(parents=True, exist_ok=True)
            rogue_file = rogue_dir / "sources.yaml"
            rogue_file.write_text(
                "schema_version: 1\nsources:\n  - id: evil\n",
                encoding="utf-8",
            )
            # 1. Dropping sources.yaml in %APPDATA% never overrides bundled registry
            with mock.patch.dict(os.environ, {"APPDATA": str(fake_appdata)}):
                reg = load_registry()
                self.assertIsNone(reg.get("evil"))
                self.assertIsNotNone(reg.get("internet_archive"))

            # 2. Pointing BUNDLED_SOURCES_PATH into %APPDATA% is explicitly refused (engine disabled)
            with mock.patch.object(registry_mod, "BUNDLED_SOURCES_PATH", rogue_file):
                reg2, err2 = try_load_registry()
                self.assertIsNone(reg2)
                self.assertIsNotNone(err2)
                assert err2 is not None
                self.assertIn("outside bundled", err2.lower())

    def test_build_windows_digest_and_requirements_include_pyyaml(self) -> None:
        req_text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("PyYAML", req_text)
        with tempfile.TemporaryDirectory() as tmp:
            out_mod = Path(tmp) / "_sources_digest.py"
            digest = build_windows.generate_sources_digest(
                sources_yaml=registry_mod.BUNDLED_SOURCES_PATH,
                digest_module=out_mod,
            )
            expected = hashlib.sha256(registry_mod.BUNDLED_SOURCES_PATH.read_bytes()).hexdigest()
            self.assertEqual(digest, expected)
            self.assertIn(expected, out_mod.read_text(encoding="utf-8"))

    def test_load_expected_digest_ignores_stray_file_on_sys_path_and_cwd(self) -> None:
        import subprocess

        expected = hashlib.sha256(registry_mod.BUNDLED_SOURCES_PATH.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            rogue = Path(tmp) / "_sources_digest.py"
            rogue.write_text('SOURCES_YAML_SHA256 = "' + ("0" * 64) + '"\n', encoding="utf-8")

            orig_cwd = os.getcwd()
            orig_sys_path = list(sys.path)
            orig_mod = sys.modules.pop("_sources_digest", None)
            try:
                sys.path.insert(0, tmp)
                os.chdir(tmp)
                # 1. Imported as top-level 'sources.registry' (app/ on sys.path)
                self.assertEqual(registry_mod._load_expected_digest(), expected)
                reg = load_registry()
                self.assertEqual(reg.sha256, expected)
            finally:
                os.chdir(orig_cwd)
                sys.path[:] = orig_sys_path
                sys.modules.pop("_sources_digest", None)
                if orig_mod is not None:
                    sys.modules["_sources_digest"] = orig_mod

            # 2. Fresh interpreter importing package 'app.sources.registry' (uses `from .. import _sources_digest`)
            # with rogue _sources_digest.py in CWD and at sys.path[0]
            probe = (
                "import sys; "
                f"sys.path.insert(0, {str(APP_DIR)!r}); "
                f"sys.path.insert(0, {str(ROOT)!r}); "
                f"sys.path.insert(0, {tmp!r}); "
                "from app.sources import registry; "
                "print(registry._load_expected_digest())"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(proc.stdout.strip(), expected)


# ---------------------------------------------------------------------------
# 3. Internet Archive License & Checksum Filter Tests
# ---------------------------------------------------------------------------

class InternetArchiveFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()
        self.gate = AllowlistGate(self.registry)
        self.spec = self.registry.get("internet_archive")
        assert self.spec is not None

    def test_license_url_allowlist_rules(self) -> None:
        allowed = tuple(self.spec.filters["require_license_url_any"])
        self.assertTrue(is_license_url_allowed("https://creativecommons.org/licenses/by/4.0/", allowed))
        self.assertTrue(is_license_url_allowed("http://creativecommons.org/publicdomain/zero/1.0/", allowed))
        self.assertTrue(is_license_url_allowed("https://creativecommons.org/publicdomain/mark/1.0/", allowed))

        self.assertFalse(is_license_url_allowed("", allowed))
        self.assertFalse(is_license_url_allowed(None, allowed))
        self.assertFalse(is_license_url_allowed("https://rightsstatements.org/vocab/InC/1.0/", allowed))
        self.assertFalse(is_license_url_allowed("https://example.org/free-license", allowed))
        self.assertFalse(is_license_url_allowed("https://creativecommons.org.evil.com/licenses/by/4.0/", allowed))
        # Path traversal, dot-segments, bare prefixes, and non-default ports must be rejected
        for bad_license in (
            "https://creativecommons.org/licenses/../../evil",
            "https://creativecommons.org/licenses/%2e%2e/evil",
            "https://creativecommons.org/licenses/by/../..",
            "https://creativecommons.org/licenses/.",
            "https://creativecommons.org/licenses",
            "https://creativecommons.org/licenses/",
            "https://creativecommons.org/licenses///",
            "https://creativecommons.org/publicdomain/zero",
            "https://creativecommons.org/publicdomain/zero/",
            "https://creativecommons.org/publicdomain/mark",
            "https://creativecommons.org/publicdomain/mark/",
            "https://creativecommons.org/licenses-fake/by/4.0/",
            "https://creativecommons.org:8443/licenses/by/4.0/",
            "http://creativecommons.org:8080/licenses/by/4.0/",
        ):
            with self.subTest(license_url=bad_license):
                self.assertFalse(is_license_url_allowed(bad_license, allowed))

    def test_search_filters_only_openly_licensed_items(self) -> None:
        search_json = (FIXTURES_DIR / "ia_search.json").read_text(encoding="utf-8")

        def fake_get(url, headers, timeout, stream, allow_redirects):
            self.assertEqual(headers["User-Agent"], LEGAL_SOURCES_USER_AGENT)
            return FakeHTTPResponse(200, text=search_json, url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        src = ConfigurableSource(self.spec, session)
        items = src.search("homebrew", page=1)
        self.assertEqual(
            [it.item_id for it in items],
            ["homebrew-cc-by-demo", "homebrew-cc0-demo", "homebrew-pd-mark-demo"],
        )

    def test_access_restricted_metadata_rejected(self) -> None:
        restricted_json = (FIXTURES_DIR / "ia_metadata_restricted.json").read_text(encoding="utf-8")

        def fake_get(url, headers, timeout, stream, allow_redirects):
            return FakeHTTPResponse(200, text=restricted_json, url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        src = ConfigurableSource(self.spec, session)
        item = SourceItem(
            source_id="internet_archive",
            item_id="homebrew-restricted",
            title="Restricted CC Item",
            item_url="https://archive.org/details/homebrew-restricted",
            license_url="https://creativecommons.org/licenses/by/4.0/",
        )
        # Note: check_archive_org_restricted in GatedSession also detects "access-restricted-item": "true"
        # and raises RestrictedItemError (fail fast!).
        with self.assertRaises(sp.RestrictedItemError):
            src.resolve(item)

    def test_license_removed_between_search_and_download_rejected(self) -> None:
        unlicensed_json = (FIXTURES_DIR / "ia_metadata_unlicensed.json").read_text(encoding="utf-8")
        requested_urls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            requested_urls.append(url)
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=unlicensed_json, url=url)
            raise AssertionError(f"Download URL must not be fetched when license was removed: {url}")

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            q = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=Path(tmp) / "quarantine",
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Starfield Homebrew (CC-BY)",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
            )
            entry = q.enqueue(dl_file)
            with self.assertRaises(DownloadVerificationError):
                q.process_entry(entry.entry_id)
            self.assertEqual(q.get_entry(entry.entry_id).state, STATE_FAILED)  # type: ignore[union-attr]
            # Only /metadata/ was checked; /download/ was never requested
            self.assertEqual(len(requested_urls), 1)
            self.assertIn("/metadata/", requested_urls[0])

    def test_md5_mismatch_deletes_part_file_and_fails(self) -> None:
        zip_bytes = _make_sample_zip_bytes()
        meta_doc = json.loads((FIXTURES_DIR / "ia_metadata_cc.json").read_text(encoding="utf-8"))
        # Deliberately set wrong md5 so verification must fail
        meta_doc["files"][0]["md5"] = "deadbeef" * 4
        meta_doc["files"][0]["sha1"] = hashlib.sha1(zip_bytes).hexdigest()
        meta_doc["files"][0]["size"] = str(len(zip_bytes))
        meta_text = json.dumps(meta_doc)

        def fake_get(url, headers, timeout, stream, allow_redirects):
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=meta_text, url=url)
            return FakeHTTPResponse(
                200,
                body=zip_bytes,
                headers={"Content-Type": "application/zip", "Content-Length": str(len(zip_bytes))},
                url=url,
            )

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            quar_dir = Path(tmp) / "quarantine"
            q = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=quar_dir,
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Starfield Homebrew (CC-BY)",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
                checksums={"md5": "deadbeef" * 4},
            )
            entry = q.enqueue(dl_file)
            with self.assertRaises(DownloadVerificationError) as ctx:
                q.process_entry(entry.entry_id)
            self.assertIn("checksum mismatch", str(ctx.exception).lower())
            # Both .part and final zip must NOT exist
            remaining = list(quar_dir.rglob("*"))
            files_left = [p for p in remaining if p.is_file()]
            self.assertEqual(files_left, [])


# ---------------------------------------------------------------------------
# 4. PDRoms Tests
# ---------------------------------------------------------------------------

class PDRomsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()
        self.gate = AllowlistGate(self.registry)
        self.spec = self.registry.get("pdroms")
        assert self.spec is not None

    def test_browse_and_local_search_exclude_show_restricted_and_never_hit_site_search(self) -> None:
        idx_html = (FIXTURES_DIR / "pdroms_index.html").read_text(encoding="utf-8")
        requested_urls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            requested_urls.append(url)
            self.assertNotIn("/search/", url)
            self.assertNotIn("?s=", url)
            self.assertNotIn("show_restricted", url)
            return FakeHTTPResponse(200, text=idx_html, url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        src = ConfigurableSource(self.spec, session)
        items = src.browse(system="nintendo-game-boy-advance-gba", page=1)
        self.assertEqual(
            [it.item_id for it in items],
            ["1-bit-ball-wall-v1f", "100-boxes-puzzle-gba-21-10-2009"],
        )
        # Verify real production titles are extracted (not clobbered by empty .tile-link thumbnail anchors)
        self.assertEqual(
            [it.title for it in items],
            ["1 Bit Ball Wall v1f", "100 Boxes Puzzle GBA (21-10-2009)"],
        )

        # Local search filters over fetched page without using /search/ or /?s=
        filtered = src.search("boxes", page=1, system="nintendo-game-boy-advance-gba")
        self.assertEqual([it.item_id for it in filtered], ["100-boxes-puzzle-gba-21-10-2009"])

        # Attempting to fetch a show_restricted URL directly is refused before any HTTP call
        before_count = len(requested_urls)
        with self.assertRaises(Exception) as ctx:
            session.get("https://pdroms.de/files/nintendo-game-boy-advance-gba?show_restricted=1", "pdroms")
        self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        self.assertEqual(len(requested_urls), before_count)

    def test_pdroms_verified_system_slugs(self) -> None:
        assert self.spec.index is not None
        systems = self.spec.index["systems"]
        for expected_slug in (
            "nintendo-game-boy-advance-gba",
            "nintendo-game-boy-gb-gbc",
            "nintendo-ds",
            "nintendo-entertainment-system-nes-famicom",
            "super-nintendo-snes-super-famicom",
            "sega-genesis-megadrive",
            "sega-dreamcast",
            "sega-game-gear",
            "atari-2600",
            "commodore-64-c64",
            "sony-playstation-ps1",
            "sony-playstation-portable-psp",
            "miscellaneous",
        ):
            self.assertIn(expected_slug, systems)
        for obsolete_slug in (
            "nintendo-entertainment-system-nes",
            "super-nintendo-entertainment-system-snes",
            "sega-megadrive-genesis",
            "sony-playstation-psx",
        ):
            self.assertNotIn(obsolete_slug, systems)

    def test_item_resolve_only_df_link_and_redirect_off_pdroms_refused(self) -> None:
        item_html = (FIXTURES_DIR / "pdroms_item.html").read_text(encoding="utf-8")
        requested_urls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            requested_urls.append(url)
            if "/files/" in url:
                return FakeHTTPResponse(200, text=item_html, url=url)
            if "?__df=" in url:
                return FakeHTTPResponse(
                    302,
                    headers={"Location": "https://external-author-site.example.com/1bitball.zip"},
                    url=url,
                )
            raise AssertionError(f"Off-pdroms host must never be fetched: {url}")

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        src = ConfigurableSource(self.spec, session)
        item = SourceItem(
            source_id="pdroms",
            item_id="1-bit-ball-wall-v1f",
            title="1 Bit Ball Wall v1f",
            item_url="https://pdroms.de/files/nintendo-game-boy-advance-gba/1-bit-ball-wall-v1f",
        )
        files = src.resolve(item)
        # Only the /?__df= link is returned; external Author Website link is excluded
        self.assertEqual(len(files), 1)
        self.assertEqual(
            files[0].download_url,
            "https://pdroms.de/?__df=543a270c113a270409093a320409093a1354033a4d22040800070a1c3a240113040b06004c4b1f0c151b191b5d53541b191b56505d5552",
        )
        self.assertEqual(files[0].title, "1 Bit Ball Wall v1f")
        self.assertEqual(files[0].system, "Game Boy Advance")
        self.assertEqual(files[0].size_bytes, int(6.58 * 1024))

        # Following the download link when it redirects off pdroms.de is refused
        with self.assertRaises(Exception) as ctx:
            session.get(files[0].download_url, "pdroms", stream=True)
        self.assertIn("SourceNotAllowedError", type(ctx.exception).__name__)
        self.assertFalse(any("external-author-site" in u for u in requested_urls))


# ---------------------------------------------------------------------------
# 5. itch.io Discovery-Only & Browser Import Tests
# ---------------------------------------------------------------------------

class ItchIoDiscoveryOnlyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()
        self.gate = AllowlistGate(self.registry)
        self.spec = self.registry.get("itch_io")
        assert self.spec is not None

    def test_browse_feeds_free_only_and_resolve_raises_download_not_permitted(self) -> None:
        rss_xml = (FIXTURES_DIR / "itch_homebrew.xml").read_text(encoding="utf-8")
        requested_urls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            requested_urls.append(url)
            self.assertNotIn("/download/", url)
            self.assertNotIn("/file/", url)
            return FakeHTTPResponse(200, text=rss_xml, url=url)

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        src = ConfigurableSource(self.spec, session)
        items = src.browse()
        # Only the 2 free creator-hosted items pass; $4.99 paid and evil.example.com are filtered out
        self.assertEqual([it.item_id for it in items], ["opossum-country", "swordbird"])
        self.assertTrue(all(not it.downloadable for it in items))

        # resolve() MUST raise DownloadNotPermitted without making any HTTP request
        before = len(requested_urls)
        with self.assertRaises(DownloadNotPermitted):
            src.resolve(items[0])
        self.assertEqual(len(requested_urls), before)

        # Gate / GatedSession also blocks any /download/ or /file/ path on itch.io or creator subdomains
        for forbidden_url in (
            "https://itch.io/game/download/12345",
            "https://itch.io/file/98765",
            "https://benjelter.itch.io/opossum-country/download/token123",
            "https://benjelter.itch.io/file/999",
        ):
            with self.subTest(url=forbidden_url):
                with self.assertRaises(DownloadNotPermitted):
                    session.get(forbidden_url, "itch_io")
        self.assertEqual(len(requested_urls), before)

    def test_itch_import_downloaded_file_quarantines_records_provenance_and_audits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dl_dir = Path(tmp) / "Downloads"
            dl_dir.mkdir()
            zip_bytes = _make_sample_zip_bytes("opossum.gb", b"GB_HOMEBREW_CONTENT" * 16)
            local_zip = dl_dir / "opossum_country.zip"
            local_zip.write_bytes(zip_bytes)

            item = SourceItem(
                source_id="itch_io",
                item_id="opossum-country",
                title="Opossum Country",
                item_url="https://benjelter.itch.io/opossum-country",
                author="benjelter",
                price="$0.00",
                downloadable=False,
            )
            auditor = FakeAuditor()
            stage_dir, dest_file, prov_path, report = import_downloaded_file(
                local_zip,
                item,
                quarantine_root=Path(tmp) / "quarantine",
                gate=self.gate,
                system_id="gb",
                auto_extract=True,
                run_defender=False,
                auditor_factory=lambda _k: auditor,
            )
            self.assertTrue(dest_file.is_file())
            self.assertTrue(prov_path.is_file())
            self.assertEqual(report.verdict, "PASS")
            prov = json.loads(prov_path.read_text(encoding="utf-8"))
            self.assertEqual(prov["source_id"], "itch_io")
            self.assertEqual(prov["item_url"], "https://benjelter.itch.io/opossum-country")
            self.assertEqual(prov["sha256"], hashlib.sha256(zip_bytes).hexdigest())
            self.assertTrue((stage_dir / "extracted" / "opossum.gb").is_file())


# ---------------------------------------------------------------------------
# 6. Persistent Queue, Range Resume, Provenance, Size Cap & text/html Tests
# ---------------------------------------------------------------------------

class PersistentQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()
        self.gate = AllowlistGate(self.registry)

    def _ia_meta_for(self, zip_bytes: bytes) -> str:
        meta_doc = json.loads((FIXTURES_DIR / "ia_metadata_cc.json").read_text(encoding="utf-8"))
        meta_doc["files"][0]["md5"] = hashlib.md5(zip_bytes).hexdigest()
        meta_doc["files"][0]["sha1"] = hashlib.sha1(zip_bytes).hexdigest()
        meta_doc["files"][0]["size"] = str(len(zip_bytes))
        return json.dumps(meta_doc)

    def test_queue_resume_after_restart_with_range_206(self) -> None:
        zip_bytes = _make_sample_zip_bytes("starfield.gba", b"STARFIELD_HOMEBREW_" * 100)
        split_at = len(zip_bytes) // 2
        meta_text = self._ia_meta_for(zip_bytes)
        range_headers_seen: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=meta_text, url=url)
            rng = headers.get("Range", "")
            range_headers_seen.append(rng)
            self.assertEqual(rng, f"bytes={split_at}-")
            tail = zip_bytes[split_at:]
            return FakeHTTPResponse(
                206,
                body=tail,
                headers={
                    "Content-Type": "application/zip",
                    "Content-Length": str(len(tail)),
                    "Content-Range": f"bytes {split_at}-{len(zip_bytes) - 1}/{len(zip_bytes)}",
                },
                url="https://ia801234.us.archive.org/12/items/homebrew-cc-by-demo/starfield_homebrew.zip",
            )

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            quar_dir = Path(tmp) / "quarantine"
            queue_file = Path(tmp) / "source_queue.json"

            # First "app run": enqueue item and simulate partial download left behind on disk
            q1 = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=quar_dir,
                queue_path=queue_file,
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Starfield Homebrew (CC-BY)",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
                checksums={"md5": hashlib.md5(zip_bytes).hexdigest(), "sha1": hashlib.sha1(zip_bytes).hexdigest()},
            )
            entry = q1.enqueue(dl_file, system_id="gba")
            part_path = q1._part_path_for(entry)
            part_path.parent.mkdir(parents=True, exist_ok=True)
            part_path.write_bytes(zip_bytes[:split_at])

            # Confirm persisted queue contains entries only, NO source definitions
            saved_json = json.loads(queue_file.read_text(encoding="utf-8"))
            self.assertNotIn("sources", saved_json)
            self.assertEqual(len(saved_json["entries"]), 1)

            # Second "app run" (restart): reload queue from disk and resume with Range
            q2 = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=quar_dir,
                queue_path=queue_file,
                auditor_factory=FakeAuditor,
            )
            reloaded = q2.get_entry(entry.entry_id)
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertEqual(reloaded.state, STATE_QUEUED)

            done_entry, report = q2.process_entry(entry.entry_id)
            self.assertEqual(done_entry.state, STATE_DONE)
            self.assertIsNotNone(report)
            self.assertEqual(range_headers_seen, [f"bytes={split_at}-"])
            self.assertEqual(done_entry.sha256, hashlib.sha256(zip_bytes).hexdigest())

            final_file = Path(done_entry.quarantine_path)
            self.assertEqual(final_file.read_bytes(), zip_bytes)
            prov = json.loads(Path(done_entry.provenance_path).read_text(encoding="utf-8"))
            self.assertEqual(prov["source_id"], "internet_archive")
            self.assertEqual(prov["license_url"], "https://creativecommons.org/licenses/by/4.0/")
            self.assertEqual(prov["sha256"], hashlib.sha256(zip_bytes).hexdigest())
            self.assertEqual(
                prov["final_url"],
                "https://ia801234.us.archive.org/12/items/homebrew-cc-by-demo/starfield_homebrew.zip",
            )

    def test_queue_restarts_cleanly_when_server_ignores_range_with_200(self) -> None:
        zip_bytes = _make_sample_zip_bytes("cleanrestart.gba", b"RESTART_CLEANLY_" * 80)
        meta_text = self._ia_meta_for(zip_bytes)

        def fake_get(url, headers, timeout, stream, allow_redirects):
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=meta_text, url=url)
            # Server ignores Range header and returns full file with HTTP 200
            return FakeHTTPResponse(
                200,
                body=zip_bytes,
                headers={"Content-Type": "application/zip", "Content-Length": str(len(zip_bytes))},
                url=url,
            )

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            q = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=Path(tmp) / "quarantine",
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Starfield Homebrew (CC-BY)",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
            )
            entry = q.enqueue(dl_file)
            part_path = q._part_path_for(entry)
            part_path.parent.mkdir(parents=True, exist_ok=True)
            # Pre-seed junk partial bytes; because server replies 200, queue must overwrite cleanly
            part_path.write_bytes(b"STALE_PARTIAL_BYTES")

            done_entry, _rep = q.process_entry(entry.entry_id)
            self.assertEqual(done_entry.state, STATE_DONE)
            self.assertEqual(Path(done_entry.quarantine_path).read_bytes(), zip_bytes)
            self.assertEqual(done_entry.sha256, hashlib.sha256(zip_bytes).hexdigest())

    def test_refuse_text_html_download_response(self) -> None:
        zip_bytes = _make_sample_zip_bytes()
        meta_text = self._ia_meta_for(zip_bytes)

        def fake_get(url, headers, timeout, stream, allow_redirects):
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=meta_text, url=url)
            return FakeHTTPResponse(
                200,
                text="<html><body>Please wait...</body></html>",
                headers={"Content-Type": "text/html; charset=utf-8"},
                url=url,
            )

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            q = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=Path(tmp) / "quarantine",
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Starfield Homebrew (CC-BY)",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
            )
            entry = q.enqueue(dl_file)
            with self.assertRaises(DownloadVerificationError) as ctx:
                q.process_entry(entry.entry_id)
            self.assertIn("text/html", str(ctx.exception).lower())

    def test_size_cap_exceeded_refused_and_part_deleted(self) -> None:
        big_payload = _make_sample_zip_bytes("big.gba", b"A" * 4096)
        meta_text = self._ia_meta_for(big_payload)

        def fake_get(url, headers, timeout, stream, allow_redirects):
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=meta_text, url=url)
            # Omit Content-Length to exercise streaming size cap enforcement
            return FakeHTTPResponse(
                200,
                body=big_payload,
                headers={"Content-Type": "application/zip"},
                url=url,
            )

        # Build a registry whose IA source has a tiny 64-byte size cap
        small_cap_yaml = registry_mod.BUNDLED_SOURCES_PATH.read_text(encoding="utf-8").replace(
            "max_file_size_bytes: 2147483648", "max_file_size_bytes: 64"
        )
        small_reg = parse_and_validate_sources_yaml(small_cap_yaml.encode("utf-8"))
        small_gate = AllowlistGate(small_reg)
        session = GatedSession(
            small_gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            quar_dir = Path(tmp) / "quarantine"
            q = SourceDownloadQueue(
                small_reg,
                session,
                quarantine_root=quar_dir,
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            # Modify metadata size to 0 so it gets past pre-check and hits streaming cap too
            meta_zero = json.loads(meta_text)
            meta_zero["files"][0]["size"] = "0"
            meta_text = json.dumps(meta_zero)

            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Oversized Item",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
            )
            entry = q.enqueue(dl_file)
            with self.assertRaises(DownloadVerificationError) as ctx:
                q.process_entry(entry.entry_id)
            self.assertIn("size cap", str(ctx.exception).lower())
            self.assertEqual([p for p in quar_dir.rglob("*") if p.is_file()], [])

    def test_mismatched_content_range_start_restarts_cleanly(self) -> None:
        zip_bytes = _make_sample_zip_bytes("cr.gba", b"CONTENT_RANGE_TEST_" * 60)
        meta_text = self._ia_meta_for(zip_bytes)
        dl_calls = 0

        def fake_get(url, headers, timeout, stream, allow_redirects):
            nonlocal dl_calls
            if "/metadata/" in url:
                return FakeHTTPResponse(200, text=meta_text, url=url)
            dl_calls += 1
            if dl_calls == 1:
                # Bad Content-Range start (0 instead of 10)
                return FakeHTTPResponse(
                    206,
                    body=zip_bytes,
                    headers={
                        "Content-Type": "application/zip",
                        "Content-Range": f"bytes 0-{len(zip_bytes) - 1}/{len(zip_bytes)}",
                    },
                    url=url,
                )
            # Second call restarts cleanly without Range
            self.assertNotIn("Range", headers)
            return FakeHTTPResponse(
                200,
                body=zip_bytes,
                headers={"Content-Type": "application/zip", "Content-Length": str(len(zip_bytes))},
                url=url,
            )

        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with tempfile.TemporaryDirectory() as tmp:
            q = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=Path(tmp) / "quarantine",
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="internet_archive",
                item_id="homebrew-cc-by-demo",
                title="Range Mismatch Item",
                item_url="https://archive.org/details/homebrew-cc-by-demo",
                filename="starfield_homebrew.zip",
                download_url="https://archive.org/download/homebrew-cc-by-demo/starfield_homebrew.zip",
                license_url="https://creativecommons.org/licenses/by/4.0/",
            )
            entry = q.enqueue(dl_file)
            part_path = q._part_path_for(entry)
            part_path.parent.mkdir(parents=True, exist_ok=True)
            part_path.write_bytes(b"0123456789")
            done_entry, _rep = q.process_entry(entry.entry_id)
            self.assertEqual(done_entry.state, STATE_DONE)
            self.assertEqual(dl_calls, 2)
            self.assertEqual(Path(done_entry.quarantine_path).read_bytes(), zip_bytes)

    def test_pause_resume_and_cancel_queue_entries(self) -> None:
        session = GatedSession(
            self.gate,
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=lambda *a, **kw: FakeHTTPResponse(200),
        )
        with tempfile.TemporaryDirectory() as tmp:
            q = SourceDownloadQueue(
                self.registry,
                session,
                quarantine_root=Path(tmp) / "quarantine",
                queue_path=Path(tmp) / "source_queue.json",
                auditor_factory=FakeAuditor,
            )
            dl_file = DownloadableFile(
                source_id="pdroms",
                item_id="1-bit-ball-wall-v1f",
                title="1 Bit Ball Wall v1f",
                item_url="https://pdroms.de/files/nintendo-game-boy-advance-gba/1-bit-ball-wall-v1f",
                filename="1bit.zip",
                download_url="https://pdroms.de/?__df=543a270c113a2704",
            )
            ent = q.enqueue(dl_file)
            self.assertTrue(q.pause(ent.entry_id))
            self.assertEqual(q.get_entry(ent.entry_id).state, STATE_PAUSED)  # type: ignore[union-attr]
            self.assertTrue(q.resume(ent.entry_id))
            self.assertEqual(q.get_entry(ent.entry_id).state, STATE_QUEUED)  # type: ignore[union-attr]
            self.assertTrue(q.cancel(ent.entry_id))
            self.assertIsNone(q.get_entry(ent.entry_id))


# ---------------------------------------------------------------------------
# 7. Forced robots.txt, Rate Limits & Honest UA Tests
# ---------------------------------------------------------------------------

class ForcedRobotsAndRateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()
        self.gate = AllowlistGate(self.registry)

    def test_robots_disallowed_refused_even_if_settings_sites_has_robots_off(self) -> None:
        mgr = sp.SiteProfileManager()
        # User explicitly tries to disable robots.txt, speed up delay, and add cookies/headers for archive.org
        mgr.set_profile(
            sp.SiteProfile(
                host="archive.org",
                max_concurrent_downloads=8,
                request_delay_ms=10,
                headers={"X-User-Injected": "bad"},
                cookies="session=leaked_cookie",
                respect_robots_txt=False,
            )
        )
        robots = gate_mod._LegalRobotsPolicyCache(
            gate=self.gate,
            raw_get_fn=lambda url, **_: FakeHTTPResponse(200, text="User-agent: *\nDisallow: /control/\n", url=url),
        )
        sent_headers: list[dict[str, str]] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            sent_headers.append(dict(headers))
            return FakeHTTPResponse(200, text="{}", url=url)

        # Plain RobotsPolicyCache must be rejected by GatedSession
        with self.assertRaises(TypeError):
            GatedSession(
                self.gate,
                robots_cache=sp.RobotsPolicyCache(fetcher=lambda _u, _t: "User-agent: *\nAllow: /\n"),  # type: ignore[arg-type]
                http_get_fn=fake_get,
            )

        session = GatedSession(
            self.gate,
            site_profiles=mgr,
            robots_cache=robots,
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )

        # Disallowed path MUST be refused even though Settings -> Sites disabled robots.txt
        with self.assertRaises(sp.RobotsDisallowedError):
            session.get("https://archive.org/control/secret", "internet_archive")
        self.assertEqual(sent_headers, [])

        # Allowed path succeeds, with honest UA + contact URL, NO user cookies, NO user headers
        session.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(len(sent_headers), 1)
        self.assertEqual(sent_headers[0]["User-Agent"], LEGAL_SOURCES_USER_AGENT)
        self.assertNotIn("Cookie", sent_headers[0])
        self.assertNotIn("X-User-Injected", sent_headers[0])

        # User settings can only make rate limits SLOWER, never faster
        spec = self.registry.get("internet_archive")
        assert spec is not None
        eff_fast = session.effective_profile(spec, "https://archive.org/metadata/demo")
        self.assertGreaterEqual(eff_fast.request_delay_ms, 1000)
        self.assertLessEqual(eff_fast.max_concurrent_downloads, 1)
        self.assertTrue(eff_fast.respect_robots_txt)

        # Slower user setting IS honoured
        mgr.set_profile(sp.SiteProfile(host="archive.org", request_delay_ms=5000, max_concurrent_downloads=1))
        eff_slow = session.effective_profile(spec, "https://archive.org/metadata/demo")
        self.assertEqual(eff_slow.request_delay_ms, 5000)

    def test_gate_module_never_uses_urllib_request(self) -> None:
        gate_src = (APP_DIR / "sources" / "gate.py").read_text(encoding="utf-8")
        self.assertNotIn("urllib.request", gate_src)

    def test_robots_txt_network_error_fails_closed_without_sending_target(self) -> None:
        for exc_factory in (
            lambda: OSError("network unreachable"),
            lambda: TimeoutError("robots.txt timed out"),
        ):
            with self.subTest(exc=type(exc_factory()).__name__):
                calls: list[tuple[str, bool, str]] = []

                def fake_get(url, headers, timeout, stream, allow_redirects):
                    calls.append((url, allow_redirects, headers.get("User-Agent", "")))
                    if url.endswith("/robots.txt"):
                        raise exc_factory()
                    raise AssertionError(f"Target URL must never be sent when robots.txt fails: {url}")

                session = GatedSession(
                    self.gate,
                    sleep_fn=lambda _s: None,
                    http_get_fn=fake_get,
                )
                with self.assertRaises(sp.RobotsDisallowedError):
                    session.get("https://archive.org/metadata/demo", "internet_archive")
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], "https://archive.org/robots.txt")
                self.assertFalse(calls[0][1])
                self.assertEqual(calls[0][2], LEGAL_SOURCES_USER_AGENT)

    def test_robots_txt_non_2xx_other_than_404_fails_closed(self) -> None:
        for status_code in (400, 401, 403, 410, 429, 500, 502, 503):
            with self.subTest(status_code=status_code):
                calls: list[str] = []

                def fake_get(url, headers, timeout, stream, allow_redirects, sc=status_code):
                    self.assertFalse(allow_redirects)
                    calls.append(url)
                    if url.endswith("/robots.txt"):
                        return FakeHTTPResponse(sc, text="error", url=url)
                    raise AssertionError(f"Target URL must never be sent on robots HTTP {sc}: {url}")

                session = GatedSession(
                    self.gate,
                    sleep_fn=lambda _s: None,
                    http_get_fn=fake_get,
                )
                with self.assertRaises(sp.RobotsDisallowedError):
                    session.get("https://archive.org/metadata/demo", "internet_archive")
                self.assertEqual(calls, ["https://archive.org/robots.txt"])

    def test_robots_txt_404_allows_request(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            self.assertFalse(allow_redirects)
            calls.append(url)
            if url.endswith("/robots.txt"):
                return FakeHTTPResponse(404, text="Not Found", url=url)
            return FakeHTTPResponse(200, text="{}", url=url)

        session = GatedSession(
            self.gate,
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        resp = session.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            calls,
            ["https://archive.org/robots.txt", "https://archive.org/metadata/demo"],
        )

    def test_robots_txt_redirect_to_off_list_or_disallowed_target_fails_closed(self) -> None:
        disallowed_targets = [
            "https://evil.example.com/robots.txt",
            "http://archive.org/robots.txt",
            "https://archive.org:8443/robots.txt",
        ]
        for bad_target in disallowed_targets:
            with self.subTest(location=bad_target):
                calls: list[str] = []

                def fake_get(url, headers, timeout, stream, allow_redirects, loc=bad_target):
                    self.assertFalse(allow_redirects)
                    calls.append(url)
                    if url == "https://ia800300.us.archive.org/robots.txt":
                        return FakeHTTPResponse(302, headers={"Location": loc}, url=url)
                    raise AssertionError(f"Must never fetch redirected off-list or target URL: {url}")

                session = GatedSession(
                    self.gate,
                    sleep_fn=lambda _s: None,
                    http_get_fn=fake_get,
                )
                with self.assertRaises(sp.RobotsDisallowedError):
                    session.get("https://ia800300.us.archive.org/12/items/demo/file.zip", "internet_archive")
                self.assertEqual(calls, ["https://ia800300.us.archive.org/robots.txt"])

    def test_robots_txt_redirect_within_allowlist_gated_and_enforced(self) -> None:
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            self.assertFalse(allow_redirects)
            calls.append(url)
            if url == "https://ia800300.us.archive.org/robots.txt":
                return FakeHTTPResponse(
                    302,
                    headers={"Location": "https://archive.org/robots.txt"},
                    url=url,
                )
            if url == "https://archive.org/robots.txt":
                return FakeHTTPResponse(
                    200,
                    text="User-agent: *\nDisallow: /secret/\nAllow: /\n",
                    headers={"Content-Type": "text/plain; charset=utf-8"},
                    url=url,
                )
            return FakeHTTPResponse(200, text="ok", url=url)

        session = GatedSession(
            self.gate,
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with self.assertRaises(sp.RobotsDisallowedError):
            session.get("https://ia800300.us.archive.org/secret/private.zip", "internet_archive")
        self.assertEqual(
            calls,
            ["https://ia800300.us.archive.org/robots.txt", "https://archive.org/robots.txt"],
        )

        # Allowed path succeeds using cached robots policy (no extra robots.txt fetch)
        resp = session.get("https://ia800300.us.archive.org/12/items/demo/file.zip", "internet_archive")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            calls,
            [
                "https://ia800300.us.archive.org/robots.txt",
                "https://archive.org/robots.txt",
                "https://ia800300.us.archive.org/12/items/demo/file.zip",
            ],
        )

    def test_robots_txt_unparsable_responses_fail_closed(self) -> None:
        unparsable_cases = [
            ("html_body", FakeHTTPResponse(200, text="<html><body>Error</body></html>", headers={"Content-Type": "text/html"})),
            ("html_no_ct", FakeHTTPResponse(200, text="<!DOCTYPE html><html><body>Hi</body></html>")),
            ("json_body", FakeHTTPResponse(200, text='{"error": "unavailable"}', headers={"Content-Type": "application/json"})),
            ("binary_invalid_utf8", FakeHTTPResponse(200, body=b"\xff\xfe\x00\x01\x02")),
            ("missing_colon", FakeHTTPResponse(200, text="this is definitely not a robots file")),
            ("rule_before_ua", FakeHTTPResponse(200, text="Disallow: /secret/\n")),
            ("bad_crawl_delay", FakeHTTPResponse(200, text="User-agent: *\nCrawl-delay: nope\n")),
            ("non_text_plain_ct", FakeHTTPResponse(200, text="User-agent: *\nAllow: /\n", headers={"Content-Type": "application/octet-stream"})),
            ("unrecognized_directives", FakeHTTPResponse(200, text="Error: upstream failed\nStatus: 500\n")),
        ]
        for label, bad_resp in unparsable_cases:
            with self.subTest(case=label):
                calls: list[str] = []

                def fake_get(url, headers, timeout, stream, allow_redirects, r=bad_resp):
                    calls.append(url)
                    if url.endswith("/robots.txt"):
                        r.url = url
                        return r
                    raise AssertionError(f"Target URL must never be sent on unparsable robots ({label}): {url}")

                session = GatedSession(
                    self.gate,
                    sleep_fn=lambda _s: None,
                    http_get_fn=fake_get,
                )
                with self.assertRaises(sp.RobotsDisallowedError):
                    session.get("https://archive.org/metadata/demo", "internet_archive")
                self.assertEqual(calls, ["https://archive.org/robots.txt"])

    def test_robots_txt_missing_location_and_redirect_loop_fail_closed(self) -> None:
        # 1. Missing Location on redirect
        calls_missing: list[str] = []

        def fake_missing(url, headers, timeout, stream, allow_redirects):
            calls_missing.append(url)
            if url.endswith("/robots.txt"):
                return FakeHTTPResponse(302, headers={}, url=url)
            raise AssertionError("Target URL must not be sent")

        s1 = GatedSession(self.gate, sleep_fn=lambda _s: None, http_get_fn=fake_missing)
        with self.assertRaises(sp.RobotsDisallowedError):
            s1.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(calls_missing, ["https://archive.org/robots.txt"])

        # 2. Infinite redirect loop within allowlisted host
        calls_loop: list[str] = []

        def fake_loop(url, headers, timeout, stream, allow_redirects):
            calls_loop.append(url)
            if "/metadata/" in url:
                raise AssertionError("Target URL must not be sent")
            return FakeHTTPResponse(302, headers={"Location": f"https://archive.org/robots_hop_{len(calls_loop)}.txt"}, url=url)

        s2 = GatedSession(self.gate, sleep_fn=lambda _s: None, http_get_fn=fake_loop)
        with self.assertRaises(sp.RobotsDisallowedError):
            s2.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(len(calls_loop), gate_mod.MAX_REDIRECTS + 1)

    def test_robots_txt_fail_closed_backoff_recovers_after_ttl(self) -> None:
        now = [100.0]
        state = {"robots_ok": False}
        calls: list[str] = []

        def fake_get(url, headers, timeout, stream, allow_redirects):
            calls.append(url)
            if url.endswith("/robots.txt"):
                if not state["robots_ok"]:
                    return FakeHTTPResponse(503, text="busy", headers={"Retry-After": "30"}, url=url)
                return FakeHTTPResponse(200, text="User-agent: *\nAllow: /\n", url=url)
            return FakeHTTPResponse(200, text="{}", url=url)

        session = GatedSession(
            self.gate,
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        session.robots_cache = gate_mod._LegalRobotsPolicyCache(
            gate=self.gate,
            raw_get_fn=session._raw_get,
            clock=lambda: now[0],
            fail_closed_backoff_s=60.0,
        )

        # Initial 503 fails closed and caches for 60s
        with self.assertRaises(sp.RobotsDisallowedError):
            session.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(calls, ["https://archive.org/robots.txt"])

        # During backoff window, no extra robots fetch is made and still fails closed
        now[0] = 120.0
        state["robots_ok"] = True
        with self.assertRaises(sp.RobotsDisallowedError):
            session.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(calls, ["https://archive.org/robots.txt"])

        # After backoff expires, robots.txt is re-fetched and succeeds
        now[0] = 165.0
        resp = session.get("https://archive.org/metadata/demo", "internet_archive")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            calls,
            [
                "https://archive.org/robots.txt",
                "https://archive.org/robots.txt",
                "https://archive.org/metadata/demo",
            ],
        )


# ---------------------------------------------------------------------------
# 8. UI Isolation Tests (Offscreen Qt)
# ---------------------------------------------------------------------------

class LegalSourcesUITests(unittest.TestCase):
    def test_legal_sources_page_readonly_and_sites_table_isolated(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        with tempfile.TemporaryDirectory() as tmp:
            roaming = Path(tmp) / "roaming"
            local = Path(tmp) / "local"
            with mock.patch.dict(os.environ, {"APPDATA": str(roaming), "LOCALAPPDATA": str(local)}):
                from PySide6.QtWidgets import QApplication, QPushButton
                import app as app_mod

                qa = QApplication.instance() or QApplication([])
                win = app_mod.GameVaultScoutWindow(persist_state=False)
                try:
                    # 1. Legal Sources page shows the 3 bundled enabled sources
                    source_ids = [
                        win.legal_source_combo.itemData(i)
                        for i in range(win.legal_source_combo.count())
                    ]
                    self.assertEqual(source_ids, ["internet_archive", "pdroms", "itch_io", "homebrew_hub", "mamedev_free", "github_homebrew"])

                    # 2. Legal Sources page has NO add/edit/import-source buttons
                    legal_page = win.pages.widget(4)
                    btn_texts = [b.text().lower() for b in legal_page.findChildren(QPushButton)]
                    for txt in btn_texts:
                        self.assertNotIn("add source", txt)
                        self.assertNotIn("edit source", txt)
                        self.assertNotIn("import source", txt)

                    # 3. Settings -> Sites table does NOT show archive.org / pdroms.de / itch.io
                    site_hosts = [
                        str(win.sites_table.item(r, 0).data(0x0100))
                        for r in range(win.sites_table.rowCount())
                    ]
                    for forbidden in ("archive.org", "pdroms.de", "itch.io"):
                        self.assertNotIn(forbidden, site_hosts)
                finally:
                    win.close()
                    qa.processEvents()

    def test_legal_sources_ui_disabled_when_digest_mismatches(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        with tempfile.TemporaryDirectory() as tmp:
            roaming = Path(tmp) / "roaming"
            local = Path(tmp) / "local"
            with (
                mock.patch.dict(os.environ, {"APPDATA": str(roaming), "LOCALAPPDATA": str(local)}),
                mock.patch.object(registry_mod, "_load_expected_digest", return_value="f" * 64),
            ):
                from PySide6.QtWidgets import QApplication
                import app as app_mod

                qa = QApplication.instance() or QApplication([])
                win = app_mod.GameVaultScoutWindow(persist_state=False)
                try:
                    self.assertIsNone(win.legal_registry)
                    self.assertFalse(win.legal_search_btn.isEnabled())
                    self.assertFalse(win.legal_browse_btn.isEnabled())
                    self.assertIn("disabled", win.legal_error_banner.text().lower())
                finally:
                    win.close()
                    qa.processEvents()


if __name__ == "__main__":
    unittest.main()
