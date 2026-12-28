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
for p in (ROOT, ROOT / "app", ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from library_sorter import build_sort_plan  # noqa: E402
from security_audit import GameSecurityAuditor  # noqa: E402
from sources import (  # noqa: E402
    STATE_DONE,
    AllowlistGate,
    ConfigurableSource,
    DownloadNotPermitted,
    GatedSession,
    SourceDownloadQueue,
    SourceItem,
    SourceNotAllowedError,
    SourcesSchemaError,
    load_registry,
    parse_and_validate_sources_yaml,
)
from sources import registry as registry_mod  # noqa: E402
from system_profiles import get_profile  # noqa: E402
from test_legal_sources import FakeHTTPResponse, _allow_all_robots  # noqa: E402

ROM = bytes(range(256)) * 64
HUB = "https://hh3.gbdev.io/api"
MAME = "https://www.mamedev.org/roms/"
GH = "https://api.github.com/repos/Mode8fx/SuDokuL/releases"


def zip_bytes(**names: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, data in names.items():
            archive.writestr(name.replace("__", "."), data)
    return buf.getvalue()


def hub_entry(slug: str, **changes) -> dict:
    entry = {
        "slug": slug,
        "title": slug.title(),
        "platform": "GB",
        "typetag": "game",
        "license": "Zlib",
        "developer": {"name": "Dana"},
        "files": [{"filename": f"{slug}.gb", "playable": True, "default": True}],
    }
    entry.update(changes)
    return {k: v for k, v in entry.items() if v is not None}


class Web:
    """Answers from a table of addresses, and remembers what was asked for."""

    def __init__(self, pages: dict[str, object]) -> None:
        self.pages = pages
        self.asked: list[tuple[str, dict]] = []

    def __call__(self, url, headers=None, timeout=None, stream=False, allow_redirects=False):
        self.asked.append((url, dict(headers or {})))
        page = self.pages[url]
        if isinstance(page, FakeHTTPResponse):
            return page
        if isinstance(page, bytes):
            return FakeHTTPResponse(200, body=page, url=url, headers={"Content-Type": "application/octet-stream"})
        text = page if isinstance(page, str) else json.dumps(page)
        return FakeHTTPResponse(200, text=text, url=url)


class ExtraSourceCase(unittest.TestCase):
    def source(self, source_id: str, pages: dict[str, object]) -> ConfigurableSource:
        self.registry = load_registry()
        self.web = Web(pages)
        self.session = GatedSession(
            AllowlistGate(self.registry),
            robots_cache=_allow_all_robots(),
            sleep_fn=lambda _s: None,
            http_get_fn=self.web,
        )
        return ConfigurableSource(self.registry.get(source_id), self.session)

    def download(self, source: ConfigurableSource, item, system_id: str):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        queue = SourceDownloadQueue(
            self.registry,
            self.session,
            quarantine_root=Path(tmp.name) / "q",
            queue_path=Path(tmp.name) / "queue.json",
            run_defender=False,
        )
        entry = queue.enqueue(source.resolve(item)[0], system_id=system_id)
        return queue.process_entry(entry.entry_id)


class HomebrewHubTests(ExtraSourceCase):
    SEARCH = f"{HUB}/search?platform=GB&typetag=game&page=1"

    def items(self, *entries, page_current=1):
        src = self.source("homebrew_hub", {self.SEARCH: {"page_current": page_current, "entries": list(entries)}})
        return src, src.browse("GB", 1)

    def test_licensed_games_download_and_unlicensed_ones_open_their_page(self) -> None:
        _, items = self.items(
            hub_entry("one"),
            hub_entry("two", license=None),
            hub_entry("three", license=None, gameLicense="MIT", developer=[{"name": "A"}, "B"]),
        )
        self.assertEqual([(i.item_id, i.downloadable) for i in items], [("one", True), ("two", False), ("three", True)])
        self.assertEqual(items[0].item_url, "https://hh.gbdev.io/game/one")
        self.assertEqual((items[0].author, items[2].author), ("Dana", "A, B"))
        self.assertIn("No licence", items[1].note)

    def test_paid_hacked_blocked_and_fileless_entries_are_left_out(self) -> None:
        _, items = self.items(
            hub_entry("paid", commercial=True),
            hub_entry("hack", typetag="hackrom"),
            hub_entry("noload", **{"use-requirements": {"disable-downloads": True}}),
            hub_entry("empty", files=[]),
            hub_entry("sneaky", files=[{"filename": "../x.gb", "playable": True}]),
            hub_entry("../bad"),
        )
        self.assertEqual(items, [])

    def test_page_past_the_end_is_empty(self) -> None:
        self.assertEqual(self.items(hub_entry("one"), page_current=7)[1], [])

    def test_licence_is_read_again_before_the_download(self) -> None:
        src, items = self.items(hub_entry("one"))
        self.web.pages[f"{HUB}/entry/one.json"] = hub_entry("one", license=None)
        with self.assertRaises(DownloadNotPermitted):
            src.resolve(items[0])
        self.web.pages[f"{HUB}/entry/one.json"] = hub_entry("one", commercial=True)
        self.assertEqual(src.resolve(items[0]), [])

    def test_game_goes_to_quarantine_and_passes_the_audit(self) -> None:
        src, items = self.items(hub_entry("one"))
        self.web.pages[f"{HUB}/entry/one.json"] = hub_entry(
            "one", files=[{"filename": "web/a.html"}, {"filename": "out/one game.gb", "playable": True}]
        )
        self.web.pages[f"{HUB}/entry/one/out/one%20game.gb"] = ROM
        entry, report = self.download(src, items[0], items[0].system_id)
        self.assertEqual((entry.state, entry.system_id, report.verdict), (STATE_DONE, "gb", "PASS"))
        self.assertEqual(Path(entry.quarantine_path).read_bytes(), ROM)


class MameTests(ExtraSourceCase):
    LIST = (
        '<a href="/">Home</a><a href="/roms/gridlee/">Gridlee</a><a href="robby/">Robby Roto</a>'
        '<a href="gridlee/gridlee.zip">Gridlee zip</a><a href="https://evil.example/roms/bad/">Bad</a>'
        '<a href="/roms/../x/">Up</a>'
    )

    def test_list_and_filter(self) -> None:
        src = self.source("mamedev_free", {MAME: self.LIST})
        self.assertEqual([(i.item_id, i.title) for i in src.browse()], [("gridlee", "Gridlee"), ("robby", "Robby Roto")])
        self.assertEqual([i.item_id for i in src.search("ROBBY")], ["robby"])
        self.assertEqual(self.registry.get("mamedev_free").rate.requests_per_second, 0.2)
        self.assertIn("non-commercial", self.registry.get("mamedev_free").terms)

    def test_arcade_game_stays_zipped(self) -> None:
        body = zip_bytes(chip__bin=ROM)
        src = self.source("mamedev_free", {MAME: self.LIST, f"{MAME}gridlee/gridlee.zip": body})
        entry, report = self.download(src, src.browse()[0], "arcade")
        stage = Path(entry.quarantine_path).parent
        self.assertEqual((entry.filename, report.verdict), ("gridlee.zip", "PASS"))
        self.assertEqual(report.target_path, stage.resolve())
        self.assertFalse((stage / "extracted").exists())
        plan = build_sort_plan(stage, stage.parent / "ROMs", "arcade")
        self.assertEqual([i.destination for i in plan.items], [stage.parent / "ROMs" / "arcade" / "gridlee.zip"])

    def test_audit_looks_inside_the_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("prog", zip_bytes(setup__exe=ROM)), ("torn", zip_bytes(a__bin=ROM)[:900])):
                target = Path(tmp) / f"{name}.zip"
                target.write_bytes(body)
                report = GameSecurityAuditor().audit(target, "arcade", run_defender=False)
                self.assertEqual(report.verdict, "BLOCK", name)


class GitHubTests(ExtraSourceCase):
    def pages(self, body: bytes, digest: str) -> dict[str, object]:
        return {
            f"{GH}/latest": {
                "assets": [
                    {"id": 1, "name": "SuDokuL-windows.zip", "size": 5, "digest": None},
                    {"id": 2, "name": "SuDokuL-gamecube.zip", "size": len(body), "digest": f"sha256:{digest}"},
                ]
            },
            f"{GH}/assets/2": FakeHTTPResponse(
                302, url=f"{GH}/assets/2", headers={"Location": "https://release-assets.githubusercontent.com/x?sig=1"}
            ),
            "https://release-assets.githubusercontent.com/x?sig=1": body,
        }

    def test_downloads_the_gamecube_file_and_checks_its_digest(self) -> None:
        body = zip_bytes(SuDokuL__dol=ROM * 80)
        src = self.source("github_homebrew", self.pages(body, hashlib.sha256(body).hexdigest()))
        item = src.browse()[0]
        entry, report = self.download(src, item, item.system_id)
        self.assertEqual((entry.state, entry.system_id, report.verdict), (STATE_DONE, "gc", "PASS"))
        asset = next(headers for url, headers in self.web.asked if url.endswith("/assets/2"))
        self.assertEqual(asset["Accept"], "application/octet-stream")

    def test_wrong_digest_is_refused(self) -> None:
        src = self.source("github_homebrew", self.pages(zip_bytes(a__dol=ROM), "0" * 64))
        with self.assertRaisesRegex(Exception, "Checksum mismatch"):
            self.download(src, src.browse()[0], "gc")

    def test_review_project_is_page_only(self) -> None:
        src = self.source("github_homebrew", {})
        item = src.search("trogdor")[0]
        self.assertFalse(item.downloadable)
        with self.assertRaises(DownloadNotPermitted):
            src.resolve(item)

    def test_other_hosts_stay_blocked(self) -> None:
        self.source("github_homebrew", {})
        with self.assertRaises(SourceNotAllowedError):
            self.session.get("https://raw.githubusercontent.com/a/b", "github_homebrew")


class SourcesPageTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"APPDATA": f"{tmp.name}/r", "LOCALAPPDATA": f"{tmp.name}/l"})
        env.start()
        self.addCleanup(env.stop)
        from PySide6.QtWidgets import QApplication
        import app as app_mod

        self.qa = QApplication.instance() or QApplication([])
        self.win = app_mod.GameVaultScoutWindow(persist_state=False)
        self.addCleanup(self.win.close)

    def show(self, source_id: str, *items: SourceItem) -> None:
        combo = self.win.legal_source_combo
        combo.setCurrentIndex(combo.findData(source_id))
        self.win._on_legal_fetch_done(list(items))
        self.win.legal_results_table.selectRow(0)

    def test_buttons_follow_the_selected_game(self) -> None:
        win = self.win
        free = SourceItem("homebrew_hub", "a", "A", "https://hh.gbdev.io/game/a", license_url="MIT")
        review = SourceItem("homebrew_hub", "b", "B", "https://hh.gbdev.io/game/b", downloadable=False, note="Why")
        self.show("homebrew_hub", free, review)
        self.assertTrue(win.legal_queue_dl_btn.isEnabled())
        self.assertTrue(win.legal_open_itch_btn.isHidden())
        win.legal_results_table.selectRow(1)
        self.assertTrue(win.legal_queue_dl_btn.isHidden())
        self.assertTrue(win.legal_open_itch_btn.isEnabled() and win.legal_import_btn.isEnabled())
        self.assertEqual(win.legal_results_table.item(1, 3).text(), "Why")

    def test_conditions_are_asked_once(self) -> None:
        win, spec = self.win, self.win.legal_registry.get("mamedev_free")
        with mock.patch("app.QMessageBox.exec"), mock.patch("app.QMessageBox.clickedButton", return_value=None):
            self.assertFalse(win._accept_source_terms(spec))
        self.assertEqual(win.config["accepted_source_terms"], [])
        with mock.patch("app.QMessageBox.exec") as ask, mock.patch(
            "app.QMessageBox.clickedButton", lambda box: box.buttons()[0]
        ):
            self.assertTrue(win._accept_source_terms(spec))
            self.assertTrue(win._accept_source_terms(spec))
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(win.config["accepted_source_terms"], ["mamedev_free"])


class SchemaTests(unittest.TestCase):
    def test_bad_new_source_settings_are_refused(self) -> None:
        good = registry_mod.BUNDLED_SOURCES_PATH.read_text(encoding="utf-8")
        for old, new in (
            ("https://hh3.gbdev.io/api/search'", "https://evil.example/api/search'"),
            ("api/entry/{id}.json", "api/entry/all.json"),
            ("repo: Mode8fx/SuDokuL", "repo: Mode8fx/../x"),
            ("file_regex: '.*-gamecube\\.zip'\n        - repo", "file_regex: '('\n        - repo"),
        ):
            self.assertIn(old, good)
            with self.assertRaises(SourcesSchemaError):
                parse_and_validate_sources_yaml(good.replace(old, new).encode())

    def test_library_folders_use_the_right_profile(self) -> None:
        self.assertEqual([get_profile(s).id for s in ("gb", "nes", "gc", "arcade", "gba")],
                         ["retro", "retro", "gc_wii", "arcade", "gba"])


if __name__ == "__main__":
    unittest.main()
