from __future__ import annotations

import email.utils
import json
import os
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

APP_DIR = Path(__file__).resolve().parent.parent / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import site_profiles as sp  # noqa: E402
from scraper import UniversalGameScraper  # noqa: E402


class FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        text: str = "",
        headers: dict[str, str] | None = None,
        url: str = "",
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url
        self.closed = False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def close(self) -> None:
        self.closed = True


class SiteProfileLookupTests(unittest.TestCase):
    def test_builtin_archive_org_defaults_and_subdomain_matching(self) -> None:
        mgr = sp.SiteProfileManager()

        exact = mgr.get_profile_for_url("https://archive.org/download/homebrew-pack/")
        self.assertEqual(exact.host, "archive.org")
        self.assertEqual(exact.max_concurrent_downloads, 2)
        self.assertEqual(exact.request_delay_ms, 1000)
        self.assertTrue(exact.adaptive_mode)
        self.assertTrue(exact.respect_robots_txt)
        self.assertTrue(exact.builtin)

        sub = mgr.get_profile_for_url("https://ia801234.us.archive.org:443/19/items/demo/game.zip")
        self.assertEqual(sub.host, "archive.org")
        self.assertEqual(sub.max_concurrent_downloads, 2)
        self.assertEqual(sub.request_delay_ms, 1000)

    def test_most_specific_subdomain_wins_over_parent_domain(self) -> None:
        mgr = sp.SiteProfileManager()
        mgr.set_profile(sp.SiteProfile(host="example.org", max_concurrent_downloads=4, request_delay_ms=250))
        mgr.set_profile(sp.SiteProfile(host="files.example.org", max_concurrent_downloads=1, request_delay_ms=2000))

        self.assertEqual(mgr.get_profile_for_url("https://a.files.example.org/test.zip").host, "files.example.org")
        self.assertEqual(mgr.get_profile_for_url("https://a.files.example.org/test.zip").request_delay_ms, 2000)
        self.assertEqual(mgr.get_profile_for_url("https://mirror.example.org/test.zip").host, "example.org")
        self.assertEqual(mgr.get_profile_for_url("https://mirror.example.org/test.zip").max_concurrent_downloads, 4)

    def test_unknown_host_returns_default_profile(self) -> None:
        mgr = sp.SiteProfileManager()
        prof = mgr.get_profile_for_url("https://unconfigured.example.net/dir/")
        self.assertEqual(prof.host, "unconfigured.example.net")
        self.assertFalse(prof.builtin)
        self.assertTrue(prof.adaptive_mode)
        self.assertTrue(prof.respect_robots_txt)


class BackoffMathsTests(unittest.TestCase):
    def test_parse_retry_after_seconds_and_http_date(self) -> None:
        self.assertAlmostEqual(sp.parse_retry_after("12") or 0.0, 12.0)
        self.assertAlmostEqual(sp.parse_retry_after("2.5") or 0.0, 2.5)
        self.assertIsNone(sp.parse_retry_after(""))
        self.assertIsNone(sp.parse_retry_after("not-a-date"))

        now = 1_800_000_000.0
        future_hdr = email.utils.formatdate(now + 45.0, usegmt=True)
        parsed = sp.parse_retry_after(future_hdr, now_ts=now)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertAlmostEqual(parsed, 45.0, delta=1.0)

        past_hdr = email.utils.formatdate(now - 10.0, usegmt=True)
        self.assertEqual(sp.parse_retry_after(past_hdr, now_ts=now), 0.0)

    def test_compute_backoff_delay_exponential_jitter_and_retry_after(self) -> None:
        rng = random.Random(42)
        d0 = sp.compute_backoff_delay_ms(attempt=0, base_ms=1000, max_ms=60_000, jitter_ratio=0.2, rng=rng)
        d1 = sp.compute_backoff_delay_ms(attempt=1, base_ms=1000, max_ms=60_000, jitter_ratio=0.2, rng=rng)
        d2 = sp.compute_backoff_delay_ms(attempt=2, base_ms=1000, max_ms=60_000, jitter_ratio=0.2, rng=rng)
        self.assertTrue(800 <= d0 <= 1200)
        self.assertTrue(1600 <= d1 <= 2400)
        self.assertTrue(3200 <= d2 <= 4800)

        # Retry-After larger than exponential delay must be honoured
        honoured = sp.compute_backoff_delay_ms(
            attempt=0, base_ms=1000, max_ms=60_000, retry_after_s=7.0, jitter_ratio=0.2, rng=rng
        )
        self.assertGreaterEqual(honoured, 7000)

    def test_adaptive_429_503_timeouts_and_20_clean_ease_back(self) -> None:
        now = [100.0]
        ctrl = sp.AdaptiveHostController(clock=lambda: now[0], wall_clock=lambda: 1_800_000_000.0, rng=random.Random(7))
        prof = sp.SiteProfile(host="archive.org", max_concurrent_downloads=2, request_delay_ms=1000, adaptive_mode=True)

        # 429 doubles delay (1000 -> 2000), drops concurrency (2 -> 1), honours Retry-After
        st, ra = ctrl.record_rate_limit("https://ia8001.us.archive.org/file.zip", prof, 429, "5")
        self.assertEqual(ra, 5.0)
        self.assertEqual(st.current_delay_ms, 2000)
        self.assertEqual(st.current_concurrency, 1)
        self.assertTrue(st.backed_off)
        self.assertGreaterEqual(st.next_allowed_at, 105.0)
        self.assertIn("Delay: 2000 ms", ctrl.format_status("archive.org", prof))
        self.assertIn("Concurrency: 1", ctrl.format_status("archive.org", prof))

        # Second backoff (503) doubles again (2000 -> 4000)
        st, _ = ctrl.record_rate_limit("archive.org", prof, 503, None)
        self.assertEqual(st.current_delay_ms, 4000)
        self.assertEqual(st.current_concurrency, 1)

        # 19 clean requests do NOT ease back yet
        for _ in range(19):
            st = ctrl.record_success("archive.org", prof)
        self.assertEqual(st.current_delay_ms, 4000)
        self.assertEqual(st.current_concurrency, 1)
        self.assertEqual(st.clean_streak, 19)

        # 20th clean request halves delay (4000 -> 2000) and restores concurrency (1 -> 2)
        st = ctrl.record_success("archive.org", prof)
        self.assertEqual(st.current_delay_ms, 2000)
        self.assertEqual(st.current_concurrency, 2)
        self.assertEqual(st.clean_streak, 0)
        self.assertTrue(st.backed_off)

        # Another 20 clean requests restore baseline (2000 -> 1000) and clear backed_off
        for _ in range(20):
            st = ctrl.record_success("archive.org", prof)
        self.assertEqual(st.current_delay_ms, 1000)
        self.assertEqual(st.current_concurrency, 2)
        self.assertFalse(st.backed_off)

    def test_repeated_timeouts_trigger_adaptive_backoff(self) -> None:
        ctrl = sp.AdaptiveHostController(clock=lambda: 10.0)
        prof = sp.SiteProfile(host="slow.example.org", max_concurrent_downloads=3, request_delay_ms=500, adaptive_mode=True)

        # Single timeout does not back off yet
        st = ctrl.record_timeout("slow.example.org", prof)
        self.assertFalse(st.backed_off)
        self.assertEqual(st.current_delay_ms, 500)
        self.assertEqual(st.current_concurrency, 3)

        # Second consecutive timeout doubles delay and drops concurrency to 1
        st = ctrl.record_timeout("slow.example.org", prof)
        self.assertTrue(st.backed_off)
        self.assertEqual(st.current_delay_ms, 1000)
        self.assertEqual(st.current_concurrency, 1)


class ConfigRoundTripAndDPAPITests(unittest.TestCase):
    def test_config_round_trip_with_dpapi_cookies_and_no_plaintext_leak(self) -> None:
        mgr = sp.SiteProfileManager()
        secret_cookie = "ia_session=super-secret-token-987654321"
        custom = sp.SiteProfile(
            host="vault.example.org",
            max_concurrent_downloads=3,
            request_delay_ms=750,
            max_retries=4,
            backoff_base_ms=1500,
            backoff_max_ms=30_000,
            timeout_s=40,
            max_crawl_depth=3,
            include_patterns=[r"/releases/", "*.zip"],
            exclude_patterns=["/beta/", "readme"],
            file_extensions=["zip", ".NSP"],
            headers={"X-Custom": "1", "User-Agent": "FakeBrowser/99", "Cookie": "leak=1"},
            cookies=secret_cookie,
            adaptive_mode=True,
            respect_robots_txt=False,
        )
        mgr.set_profile(custom)

        # Ensure User-Agent & Cookie are stripped from custom headers; honest UA enforced
        req_headers = custom.build_request_headers({"User-Agent": "EvilSpoof/1.0"})
        self.assertEqual(req_headers["User-Agent"], sp.HONEST_USER_AGENT)
        self.assertEqual(req_headers["X-Custom"], "1")
        self.assertEqual(req_headers["Cookie"], secret_cookie)

        if os.name == "nt":
            serialized = mgr.to_config_dict()
            json_blob = json.dumps(serialized)
            # Raw cookie must NEVER appear in config JSON
            self.assertNotIn(secret_cookie, json_blob)
            self.assertNotIn("super-secret-token-987654321", json_blob)
            self.assertTrue(serialized["vault.example.org"]["cookies_dpapi"].startswith("dpapi:"))
            self.assertNotIn("User-Agent", serialized["vault.example.org"]["headers"])

            reloaded = sp.SiteProfileManager.from_config_dict(json.loads(json_blob))
            got = reloaded.get_profile_for_url("https://sub.vault.example.org/releases/game.zip")
            self.assertEqual(got.host, "vault.example.org")
            self.assertEqual(got.max_concurrent_downloads, 3)
            self.assertEqual(got.request_delay_ms, 750)
            self.assertEqual(got.max_retries, 4)
            self.assertEqual(got.backoff_base_ms, 1500)
            self.assertEqual(got.timeout_s, 40)
            self.assertEqual(got.max_crawl_depth, 3)
            self.assertEqual(got.include_patterns, [r"/releases/", "*.zip"])
            self.assertEqual(got.exclude_patterns, ["/beta/", "readme"])
            self.assertEqual(got.file_extensions, [".zip", ".nsp"])
            self.assertEqual(got.headers, {"X-Custom": "1"})
            self.assertEqual(got.cookies, secret_cookie)
            self.assertTrue(got.adaptive_mode)
            self.assertFalse(got.respect_robots_txt)
        else:
            with self.assertRaises(RuntimeError):
                mgr.to_config_dict()


class ScraperPolicyIntegrationTests(unittest.TestCase):
    def test_archive_org_restricted_item_fails_fast_without_retrying(self) -> None:
        calls: list[dict] = []

        def fake_get(url, headers, timeout, stream):
            calls.append({"url": url, "headers": headers, "timeout": timeout, "stream": stream})
            return FakeResponse(
                status_code=403,
                text="<html><body>This item is only available to logged-in users.</body></html>",
                url=url,
            )

        robots = sp.RobotsPolicyCache(fetcher=lambda _u, _t: "User-agent: *\nAllow: /\n")
        scraper = UniversalGameScraper(
            robots_cache=robots,
            sleep_fn=lambda _s: None,
            http_get_fn=fake_get,
        )
        with self.assertRaises(sp.RestrictedItemError) as ctx:
            scraper.get("https://archive.org/download/restricted-demo/game.zip")
        self.assertIn("restricted item", str(ctx.exception).lower())
        # Must fail fast on the very first attempt — never retry restricted IA items
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["headers"]["User-Agent"], sp.HONEST_USER_AGENT)

    def test_blocked_site_stops_immediately_with_honest_ua(self) -> None:
        calls = 0

        def fake_get(url, headers, timeout, stream):
            nonlocal calls
            calls += 1
            self.assertEqual(headers["User-Agent"], sp.HONEST_USER_AGENT)
            return FakeResponse(status_code=403, text="Forbidden", url=url)

        robots = sp.RobotsPolicyCache(fetcher=lambda _u, _t: None)
        scraper = UniversalGameScraper(robots_cache=robots, sleep_fn=lambda _s: None, http_get_fn=fake_get)
        with self.assertRaises(sp.SiteBlockedError):
            scraper.get("https://blocked.example.org/files/")
        self.assertEqual(calls, 1)

    def test_429_retry_after_adaptive_retry_and_live_status(self) -> None:
        sleeps: list[float] = []
        statuses: list[str] = []
        responses = [
            FakeResponse(status_code=429, headers={"Retry-After": "3"}, url="https://archive.org/download/ok/"),
            FakeResponse(status_code=200, text="<a href='demo.zip'>demo.zip</a>", url="https://archive.org/download/ok/"),
        ]

        def fake_get(url, headers, timeout, stream):
            self.assertEqual(headers["User-Agent"], sp.HONEST_USER_AGENT)
            return responses.pop(0)

        ctrl = sp.AdaptiveHostController(clock=lambda: 0.0, rng=random.Random(1))
        robots = sp.RobotsPolicyCache(fetcher=lambda _u, _t: None)
        scraper = UniversalGameScraper(
            controller=ctrl,
            robots_cache=robots,
            status_cb=statuses.append,
            sleep_fn=sleeps.append,
            http_get_fn=fake_get,
        )
        items = scraper.scrape_url("https://archive.org/download/ok/")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].title, "demo.zip")
        self.assertTrue(any(s >= 3.0 for s in sleeps))
        self.assertTrue(any("Delay: 2000 ms" in s and "Concurrency: 1" in s for s in statuses))

    def test_robots_txt_toggle_and_url_extension_depth_filters(self) -> None:
        robots_body = "User-agent: *\nDisallow: /private/\n"
        html_body = (
            "<html><body>"
            "<a href='/public/good.nsp'>good.nsp</a>"
            "<a href='/public/skip_me.nsp'>skip_me.nsp</a>"
            "<a href='/public/other.zip'>other.zip</a>"
            "<a href='/public/subpage/'>Some Game Page</a>"
            "</body></html>"
        )
        mgr = sp.SiteProfileManager()
        mgr.set_profile(
            sp.SiteProfile(
                host="files.example.org",
                request_delay_ms=0,
                max_crawl_depth=0,
                include_patterns=["/public/"],
                exclude_patterns=["skip_me"],
                file_extensions=[".nsp"],
                respect_robots_txt=True,
            )
        )
        robots = sp.RobotsPolicyCache(fetcher=lambda _u, _t: robots_body)
        scraper = UniversalGameScraper(
            site_profiles=mgr,
            robots_cache=robots,
            sleep_fn=lambda _s: None,
            http_get_fn=lambda url, **_kw: FakeResponse(200, html_body, url=url),
        )

        # Blocked when respect_robots_txt=True
        with self.assertRaises(sp.RobotsDisallowedError):
            scraper.get("https://files.example.org/private/secret.nsp")

        # Allowed path honours include/exclude/extension/depth filters
        items = scraper.scrape_url("https://files.example.org/public/")
        self.assertEqual([it.title for it in items], ["good.nsp"])

        # Toggling respect_robots_txt=False allows fetching /private/
        prof = mgr.get_exact("files.example.org")
        assert prof is not None
        mgr.set_profile(sp.SiteProfile(**{**prof.__dict__, "respect_robots_txt": False}))
        resp = scraper.get("https://files.example.org/private/secret.nsp")
        self.assertEqual(resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
