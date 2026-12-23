"""Offline tests of the monitor's parsing and decisions: no network, no GitHub, no Telegram.

Run from the repository root: ``python3 -m unittest discover -s tests -v``.
"""
from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT))

import check  # noqa: E402
import expiry  # noqa: E402
import failover  # noqa: E402


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


class RdapDateTest(unittest.TestCase):
    def test_registry_formats(self):
        cases = {
            "2027-07-01T09:53:25.681Z": datetime(2027, 7, 1, 9, 53, 25, 681000, tzinfo=timezone.utc),
            "2026-11-25T18:49:35.4Z": datetime(2026, 11, 25, 18, 49, 35, 400000, tzinfo=timezone.utc),
            "2027-01-02T03:04:05Z": datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            "2027-01-02T03:04:05.123456789Z": datetime(2027, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc),
            "2027-01-02T03:04:05+00:00": datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            "2027-01-02T05:04:05+0200": datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            "2027-01-01T22:04:05-05:00": datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            "2027-01-02T03:04:05": datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(expiry.parse_rdap_date(raw), expected)

    def test_garbage_is_refused(self):
        for raw in ("", "tomorrow", "2027-13-01T00:00:00Z", "2027-01-02", "2027-01-02T03:04Z"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                expiry.parse_rdap_date(raw)

    def test_expiration_event(self):
        document = json.loads(fixture("rdap_domain.json"))
        self.assertEqual(expiry.rdap_expiration(document),
                         datetime(2027, 7, 1, 9, 53, 25, 681000, tzinfo=timezone.utc))

    def test_missing_expiration_event(self):
        self.assertIsNone(expiry.rdap_expiration(json.loads(fixture("rdap_no_expiration.json"))))
        self.assertIsNone(expiry.rdap_expiration({}))
        self.assertIsNone(expiry.rdap_expiration({"events": None}))


class RdapSourceTest(unittest.TestCase):
    def setUp(self):
        self.bootstrap = json.loads(fixture("bootstrap.json"))

    def test_registry_by_tld_prefers_https(self):
        self.assertEqual(expiry.rdap_base("example.app", self.bootstrap), "https://rdap.registry-a.example/rdap/")
        self.assertEqual(expiry.rdap_base("Example.Tools.", self.bootstrap), "https://rdap.registry-b.example/rdap/")
        self.assertEqual(expiry.rdap_base("name.co.example", self.bootstrap), "https://rdap.second-level.example/")
        self.assertIsNone(expiry.rdap_base("example.unknown", self.bootstrap))

    def test_falls_back_to_rdap_org_and_reports_every_source(self):
        asked = []

        def get_json(url):
            asked.append(url)
            if "registry-a" in url:
                raise TimeoutError("timed out")
            return json.loads(fixture("rdap_no_expiration.json"))

        with mock.patch.object(expiry, "get_json", get_json):
            with self.assertRaises(LookupError) as caught:
                expiry.domain_expiry("example.app", self.bootstrap)
        self.assertEqual(asked, ["https://rdap.registry-a.example/rdap/domain/example.app",
                                 "https://rdap.org/domain/example.app"])
        self.assertIn("TimeoutError", str(caught.exception))
        self.assertIn("no expiration event", str(caught.exception))

    def test_without_bootstrap_rdap_org_is_used(self):
        with mock.patch.object(expiry, "get_json", lambda url: json.loads(fixture("rdap_domain.json"))):
            self.assertEqual(expiry.domain_expiry("example.app", None).year, 2027)


class DaysLeftTest(unittest.TestCase):
    def test_rounds_down(self):
        self.assertEqual(expiry.days_left(datetime(2027, 1, 4, 12, 0, tzinfo=timezone.utc), NOW), 30)
        self.assertEqual(expiry.days_left(datetime(2027, 1, 4, 11, 59, tzinfo=timezone.utc), NOW), 29)
        self.assertEqual(expiry.days_left(datetime(2026, 12, 5, 13, 0, tzinfo=timezone.utc), NOW), 0)
        self.assertEqual(expiry.days_left(datetime(2026, 12, 5, 11, 0, tzinfo=timezone.utc), NOW), -1)

    def test_thresholds(self):
        def state(days, kind="domain"):
            return expiry.assess(kind, "example.app", NOW, expires=NOW + timedelta(days=days))["state"]

        self.assertEqual(state(31), "ok")
        self.assertEqual(state(30), "warn")
        self.assertEqual(state(8), "warn")
        self.assertEqual(state(7), "urgent")
        self.assertEqual(state(0), "urgent")
        self.assertEqual(state(-1), "bad")
        self.assertEqual(state(30, "cert"), "warn")

    def test_failures_are_reported_not_raised(self):
        unknown = expiry.assess("domain", "example.app", NOW, error=LookupError("rdap.org: no expiration event"))
        self.assertEqual(unknown["state"], "unknown")
        self.assertIn("Не удалось проверить", unknown["text"])
        rejected = expiry.assess("cert", "example.app", NOW,
                                 error=expiry.CertificateRejected("certificate has expired"))
        self.assertEqual(rejected["state"], "bad")
        self.assertIn("certificate has expired", rejected["text"])

    def test_rejected_certificate_is_not_retried(self):
        calls = []

        def lookup():
            calls.append(1)
            raise expiry.CertificateRejected("hostname mismatch")

        with self.assertRaises(expiry.CertificateRejected):
            expiry.with_retry(lookup)
        self.assertEqual(len(calls), 1)

    def test_lookup_failure_is_retried_once(self):
        calls = []

        def lookup():
            calls.append(1)
            if len(calls) == 1:
                raise TimeoutError("timed out")
            return NOW

        with mock.patch.object(expiry.time, "sleep", lambda seconds: None):
            self.assertEqual(expiry.with_retry(lookup), NOW)
        self.assertEqual(len(calls), 2)


class AlertOncePerDayTest(unittest.TestCase):
    def test_decisions(self):
        today = "2026-12-05"
        self.assertIsNone(expiry.decide(None, False, "ok", today))
        self.assertEqual(expiry.decide(None, False, "warn", today), "open")
        self.assertEqual(expiry.decide(None, False, "unknown", today), "open")
        self.assertIsNone(expiry.decide(("warn", today), True, "warn", today))           # second run the same day
        self.assertEqual(expiry.decide(("warn", "2026-12-04"), True, "warn", today), "remind")
        self.assertEqual(expiry.decide(("unknown", today), True, "warn", today), "update")
        self.assertEqual(expiry.decide(("warn", today), True, "urgent", today), "update")
        self.assertEqual(expiry.decide(None, True, "warn", today), "update")              # body edited by hand
        self.assertEqual(expiry.decide(("warn", today), True, "ok", today), "close")

    def test_state_survives_in_the_issue_body(self):
        result = expiry.assess("domain", "example.app", NOW, expires=NOW + timedelta(days=12))
        body = expiry.issue_body(result, "domain", "2026-12-05")
        self.assertEqual(expiry.read_state(body), ("warn", "2026-12-05"))
        self.assertIsNone(expiry.read_state("written by a person"))
        self.assertIsNone(expiry.read_state(None))

    def test_report_sends_one_message_per_day(self):
        result = expiry.assess("domain", "example.app", NOW, expires=NOW + timedelta(days=12))
        issue = {"number": 7, "body": expiry.issue_body(result, "domain", "2026-12-05"),
                 "labels": [{"name": "expiry:domain:example.app"}]}
        sent, calls = [], []

        def github(method, path, body=None):
            calls.append((method, path))
            return [issue] if method == "GET" else {}

        with mock.patch.object(check, "github", github), mock.patch.object(check, "telegram", sent.append):
            expiry.report("owner/repo", [("domain", "example.app", result)], NOW)
            self.assertEqual(sent, [])
            self.assertEqual(calls, [("GET", "/repos/owner/repo/issues?state=open&per_page=100")])
            expiry.report("owner/repo", [("domain", "example.app", result)], NOW + timedelta(days=1))
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].startswith("🟠 Домен example.app"))

    def test_report_opens_and_closes(self):
        warn = expiry.assess("cert", "a.example", NOW, expires=NOW + timedelta(days=3))
        fine = expiry.assess("cert", "a.example", NOW, expires=NOW + timedelta(days=90))
        issue = {"number": 8, "body": expiry.issue_body(warn, "cert", "2026-12-05"),
                 "labels": [{"name": "expiry:cert:a.example"}]}
        sent, posted = [], []

        def github(open_issues):
            def call(method, path, body=None):
                posted.append((method, path, body))
                return open_issues if method == "GET" else {}
            return call

        with mock.patch.object(check, "telegram", sent.append):
            with mock.patch.object(check, "github", github([])):
                self.assertEqual(expiry.report("o/r", [("cert", "a.example", warn)], NOW), 0)
            self.assertEqual(posted[1][2]["labels"], ["expiry", "expiry:cert:a.example"])
            self.assertTrue(sent[-1].startswith("🔴 Сертификат a.example"))
            with mock.patch.object(check, "github", github([issue])):
                expiry.report("o/r", [("cert", "a.example", fine)], NOW)
        self.assertEqual(posted[-1], ("PATCH", "/repos/o/r/issues/8", {"state": "closed"}))
        self.assertTrue(sent[-1].startswith("🟢"))

    def test_a_refused_github_call_does_not_stop_the_others(self):
        unknown = expiry.assess("domain", "a.example", NOW, error=TimeoutError())

        def github(method, path, body=None):
            if method == "GET":
                return []
            raise OSError("HTTP 502")

        with mock.patch.object(check, "github", github), mock.patch.object(check, "telegram", lambda text: None), \
                mock.patch("sys.stderr"):
            failed = expiry.report("o/r", [("domain", "a.example", unknown), ("domain", "b.example", unknown)], NOW)
        self.assertEqual(failed, 2)


class TlsHostsTest(unittest.TestCase):
    def test_hosts_of_the_checks_and_the_licence_names(self):
        checks = [{"url": "https://a.example/x"}, {"url": "https://a.example/y"}, {"url": "https://b.example/"}]
        hosts = expiry.tls_hosts(checks)
        self.assertEqual(hosts, sorted(set(hosts)))
        self.assertTrue({"a.example", "b.example", *failover.LICENCE_HOSTS} <= set(hosts))


class MarkerTest(unittest.TestCase):
    CABINET = {"id": "cabinet", "name": "c", "url": "https://x.example/", "expect_status": 200, "critical": False,
               "expect_text": ['data-app="cabinet-thredium"']}

    def test_real_page_passes(self):
        self.assertIsNone(check.judge(self.CABINET, 200, "", fixture("cabinet.html")))

    def test_parking_page_is_down(self):
        problem = check.judge(self.CABINET, 200, "", fixture("parking.html"))
        self.assertIn("page marker missing", problem)

    def test_marker_is_exact(self):
        other = dict(self.CABINET, expect_text=['data-app="cabinet"'])
        self.assertIsNotNone(check.judge(other, 200, "", fixture("cabinet.html")))

    def test_every_marker_is_needed(self):
        both = dict(self.CABINET, expect_text=['data-app="cabinet-thredium"', "og:site_name"])
        self.assertIsNotNone(check.judge(both, 200, "", fixture("cabinet.html")))

    def test_status_comes_first(self):
        self.assertEqual(check.judge(self.CABINET, 502, "", b""), "HTTP 502")

    def test_json_shape(self):
        api = {"expect_status": 200, "expect_json": {"status": "ok"}}
        self.assertIsNone(check.judge(api, 200, "", b'{"status": "ok", "extra": 1}'))
        self.assertIn("status='unavailable'", check.judge(api, 200, "", b'{"status": "unavailable"}'))
        self.assertIn("not JSON", check.judge(api, 200, "", fixture("parking.html")))
        self.assertIn("not an object", check.judge(api, 200, "", b'["ok"]'))

    def test_redirect_target(self):
        redirect = {"expect_status": 302, "expect_location": "https://account.example/"}
        self.assertIsNone(check.judge(redirect, 302, "https://account.example/", b""))
        self.assertIn("redirect to https://parking.example/",
                      check.judge(redirect, 302, "https://parking.example/", b""))
        self.assertIn("redirect to nowhere", check.judge(redirect, 302, "", b""))
        self.assertEqual(check.judge(redirect, 200, "", b""), "HTTP 200")


class TelegramTest(unittest.TestCase):
    SET = {"TELEGRAM_BOT_TOKEN": "123:abc", "TELEGRAM_CHAT_ID": "-100"}

    def _problem(self, env, answer=None):
        def urlopen(url, timeout=None):
            self.assertIn("/getChat?chat_id=-100", url)
            if isinstance(answer, Exception):
                raise answer
            return mock.Mock(read=lambda: b"{}")
        with mock.patch.dict(check.os.environ, env, clear=True), mock.patch.object(check.urllib.request, "urlopen", urlopen):
            return check.telegram_problem()

    def test_a_missing_secret_is_named(self):
        self.assertIn("TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID", self._problem({}))
        # A secret that is not set reaches the workflow as an empty string.
        self.assertIn("TELEGRAM_CHAT_ID", self._problem(dict(self.SET, TELEGRAM_CHAT_ID="")))

    def test_the_chat_is_asked_and_the_token_is_never_printed(self):
        self.assertIsNone(self._problem(self.SET))
        for error in (check.urllib.error.HTTPError("https://api.telegram.org/bot123:abc/getChat", 401, "no", {}, None), TimeoutError()):
            problem = self._problem(self.SET, error)
            self.assertTrue(problem)
            self.assertNotIn("123:abc", problem)

    def test_the_run_is_red_when_nobody_is_told(self):
        for problem, code in (("нет секрета", 1), (None, 0)):
            with mock.patch.object(check, "telegram_problem", lambda p=problem: p), mock.patch.object(sys, "argv", ["check.py", "--telegram"]), \
                    mock.patch("builtins.print"):
                self.assertEqual(check.main(), code)

    def test_a_dropped_message_leaves_a_line_in_the_log(self):
        with mock.patch.dict(check.os.environ, {}, clear=True), mock.patch("builtins.print") as told:
            check.telegram("Сервер лежит")
        self.assertIn("Сервер лежит", told.call_args.args[0])

    def test_both_workflows_ask_first(self):
        for name in ("monitor", "expiry"):
            text = (ROOT / ".github" / "workflows" / f"{name}.yml").read_text(encoding="utf-8")
            self.assertIn("python3 check.py --telegram", text)
            self.assertNotIn("needs:", text, "the watch never waits for Telegram")


class ApiBehindThePageTest(unittest.TestCase):
    """Study 2026-12-23, INFRA В5: the pages of the cabinets opened while signing in and buying answered 502."""

    HOSTS = {"account.thredium.app", "account.socium.tools", "account.instarium.app", "account.xorium.app", "market.socium.tools"}

    def checks(self):
        found = {}
        for item in check.load_checks():
            host, path = check.urllib.parse.urlsplit(item["url"])[1:3]
            if path == "/api/customer/me":
                found[host] = item
        return found

    def test_every_page_with_a_sign_in_has_its_api_checked(self):
        checks = self.checks()
        self.assertEqual(set(checks), self.HOSTS)
        for item in checks.values():
            self.assertIsNone(check.judge(item, 401, "", b'{"detail":"Not authenticated"}'))
            for status, body in ((502, b"<html>Bad Gateway</html>"), (200, b"<html>"), (401, b"<html>Authorization Required</html>"),
                                 (404, b'{"detail":"Not Found"}')):
                self.assertIsNotNone(check.judge(item, status, "", body), (status, body))

    def test_the_words_of_a_refusal_are_read(self):
        import io

        body = b'{"detail":"Not authenticated"}'
        refusal = check.urllib.error.HTTPError("https://account.example/api", 401, "no", {"Location": ""}, io.BytesIO(body))
        opener = unittest.mock.Mock()
        opener.open.side_effect = refusal
        with unittest.mock.patch.object(check.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(check.fetch("https://account.example/api"), (401, "", body))


class ChecksFileTest(unittest.TestCase):
    def test_checks_json_is_valid(self):
        checks = check.load_checks()
        self.assertTrue(checks)
        config = json.loads((ROOT / "checks.json").read_text(encoding="utf-8"))
        self.assertTrue(config["domains"])

    def test_every_product_page_names_what_it_expects(self):
        for item in check.load_checks():
            if item["id"].startswith("licenses-"):
                continue
            with self.subTest(id=item["id"]):
                self.assertTrue(item.get("expect_text") or item.get("expect_json") or item.get("expect_location"))

    def test_typos_fail_loudly(self):
        good = {"id": "a", "name": "A", "url": "https://a.example/", "expect_status": 200, "critical": False}
        bad_cases = [
            dict(good, expect_txt=["x"]),
            dict(good, expect_text="x"),
            dict(good, expect_text=[""]),
            dict(good, expect_status="200"),
            dict(good, critical=1),
            dict(good, url="http://a.example/"),
            dict(good, expect_location="https://b.example/"),
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self._load([bad])
        with self.assertRaises(ValueError):
            self._load([good, good])
        self.assertEqual(len(self._load([good])), 1)

    def test_the_monitor_runs_on_after_a_typo(self):
        typo = {"id": "a", "name": "A", "url": "https://a.example/", "expect_status": 200, "critical": False,
                "expect_json": ["status"]}
        with mock.patch("sys.stderr"):
            checks = self._load([typo], strict=False)
        self.assertEqual(len(checks), 1)
        with mock.patch.object(check, "fetch", lambda url, follow: (200, "", b'{"status": "ok"}')):
            ok, reason = check.probe(checks[0])
        self.assertFalse(ok)
        self.assertIn("malformed", reason)

    def _load(self, checks, strict=True):
        path = Path(self._tmp.name) / "checks.json"
        path.write_text(json.dumps({"checks": checks}), encoding="utf-8")
        return check.load_checks(path, strict=strict)

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self._tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
