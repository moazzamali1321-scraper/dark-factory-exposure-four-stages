"""[F3] The dashboard in a real browser (Playwright, Chromium), against a running service.

Every test fails if the page breaks its Content-Security-Policy or makes a request to any
other host. Skipped when Playwright or its Chromium is not installed: the rest of the suite
needs only the standard library.
"""
from __future__ import annotations

import unittest

from support import FEED, OPS, SCANNER, Service, fleet

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                    # pragma: no cover
    sync_playwright = None

TEAM1 = "test-team-t1"
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
FIRST = {"plain": "1.0.0", "wren": "1.0.0-rc.1", "heron": "1.0", "crane": "1.0~rc1-1"}


def tid(name: str) -> str:
    return f'[data-testid="{name}"]'


@unittest.skipIf(sync_playwright is None, "Playwright is not installed")
class Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.service = Service()
        cls.base = f"http://127.0.0.1:{cls.service.port}"
        cls.driver = sync_playwright().start()
        try:
            cls.browser = cls.driver.chromium.launch()
        except Exception as error:                     # pylint: disable=broad-exception-caught
            cls.driver.stop()
            cls.service.stop()
            if "Executable doesn't exist" in str(error):
                raise unittest.SkipTest("Playwright's Chromium is not installed "
                                        "(python -m playwright install chromium)") from None
            raise

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.driver.stop()
        cls.service.stop()

    def setUp(self):
        self.problems = []
        self.service.reset(fleet(deployments=30))
        self.context = self.browser.new_context(base_url=self.base)
        self.context.expose_binding(
            "reportViolation",
            lambda _source, text: self.problems.append(f"CSP violation: {text}"))
        self.context.add_init_script(
            "document.addEventListener('securitypolicyviolation', e => window.reportViolation("
            "e.violatedDirective + ' blocked ' + e.blockedURI));")
        self.page = self.context.new_page()
        self.page.on("request", self.request_seen)
        self.page.on("console", self.console_seen)
        self.page.on("pageerror", lambda error: self.problems.append(f"page error: {error}"))

    def tearDown(self):
        self.context.close()
        self.assertEqual(self.problems, [])            # F3: no CSP violation, no other host

    def request_seen(self, request):
        if not (request.url.startswith(self.base + "/") or request.url.startswith("data:")):
            self.problems.append(f"request to another host: {request.url}")

    def console_seen(self, message):
        text = message.text
        if "Content Security Policy" in text or "Content-Security-Policy" in text or \
                "Refused to" in text:
            self.problems.append(f"CSP: {text}")

    # ---- fleet --------------------------------------------------------------------------

    def seed(self, per_ecosystem=2, deployments=("d1", "d2")):
        for eco in ECOSYSTEMS:
            self.assertEqual(self.service.call("POST", "/releases", {
                "ecosystem": eco, "package": "libz", "version": FIRST[eco], "day": 0},
                FEED)[0], 201)
            for n in range(per_ecosystem):
                self.assertEqual(self.service.call("POST", "/advisories", {
                    "advisory_id": f"A-{eco}-{n}", "ecosystem": eco, "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 95 if n == 0 else 30, "likelihood": 10, "day": 0},
                    FEED)[0], 201)
        for d in deployments:
            self.assertEqual(self.service.call("POST", f"/deployments/{d}/scans", {
                "day": 1, "packages": [{"ecosystem": e, "package": "libz",
                                        "version": FIRST[e]} for e in ECOSYSTEMS]},
                SCANNER)[0], 200)
        self.assertEqual(self.service.call("POST", "/advisories/A-wren-0/exploited",
                                           {"day": 2}, FEED)[0], 200)
        # move the day past the heron fix-by (severity 95: 7 days) to make some overdue
        self.assertEqual(self.service.call("POST", "/releases", {
            "package": "other", "version": "1.0.0", "day": 20}, FEED)[0], 201)

    def open(self, token):
        page = self.page
        page.goto("/dashboard")
        page.fill(tid("dashboard-token"), token)
        page.click(tid("dashboard-open"))
        page.locator(f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible") \
            .first.wait_for()
        return page

    def visible(self, prefix):
        return self.page.locator(f'[data-testid^="{prefix}"]:visible').count()

    def rows(self):
        return self.page.eval_on_selector(
            tid("exposures"), "e => Array.from(e.children, c => c.getAttribute('data-testid'))")

    # ---- tests --------------------------------------------------------------------------

    def test_nothing_of_the_fleet_shows_before_open(self):
        self.seed()
        self.page.goto("/dashboard")
        self.assertEqual(self.visible("summary-"), 0)
        self.assertEqual(self.visible("exposure"), 0)
        self.assertFalse(self.page.is_visible(tid("dashboard-error")))
        self.assertTrue(self.page.is_disabled(tid("dashboard-refresh")))

    def test_the_ops_token_shows_the_summary_and_the_exposures(self):
        self.seed()
        page = self.open(OPS)
        summary = self.service.call("GET", "/summary", token=OPS)[1]
        for name in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
            shown = page.inner_text(tid(f"summary-{name.replace('_', '-')}")).strip()
            self.assertEqual(shown, str(summary[name]), name)
        self.assertFalse(page.is_visible(tid("dashboard-error")))
        listed = self.service.call("GET", "/exposures?limit=50", token=OPS)[1]["exposures"]
        self.assertEqual(self.rows(), [f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                                       for e in listed])
        for e in listed:
            row = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
            self.assertEqual(page.inner_text(tid(f"{row}-package")).strip(),
                             f"{e['ecosystem']} {e['package']}")
            self.assertEqual(page.inner_text(tid(f"{row}-version")).strip(), e["version"])
            self.assertEqual(page.inner_text(tid(f"{row}-due")).strip(), str(e["fix_by"]))
            want = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
            self.assertEqual(page.inner_text(tid(f"{row}-state")).strip(), want)
        states = {page.inner_text(tid(f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                                      f"-state")).strip() for e in listed}
        self.assertEqual(states, {"exploited", "overdue", "open"})

    def test_a_token_that_is_not_the_ops_token_shows_only_the_error(self):
        self.seed()
        for token in (TEAM1, FEED, SCANNER, "not-a-token", ""):
            page = self.open(token)
            self.assertTrue(page.is_visible(tid("dashboard-error")), token)
            self.assertTrue(page.inner_text(tid("dashboard-error")).strip(), token)
            self.assertEqual(self.visible("summary-"), 0, token)
            self.assertEqual(self.visible("exposure"), 0, token)
            self.assertEqual(self.rows(), [], token)

    def test_a_wrong_token_after_the_fleet_clears_it(self):
        self.seed()
        page = self.open(OPS)
        self.assertGreater(len(self.rows()), 0)
        page.fill(tid("dashboard-token"), TEAM1)
        page.click(tid("dashboard-refresh"))
        page.locator(f"{tid('dashboard-error')}:visible").wait_for()
        self.assertEqual(self.visible("summary-"), 0)
        self.assertEqual(self.rows(), [])
        for name in ("day", "risk"):
            self.assertEqual(page.text_content(tid(f"summary-{name}")), "")
        page.fill(tid("dashboard-token"), OPS)
        page.click(tid("dashboard-open"))
        page.locator(f"{tid('summary-day')}:visible").wait_for()
        self.assertFalse(page.is_visible(tid("dashboard-error")))

    def test_the_ecosystem_filter_and_refresh(self):
        self.seed()
        page = self.open(OPS)
        options = page.eval_on_selector(tid("exposures-ecosystem"),
                                        "s => Array.from(s.options, o => o.value)")
        self.assertEqual(options, ["", "plain", "wren", "heron", "crane"])
        page.select_option(tid("exposures-ecosystem"), "heron")
        want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in self.service.call(
            "GET", "/exposures?limit=50&ecosystem=heron", token=OPS)[1]["exposures"]]
        page.wait_for_function(
            "n => document.querySelector('[data-testid=\"exposures\"]').children.length === n",
            arg=len(want))
        self.assertEqual(self.rows(), want)
        # refresh keeps the token and the filter, and shows what changed
        self.assertEqual(self.service.call("POST", "/deployments/d1/scans", {
            "day": 21, "packages": []}, SCANNER)[0], 200)
        page.click(tid("dashboard-refresh"))
        want = [w for w in want if not w.startswith("exposure-d1/")]
        page.wait_for_function(
            "n => document.querySelector('[data-testid=\"exposures\"]').children.length === n",
            arg=len(want))
        self.assertEqual(self.rows(), want)
        self.assertEqual(page.input_value(tid("exposures-ecosystem")), "heron")
        self.assertEqual(page.input_value(tid("dashboard-token")), OPS)
        self.assertEqual(page.inner_text(tid("summary-day")).strip(), "21")

    def test_only_the_first_50_exposures_are_rows(self):
        self.seed(per_ecosystem=2, deployments=[f"d{i}" for i in range(1, 9)])   # 64 open
        self.open(OPS)
        listed = self.service.call("GET", "/exposures?limit=50", token=OPS)[1]["exposures"]
        self.assertEqual(len(listed), 50)
        self.assertEqual(self.rows(), [f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                                       for e in listed])

    def test_the_token_never_leaves_the_page_except_in_the_header(self):
        self.seed()
        seen = []
        self.page.on("request", lambda r: seen.append((r.url, r.headers.get("authorization"))))
        self.open(OPS)
        self.assertTrue(seen)
        for url, auth in seen:
            self.assertNotIn(OPS, url)
            if "/summary" in url or "/exposures" in url:
                self.assertEqual(auth, f"Bearer {OPS}")
        stored = self.page.evaluate(
            "() => [localStorage.length, sessionStorage.length, document.cookie, location.href]")
        self.assertEqual(stored[:3], [0, 0, ""])
        self.assertNotIn(OPS, stored[3])


if __name__ == "__main__":
    unittest.main()
