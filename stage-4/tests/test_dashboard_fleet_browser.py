"""The dashboard's whole-fleet panels in a real browser (Playwright, Chromium).

These check what the redesign adds on top of the spec's dashboard: the fix-by band chart,
the due-date outlook, the ecosystem bars, the deployment cards, the upgrade queue, the
extra table cells, the partial state, the layout at three widths, and the full fleet at the
load test's volume. Every value is checked against the API's own answers.

Like test_dashboard_browser, every test fails on a Content-Security-Policy violation or a
request to any other host, and the file is skipped when Playwright or Chromium is missing.
Set DASHBOARD_SHOTS to a folder to save screenshots from the layout test.
"""
from __future__ import annotations

import json
import os
import pathlib
import unittest

from support import FEED, OPS, SCANNER, Service, fleet

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                    # pragma: no cover
    sync_playwright = None

TEAM1 = "test-team-t1"
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
FIRST = {"plain": "1.0.0", "wren": "1.0.0-rc.1", "heron": "1.0", "crane": "1.0~rc1-1"}
SEVERITY = (95, 75, 50, 20)                            # one per fix-by band: 7, 30, 90, 180
PANELS = ("severity", "outlook", "ecosystems", "deployments", "queue")
CARDS = QUEUE = 8


def tid(name: str) -> str:
    return f'[data-testid="{name}"]'


def accepted(e: dict) -> bool:
    return e.get("accepted_until") is not None


def band(e: dict) -> str:
    days = e["fix_by"] - e["opened_day"]
    return str(days) if days in (7, 30, 90, 180) else "other"


def due(e: dict, day: int) -> str:
    if e["overdue"]:
        return "overdue"
    if accepted(e):
        return "accepted"
    left = e["fix_by"] - day
    return "7" if left <= 7 else "30" if left <= 30 else "90" if left <= 90 else "later"


def deployments(listed: list) -> list:
    by = {}
    for e in listed:
        d = by.setdefault(e["deployment_id"], {"id": e["deployment_id"], "open": 0,
                                               "overdue": 0, "exploited": 0, "accepted": 0})
        d["open"] += 1
        d["overdue"] += bool(e["overdue"])
        d["exploited"] += bool(e["exploited"])
        d["accepted"] += accepted(e)
    return sorted(by.values(), key=lambda d: (-d["exploited"], -d["overdue"], -d["open"],
                                              d["id"]))


def queue(listed: list) -> list:
    ordered = sorted(listed, key=lambda e: (accepted(e), e["fix_by"], not e["exploited"],
                                            e["deployment_id"], e["advisory_id"]))
    return [f"fleet-queue-{e['deployment_id']}/{e['advisory_id']}" for e in ordered[:QUEUE]]


@unittest.skipIf(sync_playwright is None, "Playwright is not installed")
class FleetPanels(unittest.TestCase):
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
        self.context = None
        self.page = self.new_page()

    def new_page(self, width=1280, height=900):
        if self.context is not None:
            self.context.close()
        self.context = self.browser.new_context(base_url=self.base,
                                                viewport={"width": width, "height": height})
        self.context.expose_binding(
            "reportViolation",
            lambda _source, text: self.problems.append(f"CSP violation: {text}"))
        self.context.add_init_script(
            "document.addEventListener('securitypolicyviolation', e => window.reportViolation("
            "e.violatedDirective + ' blocked ' + e.blockedURI));")
        page = self.context.new_page()
        page.on("request", self.request_seen)
        page.on("console", self.console_seen)
        page.on("pageerror", lambda error: self.problems.append(f"page error: {error}"))
        self.page = page
        return page

    def tearDown(self):
        self.context.close()
        self.assertEqual(self.problems, [])

    def request_seen(self, request):
        if not (request.url.startswith(self.base + "/") or request.url.startswith("data:")):
            self.problems.append(f"request to another host: {request.url}")

    def console_seen(self, message):
        text = message.text
        if "Content Security Policy" in text or "Content-Security-Policy" in text or \
                "Refused to" in text:
            self.problems.append(f"CSP: {text}")

    # ---- fleet --------------------------------------------------------------------------

    def ok(self, method, path, body, token, status):
        got = self.service.call(method, path, body, token)
        self.assertEqual(got[0], status, (path, got))
        return got[1]

    def seed(self, per_ecosystem=4, deployments_=10):
        """Every band, every ecosystem, a spread of deployments, exploited and overdue."""
        for eco in ECOSYSTEMS:
            self.ok("POST", "/releases", {"ecosystem": eco, "package": "libz",
                                          "version": FIRST[eco], "day": 0}, FEED, 201)
            for n in range(per_ecosystem):
                self.ok("POST", "/advisories", {
                    "advisory_id": f"A-{eco}-{n}", "ecosystem": eco, "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": SEVERITY[n % 4], "likelihood": 10 + n, "day": 0}, FEED, 201)
        for i in range(1, deployments_ + 1):
            self.ok("POST", f"/deployments/d{i}/scans", {
                "day": 1, "packages": [{"ecosystem": e, "package": "libz", "version": FIRST[e]}
                                       for e in ECOSYSTEMS[: 1 + i % 4]]}, SCANNER, 200)
        self.ok("POST", "/advisories/A-wren-0/exploited", {"day": 2}, FEED, 200)
        self.ok("POST", "/releases", {"package": "other", "version": "1.0.0", "day": 20},
                FEED, 201)

    def every_exposure(self):
        listed, after = [], None
        while True:
            path = "/exposures?limit=500" + (f"&after={after}" if after else "")
            body = self.ok("GET", path, None, OPS, 200)
            listed += body["exposures"]
            if not body["has_more"]:
                return listed
            last = body["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"

    def open(self, token=OPS):
        page = self.page
        page.goto("/dashboard")
        page.fill(tid("dashboard-token"), token)
        page.click(tid("dashboard-open"))
        page.locator(f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible") \
            .first.wait_for()
        return page

    def drawn(self, timeout=30000):
        self.page.wait_for_selector("#fleet[data-drawn-ms]", state="attached", timeout=timeout)
        return int(self.page.get_attribute("#fleet", "data-drawn-ms"))

    def text(self, name):
        return self.page.text_content(tid(name)).strip()

    def visible(self, prefix):
        return self.page.locator(f'[data-testid^="{prefix}"]:visible').count()

    def assert_panels(self, listed, day):
        """Every panel value against the API's full list of open exposures."""
        page = self.page
        bands = {b: 0 for b in ("7", "30", "90", "180", "other")}
        for e in listed:
            bands[band(e)] += 1
        for name, n in bands.items():
            if name == "other" and n == 0:
                self.assertEqual(page.locator(tid("fleet-band-other")).count(), 0)
                continue
            self.assertEqual(self.text(f"fleet-band-{name}"), str(n), name)
        self.assertEqual(self.text("fleet-band-total"), str(len(listed)))
        outlook = {k: 0 for k in ("overdue", "accepted", "7", "30", "90", "later")}
        for e in listed:
            outlook[due(e, day)] += 1
        for name, n in outlook.items():
            if name == "accepted" and n == 0:
                self.assertEqual(page.locator(tid("fleet-due-accepted")).count(), 0)
                continue
            self.assertEqual(self.text(f"fleet-due-{name}"), str(n), name)
        for eco in ECOSYSTEMS:
            self.assertEqual(self.text(f"fleet-eco-{eco}"),
                             str(sum(e["ecosystem"] == eco for e in listed)), eco)
        groups = deployments(listed)
        shown = page.eval_on_selector(tid("fleet-deployments"),
                                      "e => Array.from(e.children, c => c.dataset.testid)")
        self.assertEqual(shown, [f"fleet-deployment-{g['id']}" for g in groups[:CARDS]])
        for g in groups[:CARDS]:
            card = f"fleet-deployment-{g['id']}"
            info = self.ok("GET", f"/deployments/{g['id']}", None, OPS, 200)["deployment"]
            self.assertEqual(self.text(f"{card}-criticality"), str(info["criticality"]))
            for key in ("open", "overdue", "exploited"):
                self.assertEqual(self.text(f"{card}-{key}"), str(g[key]), (card, key))
            if g["accepted"]:
                self.assertEqual(self.text(f"{card}-accepted"), str(g["accepted"]), card)
            else:
                self.assertEqual(page.locator(tid(f"{card}-accepted")).count(), 0)
        more = len(groups) - min(len(groups), CARDS)
        note = self.text("fleet-deployments-more")
        self.assertEqual(f"and {more} more" in note, more > 0, note)
        shown = page.eval_on_selector(tid("fleet-queue"),
                                      "e => Array.from(e.children, c => c.dataset.testid)")
        self.assertEqual(shown, queue(listed))
        for name in PANELS:
            self.assertFalse(page.is_visible(tid(f"fleet-partial-{name}")), name)
        self.assertEqual(self.text("fleet-scope"),
                         f"Charts cover all {len(listed)} open exposures.")
        self.assertEqual(self.text("fleet-day").split()[-1], str(day))
        rows = self.ok("GET", "/exposures?limit=50", None, OPS, 200)["exposures"]
        for e in rows:
            row = f"fleet-row-{e['deployment_id']}/{e['advisory_id']}"
            self.assertEqual(self.text(f"{row}-opened"), str(e["opened_day"]))
            want = "other" if band(e) == "other" else f"{band(e)} d"
            self.assertEqual(self.text(f"{row}-band"), want)

    # ---- tests --------------------------------------------------------------------------

    def test_every_panel_matches_the_api_and_follows_refresh(self):
        self.seed()
        self.open()
        self.drawn()
        listed = self.every_exposure()
        self.assertEqual({band(e) for e in listed}, {"7", "30", "90", "180"})
        summary = self.ok("GET", "/summary", None, OPS, 200)
        self.assertEqual(len(listed), summary["open_exposures"])
        self.assert_panels(listed, summary["day"])
        # the data changes: a deployment drops everything, the day moves on
        self.ok("POST", "/deployments/d3/scans", {"day": 40, "packages": []}, SCANNER, 200)
        self.page.click(tid("dashboard-refresh"))
        self.page.wait_for_function(
            "() => document.querySelector('[data-testid=\"summary-day\"]').textContent === '40'"
            " && document.getElementById('fleet').hasAttribute('data-drawn-ms')")
        listed = self.every_exposure()
        self.assertFalse(any(e["deployment_id"] == "d3" for e in listed))
        self.assertEqual(self.page.locator(tid("fleet-deployment-d3")).count(), 0)
        self.assert_panels(listed, 40)

    def test_the_panels_read_every_page_past_the_first_500(self):
        self.seed(per_ecosystem=8, deployments_=30)
        pages = []
        self.page.on("request", lambda r: pages.append(r.url) if "limit=500" in r.url else None)
        self.open()
        self.drawn()
        listed = self.every_exposure()
        self.assertGreater(len(listed), 500)
        self.assertEqual(len(pages), (len(listed) + 499) // 500)
        self.assertIn("after=", pages[-1])
        summary = self.ok("GET", "/summary", None, OPS, 200)
        self.assert_panels(listed, summary["day"])

    def test_a_failed_page_marks_every_panel_partial(self):
        self.seed(per_ecosystem=8, deployments_=30)
        self.page.route(lambda url: "limit=500" in url and "after=" in url,
                        lambda route: route.fulfill(status=500, body="{}",
                                                    content_type="application/json"))
        self.open()
        self.drawn()
        total = self.ok("GET", "/summary", None, OPS, 200)["open_exposures"]
        self.assertGreater(total, 500)
        for name in PANELS:
            self.assertTrue(self.page.is_visible(tid(f"fleet-partial-{name}")), name)
        self.assertEqual(self.text("fleet-scope"),
                         f"Partial: charts cover 500 of {total} open exposures.")
        self.assertEqual(self.text("fleet-band-total"), "500")
        # the spec's part is still whole
        self.assertEqual(self.text("summary-open-exposures"), str(total))
        self.assertFalse(self.page.is_visible(tid("dashboard-error")))
        # and a refresh that reads every page clears the marks
        self.page.unroute_all()
        self.page.click(tid("dashboard-refresh"))
        self.drawn()
        for name in PANELS:
            self.assertFalse(self.page.is_visible(tid(f"fleet-partial-{name}")), name)
        self.assertEqual(self.text("fleet-band-total"), str(total))

    def test_nothing_of_the_panels_before_open_or_after_a_refused_token(self):
        self.seed()
        self.page.goto("/dashboard")
        self.assertEqual(self.visible("fleet-"), 0)
        self.open()
        self.drawn()
        self.assertTrue(self.page.is_visible(tid("fleet-day")))
        self.assertTrue(self.page.is_visible(tid("fleet-scope")))
        self.page.fill(tid("dashboard-token"), TEAM1)
        self.page.click(tid("dashboard-refresh"))
        self.page.locator(f"{tid('dashboard-error')}:visible").wait_for()
        self.assertEqual(self.visible("fleet-"), 0)
        self.assertEqual(self.visible("summary-"), 0)
        for box in ("fleet-deployments", "fleet-queue"):
            self.assertEqual(self.page.eval_on_selector(tid(box), "e => e.children.length"),
                             0, box)
        self.assertEqual(self.page.text_content(tid("fleet-scope")), "")
        for token in (FEED, SCANNER, "not-a-token"):
            self.open(token)
            self.assertTrue(self.page.is_visible(tid("dashboard-error")), token)
            self.assertEqual(self.visible("fleet-"), 0, token)

    def test_api_text_is_never_markup(self):
        """A forged answer full of markup is shown as text, in every panel and the table."""
        bad = '<img src=x onerror="window.pwned=1">'
        exposure = {"deployment_id": "d1" + bad, "advisory_id": "A1" + bad,
                    "ecosystem": "plain", "package": "libz" + bad, "version": "1.0" + bad,
                    "opened_day": 1, "fix_by": 8, "severity": 95, "likelihood": 1,
                    "risk": 1, "exploited": True, "overdue": True}
        summary = {"day": 20, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
                   "risk": 1}
        deployment = {"deployment": {"deployment_id": "d1", "team_id": "t1" + bad,
                                     "criticality": 3, "windows": [], "packages": [],
                                     "last_scan_day": 1}}

        def answer(route):
            url = route.request.url
            body = summary if "/summary" in url else deployment if "/deployments/" in url \
                else {"exposures": [exposure], "has_more": False}
            route.fulfill(status=200, body=json.dumps(body), content_type="application/json")
        self.page.route(lambda url: any(p in url for p in ("/summary", "/exposures?",
                                                           "/deployments/")), answer)
        self.open()
        self.drawn()
        self.assertEqual(self.page.locator("#fleet img").count(), 0)
        self.assertIsNone(self.page.evaluate("() => window.pwned"))
        self.assertIn(bad, self.page.inner_text("#fleet"))

    def test_the_layout_at_three_widths(self):
        self.seed()
        shots = os.environ.get("DASHBOARD_SHOTS")
        for width, height in ((1280, 900), (900, 1000), (390, 844)):
            page = self.new_page(width, height)
            self.open()
            self.drawn()
            overflow = page.evaluate("() => document.documentElement.scrollWidth - innerWidth")
            self.assertLessEqual(overflow, 0, width)
            menu = page.locator("#menu")
            if width < 768:
                self.assertTrue(menu.is_visible())
                self.assertFalse(page.is_visible("#sidebar .nav a"))
                menu.focus()
                page.keyboard.press("Enter")
                self.assertEqual(menu.get_attribute("aria-expanded"), "true")
                self.assertTrue(page.is_visible("#sidebar .nav a"))
                self.assertEqual(page.evaluate("() => document.activeElement.tagName"), "A")
                page.keyboard.press("Escape")
                self.assertEqual(menu.get_attribute("aria-expanded"), "false")
                self.assertEqual(page.evaluate("() => document.activeElement.id"), "menu")
                # the closed drawer's links are out of the tab order
                page.wait_for_selector("#sidebar .nav a", state="hidden")
                page.keyboard.press("Shift+Tab")
                self.assertFalse(page.evaluate(
                    "() => !!document.activeElement.closest('#sidebar')"))
            else:
                self.assertFalse(menu.is_visible())
                self.assertTrue(page.is_visible("#sidebar .nav a"))
            if shots:
                folder = pathlib.Path(shots)
                folder.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(folder / f"dashboard-{width}.png"), full_page=True)

    def test_the_whole_fleet_at_the_load_tests_volume(self):
        import test_load                               # pylint: disable=import-outside-toplevel
        document = test_load.worst_case_document()
        self.assertEqual(self.service.call("POST", "/_test/import", document,
                                           timeout=120)[0], 204)
        total = self.ok("GET", "/summary", None, OPS, 200)["open_exposures"]
        self.open()
        took = self.drawn(timeout=120000)
        print(f"\n[dashboard] {total} open exposures: Open to drawn {took} ms", flush=True)
        self.assertEqual(self.text("fleet-band-total"), str(total))
        self.assertEqual(self.text("fleet-scope"), f"Charts cover all {total} open exposures.")
        self.assertEqual(self.page.eval_on_selector(tid("exposures"), "e => e.children.length"),
                         50)

    # ---- Stage 4: accepted risk, amendments and withdrawals, late scans ---------------------

    def test_accepted_exposures_are_not_overdue_in_any_panel(self):
        self.seed()                                    # day 20: every severity-95 row overdue
        for d, a in (("d1", "A-plain-0"), ("d2", "A-heron-0"), ("d2", "A-plain-0")):
            self.ok("POST", "/acceptances", {"deployment_id": d, "advisory_id": a,
                                             "until": 30, "day": 20}, OPS, 201)
        listed = self.every_exposure()
        taken = [e for e in listed if accepted(e)]
        self.assertEqual(len(taken), 3)
        self.assertFalse(any(e["overdue"] for e in taken))
        self.open()
        self.drawn()
        self.assert_panels(listed, 20)
        self.assertEqual(self.text("fleet-due-accepted"), "3")
        self.assertEqual(self.text("fleet-deployment-d2-accepted"), "2")
        summary = self.ok("GET", "/summary", None, OPS, 200)
        self.assertEqual(self.text("summary-overdue"), str(summary["overdue"]))
        self.assertEqual(summary["overdue"], sum(e["overdue"] for e in listed))
        # an accepted row is open in the table, never overdue
        self.assertEqual(self.text("exposure-d1/A-plain-0-state"), "open")

    def test_amended_and_withdrawn_advisories(self):
        self.seed()
        before = self.every_exposure()
        self.ok("POST", "/advisories/A-plain-1/amendments", {"day": 20, "severity": 95},
                FEED, 200)                             # 75 -> 95: fix-by 30 days -> 7 days
        self.ok("POST", "/advisories/A-crane-0/withdrawal", {"day": 20}, FEED, 200)
        listed = self.every_exposure()
        self.assertTrue(any(e["advisory_id"] == "A-crane-0" for e in before))
        self.assertFalse(any(e["advisory_id"] == "A-crane-0" for e in listed))
        amended = [e for e in listed if e["advisory_id"] == "A-plain-1"]
        self.assertTrue(amended)
        self.assertEqual({band(e) for e in amended}, {"7"})
        self.open()
        self.drawn()
        self.assert_panels(listed, 20)
        self.assertEqual(self.page.locator('[data-testid*="/A-crane-0"]').count(), 0)

    def test_late_scans(self):
        self.seed()
        # d6's late scan, dated day 10 and newer than its scan of day 1, closes everything
        self.ok("POST", "/deployments/d6/scans", {"day": 10, "packages": []}, SCANNER, 200)
        # d5 rescans on day 19, then a scan dated day 12 arrives late: it changes only the
        # past, so d5 is still exposed today
        packages = [{"ecosystem": e, "package": "libz", "version": FIRST[e]}
                    for e in ECOSYSTEMS[:2]]
        self.ok("POST", "/deployments/d5/scans", {"day": 19, "packages": packages},
                SCANNER, 200)
        self.ok("POST", "/deployments/d5/scans", {"day": 12, "packages": []}, SCANNER, 200)
        listed = self.every_exposure()
        self.assertFalse(any(e["deployment_id"] == "d6" for e in listed))
        self.assertTrue(any(e["deployment_id"] == "d5" for e in listed))
        self.open()
        self.drawn()
        self.assert_panels(listed, 20)
        self.assertEqual(self.page.locator(tid("fleet-deployment-d6")).count(), 0)


if __name__ == "__main__":
    unittest.main()
