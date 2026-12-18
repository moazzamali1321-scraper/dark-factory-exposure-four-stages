"""Stage 2 contract tests against a running service process: ecosystems, versions, yanks,
freezes, retries across them, and the dashboard page's own security headers."""
from __future__ import annotations

import base64
import hashlib
import re
import unittest

from support import FEED, OPS, SCANNER, Service, fleet

TEAM1, TEAM2 = "test-team-t1", "test-team-t2"


class Stage2Case(unittest.TestCase):
    service: Service

    @classmethod
    def setUpClass(cls):
        cls.service = Service()

    @classmethod
    def tearDownClass(cls):
        cls.service.stop()

    def setUp(self):
        self.service.reset(fleet(deployments=4))

    def call(self, *args, **kwargs):
        return self.service.call(*args, **kwargs)

    def ok(self, got, status=None):
        if status is not None:
            self.assertEqual(got[0], status, got)
        else:
            self.assertIn(got[0], (200, 201), got)
        return got[1]

    def assertError(self, got, status, code):  # pylint: disable=invalid-name
        self.assertEqual(got[0], status, got)
        self.assertEqual(got[1]["error"]["code"], code, got)

    def release(self, eco, version, package="libz", day=0, key=None):
        body = {"package": package, "version": version, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.call("POST", "/releases", body, FEED, key=key)

    def scan(self, deployment_id, rows, day=0, key=None):
        return self.call("POST", f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": rows}, SCANNER, key=key)


class Ecosystems(Stage2Case):
    def test_a_package_is_its_ecosystem_and_its_name(self):
        self.assertEqual(self.ok(self.release("wren", "1.0.0"), 201)["release"],
                         {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
                          "requires": []})
        self.ok(self.release("crane", "1.0.0"), 201)      # another package: no conflict
        self.assertEqual(self.ok(self.release(None, "1.0.0"), 201)["release"]["ecosystem"],
                         "plain")
        deployment = self.ok(self.scan("d1", [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "libz", "version": "1.0.0"}]), 200)["deployment"]
        # in order of ecosystem name, then package name
        self.assertEqual([(p["ecosystem"], p["package"]) for p in deployment["packages"]],
                         [("crane", "libz"), ("plain", "libz"), ("wren", "libz")])

    def test_an_ecosystem_must_be_one_of_the_four(self):
        for value in ("pip", "", None, "Wren", 1, ["wren"]):
            self.assertError(self.release(value, "1.0.0") if value is not None else
                             self.call("POST", "/releases", {"ecosystem": None, "package":
                                                             "libz", "version": "1.0.0",
                                                             "day": 0}, FEED),
                             422, "validation_failed")
        self.assertError(self.call("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "pip", "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1,
            "day": 0}, FEED), 422, "validation_failed")
        self.assertError(self.scan("d1", [{"ecosystem": "pip", "package": "libz",
                                            "version": "1.0.0"}]), 422, "validation_failed")

    def test_a_package_listed_twice_in_its_ecosystem_is_refused(self):
        self.ok(self.release("heron", "1.0"))
        twice = [{"ecosystem": "heron", "package": "libz", "version": "1.0"},
                 {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]
        self.assertError(self.scan("d1", twice), 422, "validation_failed")

    def test_records_name_the_ecosystem(self):
        self.ok(self.release("heron", "1.0"))
        advisory = self.ok(self.call("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 50,
            "likelihood": 10, "day": 0}, FEED), 201)["advisory"]
        self.assertEqual(list(advisory)[:3], ["advisory_id", "ecosystem", "package"])
        self.ok(self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]))
        row = self.ok(self.call("GET", "/exposures", token=OPS))["exposures"][0]
        self.assertEqual((row["ecosystem"], row["package"], row["version"]),
                         ("heron", "libz", "1.0"))


class Versions(Stage2Case):
    def test_one_version_written_two_ways(self):
        self.assertEqual(self.ok(self.release("heron", "2.0"), 201)["release"]["version"],
                         "2.0")
        self.assertError(self.release("heron", "2.0.0"), 409, "already_released")
        self.ok(self.release("crane", "1.1"))
        self.assertError(self.release("crane", "1.01-0"), 409, "already_released")
        self.ok(self.release("wren", "1.0.0+a"))
        self.assertError(self.release("wren", "1.0.0+b"), 409, "already_released")
        # a scan may write a released version another way; records keep the scan's text
        deployment = self.ok(self.scan("d1", [{"ecosystem": "heron", "package": "libz",
                                               "version": "2.0.0"}]))["deployment"]
        self.assertEqual(deployment["packages"][0]["version"], "2.0.0")
        self.assertError(self.scan("d1", [{"ecosystem": "heron", "package": "libz",
                                            "version": "2.1"}]), 409, "unknown_release")

    def test_versions_are_parsed_in_their_ecosystem(self):
        for eco, bad in (("plain", "1.0"), ("wren", "1.0.0-01"), ("heron", "2.0.rc1"),
                         ("crane", "a1.0"), ("crane", "1.0-1-2"), ("heron", "1." + "0" * 64)):
            self.assertError(self.release(eco, bad), 422, "validation_failed")
        self.assertError(self.release("crane", "1" + "a" * 64), 422, "validation_failed")
        self.ok(self.release("crane", "1" + "a" * 63))

    def test_range_bounds_are_ordered_in_the_advisory_ecosystem(self):
        body = {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}], "severity": 50,
                "likelihood": 10, "day": 0}
        self.assertError(self.call("POST", "/advisories", body, FEED), 422,
                         "validation_failed")
        body["ranges"] = [{"introduced": "9.0", "fixed": "1!0.1"}]
        self.ok(self.call("POST", "/advisories", body, FEED), 201)

    def test_an_exposure_follows_the_ecosystem_order(self):
        for v in ("1.0~rc1-1", "1.0-1"):
            self.ok(self.release("crane", v))
        self.ok(self.call("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "crane", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.0-1"}], "severity": 50,
            "likelihood": 10, "day": 0}, FEED))
        self.ok(self.scan("d1", [{"ecosystem": "crane", "package": "libz",
                                  "version": "1.0~rc1-1"}]))
        self.assertEqual(len(self.ok(self.call("GET", "/exposures", token=OPS))["exposures"]),
                         1)
        self.ok(self.scan("d1", [{"ecosystem": "crane", "package": "libz",
                                  "version": "1.0-1"}], day=1))
        self.assertEqual(self.ok(self.call("GET", "/exposures", token=OPS))["exposures"], [])


class Filter(Stage2Case):
    def test_exposures_by_ecosystem(self):
        for eco, v in (("wren", "1.0.0"), ("heron", "1.0"), ("plain", "1.0.0")):
            self.ok(self.release(eco, v))
            self.ok(self.call("POST", "/advisories", {
                "advisory_id": f"A-{eco}", "ecosystem": eco, "package": "libz",
                "ranges": [{"introduced": None, "fixed": None}], "severity": 50,
                "likelihood": 10, "day": 0}, FEED))
        rows = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"package": "libz", "version": "1.0.0"}]
        for d in ("d1", "d2"):
            self.ok(self.scan(d, rows))
        got = self.ok(self.call("GET", "/exposures?ecosystem=heron", token=OPS))
        self.assertEqual([(r["deployment_id"], r["ecosystem"]) for r in got["exposures"]],
                         [("d1", "heron"), ("d2", "heron")])
        page = self.ok(self.call("GET", "/exposures?ecosystem=wren&limit=1", token=OPS))
        self.assertEqual(([r["deployment_id"] for r in page["exposures"]], page["has_more"]),
                         (["d1"], True))
        page = self.ok(self.call("GET", "/exposures?ecosystem=wren&limit=1&after=d1/A-wren",
                                 token=OPS))
        self.assertEqual(([r["deployment_id"] for r in page["exposures"]], page["has_more"]),
                         (["d2"], False))
        self.assertEqual(len(self.ok(self.call("GET", "/exposures", token=OPS))["exposures"]),
                         6)
        for query in ("ecosystem=pip", "ecosystem=", "ecosystem=wren&ecosystem=wren"):
            self.assertError(self.call("GET", f"/exposures?{query}", token=OPS), 422,
                             "validation_failed")


class Yanks(Stage2Case):
    def test_a_yank_names_the_release_as_released(self):
        self.ok(self.release("heron", "2.0", day=3))
        got = self.call("POST", "/yanks", {"ecosystem": "heron", "package": "libz",
                                           "version": "2.0.0", "day": 9}, FEED)
        self.assertEqual(got, (200, {"yank": {"ecosystem": "heron", "package": "libz",
                                              "version": "2.0", "day": 9}}))
        self.assertError(self.call("POST", "/yanks", {"ecosystem": "heron", "package": "libz",
                                                      "version": "2.0", "day": 9}, FEED),
                         409, "already_yanked")
        self.assertError(self.call("POST", "/yanks", {"ecosystem": "heron", "package": "libz",
                                                      "version": "2.1", "day": 9}, FEED),
                         409, "unknown_release")
        self.assertError(self.call("POST", "/yanks", {"package": "libq", "version": "1.0.0",
                                                      "day": 9}, FEED),
                         409, "unknown_release")
        self.assertError(self.call("POST", "/yanks", {"package": "libz", "version": "1.0",
                                                      "day": 9}, FEED),
                         422, "validation_failed")
        self.assertError(self.call("POST", "/yanks", {"package": "libz", "version": "1.0.0",
                                                      "day": 9}, OPS), 403, "forbidden")
        self.assertError(self.call("POST", "/yanks", {"ecosystem": "heron", "package": "libz",
                                                      "version": "2.0", "day": 8}, FEED),
                         409, "stale_time")
        self.assertError(self.call("POST", "/yanks", {"ecosystem": "heron", "package": "libz",
                                                      "version": "2.0", "day": 9}, FEED,
                                   auto_key=False), 422, "validation_failed")
        # a scan may still report a yanked release, and it stays released
        self.ok(self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "2.0"}],
                          day=9))
        self.assertError(self.release("heron", "2.0", day=9), 409, "already_released")

    def test_a_yank_is_retried_by_key(self):
        self.ok(self.release(None, "1.0.0"))
        body = {"package": "libz", "version": "1.0.0", "day": 1}
        first = self.call("POST", "/yanks", body, FEED, key="y1")
        self.assertEqual(self.call("POST", "/yanks", body, FEED, key="y1"), first)
        refusal = self.call("POST", "/yanks", body, FEED, key="y2")
        self.assertError(refusal, 409, "already_yanked")
        self.assertEqual(self.call("POST", "/yanks", body, FEED, key="y2"), refusal)
        self.assertError(self.call("POST", "/yanks", {**body, "day": 2}, FEED, key="y1"),
                         409, "idempotency_key_reuse")

    def test_plans_never_target_a_yanked_release(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.ok(self.release("wren", v))
        self.ok(self.call("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 80,
            "likelihood": 10, "day": 0}, FEED))
        self.ok(self.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]))
        self.ok(self.call("POST", "/yanks", {"ecosystem": "wren", "package": "libz",
                                             "version": "1.1.0", "day": 1}, FEED))
        plan = self.ok(self.call("POST", "/plans", {"day": 1, "slots": 1}, OPS), 201)["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d1", "ecosystem": "wren",
                                             "package": "libz", "version": "1.2.0"}])


class Freezes(Stage2Case):
    def freeze(self, token, deployment_id="d1", start=12, until=15, day=10, key=None):
        return self.call("POST", "/freezes", {"deployment_id": deployment_id, "from": start,
                                              "until": until, "day": day}, token, key=key)

    def test_a_freeze_answers_what_it_freezes(self):
        self.assertEqual(self.freeze(OPS), (201, {"freeze": {"deployment_id": "d1",
                                                             "from": 12, "until": 15,
                                                             "day": 10}}))
        self.ok(self.freeze(TEAM1, "d1"), 201)            # d1 is t1's (fleet: d1 -> t1)

    def test_who_may_freeze_what(self):
        self.assertError(self.freeze(TEAM1, "d2"), 404, "not_found")     # t2's deployment
        self.assertError(self.freeze(OPS, "d9"), 404, "not_found")
        self.assertError(self.freeze(FEED), 403, "forbidden")
        self.assertError(self.freeze(SCANNER), 403, "forbidden")
        self.assertError(self.call("POST", "/freezes", {"deployment_id": "d1", "from": 12,
                                                        "until": 15, "day": 10}), 401,
                         "unauthenticated")

    def test_from_and_until(self):
        self.assertError(self.freeze(OPS, start=9, until=15, day=10), 422, "validation_failed")
        self.assertError(self.freeze(OPS, start=12, until=11, day=10), 422,
                         "validation_failed")
        self.assertError(self.freeze(OPS, start=True, until=15, day=10), 422,
                         "validation_failed")
        self.ok(self.freeze(OPS, start=10, until=10, day=10), 201)
        self.assertError(self.freeze(OPS, start=12, until=15, day=9), 409, "stale_time")

    def test_team_keys_belong_to_the_team(self):
        first = self.freeze(TEAM1, key="f1")
        self.ok(first, 201)
        # the same key from another team is its own request
        self.ok(self.freeze(TEAM2, "d2", key="f1"), 201)
        # a refusal is stored too, and a new token keeps the team's keys
        refused = self.freeze(TEAM1, "d2", key="f2")
        self.assertError(refused, 404, "not_found")
        self.ok(self.call("POST", "/tokens", {"team_id": "t1", "token": "test-team-t1-b",
                                              "day": 10}, OPS))
        self.assertEqual(self.freeze("test-team-t1-b", key="f1"), first)
        self.assertEqual(self.freeze("test-team-t1-b", "d2", key="f2"), refused)
        self.assertError(self.freeze("test-team-t1-b", until=16, key="f1"), 409,
                         "idempotency_key_reuse")

    def test_no_upgrade_on_a_frozen_day(self):
        for v in ("1.0", "1.1"):
            self.ok(self.release("heron", v))
        self.ok(self.call("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "1.1"}], "severity": 80,
            "likelihood": 10, "day": 0}, FEED))
        for d in ("d1", "d2"):
            self.ok(self.scan(d, [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]))
        self.ok(self.freeze(OPS, "d1", start=1, until=2, day=0))
        plan = self.ok(self.call("POST", "/plans", {"day": 1, "slots": 5}, OPS), 201)["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d2"])
        plan = self.ok(self.call("POST", "/plans", {"day": 3, "slots": 5}, OPS), 201)["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d1", "d2"])


class Slots(Stage2Case):
    def test_upgrades_to_one_version_share_a_slot(self):
        for v in ("1.0-1", "1.1-1"):
            self.ok(self.release("crane", v))
        self.ok(self.call("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "crane", "package": "libz",
            "ranges": [{"introduced": "1.0-1", "fixed": "1.1-1"}], "severity": 80,
            "likelihood": 10, "day": 0}, FEED))
        for d in ("d1", "d2", "d3"):
            self.ok(self.scan(d, [{"ecosystem": "crane", "package": "libz",
                                   "version": "1.0-1"}]))
        plan = self.ok(self.call("POST", "/plans", {"day": 0, "slots": 1}, OPS), 201)["plan"]
        self.assertEqual(sorted(u["deployment_id"] for u in plan["upgrades"]),
                         ["d1", "d2", "d3"])
        self.assertEqual({u["version"] for u in plan["upgrades"]}, {"1.1-1"})


class Retries(Stage2Case):
    def test_naming_plain_is_the_same_body(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.call("POST", "/releases", body, FEED, key="r1")
        self.assertEqual(self.call("POST", "/releases", {**body, "ecosystem": "plain"}, FEED,
                                   key="r1"), first)
        self.assertError(self.call("POST", "/releases", {**body, "ecosystem": "wren"}, FEED,
                                   key="r1"), 409, "idempotency_key_reuse")
        scan = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
        first = self.call("POST", "/deployments/d1/scans", scan, SCANNER, key="s1")
        named = {"day": 0, "packages": [{"ecosystem": "plain", "package": "libz",
                                         "version": "1.0.0"}]}
        self.assertEqual(self.call("POST", "/deployments/d1/scans", named, SCANNER, key="s1"),
                         first)

    def test_the_same_version_written_differently_is_a_different_body(self):
        body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
        self.ok(self.call("POST", "/releases", body, FEED, key="r1"))
        self.assertError(self.call("POST", "/releases", {**body, "version": "2.0.0"}, FEED,
                                   key="r1"), 409, "idempotency_key_reuse")


class DashboardPage(Stage2Case):
    def test_the_page_needs_no_token_and_loads_nothing_from_elsewhere(self):
        status, raw, headers = self.service.raw("GET", "/dashboard")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        page = raw.decode("utf-8")
        self.assertNotRegex(page, r"(?i)(src|href)\s*=\s*[\"']?(https?:)?//")
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                          "eval(", "new Function", "localStorage", "sessionStorage",
                          "document.cookie", "<form", "style="):
            self.assertNotIn(forbidden, page)
        policy = headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("unsafe", policy)
        for tag in ("script", "style"):
            inline = re.search(rf"<{tag}>(.*?)</{tag}>", page, re.S).group(1)
            digest = base64.b64encode(hashlib.sha256(inline.encode()).digest()).decode()
            self.assertIn(f"{tag}-src 'sha256-{digest}'", policy)
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh",
                       "dashboard-error", "summary-day", "summary-open-exposures",
                       "summary-overdue", "summary-exploited-open", "summary-risk",
                       "exposures-ecosystem", "exposures"):
            self.assertIn(f'data-testid="{testid}"', page)
        self.assertEqual(self.service.raw("GET", "/dashboard?anything=1")[0], 200)
        self.assertEqual(self.service.raw("HEAD", "/dashboard")[0], 200)
        self.assertEqual(self.service.raw("POST", "/dashboard", b"{}")[0], 405)

    def test_the_api_sends_no_cors_headers(self):
        _, _, headers = self.service.raw("GET", "/summary",
                                         headers={"Authorization": f"Bearer {OPS}",
                                                  "Origin": "http://elsewhere.example"})
        self.assertFalse(any(h.lower().startswith("access-control-") for h in headers))


if __name__ == "__main__":
    unittest.main()
