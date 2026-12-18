"""Stage 4 contract tests against a running service process: amendments and withdrawals,
exploits found late, late scans, reading what was known, accepted risk and upgrades that
fail. The views with `known` are compared with a service that was only ever told the
requests accepted before the first one dated after `known`."""
from __future__ import annotations

import random
import unittest

from support import FEED, OPS, SCANNER, Service, fleet

TEAM1, TEAM2 = "test-team-t1", "test-team-t2"


class Stage4Case(unittest.TestCase):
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

    def ok(self, got, status=200):
        self.assertEqual(got[0], status, got)
        return got[1]

    def assertError(self, got, status, code):  # pylint: disable=invalid-name
        self.assertEqual(got[0], status, got)
        self.assertEqual(got[1]["error"]["code"], code, got)

    def release(self, package, version, day=0):
        return self.ok(self.call("POST", "/releases", {"package": package, "version": version,
                                                       "day": day}, FEED), 201)

    def scan(self, deployment_id, running, day):
        return self.call("POST", f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": [{"package": p, "version": v}
                                                   for p, v in running.items()]}, SCANNER)

    def advisory(self, advisory_id, fixed="1.2.0", day=0, severity=70, package="libz"):
        return self.ok(self.call("POST", "/advisories", {
            "advisory_id": advisory_id, "package": package,
            "ranges": [{"introduced": None, "fixed": fixed}], "severity": severity,
            "likelihood": 10, "day": day}, FEED), 201)

    def amend(self, advisory_id, body, key=None):
        return self.call("POST", f"/advisories/{advisory_id}/amendments", body, FEED, key=key)

    def withdraw(self, advisory_id, day, key=None):
        return self.call("POST", f"/advisories/{advisory_id}/withdrawal", {"day": day}, FEED,
                         key=key)

    def flag(self, advisory_id, body):
        return self.call("POST", f"/advisories/{advisory_id}/exploited", body, FEED)

    def accept(self, deployment_id, advisory_id, until, day, token=OPS, key=None):
        return self.call("POST", "/acceptances", {"deployment_id": deployment_id,
                                                  "advisory_id": advisory_id,
                                                  "until": until, "day": day}, token, key=key)

    def exposures(self, query="", token=OPS):
        return self.ok(self.call("GET", f"/exposures?limit=500{query}", token=token))[
            "exposures"]

    def pairs(self, query=""):
        return [(r["deployment_id"], r["advisory_id"]) for r in self.exposures(query)]

    def advance(self, day):
        """A release of x on `day`, which moves the highest accepted day there."""
        self.release("x", f"0.{day}.0", day)

    def libz(self):
        """libz 1.0.0, 1.1.0, 1.2.0, 1.3.0 released; d1 runs 1.0.0 from day 0."""
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.release("libz", version)
        self.ok(self.scan("d1", {"libz": "1.0.0"}, 0))


# --- amendments and withdrawals ------------------------------------------------------------

class Amendments(Stage4Case):
    def test_the_record_always_shows_amended_and_withdrawn_day(self):
        got = self.advisory("A1")["advisory"]
        self.assertIsNone(got["amended_day"])
        self.assertIsNone(got["withdrawn_day"])
        got = self.ok(self.amend("A1", {"day": 3, "severity": 95}))["advisory"]
        self.assertEqual((got["severity"], got["amended_day"], got["withdrawn_day"]),
                         (95, 3, None))
        self.assertEqual(got["ranges"], [{"introduced": None, "fixed": "1.2.0"}])
        got = self.ok(self.amend("A1", {"day": 4, "ranges": [
            {"introduced": "1.1.0", "fixed": "1.3.0"}]}))["advisory"]
        self.assertEqual((got["severity"], got["amended_day"]), (95, 4))
        self.assertEqual(got["ranges"], [{"introduced": "1.1.0", "fixed": "1.3.0"}])
        got = self.ok(self.withdraw("A1", 5))["advisory"]
        self.assertEqual((got["amended_day"], got["withdrawn_day"]), (4, 5))
        self.assertEqual(self.ok(self.call("GET", "/advisories/A1", token=OPS))["advisory"],
                         got)

    def test_bodies_are_checked(self):
        self.advisory("A1")
        for bad in ({"day": 1}, {"day": 1, "severity": 101}, {"day": 1, "severity": "9"},
                    {"day": 1, "ranges": []}, {"day": 1, "ranges": [{"fixed": "x"}]},
                    {"severity": 50}, {"day": -1, "severity": 50},
                    {"day": 1, "severity": 50, "extra": 1}):
            self.assertError(self.amend("A1", bad), 422, "validation_failed")
        for bad in ({}, {"day": "1"}, {"day": 1, "severity": 5}):
            self.assertError(self.withdraw_body("A1", bad), 422, "validation_failed")
        self.assertError(self.amend("A9", {"day": 1, "severity": 5}), 404, "not_found")
        self.assertError(self.withdraw("A9", 1), 404, "not_found")
        # only the feed
        self.assertEqual(self.call("POST", "/advisories/A1/amendments",
                                   {"day": 1, "severity": 5}, OPS)[0], 403)

    def withdraw_body(self, advisory_id, body):
        return self.call("POST", f"/advisories/{advisory_id}/withdrawal", body, FEED)

    def test_a_withdrawn_advisory_cannot_change(self):
        self.advisory("A1")
        self.ok(self.withdraw("A1", 2))
        self.assertError(self.amend("A1", {"day": 3, "severity": 5}), 409, "withdrawn")
        self.assertError(self.withdraw("A1", 3), 409, "withdrawn")
        self.assertError(self.flag("A1", {"day": 3}), 409, "withdrawn")

    def test_both_are_idempotent(self):
        self.advisory("A1")
        first = self.amend("A1", {"day": 2, "severity": 20}, key="am-1")
        self.assertEqual(self.amend("A1", {"day": 2, "severity": 20}, key="am-1"), first)
        self.assertError(self.amend("A1", {"day": 2, "severity": 21}, key="am-1"), 409,
                         "idempotency_key_reuse")
        first = self.withdraw("A1", 3, key="wd-1")
        self.assertEqual(self.withdraw("A1", 3, key="wd-1"), first)

    def test_a_new_severity_moves_fix_by_and_ranges_close_or_open(self):
        self.libz()
        self.advisory("A1", severity=50)                   # 90 days
        self.assertEqual([r["fix_by"] for r in self.exposures()], [90])
        self.ok(self.amend("A1", {"day": 2, "severity": 95}))  # 7 days, from opened_day 0
        self.assertEqual([r["fix_by"] for r in self.exposures()], [7])
        # read as of day 1, the severity was still 50
        self.assertEqual([r["fix_by"] for r in self.exposures("&as_of=1")], [90])
        # narrowed so 1.0.0 is outside: the exposure closes on day 3
        self.ok(self.amend("A1", {"day": 3, "ranges": [{"introduced": "1.1.0",
                                                         "fixed": "1.2.0"}]}))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.pairs("&as_of=2"), [("d1", "A1")])
        # widened again on day 5: a new exposure opens on day 5
        self.ok(self.amend("A1", {"day": 5, "ranges": [{"introduced": None,
                                                         "fixed": "1.2.0"}]}))
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in self.exposures()],
                         [(5, 12)])

    def test_a_withdrawal_closes_and_covers_nothing_after(self):
        self.libz()
        self.advisory("A1")
        self.ok(self.withdraw("A1", 4))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.pairs("&as_of=3"), [("d1", "A1")])
        self.ok(self.scan("d2", {"libz": "1.0.0"}, 5))
        self.assertEqual(self.exposures(), [])


# --- exploits found late -------------------------------------------------------------------

class LateExploits(Stage4Case):
    def test_since_sets_exploited_day(self):
        self.advisory("A1", day=2)
        self.advance(9)
        got = self.ok(self.flag("A1", {"day": 9, "since": 4}))["advisory"]
        self.assertEqual(got["exploited_day"], 4)
        self.advisory("A2", day=9)
        self.assertEqual(self.ok(self.flag("A2", {"day": 9}))["advisory"]["exploited_day"], 9)

    def test_since_is_checked(self):
        self.advisory("A1", day=2)
        for since in (-1, 6, "3", 2.5, None, True):
            self.assertError(self.flag("A1", {"day": 5, "since": since}), 422,
                             "validation_failed")
        self.assertError(self.flag("A1", {"day": 5, "since": 1}), 409, "before_publication")
        self.ok(self.flag("A1", {"day": 5, "since": 2}))
        self.assertError(self.flag("A1", {"day": 6, "since": 2}), 409, "already_exploited")

    def test_the_past_shows_the_exploit_from_since(self):
        self.libz()
        self.advisory("A1")
        self.advance(8)
        self.ok(self.flag("A1", {"day": 8, "since": 3}))
        self.assertEqual([r["exploited"] for r in self.exposures("&as_of=2")], [False])
        self.assertEqual([r["exploited"] for r in self.exposures("&as_of=3")], [True])
        # what was known at the end of day 7: not exploited
        self.assertEqual([r["exploited"] for r in self.exposures("&as_of=5&known=7")],
                         [False])


# --- late scans ----------------------------------------------------------------------------

class LateScans(Stage4Case):
    def test_fourteen_days_back_and_no_more(self):
        self.libz()
        self.advance(20)
        self.assertError(self.scan("d2", {"libz": "1.0.0"}, 5), 409, "stale_time")
        self.ok(self.scan("d2", {"libz": "1.0.0"}, 6))
        # every other request keeps §3's rule
        self.assertError(self.call("POST", "/releases", {"package": "x", "version": "2.0.0",
                                                         "day": 19}, FEED), 409, "stale_time")

    def test_a_late_scan_changes_only_until_the_later_scan(self):
        self.libz()
        self.advisory("A1")                                # libz below 1.2.0
        self.ok(self.scan("d1", {"libz": "1.2.0"}, 10))    # fixed on day 10
        self.assertEqual(self.exposures(), [])
        self.advance(11)
        # a scan dated 6 says d1 ran 1.3.0 from day 6: the exposure closes on day 6
        self.ok(self.scan("d1", {"libz": "1.3.0"}, 6))
        deployment = self.ok(self.call("GET", "/deployments/d1", token=OPS))["deployment"]
        self.assertEqual(deployment["last_scan_day"], 10)
        self.assertEqual(deployment["packages"], [{"ecosystem": "plain", "package": "libz",
                                                   "version": "1.2.0"}])
        self.assertEqual(self.pairs("&as_of=5"), [("d1", "A1")])
        self.assertEqual(self.pairs("&as_of=6"), [])
        # known at the end of day 10, before the request of day 11: the late scan, accepted
        # after it, was not yet there
        self.assertEqual(self.pairs("&as_of=7&known=10"), [("d1", "A1")])
        self.assertEqual(self.pairs("&as_of=7&known=11"), [])
        # and a late scan back to 1.0.0 on day 8 reopens from day 8 until day 10
        self.ok(self.scan("d1", {"libz": "1.0.0"}, 8))
        self.assertEqual([(r["opened_day"], r["deployment_id"]) for r in
                          self.exposures("&as_of=9")], [(8, "d1")])
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.pairs("&as_of=7"), [])


# --- reading what was known ----------------------------------------------------------------

class KnownParsing(Stage4Case):
    def setUp(self):
        super().setUp()
        self.advance(6)

    def test_accepted_values(self):
        for path in ("/exposures", "/summary"):
            for query in ("as_of=2&known=2", "as_of=2&known=6", "as_of=0&known=0",
                          "known=4&as_of=3"):
                self.assertEqual(self.call("GET", f"{path}?{query}", token=OPS)[0], 200,
                                 (path, query))

    def test_refused_values(self):
        for path in ("/exposures", "/summary"):
            for query in ("known=3", "as_of=3&known=2", "as_of=3&known=7", "as_of=3&known=",
                          "as_of=3&known=x", "as_of=3&known=-1", "as_of=3&known=3&known=4",
                          "as_of=3&known=3.0"):
                self.assertError(self.call("GET", f"{path}?{query}", token=OPS), 422,
                                 "validation_failed")
            # as_of is checked first
            got = self.call("GET", f"{path}?as_of=9&known=x", token=OPS)
            self.assertError(got, 422, "validation_failed")
            self.assertIn("as_of", got[1]["error"]["message"])


# --- accepted risk -------------------------------------------------------------------------

class AcceptedRisk(Stage4Case):
    def test_the_spec_example_and_its_checks(self):
        self.libz()
        self.advisory("A1")
        got = self.accept("d1", "A1", 40, 12)
        self.assertEqual(got, (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                                    "from": 12, "until": 40}}))
        self.assertError(self.accept("d1", "A1", 11, 12), 422, "validation_failed")
        self.assertError(self.accept("d9", "A1", 40, 12), 404, "not_found")
        self.assertError(self.accept("d1", "A1", 40, 12, token=TEAM2), 404, "not_found")
        self.assertEqual(self.accept("d1", "A1", 40, 12, token=TEAM1)[0], 201)
        self.assertError(self.accept("d2", "A1", 40, 12), 409, "not_exposed")
        self.assertError(self.accept("d1", "A9", 40, 12), 409, "not_exposed")
        self.assertEqual(self.accept("d1", "A1", 40, 12, token=SCANNER)[0], 403)
        first = self.accept("d1", "A1", 41, 12, key="acc-1")
        self.assertEqual(self.accept("d1", "A1", 41, 12, key="acc-1"), first)

    def test_accepted_until_overdue_and_weight(self):
        self.libz()
        self.advisory("A1", severity=95)                   # fix_by 7
        self.advance(10)
        self.assertEqual([(r["overdue"], r["accepted_until"]) for r in self.exposures()],
                         [(True, None)])
        risk = self.ok(self.call("GET", "/summary", token=OPS))["risk"]
        self.assertGreater(risk, 0)
        self.ok(self.accept("d1", "A1", 12, 10), 201)
        self.ok(self.accept("d1", "A1", 11, 10), 201)      # the highest until counts
        self.assertEqual([(r["overdue"], r["accepted_until"]) for r in self.exposures()],
                         [(False, 12)])
        summary = self.ok(self.call("GET", "/summary", token=OPS))
        self.assertEqual((summary["risk"], summary["overdue"], summary["open_exposures"]),
                         (0, 0, 1))
        # not accepted before its from
        self.assertEqual([(r["overdue"], r["accepted_until"]) for r in
                          self.exposures("&as_of=9")], [(True, None)])
        # nor after its until
        self.advance(13)
        self.assertEqual([(r["overdue"], r["accepted_until"]) for r in self.exposures()],
                         [(True, None)])
        self.assertEqual([r["accepted_until"] for r in self.exposures("&as_of=12")], [12])

    def test_a_plan_leaves_an_accepted_exposure_off(self):
        self.libz()
        self.advisory("A1")
        self.ok(self.scan("d2", {"libz": "1.0.0"}, 0))
        self.ok(self.accept("d1", "A1", 5, 1), 201)
        plan = self.ok(self.call("POST", "/plans", {"day": 1, "slots": 2}, OPS), 201)["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d2"])
        # rule 4 does not count it: an import replays the plan through the rule check, and
        # the plan, which leaves a slot unused, passes
        document = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        # once the acceptance is over, d1 is planned again
        plan = self.ok(self.call("POST", "/plans", {"day": 6, "slots": 2}, OPS), 201)["plan"]
        self.assertIn("d1", [u["deployment_id"] for u in plan["upgrades"]])


# --- upgrades that fail --------------------------------------------------------------------

class FailedUpgrades(Stage4Case):
    def test_a_failed_upgrade_leaves_the_exposure_and_is_planned_again(self):
        self.libz()
        self.advisory("A1")
        plan = self.ok(self.call("POST", "/plans", {"day": 1, "slots": 1}, OPS), 201)["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d1"])
        # the team failed: the scanner reports no change, so nothing changes
        self.assertEqual(self.pairs(), [("d1", "A1")])
        self.ok(self.scan("d1", {"libz": "1.0.0"}, 2))
        self.assertEqual(self.pairs(), [("d1", "A1")])
        plan = self.ok(self.call("POST", "/plans", {"day": 3, "slots": 1}, OPS), 201)["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d1"])


# --- reset clears what reads keep ----------------------------------------------------------

class ResetClears(Stage4Case):
    def test_reads_after_a_reset_or_import_see_only_the_new_state(self):
        self.libz()
        self.advisory("A1")
        self.advance(4)
        before = self.call("GET", "/exposures?as_of=2&known=4", token=OPS)
        self.assertEqual(len(before[1]["exposures"]), 1)
        document = self.service.call("GET", "/_test/export")[1]
        self.service.reset(fleet(deployments=4))
        self.advance(4)
        for query in ("as_of=2&known=4", "as_of=2", ""):
            self.assertEqual(self.call("GET", f"/exposures?{query}", token=OPS)[1]["exposures"],
                             [], query)
            self.assertEqual(self.call("GET", f"/summary?{query}", token=OPS)[1][
                "open_exposures"], 0, query)
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        self.assertEqual(self.call("GET", "/exposures?as_of=2&known=4", token=OPS), before)


# --- known: the past as a service told only that much would say ----------------------------

def quarter(seed: int, days: int = 18) -> list:
    """Requests over `days` days for four deployments of two teams: releases, advisories,
    amendments, withdrawals, late flags, scans up to fifteen days late, acceptances, changes
    and plans. Each day starts with a release of `tick`, so every day has a request."""
    rng = random.Random(seed)
    sent, advisories = [], []
    versions = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"]
    for package in ("libz", "api"):
        for version in versions:
            sent.append(("POST", "/releases", {"package": package, "version": version,
                                               "day": 0}, FEED))

    def ranges():
        low = rng.choice([None, "1.0.0", "1.1.0"])
        return [{"introduced": low, "fixed": rng.choice(["1.2.0", "1.3.0", "2.0.0"])}]

    for day in range(days):
        sent.append(("POST", "/releases", {"package": "tick", "version": f"0.{day}.0",
                                           "day": day}, FEED))
        if rng.random() < .5 or not advisories:
            advisory_id = f"A{len(advisories)}"
            advisories.append(advisory_id)
            sent.append(("POST", "/advisories", {
                "advisory_id": advisory_id, "package": rng.choice(["libz", "api"]),
                "ranges": ranges(), "severity": rng.randint(0, 100),
                "likelihood": rng.randint(0, 1000), "day": day}, FEED))
        for deployment_id in rng.sample(["d1", "d2", "d3", "d4"], rng.randint(0, 3)):
            late = rng.choice([0, 0, 0, 1, 2, 5, 9, 14, 15])
            running = {p: rng.choice(versions) for p in rng.sample(["libz", "api"],
                                                                    rng.randint(1, 2))}
            sent.append(("POST", f"/deployments/{deployment_id}/scans", {
                "day": max(0, day - late),
                "packages": [{"package": p, "version": v} for p, v in running.items()]},
                SCANNER))
        if rng.random() < .35:
            body = {"day": day}
            if rng.random() < .6:
                body["ranges"] = ranges()
            if rng.random() < .6 or "ranges" not in body:
                body["severity"] = rng.randint(0, 100)
            sent.append(("POST", f"/advisories/{rng.choice(advisories)}/amendments", body,
                         FEED))
        if rng.random() < .1:
            sent.append(("POST", f"/advisories/{rng.choice(advisories)}/withdrawal",
                         {"day": day}, FEED))
        if rng.random() < .3:
            body = {"day": day}
            if rng.random() < .6:
                body["since"] = rng.randint(0, day)
            sent.append(("POST", f"/advisories/{rng.choice(advisories)}/exploited", body,
                         FEED))
        for _ in range(rng.randint(0, 3)):
            sent.append(("POST", "/acceptances", {
                "deployment_id": f"d{rng.randint(1, 4)}", "advisory_id": rng.choice(advisories),
                "until": day + rng.randint(0, 6), "day": day}, OPS))
        if rng.random() < .2:
            sent.append(("POST", f"/deployments/d{rng.randint(1, 4)}/changes",
                         {"day": day, "criticality": rng.randint(1, 5)}, OPS))
        if rng.random() < .3:
            sent.append(("POST", "/plans", {"day": day, "slots": rng.randint(0, 3)}, OPS))
    return sent


READERS = ((OPS, ("/exposures?limit=500", "/summary")),
           (TEAM1, ("/exposures?limit=500",)),
           (TEAM2, ("/exposures?limit=500&ecosystem=plain",)))


def joined(path: str, query: str) -> str:
    return f"{path}{'&' if '?' in path else '?'}{query}"


class KnownViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full, cls.cut = Service(), Service()

    @classmethod
    def tearDownClass(cls):
        cls.full.stop()
        cls.cut.stop()

    def reads(self, service, query=""):
        return {(token, path): service.call("GET", joined(path, query) if query else path,
                                            token=token)
                for token, paths in READERS for path in paths}

    def test_known_reads_equal_a_service_told_only_what_was_accepted_by_then(self):
        days = 18
        for seed in range(3):
            sent = quarter(seed, days)
            self.full.reset(fleet(deployments=4))
            accepted = []
            for method, path, body, token in sent:
                status, answer = self.full.call(method, path, body, token)
                self.assertIn(status, (200, 201, 404, 409), (seed, path, body, answer))
                if status in (200, 201):
                    accepted.append((method, path, body, token, status))
            highest, late = 0, 0
            for _, path, body, _, _ in accepted:
                late += path.endswith("/scans") and body["day"] < highest
                highest = max(highest, body["day"])
            self.assertGreater(late, 0, seed)  # the quarter does exercise late scans
            seen = {(as_of, known): self.reads(self.full, f"as_of={as_of}&known={known}")
                    for known in range(days) for as_of in range(known + 1)}
            for as_of in range(days):           # known = the highest day is the plain past
                self.assertEqual(seen[(as_of, days - 1)],
                                 self.reads(self.full, f"as_of={as_of}"), (seed, as_of))
            for known in range(days):
                self.cut.reset(fleet(deployments=4))
                for method, path, body, token, status in accepted:
                    if body["day"] > known:
                        break                   # the first request dated after `known`
                    self.assertEqual(self.cut.call(method, path, body, token)[0], status,
                                     (seed, known, path, body))
                for as_of in range(known + 1):
                    want = self.reads(self.cut, f"as_of={as_of}")
                    for where, answer in want.items():
                        self.assertEqual(answer[0], 200, (seed, known, as_of, where, answer))
                        self.assertEqual(seen[(as_of, known)][where], answer,
                                         (seed, known, as_of, where))
            # and what was known survives a kill -9
            self.full.restart_hard()
            for known in range(0, days, 5):
                for as_of in range(known + 1):
                    self.assertEqual(self.reads(self.full, f"as_of={as_of}&known={known}"),
                                     seen[(as_of, known)], (seed, as_of, known))


if __name__ == "__main__":
    unittest.main()
