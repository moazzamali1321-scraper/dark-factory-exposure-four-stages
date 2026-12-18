"""Stage 3 contract tests against a running service process: `requires`, `via` and reading
the past with `as_of` (its parsing rule, its checking order, and its views compared with a
service that was only ever told the requests up to that day)."""
from __future__ import annotations

import random
import unittest

from support import FEED, OPS, SCANNER, Service, fleet

TEAM1, TEAM2 = "test-team-t1", "test-team-t2"


class Stage3Case(unittest.TestCase):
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

    def release(self, package, version, requires=None, eco=None, day=0, key=None):
        body = {"package": package, "version": version, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        if requires is not None:
            body["requires"] = requires
        return self.call("POST", "/releases", body, FEED, key=key)

    def scan(self, deployment_id, running, day=0, eco=None):
        rows = [{"package": p, "version": v, **({"ecosystem": eco} if eco else {})}
                for p, v in running.items()]
        return self.call("POST", f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": rows}, SCANNER)

    def advisory(self, advisory_id, package, fixed, eco=None, day=0, severity=70):
        body = {"advisory_id": advisory_id, "package": package,
                "ranges": [{"introduced": None, "fixed": fixed}], "severity": severity,
                "likelihood": 10, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.call("POST", "/advisories", body, FEED)

    def exposures(self, query="", token=OPS):
        return self.ok(self.call("GET", f"/exposures?limit=500{query}", token=token),
                       200)["exposures"]


def need(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


# --- releases with requires ----------------------------------------------------------------

class Requires(Stage3Case):
    def test_a_release_always_shows_requires(self):
        got = self.ok(self.release("api", "1.0.0", [need("libz", "1.0.0", "2.0.0")]), 201)
        self.assertEqual(got["release"], {"ecosystem": "plain", "package": "api",
                                          "version": "1.0.0", "day": 0,
                                          "requires": [need("libz", "1.0.0", "2.0.0")]})
        self.assertEqual(self.ok(self.release("api", "1.1.0"), 201)["release"]["requires"], [])
        # the required package need not be released yet, and is named in the release's
        # ecosystem
        got = self.ok(self.release("api", "1.0", [need("libq", None, "2.0")], eco="heron"),
                      201)
        self.assertEqual(got["release"]["requires"], [need("libq", None, "2.0")])

    def test_requires_is_checked(self):
        eleven = [need(f"p{i}") for i in range(11)]
        for bad in ([need("api")],                                # the release's own package
                    [need("libz"), need("libz", "1.0.0")],        # named twice
                    eleven,                                       # more than ten
                    [need("libz", "2.0.0", "1.0.0")],             # range out of order
                    [need("libz", "x.y")],                        # not a version
                    [{"package": "libz"}],                        # no range
                    [{**need("libz"), "extra": 1}],               # an unknown field
                    [need("Libz!")],                              # not a package name
                    {"package": "libz"}, "libz"):                 # not a list
            self.assertError(self.release("api", "1.0.0", bad), 422, "validation_failed")
        self.assertError(self.call("POST", "/releases", {"package": "api", "version": "1.0.0",
                                                         "day": 0, "requires": None}, FEED),
                         422, "validation_failed")
        self.ok(self.release("api", "1.0.0", [need(f"p{i}") for i in range(10)]), 201)

    def test_ranges_follow_the_ecosystem_order(self):
        # in heron, 1.10 is after 1.9
        self.ok(self.release("api", "1.0", [need("libz", "1.9", "1.10")], eco="heron"), 201)
        self.assertError(self.release("api", "1.1", [need("libz", "1.10", "1.9")], eco="heron"),
                         422, "validation_failed")

    def test_no_requires_and_an_empty_requires_are_one_request(self):
        first = self.release("api", "1.0.0", key="rel-api")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.release("api", "1.0.0", [], key="rel-api"), first)
        self.assertError(self.release("api", "1.0.0", [need("libz")], key="rel-api"), 409,
                         "idempotency_key_reuse")


# --- via ------------------------------------------------------------------------------------

class Via(Stage3Case):
    def spec_fleet(self):
        below = [need("libz", None, "1.1.0")]
        for package, version, requires in (("libz", "1.0.0", None), ("api", "1.0.0", below),
                                           ("worker", "1.0.0", below)):
            self.ok(self.release(package, version, requires), 201)
        self.ok(self.advisory("A1", "libz", "1.1.0"), 201)

    def test_the_spec_example(self):
        self.spec_fleet()
        self.ok(self.scan("d1", {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}), 200)
        [row] = self.exposures()
        self.assertEqual((row["package"], row["via"]), ("libz", ["api", "worker"]))

    def test_a_top_level_package_brings_in_only_itself(self):
        self.spec_fleet()
        self.ok(self.scan("d1", {"libz": "1.0.0"}), 200)
        self.assertEqual([r["via"] for r in self.exposures()], [["libz"]])
        self.ok(self.release("api", "1.1.0", [need("libz")]), 201)
        self.ok(self.scan("d2", {"libz": "1.0.0", "api": "1.1.0"}), 200)
        self.assertEqual([(r["deployment_id"], r["via"]) for r in self.exposures()],
                         [("d1", ["libz"]), ("d2", ["api"])])

    def test_a_requirement_counts_whether_or_not_it_holds(self):
        self.ok(self.release("libz", "1.0.0"), 201)
        self.ok(self.release("api", "1.0.0", [need("libz", "5.0.0")]), 201)
        self.ok(self.advisory("A1", "libz", "1.1.0"), 201)
        self.ok(self.scan("d1", {"libz": "1.0.0", "api": "1.0.0"}), 200)
        self.assertEqual([r["via"] for r in self.exposures()], [["api"]])

    def test_a_cycle_without_a_top_level_package_is_reached_by_none(self):
        self.ok(self.release("a", "1.0.0", [need("b")]), 201)
        self.ok(self.release("b", "1.0.0", [need("a")]), 201)
        self.ok(self.release("c", "1.0.0", [need("d")]), 201)
        self.ok(self.release("d", "1.0.0"), 201)
        for package in ("a", "c", "d"):
            self.ok(self.advisory(f"A-{package}", package, "2.0.0"), 201)
        self.ok(self.scan("d1", {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0", "d": "1.0.0"}), 200)
        self.assertEqual({r["package"]: r["via"] for r in self.exposures()},
                         {"a": [], "c": ["c"], "d": ["c"]})

    def test_via_follows_only_packages_the_deployment_runs_in_one_ecosystem(self):
        self.ok(self.release("libz", "1.0.0", eco="wren"), 201)
        self.ok(self.release("libz", "1.0.0"), 201)
        self.ok(self.release("api", "1.0.0", [need("libz")], eco="wren"), 201)
        self.ok(self.release("zed", "1.0.0", [need("libz")], eco="wren"), 201)
        self.ok(self.advisory("A1", "libz", "2.0.0", eco="wren"), 201)
        self.ok(self.advisory("A2", "libz", "2.0.0"), 201)
        rows = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "zed", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0+build.7"},
                {"package": "libz", "version": "1.0.0"}]
        self.ok(self.call("POST", "/deployments/d1/scans", {"day": 0, "packages": rows},
                          SCANNER), 200)
        # names in package order; plain libz is required by nothing it runs
        self.assertEqual({(r["ecosystem"], r["package"]): r["via"] for r in self.exposures()},
                         {("wren", "libz"): ["api", "zed"], ("plain", "libz"): ["libz"]})

    def test_only_a_scan_changes_via(self):
        self.spec_fleet()
        self.ok(self.release("libz", "1.1.0"), 201)
        self.ok(self.scan("d1", {"libz": "1.0.0", "api": "1.0.0"}, day=1), 200)
        self.ok(self.release("worker", "2.0.0", [need("libz")], day=1), 201)
        self.ok(self.call("POST", "/plans", {"day": 1, "slots": 0}, OPS), 201)
        self.assertEqual([r["via"] for r in self.exposures()], [["api"]])
        self.ok(self.scan("d1", {"libz": "1.0.0", "api": "1.0.0", "worker": "2.0.0"}, day=2),
                200)
        self.assertEqual([r["via"] for r in self.exposures()], [["api", "worker"]])
        # and the past keeps what it had then
        self.assertEqual([r["via"] for r in self.exposures("&as_of=1")], [["api"]])


# --- as_of: parsing and checking order -----------------------------------------------------

class AsOfParsing(Stage3Case):
    def setUp(self):
        super().setUp()
        self.ok(self.release("libz", "1.0.0"), 201)
        self.ok(self.advisory("A1", "libz", "2.0.0"), 201)
        self.ok(self.scan("d1", {"libz": "1.0.0"}, day=3), 200)
        self.ok(self.call("POST", "/deployments/d2/changes", {"day": 12, "criticality": 4},
                          OPS), 200)   # the highest accepted day is now 12

    def statuses(self, query):
        return [self.call("GET", path + query, token=OPS)[0]
                for path in ("/exposures", "/summary", "/deployments/d1")]

    def test_accepted_values(self):
        for value in ("0", "3", "12", "000000000005", "0" * 5000 + "12", "0" * 10000):
            self.assertEqual(self.statuses(f"?as_of={value}"), [200, 200, 200], value[-20:])

    def test_refused_values_are_422_never_500(self):
        for value in ("13", "0" * 5000 + "13", "9" * 5000, "1" + "0" * 9999, "", "-1", "+3",
                      "3.0", "1e1", "%203", "3%20", "0x3", "%D9%A1", "%EF%BC%93", "%00", "abc",
                      "18446744073709551616"):
            for status, path in zip(self.statuses(f"?as_of={value}"),
                                    ("/exposures", "/summary", "/deployments/d1")):
                self.assertEqual(status, 422, (path, value[:20]))
        self.assertEqual(self.statuses("?as_of=3&as_of=3"), [422, 422, 422])
        self.assertError(self.call("GET", "/summary?as_of=99", token=OPS), 422,
                         "validation_failed")

    def test_limit_follows_the_same_rule(self):
        for value in ("1", "500", "0000500", "0" * 10000 + "7"):
            self.assertEqual(self.call("GET", f"/exposures?limit={value}", token=OPS)[0], 200,
                             value[-10:])
        for value in ("0", "501", "0" * 5000 + "501", "9" * 5000, "1" + "0" * 9999, "-1",
                      "", "%D9%A1"):
            self.assertError(self.call("GET", f"/exposures?limit={value}", token=OPS), 422,
                             "validation_failed")

    def test_checking_order(self):
        # /exposures: limit, after and as_of are 422 before an unknown deployment_id is 404
        for query in ("deployment_id=d9&as_of=99", "deployment_id=d9&limit=0&as_of=3",
                      "deployment_id=d9&after=x&as_of=3"):
            self.assertError(self.call("GET", f"/exposures?{query}", token=OPS), 422,
                             "validation_failed")
        self.assertError(self.call("GET", "/exposures?deployment_id=d9&as_of=3", token=OPS),
                         404, "not_found")
        # another team's deployment is not found either, before as_of
        self.assertError(self.call("GET", "/exposures?deployment_id=d2&as_of=99",
                                   token=TEAM1), 422, "validation_failed")
        # /deployments/{id}: the path's deployment is 404 before as_of is checked
        for token, path in ((OPS, "/deployments/d9"), (TEAM1, "/deployments/d2")):
            self.assertError(self.call("GET", f"{path}?as_of=99", token=token), 404,
                             "not_found")
            self.assertError(self.call("GET", f"{path}?as_of=abc", token=token), 404,
                             "not_found")
        # a team reads the past of its own deployments
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=2", token=TEAM1)[0], 200)

    def test_authentication_comes_first(self):
        self.assertError(self.call("GET", "/exposures?as_of=abc"), 401, "unauthenticated")
        self.assertError(self.call("GET", "/summary?as_of=abc", token="nobody"), 401,
                         "unauthenticated")


# --- as_of: the past is what a service told only that much would say ------------------------

def quarter(seed: int) -> list:
    """Requests over twelve days for four deployments of two teams: releases that require,
    advisories, scans, exploitation, changes of criticality and windows, and plans."""
    rng = random.Random(seed)
    sent, released = [], {}
    packages = ["libz", "api", "worker", "cli"]

    def release(day, package, version):
        requires = []
        if package != "libz" and rng.random() < .6:
            requires.append(need("libz", rng.choice([None, "1.1.0"]),
                                 rng.choice([None, "1.2.0", "2.0.0"])))
        if package == "cli" and rng.random() < .5:
            requires.append(need("api"))
        sent.append(("POST", "/releases", {"package": package, "version": version,
                                           "day": day, "requires": requires}, FEED))
        released.setdefault(package, []).append(version)

    for package in packages:
        for minor in range(3):
            release(0, package, f"1.{minor}.0")
    for day in range(12):
        if rng.random() < .3:
            package = rng.choice(packages)
            release(day, package, f"2.{len(released[package])}.0")
        if rng.random() < .5:
            sent.append(("POST", "/advisories", {
                "advisory_id": f"A{day}", "package": rng.choice(packages),
                "ranges": [{"introduced": None, "fixed": rng.choice(["1.1.0", "1.2.0",
                                                                     "2.0.0"])}],
                "severity": rng.randint(0, 100), "likelihood": rng.randint(0, 1000),
                "day": day}, FEED))
        for deployment_id in rng.sample(["d1", "d2", "d3", "d4"], rng.randint(0, 3)):
            running = {p: rng.choice(released[p])
                       for p in rng.sample(packages, rng.randint(1, 4))}
            sent.append(("POST", f"/deployments/{deployment_id}/scans", {
                "day": day, "packages": [{"package": p, "version": v}
                                         for p, v in running.items()]}, SCANNER))
        if day and rng.random() < .3:
            sent.append(("POST", f"/advisories/A{rng.randrange(day)}/exploited",
                         {"day": day}, FEED))
        if rng.random() < .3:
            change = rng.choice([{"criticality": rng.randint(1, 5)},
                                 {"windows": sorted(rng.sample(range(7), 2))}])
            sent.append(("POST", f"/deployments/d{rng.randint(1, 4)}/changes",
                         {"day": day, **change}, OPS))
        if rng.random() < .4:
            sent.append(("POST", "/plans", {"day": day, "slots": rng.randint(0, 3)}, OPS))
    return sent


READERS = ((OPS, ("/exposures?limit=500", "/summary") +
            tuple(f"/deployments/d{i}" for i in range(1, 5))),
           (TEAM1, ("/exposures?limit=500", "/deployments/d1", "/deployments/d3")),
           (TEAM2, ("/exposures?limit=500&ecosystem=plain", "/deployments/d2")))


def joined(path: str, day: int) -> str:
    return f"{path}{'&' if '?' in path else '?'}as_of={day}"


class AsOfViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full, cls.cut = Service(), Service()

    @classmethod
    def tearDownClass(cls):
        cls.full.stop()
        cls.cut.stop()

    def reads(self, service, day=None):
        return {(token, path): service.call("GET", path if day is None else joined(path, day),
                                            token=token)
                for token, paths in READERS for path in paths}

    def test_as_of_reads_equal_a_service_told_only_that_far(self):
        for seed in range(3):
            sent = quarter(seed)
            self.full.reset(fleet(deployments=4))
            for method, path, body, token in sent:
                self.full.call(method, path, body, token)
            past = {day: self.reads(self.full, day) for day in range(12)}
            for day in range(12):
                self.cut.reset(fleet(deployments=4))
                for method, path, body, token in sent:
                    if body["day"] <= day:
                        self.cut.call(method, path, body, token)
                want = self.reads(self.cut)
                for where, answer in want.items():
                    self.assertEqual(answer[0], 200, (seed, day, where, answer))
                    self.assertEqual(past[day][where], answer, (seed, day, where))
            # and the past survives a kill -9
            self.full.restart_hard()
            for day in range(12):
                self.assertEqual(self.reads(self.full, day), past[day], (seed, day))


if __name__ == "__main__":
    unittest.main()
