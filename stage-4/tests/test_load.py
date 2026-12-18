"""[R2, F2; stage 3 DW7] Load at the §2 data volume: 50 requests in flight, a worst-case plan
and reads of the past among them; and the same with an adversarial plan for rule 4.

The worst-case fleet is built in process with the service's own State, then exported and
imported. That also measures the import of a full document against its 10 s limit. Its
packages are spread over the four ecosystems, so the plan exercises shared slots, and the
slowest of the 50 requests must answer within 0.8 s (Express Reviewer's F2 gate).
"""
from __future__ import annotations

import json
import random
import threading
import time
import unittest

from app import transfer
from app.errors import ApiError
from app.state import State, reset_event
from support import FEED, OPS, SCANNER, Service

TEAMS, DEPLOYMENTS, PACKAGES, RELEASES_EACH, ADVISORIES_EACH, PER_DEPLOYMENT = \
    20, 300, 100, 30, 6, 30
LIMIT = 0.8
SPEC_LIMIT = 1.0        # stage 4's burst is held to the spec; 0.8 s stays an internal target
ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def spelled(eco: str, minor: int) -> str:
    """The version 1.<minor> written in an ecosystem's own way."""
    return {"plain": f"1.{minor}.0", "wren": f"1.{minor}.0", "heron": f"1.{minor}",
            "crane": f"1.{minor}-1"}[eco]


def eco_of(package: str) -> str:
    return ECOSYSTEMS[int(package.split("-")[1]) % len(ECOSYSTEMS)]


def worst_case_document() -> dict:
    rng = random.Random(7)
    body = {"teams": [{"team_id": f"t{i}", "token": f"test-team-{i}"} for i in range(TEAMS)],
            "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % TEAMS}",
                             "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
                            for i in range(DEPLOYMENTS)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    events = [reset_event(body)]
    packages = [f"pkg-{i}" for i in range(PACKAGES)]
    for p in packages:
        events += [{"type": "release", "ecosystem": eco_of(p), "package": p,
                    "version": spelled(eco_of(p), m), "day": 0} for m in range(RELEASES_EACH)]
    number = 0
    for p in packages:
        for _ in range(ADVISORIES_EACH):
            number += 1
            low = rng.randint(0, 8)
            eco = eco_of(p)
            events.append({"type": "advisory", "advisory_id": f"A{number}", "ecosystem": eco,
                           "package": p,
                           "ranges": [{"introduced": None, "fixed": spelled(eco, low + 4)},
                                      {"introduced": spelled(eco, low + 9),
                                       "fixed": spelled(eco, low + 12)}],
                           "severity": rng.randint(0, 100), "likelihood": rng.randint(0, 1000),
                           "day": 0})
    for i in range(DEPLOYMENTS):
        running = sorted(rng.sample(packages, PER_DEPLOYMENT))
        events.append({"type": "scan", "deployment_id": f"d{i:03}", "day": 1,
                       "packages": [{"ecosystem": e, "package": p,
                                     "version": spelled(e, rng.randint(0, 6))}
                                    for e, p in sorted((eco_of(p), p) for p in running)]})
    for n in range(1, number, 7):
        events.append({"type": "exploited", "advisory_id": f"A{n}", "day": 2})
    state = State.from_reset(events[0])
    for event in events[1:]:
        state.apply(event)
    return transfer.export(events, state, [])


class Load(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.service = Service()
        cls.document = worst_case_document()

    @classmethod
    def tearDownClass(cls):
        cls.service.stop()

    def test_import_of_a_full_document_is_inside_its_limit(self):
        size = len(json.dumps(self.document))
        started = time.monotonic()
        status, _ = self.service.call("POST", "/_test/import", self.document, timeout=10)
        took = time.monotonic() - started
        print(f"\nworst-case document {size / 1e6:.1f} MB imported in {took:.2f} s")
        self.assertEqual(status, 204)
        self.assertLess(took, 10)
        summary = self.service.call("GET", "/summary", token=OPS)[1]
        print(f"open exposures {summary['open_exposures']}")
        self.assertGreater(summary["open_exposures"], 10000)

    def test_50_in_flight_with_a_worst_case_plan(self):
        self.assertEqual(self.service.call("POST", "/_test/import", self.document,
                                           timeout=10)[0], 204)
        calls = [("POST", "/plans", {"day": 2, "slots": 1000}, OPS)]
        calls += [("GET", "/exposures?limit=500", None, OPS)] * 5
        calls += [("GET", "/exposures?limit=500&as_of=1", None, OPS)] * 5      # the past
        calls += [("GET", "/summary", None, OPS)] * 5
        calls += [("GET", f"/summary?as_of={day}", None, OPS) for day in (0, 1, 1, 0, 1)]
        calls += [("GET", f"/deployments/d{i:03}" + ("?as_of=1" if i % 2 else ""), None, OPS)
                  for i in range(9)]
        calls += [("POST", f"/deployments/d{i:03}/scans", {"day": 2, "packages": [
            {"ecosystem": eco_of("pkg-1"), "package": "pkg-1",
             "version": spelled(eco_of("pkg-1"), 20)}]}, SCANNER) for i in range(10, 20)]
        calls += [("POST", "/releases", {"ecosystem": "crane", "package": "pkg-new",
                                         "version": f"1.{i}-1", "day": 2}, FEED)
                  for i in range(10)]
        self.assertEqual(len(calls), 50)
        barrier = threading.Barrier(len(calls))
        results = [None] * len(calls)

        def run(index):
            method, path, body, token = calls[index]
            barrier.wait()
            started = time.monotonic()
            status, _ = self.service.call(method, path, body, token, timeout=5)
            results[index] = (status, time.monotonic() - started, path)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        slowest = max(results, key=lambda r: r[1])
        print(f"\n50 in flight: slowest {slowest[1]:.3f} s ({slowest[2]})")
        for status, took, path in results:
            self.assertIn(status, (200, 201), path)
            self.assertLess(took, LIMIT, path)
        plan = self.service.call("POST", "/plans", {"day": 2, "slots": 1000}, OPS)
        self.assertEqual(plan[1]["error"]["code"], "already_planned")



# --- an adversarial plan for rule 4 (stage 3 DW7) -------------------------------------------

def adversarial_document(deployments: int = 300) -> dict:
    """Requirements built to make closing sets hard to find, in wren, on deployments that
    each run their own versions: a fan-out (libz pinned by twenty holders, so closing libz
    moves all twenty-one), a chain of twelve whose top cannot follow (so no set closes its
    bottom), a two-package cycle that only moves together, and a diamond."""
    rng = random.Random(11)

    def v(j):
        return f"1.{j}.0"

    def need(package, bounds=(None, None)):
        return {"package": package, "range": {"introduced": bounds[0], "fixed": bounds[1]}}

    body = {"teams": [{"team_id": f"t{i}", "token": f"test-team-{i}"} for i in range(10)],
            "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 10}",
                             "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
                            for i in range(deployments)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    events = [reset_event(body)]
    old, new = (None, v(5)), (v(5), None)
    for j in range(10):
        pin = old if j < 5 else new

        def release(package, requires):
            events.append({"type": "release", "ecosystem": "wren", "package": package,
                           "version": v(j), "day": 0, "requires": requires})  # pylint: disable=cell-var-from-loop
        release("libz", [])
        for h in range(20):
            release(f"h{h}", [need("libz", pin)])
        for c in range(11):
            release(f"c{c}", [need(f"c{c + 1}", pin)] + ([need("gone")] if c == 0 and j >= 5
                                                         else []))
        release("c11", [])
        release("x", [need("y", (v(j), v(j + 1)))])
        release("y", [need("x", (v(j), v(j + 1)))])
        release("a", [need("b", pin), need("c", pin)])
        release("b", [need("d", pin)])
        release("c", [need("d", pin)])
        release("d", [])
    for n, (package, fixed) in enumerate((("libz", v(5)), ("c11", v(5)), ("x", v(3)),
                                          ("d", v(5)), ("h3", v(2)))):
        events.append({"type": "advisory", "advisory_id": f"ADV{n}", "ecosystem": "wren",
                       "package": package, "ranges": [{"introduced": None, "fixed": fixed}],
                       "severity": 50 + 10 * n, "likelihood": 500, "day": 0})
    names = (["libz"] + [f"h{h}" for h in range(20)] + [f"c{c}" for c in range(12)] +
             ["x", "y", "a", "b", "c", "d"])
    for i in range(deployments):
        events.append({"type": "scan", "deployment_id": f"d{i:03}", "day": 1, "packages": [
            {"ecosystem": "wren", "package": p,
             "version": v(0 if p in ("x", "y") else rng.randint(0, 2))} for p in names]})
    state = State.from_reset(events[0])
    for event in events[1:]:
        state.apply(event)
    return transfer.export(events, state, [])


class AdversarialLoad(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.service = Service()
        cls.document = adversarial_document()

    @classmethod
    def tearDownClass(cls):
        cls.service.stop()

    def test_50_in_flight_with_an_adversarial_plan(self):
        self.assertEqual(self.service.call("POST", "/_test/import", self.document,
                                           timeout=10)[0], 204)
        calls = [("POST", "/plans", {"day": 2, "slots": 1000}, OPS)]
        calls += [("GET", "/exposures?limit=500" + ("&as_of=1" if i % 2 else ""), None, OPS)
                  for i in range(15)]
        calls += [("GET", "/summary" + ("?as_of=1" if i % 2 else ""), None, OPS)
                  for i in range(14)]
        calls += [("GET", f"/deployments/d{i:03}?as_of={i % 2}", None, OPS) for i in range(10)]
        calls += [("POST", "/releases", {"ecosystem": "crane", "package": "pkg-new",
                                         "version": f"1.{i}-1", "day": 2}, FEED)
                  for i in range(10)]
        self.assertEqual(len(calls), 50)
        barrier = threading.Barrier(len(calls))
        results = [None] * len(calls)

        def run(index):
            method, path, body, token = calls[index]
            barrier.wait()
            started = time.monotonic()
            status, answer = self.service.call(method, path, body, token, timeout=10)
            results[index] = (status, time.monotonic() - started, path, answer)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        slowest = max(results, key=lambda r: r[1])
        print(f"\nadversarial, 50 in flight: slowest {slowest[1]:.3f} s ({slowest[2]})")
        for status, took, path, _ in results:
            self.assertIn(status, (200, 201), path)
            self.assertLess(took, LIMIT, path)
        upgrades = results[0][3]["plan"]["upgrades"]
        # the cycle moves as a pair, and no set closes the chain's bottom
        self.assertFalse(any(u["package"] == "c11" for u in upgrades))
        self.assertTrue(any(u["package"] == "x" for u in upgrades))


# --- stage 4: reads of what was known and late scans among the burst ------------------------

def revised_document(days: int = 16) -> dict:
    """The worst-case fleet carried on to day `days - 1`: each day rescans thirty
    deployments, some of them late, amends and withdraws advisories, flags exploits found late
    and accepts risk. So reads with `known` cut a long log, and a late scan rebuilds weeks."""
    document = worst_case_document()
    events = document["body"]["events"]
    rng = random.Random(13)
    packages = [f"pkg-{i}" for i in range(PACKAGES)]
    state = State.from_reset(events[0])
    for event in events[1:]:
        state.apply(event)
    advisories = sorted(state.advisories)
    added = []
    for day in range(3, days):
        for i in rng.sample(range(DEPLOYMENTS), 30):
            running = sorted(rng.sample(packages, PER_DEPLOYMENT))
            added.append({"type": "scan", "deployment_id": f"d{i:03}",
                          "day": max(3, day - rng.choice([0, 0, 1, 4, 9])),
                          "packages": [{"ecosystem": e, "package": p,
                                        "version": spelled(e, rng.randint(0, 9))}
                                       for e, p in sorted((eco_of(p), p) for p in running)]})
        for a in rng.sample(advisories, 6):
            added.append({"type": "amendment", "advisory_id": a,
                          "ecosystem": state.advisories[a]["ecosystem"], "day": day,
                          "severity": rng.randint(0, 100)})
        added.append({"type": "withdrawal", "advisory_id": advisories.pop(), "day": day})
    for event in added:
        try:
            state.apply(event)
        except ApiError:
            continue        # a scan made stale, or an advisory withdrawn since: left out
        events.append(event)
    for (d, a) in rng.sample(sorted(state.open_pairs(state.deployments)), 200):
        event = {"type": "acceptance", "deployment_id": d, "advisory_id": a,
                 "until": days + rng.randint(0, 20), "day": days - 1}
        state.apply(event)
        events.append(event)
    return transfer.export(events, state, [])


class RevisedLoad(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.service = Service()
        cls.document = revised_document()

    @classmethod
    def tearDownClass(cls):
        cls.service.stop()

    def test_50_in_flight_with_known_reads_and_late_scans(self):
        started = time.monotonic()
        self.assertEqual(self.service.call("POST", "/_test/import", self.document,
                                           timeout=10)[0], 204)
        print(f"\nrevised document imported in {time.monotonic() - started:.2f} s")
        calls = [("POST", "/plans", {"day": 15, "slots": 1000}, OPS)]
        calls += [("GET", f"/exposures?limit=500&as_of={3 + i}&known={5 + i}", None, OPS)
                  for i in range(8)]
        calls += [("GET", f"/summary?as_of={2 + i}&known={8 + i}", None, OPS) for i in range(6)]
        calls += [("GET", "/exposures?limit=500" + ("&as_of=6" if i % 2 else ""), None, OPS)
                  for i in range(5)]
        calls += [("GET", "/summary" + ("?as_of=4" if i % 2 else ""), None, OPS)
                  for i in range(5)]
        calls += [("GET", f"/deployments/d{i:03}?as_of={i + 2}", None, OPS) for i in range(5)]
        calls += [("POST", f"/deployments/d{i:03}/scans", {"day": 15 - (i % 12), "packages": [
            {"ecosystem": eco_of("pkg-1"), "package": "pkg-1",
             "version": spelled(eco_of("pkg-1"), 20)}]}, SCANNER) for i in range(40, 50)]
        calls += [("POST", "/releases", {"ecosystem": "crane", "package": "pkg-new",
                                         "version": f"1.{i}-1", "day": 15}, FEED)
                  for i in range(10)]
        self.assertEqual(len(calls), 50)
        barrier = threading.Barrier(len(calls))
        results = [None] * len(calls)

        def run(index):
            method, path, body, token = calls[index]
            barrier.wait()
            began = time.monotonic()
            status, answer = self.service.call(method, path, body, token, timeout=10)
            results[index] = (status, time.monotonic() - began, path, answer)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        slowest = max(results, key=lambda r: r[1])
        print(f"revised, 50 in flight: slowest {slowest[1]:.3f} s ({slowest[2]}); "
              f"plan {results[0][1]:.3f} s")
        for status, took, path, answer in results:
            self.assertIn(status, (200, 201), (path, answer))
            self.assertLess(took, SPEC_LIMIT, path)


if __name__ == "__main__":
    unittest.main()
