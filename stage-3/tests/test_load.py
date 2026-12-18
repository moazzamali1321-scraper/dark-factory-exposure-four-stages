"""[R2, F2] Load at the §2 data volume: 50 requests in flight, a worst-case plan among them.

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
from app.state import State, reset_event
from support import FEED, OPS, SCANNER, Service

TEAMS, DEPLOYMENTS, PACKAGES, RELEASES_EACH, ADVISORIES_EACH, PER_DEPLOYMENT = \
    20, 300, 100, 30, 6, 30
LIMIT = 0.8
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
        calls += [("GET", "/exposures?limit=500", None, OPS)] * 10
        calls += [("GET", "/summary", None, OPS)] * 10
        calls += [("GET", f"/deployments/d{i:03}", None, OPS) for i in range(9)]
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


if __name__ == "__main__":
    unittest.main()
