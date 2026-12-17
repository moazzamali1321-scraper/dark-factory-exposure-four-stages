"""Planner rules (spec §1 rules 3–4, §14), in process against `State`."""
from __future__ import annotations

import os
import random
import unittest
from unittest import mock

from app import planner
from app.errors import ApiError
from app.state import State, token_hash


def state_with(deployments, releases, advisories, scans, day=0):
    """A state built by applying events, exactly as requests do."""
    state = State.from_reset({
        "type": "reset", "teams": [{"team_id": "t1", "token_hash": token_hash("tt")}],
        "deployments": [{"deployment_id": d, "team_id": "t1", "criticality": c,
                         "windows": w} for d, c, w in deployments],
        "feed": token_hash("f"), "scanner": token_hash("s"), "ops": token_hash("o")})
    for package, version in releases:
        state.apply({"type": "release", "package": package, "version": version, "day": day})
    for advisory_id, package, ranges, severity in advisories:
        state.apply({"type": "advisory", "advisory_id": advisory_id, "package": package,
                     "ranges": [{"introduced": i, "fixed": f} for i, f in ranges],
                     "severity": severity, "likelihood": 0, "day": day})
    for deployment_id, running in scans:
        state.apply({"type": "scan", "deployment_id": deployment_id, "day": day,
                     "packages": [{"package": p, "version": v}
                                  for p, v in sorted(running.items())]})
    return state


ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


class Baseline(unittest.TestCase):
    def test_follows_section_14(self):
        state = state_with(
            [("d1", 1, ALL_DAYS), ("d2", 5, ALL_DAYS), ("d3", 5, [3])],
            [("libz", v) for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0")],
            [("A1", "libz", [("1.0.0", "1.1.0")], 50), ("A2", "libz", [("1.0.0", "1.2.0")], 90)],
            [("d1", {"libz": "1.0.0"}), ("d2", {"libz": "1.0.0"}), ("d3", {"libz": "1.0.0"})])
        with mock.patch.dict(os.environ, {"PLANNER": "baseline"}):
            upgrades = planner.plan(state, 0, 2)
        # heaviest first: d2's A2 (5*90) -> oldest version outside A2's range is 1.2.0
        self.assertEqual(upgrades, [{"deployment_id": "d2", "package": "libz", "version": "1.2.0"},
                                    {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])


class Horizon(unittest.TestCase):
    def test_prefers_a_target_that_closes_more(self):
        # 1.1.0 closes A1 but stays in A2; 1.2.0 closes both
        state = state_with(
            [("d1", 3, ALL_DAYS)],
            [("libz", v) for v in ("1.0.0", "1.1.0", "1.2.0")],
            [("A1", "libz", [("1.0.0", "1.1.0")], 80), ("A2", "libz", [("1.0.0", "1.2.0")], 50)],
            [("d1", {"libz": "1.0.0"})])
        self.assertEqual(planner.plan(state, 0, 1)[0]["version"], "1.2.0")

    def test_avoids_a_target_that_opens_a_heavier_exposure(self):
        # 1.1.0 closes A1 but opens A3 (heavier); 1.2.0 closes A1 and opens nothing
        state = state_with(
            [("d1", 3, ALL_DAYS)],
            [("libz", v) for v in ("1.0.0", "1.1.0", "1.2.0")],
            [("A1", "libz", [("1.0.0", "1.1.0")], 40), ("A3", "libz", [("1.1.0", "1.2.0")], 95)],
            [("d1", {"libz": "1.0.0"})])
        self.assertEqual(planner.plan(state, 0, 1)[0]["version"], "1.2.0")

    def test_never_picks_a_target_that_closes_nothing(self):
        # every newer version stays inside A1: nothing can close it
        state = state_with(
            [("d1", 3, ALL_DAYS)], [("libz", v) for v in ("1.0.0", "1.1.0")],
            [("A1", "libz", [(None, None)], 90)], [("d1", {"libz": "1.0.0"})])
        self.assertEqual(planner.plan(state, 0, 5), [])

    def test_rare_windows_go_first(self):
        # equal weight today; d2 can next patch only in 7 days
        state = state_with(
            [("d1", 3, ALL_DAYS), ("d2", 3, [0])],
            [("libz", v) for v in ("1.0.0", "1.1.0")],
            [("A1", "libz", [("1.0.0", "1.1.0")], 50)],
            [("d1", {"libz": "1.0.0"}), ("d2", {"libz": "1.0.0"})])
        self.assertEqual([u["deployment_id"] for u in planner.plan(state, 0, 1)], ["d2"])


class Rules(unittest.TestCase):
    def random_state(self, seed):
        rng = random.Random(seed)
        packages = [f"p{i}" for i in range(6)]
        releases = [(p, f"1.{m}.0") for p in packages for m in range(rng.randint(1, 6))]
        advisories = []
        for n in range(15):
            p = rng.choice(packages)
            lo = rng.randint(0, 3)
            hi = lo + rng.randint(1, 4)
            advisories.append((f"A{n}", p, [(f"1.{lo}.0" if rng.random() < .8 else None,
                                             f"1.{hi}.0" if rng.random() < .8 else None)],
                               rng.randint(0, 100)))
        deployments = [(f"d{i}", rng.randint(1, 5), sorted(rng.sample(range(7),
                                                                      rng.randint(1, 3))))
                       for i in range(8)]
        released = {}
        for p, v in releases:
            released.setdefault(p, []).append(v)
        scans = [(d, {p: rng.choice(released[p]) for p in rng.sample(packages, 3)})
                 for d, _, _ in deployments]
        return state_with(deployments, releases, advisories, scans)

    def test_rules_3_and_4_hold_for_both_policies(self):
        for seed in range(60):
            state = self.random_state(seed)
            for policy in ("baseline", "horizon"):
                for day in range(7):
                    for slots in (0, 1, 3, 50):
                        with mock.patch.dict(os.environ, {"PLANNER": policy}):
                            upgrades = planner.plan(state, day, slots)
                        planner.check(state, day, slots, upgrades)   # raises on a breach
                        for u in upgrades:
                            running = state.deployments[u["deployment_id"]]["packages"]
                            self.assertIn(u["package"], running)

    def test_check_rejects_breaches(self):
        state = state_with(
            [("d1", 3, [0]), ("d2", 3, [1])], [("libz", v) for v in ("1.0.0", "1.1.0")],
            [("A1", "libz", [("1.0.0", "1.1.0")], 50)],
            [("d1", {"libz": "1.0.0"}), ("d2", {"libz": "1.0.0"})])
        good = {"deployment_id": "d1", "package": "libz", "version": "1.1.0"}
        planner.check(state, 0, 1, [good])
        for day, slots, upgrades in [
                (0, 0, [good]),                                              # over slots
                (0, 2, [good, good]),                                        # twice
                (0, 1, [{**good, "deployment_id": "d2"}]),                   # outside window
                (0, 1, [{**good, "version": "1.0.0"}]),                      # not newer
                (0, 1, [{**good, "version": "9.0.0"}]),                      # not released
                (0, 1, [{**good, "package": "libq"}]),                       # not run
                (0, 1, [])]:                                                 # rule 4
            with self.assertRaises(ApiError):
                planner.check(state, day, slots, upgrades)


if __name__ == "__main__":
    unittest.main()
