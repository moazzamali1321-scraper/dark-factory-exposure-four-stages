"""Planner rules (spec §1 rules 3–4, §14; stage 3 "Plans" and "A starting policy"), in
process against `State`."""
from __future__ import annotations

import itertools
import os
import random
import unittest
from unittest import mock

from app import planner
from app.errors import ApiError
from app.state import State, token_hash
from app.versions import key


def split(package: str) -> tuple:
    """"libz" is plain libz; "wren/libz" is libz in wren."""
    eco, _, name = package.rpartition("/")
    return eco or "plain", name


def state_with(deployments, releases, advisories, scans, day=0):
    """A state built by applying events, exactly as requests do. Packages are written as in
    `split`; a release is (package, version) or (package, version, [(required package,
    (introduced, fixed))])."""
    state = State.from_reset({
        "type": "reset", "teams": [{"team_id": "t1", "token_hash": token_hash("tt")}],
        "deployments": [{"deployment_id": d, "team_id": "t1", "criticality": c,
                         "windows": w} for d, c, w in deployments],
        "feed": token_hash("f"), "scanner": token_hash("s"), "ops": token_hash("o")})
    for package, version, *wanted in releases:
        eco, name = split(package)
        event = {"type": "release", "ecosystem": eco, "package": name, "version": version,
                 "day": day}
        if wanted and wanted[0]:
            event["requires"] = [{"package": split(dep)[1],
                                  "range": {"introduced": lo, "fixed": hi}}
                                 for dep, (lo, hi) in wanted[0]]
        state.apply(event)
    for advisory_id, package, ranges, severity in advisories:
        eco, name = split(package)
        state.apply({"type": "advisory", "advisory_id": advisory_id, "ecosystem": eco,
                     "package": name,
                     "ranges": [{"introduced": i, "fixed": f} for i, f in ranges],
                     "severity": severity, "likelihood": 0, "day": day})
    for deployment_id, running in scans:
        state.apply({"type": "scan", "deployment_id": deployment_id, "day": day,
                     "packages": [{"ecosystem": split(p)[0], "package": split(p)[1],
                                   "version": v}
                                  for p, v in sorted(running.items(),
                                                     key=lambda pv: split(pv[0]))]})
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
        self.assertEqual(upgrades, [
            {"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "1.2.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])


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
                            self.assertIn((u["ecosystem"], u["package"]), running)

    def test_check_rejects_breaches(self):
        state = state_with(
            [("d1", 3, [0]), ("d2", 3, [1])], [("libz", v) for v in ("1.0.0", "1.1.0")],
            [("A1", "libz", [("1.0.0", "1.1.0")], 50)],
            [("d1", {"libz": "1.0.0"}), ("d2", {"libz": "1.0.0"})])
        good = {"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                "version": "1.1.0"}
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



# --- stage 2: slots, yanks, freezes ---------------------------------------------------------

class Slots(unittest.TestCase):
    def test_upgrades_to_one_version_share_a_slot(self):
        # the spec's example: heron libz 2.0 on d1..d3 is one slot, 2.1 on d4 a second,
        # crane libz 2.0 a third
        u = [{"deployment_id": d, "ecosystem": "heron", "package": "libz", "version": "2.0"}
             for d in ("d1", "d2", "d3")]
        u += [{"deployment_id": "d4", "ecosystem": "heron", "package": "libz", "version": "2.1"},
              {"deployment_id": "d1", "ecosystem": "crane", "package": "libz", "version": "2.0"}]
        self.assertEqual(planner.slots_taken(u[:3]), 1)
        self.assertEqual(planner.slots_taken(u), 3)
        # the same version written another way is the same slot
        same = {"deployment_id": "d5", "ecosystem": "heron", "package": "libz",
                "version": "2.0.0"}
        self.assertEqual(planner.slots_taken(u[:3] + [same]), 1)
        plain = [{"deployment_id": d, "ecosystem": "plain", "package": "libz",
                  "version": "2.0.0"} for d in ("d1", "d2")]
        self.assertEqual(planner.slots_taken(plain), 2)

    def test_one_slot_upgrades_every_deployment_to_a_shared_version(self):
        deployments = [(f"d{i}", 3, ALL_DAYS) for i in range(4)]
        state = state_with(
            deployments, [("crane/libz", v) for v in ("1.0-1", "1.1-1")],
            [("A1", "crane/libz", [("1.0-1", "1.1-1")], 80)],
            [(d, {"crane/libz": "1.0-1"}) for d, _, _ in deployments])
        for policy in ("baseline", "horizon"):
            with mock.patch.dict(os.environ, {"PLANNER": policy}):
                upgrades = planner.plan(state, 0, 1)
            planner.check(state, 0, 1, upgrades)
            self.assertEqual(sorted(u["deployment_id"] for u in upgrades),
                             ["d0", "d1", "d2", "d3"], policy)

    def test_rule_4_counts_slots(self):
        state = state_with(
            [("d1", 3, ALL_DAYS), ("d2", 3, ALL_DAYS)],
            [("wren/libz", v) for v in ("1.0.0", "1.1.0")],
            [("A1", "wren/libz", [("1.0.0", "1.1.0")], 80)],
            [("d1", {"wren/libz": "1.0.0"}), ("d2", {"wren/libz": "1.0.0"})])
        one = {"deployment_id": "d1", "ecosystem": "wren", "package": "libz",
               "version": "1.1.0"}
        # one slot used of two, and d2 could still join or take a slot
        with self.assertRaises(ApiError):
            planner.check(state, 0, 2, [one])
        planner.check(state, 0, 2, [one, {**one, "deployment_id": "d2"}])
        planner.check(state, 0, 1, [one])     # every slot used: no obligation

    def test_frozen_deployments_and_yanked_releases_are_never_planned(self):
        state = state_with(
            [("d1", 3, ALL_DAYS), ("d2", 3, ALL_DAYS)],
            [("heron/libz", v) for v in ("1.0", "1.1", "1.2")],
            [("A1", "heron/libz", [("1.0", "1.1")], 80)],
            [("d1", {"heron/libz": "1.0"}), ("d2", {"heron/libz": "1.0"})])
        state.apply({"type": "yank", "ecosystem": "heron", "package": "libz",
                     "version": "1.1.0", "day": 1})
        state.apply({"type": "freeze", "deployment_id": "d2", "from": 2, "until": 3, "day": 1})
        for policy in ("baseline", "horizon"):
            with mock.patch.dict(os.environ, {"PLANNER": policy}):
                upgrades = planner.plan(state, 2, 5)
            planner.check(state, 2, 5, upgrades)
            self.assertEqual(upgrades, [{"deployment_id": "d1", "ecosystem": "heron",
                                         "package": "libz", "version": "1.2"}], policy)
        good = {"deployment_id": "d1", "ecosystem": "heron", "package": "libz",
                "version": "1.2"}
        for bad in ({**good, "version": "1.1"},                       # yanked
                    {**good, "deployment_id": "d2"},                  # frozen on day 2
                    {**good, "version": "1.2.0"}):                    # not as released
            with self.assertRaises(ApiError):
                planner.check(state, 2, 5, [good, bad] if bad["deployment_id"] != "d1"
                              else [bad])
        with mock.patch.dict(os.environ, {"PLANNER": "horizon"}):
            self.assertEqual(len(planner.plan(state, 4, 5)), 2)     # the freeze is over


ECOS = {"plain": lambda m: f"1.{m}.0", "wren": lambda m: f"1.{m}.0-rc.1" if m % 3 == 1
        else f"1.{m}.0", "heron": lambda m: f"1.{m}", "crane": lambda m: f"1.{m}-1"}


def random_world(seed, requiring=True):
    """A fleet over the four ecosystems with yanks, freezes and (stage 3) requirements
    between the three packages of each ecosystem: chains, diamonds and cycles."""
    rng = random.Random(seed)
    packages = [f"{eco}/p{i}" for i, eco in enumerate(list(ECOS) * 3)]
    family = {eco: [p for p in packages if p.startswith(eco + "/")] for eco in ECOS}
    releases = []
    for p in packages:
        eco = p.split("/")[0]
        spell = ECOS[eco]
        for m in range(rng.randint(2, 6)):
            wanted = []
            if requiring and rng.random() < .5:
                for dep in rng.sample([q for q in family[eco] if q != p], rng.randint(1, 2)):
                    lo = rng.randint(0, 3)
                    wanted.append((dep, (spell(lo) if rng.random() < .7 else None,
                                         spell(lo + rng.randint(1, 3))
                                         if rng.random() < .7 else None)))
            releases.append((p, spell(m), wanted))
    advisories = []
    for n in range(14):
        p = rng.choice(packages)
        spell = ECOS[p.split("/")[0]]
        lo = rng.randint(0, 3)
        hi = lo + rng.randint(1, 4)
        advisories.append((f"A{n}", p, [(spell(lo) if rng.random() < .8 else None,
                                         spell(hi) if rng.random() < .8 else None)],
                           rng.randint(0, 100)))
    deployments = [(f"d{i}", rng.randint(1, 5), sorted(rng.sample(range(7),
                                                                  rng.randint(1, 4))))
                   for i in range(10)]
    released = {}
    for p, v, _ in releases:
        released.setdefault(p, []).append(v)
    scans = []
    for d, _, _ in deployments:
        run = [p for eco in rng.sample(list(ECOS), 2) for p in family[eco]]
        scans.append((d, {p: rng.choice(released[p][:3]) for p in run}))
    state = state_with(deployments, releases, advisories, scans)
    for p, v, _ in rng.sample(releases, 3):
        eco, name = split(p)
        state.apply({"type": "yank", "ecosystem": eco, "package": name, "version": v,
                     "day": 0})
    for d, _, _ in rng.sample(deployments, 2):
        start = rng.randint(0, 3)
        state.apply({"type": "freeze", "deployment_id": d, "from": start,
                     "until": start + rng.randint(0, 3), "day": 0})
    return state


# --- references, written from the spec's words without the planner's machinery -----------

def ref_inside(eco, text, wanted):
    at = key(eco, text)
    return (wanted["introduced"] is None or at >= key(eco, wanted["introduced"])) and \
        (wanted["fixed"] is None or at < key(eco, wanted["fixed"]))


def ref_broken(state, deployment_id, upgrades) -> bool:
    """Stage 3 rule 3, third sentence: once the deployment's upgrades are carried out, is a
    requirement of or on an upgraded package not holding?"""
    running = dict(state.deployments[deployment_id]["packages"])
    moved = set()
    for u in upgrades:
        if u["deployment_id"] == deployment_id:
            pkg = (u["ecosystem"], u["package"])
            running[pkg] = u["version"]
            moved.add(pkg)
    for holder, text in running.items():
        release = state.release_of(holder, text)
        for wanted in (release["requires"] if release is not None else ()):
            dep = (holder[0], wanted["package"])
            if (holder in moved or dep in moved) and (
                    dep not in running or not ref_inside(dep[0], running[dep],
                                                         wanted["range"])):
                return True
    return False


def ref_parts(state, day):
    def plannable(d):
        deployment = state.deployments[d]
        return day % 7 in deployment["windows"] and not any(
            a <= day <= b for a, b in deployment["freezes"])

    def released(pkg):
        return sorted((at, r["version"]) for at, r in state.releases.get(pkg, {}).items()
                      if r["yanked"] is None)

    def closes(advisory_id, at):
        return not any((lo is None or at >= lo) and (hi is None or at < hi)
                       for lo, hi in state.advisories[advisory_id]["parsed"])

    def newer(d, pkg):
        running = key(pkg[0], state.deployments[d]["packages"][pkg])
        return [(at, text) for at, text in released(pkg) if at > running]

    listed = []
    for d in state.deployments:
        if not plannable(d):
            continue
        for a, e in state.open[d].items():
            pkg = (e["ecosystem"], e["package"])
            if any(closes(a, at) for at, _ in newer(d, pkg)):
                listed.append((-planner.weight(state, d, a, day), d, a, pkg))
    listed.sort()
    return listed, newer, closes


def reference_starting(state, day, slots):
    """Stage 3's starting policy straight from its words, slowly: whole walks down the
    list, each exposure given the oldest closing version rule 3 allows; a walk that adds
    nothing is followed by the fewest-upgrade set of the first exposure one closes."""
    listed, newer, closes = ref_parts(state, day)
    upgrades = []

    def moved(d, pkg):
        return any((u["deployment_id"], (u["ecosystem"], u["package"])) == (d, pkg)
                   for u in upgrades)

    while True:
        added = False
        for _, d, a, pkg in listed:
            if moved(d, pkg):
                continue
            for at, text in newer(d, pkg):
                if not closes(a, at):
                    continue
                candidate = upgrades + [{"deployment_id": d, "ecosystem": pkg[0],
                                         "package": pkg[1], "version": text}]
                if planner.slots_taken(candidate) <= slots and \
                        not ref_broken(state, d, candidate):
                    upgrades, added = candidate, True
                    break
        if added:
            continue
        for _, d, a, pkg in listed:
            if moved(d, pkg):
                continue
            ctx = planner.Ctx(state, day)
            found = planner.closing(ctx, planner._rebuild(ctx, slots, upgrades),  # pylint: disable=protected-access
                                    d, a, pkg, fewest=True)
            if found:
                upgrades = upgrades + [{"deployment_id": d, "ecosystem": p[0],
                                        "package": p[1], "version": text}
                                       for p, _, text in found]
                break
        else:
            return upgrades


def brute_fewest(state, day, slots, upgrades, d, a, pkg):
    """The fewest upgrades in any set of `d` that rule 3 lets join `upgrades` together and
    that moves `pkg` to a version closing `a`, by trying every set; None if none."""
    _, newer, closes = ref_parts(state, day)
    fixed = {(u["ecosystem"], u["package"]) for u in upgrades if u["deployment_id"] == d}
    others = [p for p in state.deployments[d]["packages"] if p not in fixed and p != pkg]
    firsts = [t for at, t in newer(d, pkg) if closes(a, at)]
    for size in range(len(others) + 1):                 # by size: the first found is fewest
        for picked in itertools.combinations(others, size):
            for first in firsts:
                for combo in itertools.product(*[[t for _, t in newer(d, p)] for p in picked]):
                    chosen = [(pkg, first)] + list(zip(picked, combo))
                    candidate = upgrades + [{"deployment_id": d, "ecosystem": p[0],
                                             "package": p[1], "version": t}
                                            for p, t in chosen]
                    if planner.slots_taken(candidate) <= slots and \
                            not ref_broken(state, d, candidate):
                        return size + 1
    return None


class StartingPolicy(unittest.TestCase):
    def test_the_baseline_is_the_starting_policy_exactly(self):
        for seed in range(30):
            state = random_world(seed)
            for day in range(7):
                for slots in (0, 1, 2, 4, 50, 1000):
                    with mock.patch.dict(os.environ, {"PLANNER": "baseline"}):
                        got = planner.plan(state, day, slots)
                    want = reference_starting(state, day, slots)
                    self.assertEqual(got, want, (seed, day, slots))

    def test_rules_hold_in_four_ecosystems_with_yanks_freezes_and_requirements(self):
        for seed in range(30):
            state = random_world(seed)
            for policy in ("baseline", "horizon"):
                for day in range(7):
                    for slots in (0, 1, 2, 4, 50):
                        with mock.patch.dict(os.environ, {"PLANNER": policy}):
                            upgrades = planner.plan(state, day, slots)
                        planner.check(state, day, slots, upgrades)   # raises on a breach
                        for d in {u["deployment_id"] for u in upgrades}:
                            self.assertFalse(ref_broken(state, d, upgrades),
                                             (seed, policy, day, slots, d))

    def test_the_horizon_plan_is_worth_at_least_the_baseline(self):
        for seed in range(30):
            state = random_world(seed)
            for day in range(7):
                for slots in (1, 2, 4):
                    pairs = planner._pairs(state, day)  # pylint: disable=protected-access
                    values = planner.Values(state, day)
                    with mock.patch.dict(os.environ, {"PLANNER": "horizon"}):
                        chosen = planner.plan(state, day, slots)
                    with mock.patch.dict(os.environ, {"PLANNER": "baseline"}):
                        floor = planner.plan(state, day, slots)
                    self.assertGreaterEqual(values.of_plan(chosen, pairs) + 1e-6,
                                            values.of_plan(floor, pairs), (seed, day, slots))


# --- stage 3: requirements and rule 4 ------------------------------------------------------

def spec_example():
    """The spec's example: libz, api and worker at 1.0.0; both clients require libz below
    1.1.0; an advisory covers libz below 1.1.0; api 2.0.0 needs libz 1.1.0 or newer and
    worker 2.0.0 libz from 1.1.0 up to 2.0.0."""
    below = ("libz", (None, "1.1.0"))
    return state_with(
        [("d1", 3, ALL_DAYS)],
        [("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "2.0.0"),
         ("api", "1.0.0", [below]), ("api", "2.0.0", [("libz", ("1.1.0", None))]),
         ("worker", "1.0.0", [below]), ("worker", "2.0.0", [("libz", ("1.1.0", "2.0.0"))])],
        [("A1", "libz", [(None, "1.1.0")], 70)],
        [("d1", {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"})])


def up(package, version, deployment_id="d1"):
    eco, name = split(package)
    return {"deployment_id": deployment_id, "ecosystem": eco, "package": name,
            "version": version}


class Requirements(unittest.TestCase):
    def test_the_spec_example(self):
        state = spec_example()
        together = [up("libz", "1.1.0"), up("api", "2.0.0"), up("worker", "2.0.0")]
        planner.check(state, 0, 3, together)
        with self.assertRaises(ApiError):                   # three slots, a set closes it
            planner.check(state, 0, 3, [])
        planner.check(state, 0, 2, [])                      # two slots: no set fits
        for bad in ([up("libz", "1.1.0")],                                # api, worker break
                    [up("libz", "2.0.0"), up("api", "2.0.0"), up("worker", "2.0.0")]):
            with self.assertRaises(ApiError):
                planner.check(state, 0, 3, bad)
        for policy in ("baseline", "horizon"):
            with mock.patch.dict(os.environ, {"PLANNER": policy}):
                self.assertEqual(sorted(map(str, planner.plan(state, 0, 3))),
                                 sorted(map(str, together)), policy)
                self.assertEqual(planner.plan(state, 0, 2), [], policy)

    def test_a_requirement_between_packages_left_alone_is_not_examined(self):
        state = state_with(
            [("d1", 3, ALL_DAYS)],
            [("libz", "1.0.0"), ("api", "1.0.0", [("libz", ("2.0.0", None))]),
             ("other", "1.0.0"), ("other", "1.1.0")],
            [("A1", "other", [(None, "1.1.0")], 70)],
            [("d1", {"libz": "1.0.0", "api": "1.0.0", "other": "1.0.0"})])
        planner.check(state, 0, 1, [up("other", "1.1.0")])  # api's broken need is not ours

    def test_a_requirement_on_a_package_not_run_fails_when_examined(self):
        state = state_with(
            [("d1", 3, ALL_DAYS)],
            [("api", "1.0.0"), ("api", "2.0.0", [("libq", (None, None))])],
            [("A1", "api", [(None, "2.0.0")], 70)], [("d1", {"api": "1.0.0"})])
        with self.assertRaises(ApiError):
            planner.check(state, 0, 1, [up("api", "2.0.0")])
        planner.check(state, 0, 1, [])                      # nothing could close it

    def test_a_scan_with_build_metadata_runs_the_same_version_release(self):
        state = state_with(
            [("d1", 3, ALL_DAYS)],
            [("wren/libz", "1.0.0"), ("wren/libz", "1.1.0"),
             ("wren/api", "1.0.0", [("wren/libz", (None, "1.1.0"))])],
            [("A1", "wren/libz", [(None, "1.1.0")], 70)],
            [("d1", {"wren/libz": "1.0.0", "wren/api": "1.0.0+b7"})])
        with self.assertRaises(ApiError):                   # api 1.0.0+b7 needs libz < 1.1.0
            planner.check(state, 0, 1, [up("wren/libz", "1.1.0")])

    def test_closing_is_exact_and_fewest(self):
        for seed in range(25):
            state = random_world(seed)
            rng = random.Random(seed)
            for day in range(7):
                for slots in (1, 2, 3, 6):
                    with mock.patch.dict(os.environ, {"PLANNER": "baseline"}):
                        whole = planner.plan(state, day, slots)
                    keep = {u["deployment_id"] for u in whole if rng.random() < .5}
                    upgrades = [u for u in whole if u["deployment_id"] in keep]
                    ctx = planner.Ctx(state, day)
                    built = planner._rebuild(ctx, slots, upgrades)  # pylint: disable=protected-access
                    for _, d, a, pkg in ref_parts(state, day)[0]:
                        if pkg in built.moves.get(d, {}):
                            continue
                        want = brute_fewest(state, day, slots, upgrades, d, a, pkg)
                        exists = planner.closing(ctx, built, d, a, pkg)
                        fewest = planner.closing(ctx, built, d, a, pkg, fewest=True)
                        where = (seed, day, slots, d, a)
                        self.assertEqual(exists is None, want is None, where)
                        self.assertEqual(fewest is None, want is None, where)
                        if want is None:
                            continue
                        self.assertEqual(len(fewest), want, where)
                        for found in (exists, fewest):
                            extra = [up(f"{p[0]}/{p[1]}" if p[0] != "plain" else p[1], text, d)
                                     for p, _, text in found]
                            self.assertFalse(ref_broken(state, d, upgrades + extra), where)
                            self.assertLessEqual(planner.slots_taken(upgrades + extra), slots)
                            self.assertIn(pkg, [p for p, _, _ in found])


if __name__ == "__main__":
    unittest.main()
