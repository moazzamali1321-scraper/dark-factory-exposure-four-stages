"""Daily patch plans (spec §1 rules 3–4, §10, §11, §14).

`plan` chooses the upgrades. `check` holds any list of upgrades to rules 3 and 4; every plan
passes through it before it is recorded, including plans in an imported document.

Two policies:
- "baseline" is §14's starting policy, exactly as written.
- "horizon" (the default) values an upgrade by the loss it avoids until the deployment's next
  window. That is the sum of §11 weights over those days, counting a future overdue factor
  and the advisory's per-mille exploitation likelihood. It picks, per deployment and package,
  the newer release that avoids the most of that loss, net of the exposures it would open.
  A pair is only ever given a target that closes at least one open exposure. Whatever slots
  remain go to every other pair an upgrade could close, so rule 4 holds.

Speed: a package's released versions are cut into *segments*, runs of consecutive versions
inside exactly the same advisories. Every version in a segment closes and opens the same
exposures, so only the oldest usable version of each segment is ever a candidate target.
"""
from __future__ import annotations

import bisect
import os

from . import validate
from .errors import invalid

POLICY_ENV = "PLANNER"
HIGHEST = chr(0x10FFFF)
EXPLOITED_FACTOR = 10   # §11
OVERDUE_FACTOR = 5      # §11
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))   # §9


def _inside(at: tuple, parsed_ranges: list) -> bool:
    return any((low is None or at >= low) and (high is None or at < high)
               for low, high in parsed_ranges)


def windowed(deployment: dict, day: int) -> bool:
    """§3: day `d` is in the windows when `d mod 7` is one of them."""
    return day % 7 in deployment["windows"]


# --- segments --------------------------------------------------------------------------

def segments(state, package: str) -> list:
    """[(first version index, frozenset of advisory ids containing those versions)], cached
    on the state until a release or advisory of the package changes it."""
    cached = state.segments.get(package)
    if cached is not None:
        return cached
    versions = state.versions.get(package, [])
    advisory_ids = state.advisories_by_package.get(package, ())
    out = []
    for index, (at, _) in enumerate(versions):
        members = frozenset(a for a in advisory_ids
                            if _inside(at, state.advisories[a]["parsed"]))
        if not out or out[-1][1] != members:
            out.append((index, members))
    state.segments[package] = out
    return out


def options(state, package: str, running: str, held: frozenset) -> list:
    """Upgrade targets for a deployment running `running` of `package` and exposed to the
    advisories `held`: [(version text, closed ids, opened ids)], oldest first, one per
    segment of newer versions. Cached with the package's segments."""
    cache = state.option_cache.setdefault(package, {})
    found = cache.get((running, held))
    if found is not None:
        return found
    versions = state.versions.get(package, [])
    first_newer = bisect.bisect_right(versions, (validate.parse_version(running), HIGHEST))
    cut = segments(state, package)
    out = []
    for k, (start, members) in enumerate(cut):
        end = cut[k + 1][0] if k + 1 < len(cut) else len(versions)
        if end <= first_newer:
            continue
        target = versions[max(start, first_newer)][1]
        out.append((target, held - members, members - held))
    cache[(running, held)] = out
    return out


def _pairs(state, day: int) -> dict:
    """(deployment_id, package) -> frozenset of open advisory ids, on deployments windowed
    on `day`, in deployment then package order."""
    pairs: dict = {}
    for deployment_id in sorted(state.deployments):
        if not windowed(state.deployments[deployment_id], day):
            continue
        for advisory_id, exposure in state.open[deployment_id].items():
            pairs.setdefault((deployment_id, exposure["package"]), set()).add(advisory_id)
    return {pair: frozenset(ids) for pair, ids in sorted(pairs.items())}


def _running(state, deployment_id: str, package: str) -> str:
    return state.deployments[deployment_id]["packages"][package]


# --- weights ---------------------------------------------------------------------------

def weight(state, deployment_id: str, advisory_id: str, day: int) -> int:
    """§11: an open exposure's weight on `day`."""
    advisory = state.advisories[advisory_id]
    due = state.open[deployment_id][advisory_id]["fix_by"]
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return (state.deployments[deployment_id]["criticality"] * advisory["severity"]
            * (EXPLOITED_FACTOR if exploited else 1) * (OVERDUE_FACTOR if day > due else 1))


def _gap(deployment: dict, day: int) -> int:
    """Days until the deployment's next window after `day` (1 to 7)."""
    return next(k for k in range(1, 8) if (day + k) % 7 in deployment["windows"])


def _exploit_factor(advisory: dict, day: int) -> float:
    """§11's exploited factor on `day`; for an advisory not yet flagged, its expectation
    from the per-mille likelihood."""
    if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
        return EXPLOITED_FACTOR
    return 1 + (EXPLOITED_FACTOR - 1) * advisory["likelihood"] / 1000


def _loss(criticality: int, advisory: dict, due: int, day: int, gap: int) -> float:
    """Expected §11 loss of an exposure held from `day` for `gap` days: days `day + k`
    with `day + k > due` carry the overdue factor."""
    on_time = min(gap, max(0, due - day + 1))
    return (criticality * advisory["severity"] * _exploit_factor(advisory, day)
            * (on_time + (gap - on_time) * OVERDUE_FACTOR))


def _fix_by(day: int, severity: int) -> int:
    return day + next(days for floor, days in FIX_BANDS if severity >= floor)


# --- §14, the starting policy ----------------------------------------------------------

def _baseline(state, day: int, slots: int) -> list[dict]:
    listed = []
    for (deployment_id, package), held in _pairs(state, day).items():
        choices = options(state, package, _running(state, deployment_id, package), held)
        for advisory_id in held:
            closer = next((target for target, closed, _ in choices if advisory_id in closed),
                          None)
            if closer is not None:
                listed.append((-weight(state, deployment_id, advisory_id, day), deployment_id,
                               advisory_id, package, closer))
    listed.sort()
    upgrades, done = [], set()
    for _, deployment_id, _, package, closer in listed:
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) not in done:
            done.add((deployment_id, package))
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": closer})
    return upgrades


# --- the horizon policy ----------------------------------------------------------------

def _best_target(state, deployment_id: str, package: str, held: frozenset, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 opening: dict):
    """(expected loss avoided, version) of the best target for one pair, or None when no
    newer release closes any of its open exposures."""
    deployment = state.deployments[deployment_id]
    criticality, gap = deployment["criticality"], _gap(deployment, day)
    open_here = state.open[deployment_id]
    choices = options(state, package, deployment["packages"][package], held)
    if not any(closed for _, closed, _ in choices):
        return None
    avoided = {a: _loss(criticality, state.advisories[a], open_here[a]["fix_by"], day, gap)
               for a in held}
    best = None
    for target, closed, opened in choices:
        if not closed:
            continue
        net = sum(avoided[a] for a in closed)
        for a in opened:
            if (a, criticality, gap) not in opening:
                opening[(a, criticality, gap)] = _loss(
                    criticality, state.advisories[a],
                    _fix_by(day, state.advisories[a]["severity"]), day, gap)
            net -= opening[(a, criticality, gap)]
        if best is None or net > best[0]:
            best = (net, target)
    return best


def _horizon(state, day: int, slots: int) -> list[dict]:
    ranked, opening = [], {}
    for (deployment_id, package), held in _pairs(state, day).items():
        best = _best_target(state, deployment_id, package, held, day, opening)
        if best is not None:
            ranked.append((-best[0], deployment_id, package, best[1]))
    ranked.sort()
    return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in ranked[:slots]]


POLICIES = {"baseline": _baseline, "horizon": _horizon}


def policy_name() -> str:
    name = os.environ.get(POLICY_ENV, "horizon")
    return name if name in POLICIES else "horizon"


def plan(state, day: int, slots: int) -> list[dict]:
    """The day's upgrades under the configured policy, held to rules 3 and 4."""
    upgrades = POLICIES[policy_name()](state, day, slots)
    upgrades = _complete(state, day, slots, upgrades)
    check(state, day, slots, upgrades)
    return upgrades


def _first_closer(state, deployment_id: str, package: str, held: frozenset):
    return next((target for target, closed, _ in
                 options(state, package, _running(state, deployment_id, package), held)
                 if closed), None)


def _complete(state, day: int, slots: int, upgrades: list) -> list:
    """Rule 4: while slots remain, add an upgrade for any pair one could close."""
    upgrades = list(upgrades)
    done = {(u["deployment_id"], u["package"]) for u in upgrades}
    for (deployment_id, package), held in _pairs(state, day).items():
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) in done:
            continue
        closer = _first_closer(state, deployment_id, package, held)
        if closer is not None:
            done.add((deployment_id, package))
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": closer})
    return upgrades


def check(state, day: int, slots: int, upgrades: list) -> None:
    """Rules 3 and 4 of §1 for a plan of `day`. Raises 422 on any breach."""
    if len(upgrades) > slots:
        raise invalid(f"a plan of {slots} slots makes {len(upgrades)} upgrades")
    done = set()
    for upgrade in upgrades:
        deployment_id, package = upgrade["deployment_id"], upgrade["package"]
        deployment = state.deployments.get(deployment_id)
        if deployment is None or not windowed(deployment, day):
            raise invalid(f"upgrade of {deployment_id} is outside its windows")
        running = deployment["packages"].get(package)
        if running is None:
            raise invalid(f"{deployment_id} does not run {package}")
        target = validate.parse_version(upgrade["version"])
        if upgrade["version"] not in state.releases.get(package, ()) or target is None or \
                not target > validate.parse_version(running):
            raise invalid(f"{package} {upgrade['version']} is not a released version newer "
                          f"than {running}")
        if (deployment_id, package) in done:
            raise invalid(f"{deployment_id} {package} is upgraded twice")
        done.add((deployment_id, package))
    if len(upgrades) < slots:
        for (deployment_id, package), held in _pairs(state, day).items():
            if (deployment_id, package) not in done and \
                    _first_closer(state, deployment_id, package, held) is not None:
                raise invalid(f"a plan leaves slots unused while {deployment_id} {package} "
                              f"could close an exposure")
