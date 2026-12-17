"""Daily patch plans (spec §1 rules 3–4, §10, §11, §14; stage 2 "Plans", "Yanked releases",
"Freezes" and "A starting policy").

`plan` chooses the upgrades. `check` holds any list of upgrades to rules 3 and 4; every plan
passes through it before it is recorded, including plans in an imported document.

**Slots.** Upgrades of one wren, heron or crane package to the same version take one slot
together, on however many deployments; each plain upgrade takes a slot of its own. So an
upgrade that joins a group already in the plan costs no slot.

**Allowed (rule 3).** A deployment whose windows include the plan's day and that is not
frozen on it; a package it runs; a released, not yanked version newer than the one it runs;
one upgrade per deployment and package; at most `slots` slots.

Two policies:
- "baseline" is stage 2's starting policy, exactly as written.
- "horizon" (the default) values an upgrade by the loss it avoids until the deployment's next
  plannable day (§11 weights over those days, counting a future overdue factor and the
  advisory's per-mille exploitation likelihood). It fills slots greedily with the option of
  highest value: a plain upgrade, or a group of non-plain upgrades of one package to one
  version, valued over every deployment that gains from it. Upgrades that join a chosen group
  are free and are added while they gain. The plan returned is the better of the horizon plan
  and the baseline plan by that same value, so it is never below the starting policy by the
  model. Whatever slots remain go to any upgrade that would close an exposure, so rule 4
  holds.

Speed: a package's plannable (released, not yanked) versions are cut into *segments*, runs of
consecutive versions inside exactly the same advisories. Every version in a segment closes and
opens the same exposures, so only the oldest usable version of a segment is a candidate.
"""
from __future__ import annotations

import bisect
import os

from . import versions
from .errors import invalid

POLICY_ENV = "PLANNER"
HIGHEST = chr(0x10FFFF)
EXPLOITED_FACTOR = 10   # §11
OVERDUE_FACTOR = 5      # §11
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))   # §9
PLAIN = "plain"
LOOKAHEAD = 400         # days searched for a deployment's next plannable day


def _inside(at: tuple, parsed_ranges: list) -> bool:
    return any((low is None or at >= low) and (high is None or at < high)
               for low, high in parsed_ranges)


def windowed(deployment: dict, day: int) -> bool:
    """§3: day `d` is in the windows when `d mod 7` is one of them."""
    return day % 7 in deployment["windows"]


def plannable(state, deployment_id: str, day: int) -> bool:
    """Rule 3: the day is in the deployment's windows and the deployment is not frozen."""
    return windowed(state.deployments[deployment_id], day) and \
        not state.frozen(deployment_id, day)


def group_of(upgrade: dict) -> tuple:
    """The slot an upgrade takes: shared per non-plain package and version."""
    if upgrade["ecosystem"] == PLAIN:
        return ("plain", upgrade["deployment_id"], upgrade["package"])
    eco = upgrade["ecosystem"]
    return ("group", eco, upgrade["package"], versions.key(eco, upgrade["version"]))


def slots_taken(upgrades: list) -> int:
    return len({group_of(u) for u in upgrades})


def _upgrade(deployment_id: str, pkg: tuple, text: str) -> dict:
    return {"deployment_id": deployment_id, "ecosystem": pkg[0], "package": pkg[1],
            "version": text}


# --- segments --------------------------------------------------------------------------

def segments(state, pkg: tuple) -> list:
    """[(first target index, frozenset of advisory ids containing those versions)] over the
    package's plannable versions, cached until a release, yank or advisory changes them."""
    cached = state.segments.get(pkg)
    if cached is not None:
        return cached
    targets = state.targets.get(pkg, [])
    advisory_ids = state.advisories_by_package.get(pkg, ())
    out = []
    for index, (at, _) in enumerate(targets):
        members = frozenset(a for a in advisory_ids
                            if _inside(at, state.advisories[a]["parsed"]))
        if not out or out[-1][1] != members:
            out.append((index, members))
    state.segments[pkg] = out
    return out


def options(state, pkg: tuple, running: str) -> list:
    """Plannable versions newer than `running`: [(key, text, advisory ids containing it)],
    oldest first, one per segment. Cached with the package's segments."""
    cache = state.option_cache.setdefault(pkg, {})
    found = cache.get(running)
    if found is not None:
        return found
    targets = state.targets.get(pkg, [])
    first_newer = bisect.bisect_right(targets, (versions.key(pkg[0], running), HIGHEST))
    cut = segments(state, pkg)
    out = []
    for k, (start, members) in enumerate(cut):
        end = cut[k + 1][0] if k + 1 < len(cut) else len(targets)
        if end <= first_newer:
            continue
        at, text = targets[max(start, first_newer)]
        out.append((at, text, members))
    cache[running] = out
    return out


def closers(state, pkg: tuple, running: str, held: frozenset) -> list:
    """The options that close at least one of `held`: [(key, text, members, closed,
    opened)], oldest first. Cached with the package's segments, per (running, held): many
    deployments share both."""
    cache = state.option_cache.setdefault(pkg, {})
    found = cache.get((running, held))
    if found is None:
        found = cache[(running, held)] = [
            (at, text, members, held - members, members - held)
            for at, text, members in options(state, pkg, running) if not held <= members]
    return found


def members_of(state, pkg: tuple, at: tuple) -> frozenset:
    """The advisories of `pkg` whose ranges contain version key `at`."""
    return frozenset(a for a in state.advisories_by_package.get(pkg, ())
                     if _inside(at, state.advisories[a]["parsed"]))


def _pairs(state, day: int) -> dict:
    """(deployment_id, package) -> frozenset of open advisory ids, on deployments plannable
    on `day`, in deployment then package order. Cached until the next applied event, so a
    plan and its check share one."""
    cached = state.pair_cache
    if cached is not None and cached[0] == state.changes and cached[1] == day:
        return cached[2]
    pairs: dict = {}
    for deployment_id in sorted(state.deployments):
        if not plannable(state, deployment_id, day):
            continue
        for advisory_id, exposure in state.open[deployment_id].items():
            pkg = (exposure["ecosystem"], exposure["package"])
            pairs.setdefault((deployment_id, pkg), set()).add(advisory_id)
    found = {pair: frozenset(ids) for pair, ids in sorted(pairs.items())}
    state.pair_cache = (state.changes, day, found)
    return found


def _running(state, deployment_id: str, pkg: tuple) -> str:
    return state.deployments[deployment_id]["packages"][pkg]


# --- weights ---------------------------------------------------------------------------

def weight(state, deployment_id: str, advisory_id: str, day: int) -> int:
    """§11: an open exposure's weight on `day`."""
    advisory = state.advisories[advisory_id]
    due = state.open[deployment_id][advisory_id]["fix_by"]
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return (state.deployments[deployment_id]["criticality"] * advisory["severity"]
            * (EXPLOITED_FACTOR if exploited else 1) * (OVERDUE_FACTOR if day > due else 1))


def _gap(state, deployment_id: str, day: int) -> int:
    """Days until the deployment's next plannable day after `day`."""
    for k in range(1, LOOKAHEAD):
        if plannable(state, deployment_id, day + k):
            return k
    return LOOKAHEAD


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


class Values:
    """The expected loss an upgrade avoids, net of the exposures it would open, on `day`."""

    def __init__(self, state, day: int):
        self.state, self.day = state, day
        self.deployment: dict = {}              # deployment -> (criticality, gap)
        self.avoided: dict = {}                 # (deployment, advisory) -> loss avoided
        self.opening: dict = {}                 # (advisory, criticality, gap) -> loss
        self.members: dict = {}
        self.pairs: dict = {}                   # (deployment, held) -> pair()
        self.factor: dict = {}                  # advisory -> severity x exploit factor

    def members_at(self, pkg: tuple, at: tuple) -> frozenset:
        found = self.members.get((pkg, at))
        if found is None:
            found = self.members[(pkg, at)] = members_of(self.state, pkg, at)
        return found

    def gain(self, deployment_id: str, held: frozenset, members: frozenset) -> float:
        state, day = self.state, self.day
        info = self.deployment.get(deployment_id)
        if info is None:
            info = self.deployment[deployment_id] = (
                state.deployments[deployment_id]["criticality"],
                _gap(state, deployment_id, day))
        criticality, gap = info
        net = 0.0
        for a in held:
            if a in members:
                continue
            value = self.avoided.get((deployment_id, a))
            if value is None:
                value = self.avoided[(deployment_id, a)] = _loss(
                    criticality, state.advisories[a], state.open[deployment_id][a]["fix_by"],
                    day, gap)
            net += value
        for a in members:
            if a in held:
                continue
            value = self.opening.get((a, criticality, gap))
            if value is None:
                advisory = state.advisories[a]
                value = self.opening[(a, criticality, gap)] = _loss(
                    criticality, advisory, _fix_by(day, advisory["severity"]), day, gap)
            net -= value
        return net

    def pair(self, deployment_id: str, held: frozenset):
        """(loss avoided per held advisory, criticality, gap) for one pair: the closed form
        of `_loss`, with each advisory's severity and exploit factor computed once."""
        memo = (deployment_id, held)
        found = self.pairs.get(memo)
        if found is not None:
            return found
        state, day = self.state, self.day
        info = self.deployment.get(deployment_id)
        if info is None:
            info = self.deployment[deployment_id] = (
                state.deployments[deployment_id]["criticality"],
                _gap(state, deployment_id, day))
        criticality, gap = info
        open_here, factor = state.open[deployment_id], self.factor
        avoided = {}
        for a in held:
            f = factor.get(a)
            if f is None:
                advisory = state.advisories[a]
                f = factor[a] = advisory["severity"] * _exploit_factor(advisory, day)
            on_time = min(gap, max(0, open_here[a]["fix_by"] - day + 1))
            avoided[a] = criticality * f * (on_time + (gap - on_time) * OVERDUE_FACTOR)
        found = self.pairs[memo] = (avoided, criticality, gap)
        return found

    def opened(self, opened: frozenset, criticality: int, gap: int) -> float:
        total = 0.0
        for a in opened:
            value = self.opening.get((a, criticality, gap))
            if value is None:
                advisory = self.state.advisories[a]
                value = self.opening[(a, criticality, gap)] = _loss(
                    criticality, advisory, _fix_by(self.day, advisory["severity"]), self.day,
                    gap)
            total += value
        return total

    def of_plan(self, upgrades: list, pairs: dict) -> float:
        """The value of a whole plan: the sum of its upgrades' gains."""
        total = 0.0
        for u in upgrades:
            deployment_id, pkg = u["deployment_id"], (u["ecosystem"], u["package"])
            held = pairs.get((deployment_id, pkg), frozenset())
            choice = None
            for _, text, _, closed, opened in closers(self.state, pkg,
                                                      _running(self.state, deployment_id, pkg),
                                                      held):
                if text == u["version"]:
                    choice = (closed, opened)
                    break
            if choice is None:
                total += self.gain(deployment_id, held,
                                   self.members_at(pkg, versions.key(pkg[0], u["version"])))
                continue
            avoided, criticality, gap = self.pair(deployment_id, held)
            total += sum(map(avoided.__getitem__, choice[0]))
            if choice[1]:
                total -= self.opened(choice[1], criticality, gap)
        return total


# --- the starting policy ---------------------------------------------------------------

def _baseline(state, day: int, slots: int, pairs: dict) -> list[dict]:  # pylint: disable=too-many-locals
    """Stage 2's starting policy: §14's walk, with each exposure given the oldest version
    that closes it and keeps the plan within `slots` slots, to the end of the list.

    The walk is done in two phases with the same result as one walk over every exposure.
    While a slot is free, every exposure met for a pair without an upgrade gets one, so only
    each pair's heaviest closable exposure is ever met: phase 1 walks those. Once the slots
    are taken, only a version already in the plan fits, and the groups no longer change, so
    each remaining pair is settled on its own (phase 2): its closable exposures in walk order,
    the first that a group's version closes getting the oldest such version."""
    factor: dict = {}                       # advisory -> severity x exploited factor on day

    def listed(deployment_id, pkg, held):
        """The pair's closable exposures as walk entries (-weight, deployment, advisory,
        package), and its version choices."""
        choices = closers(state, pkg, _running(state, deployment_id, pkg), held)
        if not choices:
            return [], choices
        criticality = state.deployments[deployment_id]["criticality"]
        open_here = state.open[deployment_id]
        out = []
        for advisory_id in frozenset().union(*(closed for _, _, _, closed, _ in choices)):
            f = factor.get(advisory_id)
            if f is None:
                advisory = state.advisories[advisory_id]
                exploited = advisory["exploited_day"] is not None and \
                    advisory["exploited_day"] <= day
                f = factor[advisory_id] = advisory["severity"] * \
                    (EXPLOITED_FACTOR if exploited else 1)
            # §11 weight on the plan's day
            heavy = criticality * f * (OVERDUE_FACTOR
                                       if day > open_here[advisory_id]["fix_by"] else 1)
            out.append((-heavy, deployment_id, advisory_id, pkg))
        return out, choices

    tops = []
    for (deployment_id, pkg), held in pairs.items():
        entries, choices = listed(deployment_id, pkg, held)
        if entries:
            tops.append((min(entries), choices))
    tops.sort(key=lambda top: top[0])

    upgrades, used = [], 0
    groups: dict = {}                       # non-plain pkg -> {version key: (text, members)}
    rest = len(tops)
    for index, ((_, deployment_id, advisory_id, pkg), choices) in enumerate(tops):
        if used >= slots:
            rest = index
            break
        # a slot is free, so the oldest version that closes it always fits
        at, text, members, _, _ = next(c for c in choices if advisory_id in c[3])
        if pkg[0] == PLAIN or at not in groups.get(pkg, {}):
            used += 1
            if pkg[0] != PLAIN:
                groups.setdefault(pkg, {})[at] = (text, members)
        upgrades.append(_upgrade(deployment_id, pkg, text))

    for (_, deployment_id, _, pkg), _ in tops[rest:]:
        if pkg[0] == PLAIN or pkg not in groups:
            continue
        at_running = versions.key(pkg[0], _running(state, deployment_id, pkg))
        newer = sorted((at, text, members) for at, (text, members) in groups[pkg].items()
                       if at_running < at)
        if not newer:
            continue
        for _, _, advisory_id, _ in sorted(listed(deployment_id, pkg,
                                                  pairs[(deployment_id, pkg)])[0]):
            text = next((t for _, t, members in newer if advisory_id not in members), None)
            if text is not None:
                upgrades.append(_upgrade(deployment_id, pkg, text))
                break
    return upgrades


# --- the horizon policy ----------------------------------------------------------------

def _horizon(state, slots: int, pairs: dict, values: Values) -> tuple[list[dict], float]:
    """Each pair finds its best target by value. A plain pair is an option of one slot. The
    non-plain pairs of one package whose best targets lie in the same segment form one group,
    an option of one slot worth the sum of their values, at the newest of their targets so
    that it is newer than what each of them runs. The options of highest value fill the
    slots. Returns the upgrades and their value."""
    chosen = []                                 # (value, order, [upgrades])
    groups: dict = {}                           # (pkg, segment members) -> [value, key, text, ids]
    for (deployment_id, pkg), held in pairs.items():
        choices = closers(state, pkg, _running(state, deployment_id, pkg), held)
        if not choices:
            continue
        avoided, criticality, gap = values.pair(deployment_id, held)
        best = None
        for at, text, members, closed, opened in choices:
            gain = sum(map(avoided.__getitem__, closed))
            if opened:
                gain -= values.opened(opened, criticality, gap)
            if best is None or gain > best[0]:
                best = (gain, at, text, members)
        if best is None or best[0] <= 0:
            continue
        if pkg[0] == PLAIN:
            chosen.append((best[0], len(chosen), [_upgrade(deployment_id, pkg, best[2])]))
            continue
        group = groups.setdefault((pkg, best[3]), [0.0, None, None, []])
        group[0] += best[0]
        if group[1] is None or group[1] < best[1]:
            group[1], group[2] = best[1], best[2]
        group[3].append(deployment_id)
    for (pkg, _), (value, _, text, ids) in groups.items():
        chosen.append((value, len(chosen), [_upgrade(d, pkg, text) for d in ids]))
    chosen.sort(key=lambda option: (-option[0], option[1]))
    return ([u for _, _, made in chosen[:slots] for u in made],
            sum(value for value, _, _ in chosen[:slots]))


POLICIES = ("baseline", "horizon")


def policy_name() -> str:
    name = os.environ.get(POLICY_ENV, "horizon")
    return name if name in POLICIES else "horizon"


def plan(state, day: int, slots: int) -> list[dict]:
    """The day's upgrades under the configured policy. Recording the plan (`State.apply`)
    holds them to rules 3 and 4 with `check`."""
    pairs = _pairs(state, day)
    baseline = _baseline(state, day, slots, pairs)
    if policy_name() == "baseline":
        return _complete(state, slots, pairs, baseline)
    # Both candidates are completed for rule 4 before they are compared: completing can
    # add upgrades that close an exposure but are worth less than nothing.
    values = Values(state, day)
    chosen, worth = _horizon(state, slots, pairs, values)
    horizon, joined = _join(state, pairs, chosen, values)
    floor, floor_joined = _join(state, pairs, baseline, values)
    horizon_done = _complete(state, slots, pairs, horizon)
    floor_done = _complete(state, slots, pairs, floor)
    horizon_worth = worth + joined + values.of_plan(horizon_done[len(horizon):], pairs)
    floor_worth = values.of_plan(baseline, pairs) + floor_joined + \
        values.of_plan(floor_done[len(floor):], pairs)
    return horizon_done if horizon_worth >= floor_worth else floor_done


def _join(state, pairs: dict, upgrades: list, values: Values) -> tuple[list, float]:
    """Add free upgrades: a deployment joins a group already in the plan when that closes
    one of its exposures and gains. Returns the upgrades and the value added."""
    upgrades, added = list(upgrades), 0.0
    done = {(u["deployment_id"], (u["ecosystem"], u["package"])) for u in upgrades}
    groups: dict = {}
    for u in upgrades:
        if u["ecosystem"] != PLAIN:
            pkg = (u["ecosystem"], u["package"])
            groups.setdefault(pkg, {})[versions.key(pkg[0], u["version"])] = u["version"]
    for (deployment_id, pkg), held in pairs.items():
        if (deployment_id, pkg) in done or pkg not in groups:
            continue
        running = versions.key(pkg[0], _running(state, deployment_id, pkg))
        best = None
        for at, text in groups[pkg].items():
            if not running < at:
                continue
            members = values.members_at(pkg, at)
            if held <= members:
                continue
            gain = values.gain(deployment_id, held, members)
            if gain > 0 and (best is None or gain > best[0]):
                best = (gain, text)
        if best is not None:
            upgrades.append(_upgrade(deployment_id, pkg, best[1]))
            done.add((deployment_id, pkg))
            added += best[0]
    return upgrades, added


def _first_closer(state, deployment_id: str, pkg: tuple, held: frozenset):
    """The oldest plannable newer version that closes one of `held`, or None."""
    return next((text for _, text, members in
                 options(state, pkg, _running(state, deployment_id, pkg))
                 if held - members), None)


def _free_closer(state, deployment_id: str, pkg: tuple, held: frozenset, groups: set):
    """The oldest version of a group already in the plan that is newer than what the
    deployment runs and closes one of `held`, or None."""
    running = versions.key(pkg[0], _running(state, deployment_id, pkg))
    found = sorted(g[3] for g in groups
                   if g[0] == "group" and (g[1], g[2]) == pkg and running < g[3]
                   and held - members_of(state, pkg, g[3]))
    if not found:
        return None
    return state.releases[pkg][found[0]]["version"]


def _complete(state, slots: int, pairs: dict, upgrades: list) -> list:
    """Rule 4: while slots remain, add an upgrade for any pair one could close, preferring
    a free one."""
    upgrades = list(upgrades)
    done = {(u["deployment_id"], (u["ecosystem"], u["package"])) for u in upgrades}
    groups = {group_of(u) for u in upgrades}
    for (deployment_id, pkg), held in pairs.items():
        if len(groups) >= slots:
            break
        if (deployment_id, pkg) in done:
            continue
        text = None
        if pkg[0] != PLAIN:
            text = _free_closer(state, deployment_id, pkg, held, groups)
        if text is None:
            text = _first_closer(state, deployment_id, pkg, held)
        if text is not None:
            upgrade = _upgrade(deployment_id, pkg, text)
            upgrades.append(upgrade)
            groups.add(group_of(upgrade))
            done.add((deployment_id, pkg))
    return upgrades


def check(state, day: int, slots: int, upgrades: list) -> None:
    """Rules 3 and 4 of §1, counted in slots, for a plan of `day`. Raises 422 on any
    breach."""
    taken = slots_taken(upgrades)
    if taken > slots:
        raise invalid(f"a plan of {slots} slots takes {taken}")
    done = set()
    for upgrade in upgrades:
        deployment_id = upgrade["deployment_id"]
        pkg = (upgrade["ecosystem"], upgrade["package"])
        deployment = state.deployments.get(deployment_id)
        if deployment is None or not windowed(deployment, day):
            raise invalid(f"upgrade of {deployment_id} is outside its windows")
        if state.frozen(deployment_id, day):
            raise invalid(f"{deployment_id} is frozen on day {day}")
        running = deployment["packages"].get(pkg)
        if running is None:
            raise invalid(f"{deployment_id} does not run {pkg[0]} {pkg[1]}")
        release = state.release_of(pkg, upgrade["version"])
        if release is None or release["version"] != upgrade["version"] or \
                not versions.key(pkg[0], running) < versions.key(pkg[0], upgrade["version"]):
            raise invalid(f"{pkg[0]} {pkg[1]} {upgrade['version']} is not a released version "
                          f"newer than {running}")
        if release["yanked"] is not None:
            raise invalid(f"{pkg[0]} {pkg[1]} {upgrade['version']} is yanked")
        if (deployment_id, pkg) in done:
            raise invalid(f"{deployment_id} {pkg[0]} {pkg[1]} is upgraded twice")
        done.add((deployment_id, pkg))
    if taken < slots:
        for (deployment_id, pkg), held in _pairs(state, day).items():
            if (deployment_id, pkg) not in done and \
                    _first_closer(state, deployment_id, pkg, held) is not None:
                raise invalid(f"a plan leaves slots unused while {deployment_id} {pkg[0]} "
                              f"{pkg[1]} could close an exposure")
