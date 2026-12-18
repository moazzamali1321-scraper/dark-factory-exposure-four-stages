"""Daily patch plans (spec §1 rules 3–4, §10, §11, §14; stage 2 "Plans", "Yanked releases",
"Freezes"; stage 3 "Plans" and "A starting policy").

`plan` chooses the upgrades. `check` holds any list of upgrades to rules 3 and 4; every plan
passes through it before it is recorded, including plans in an imported document.

**Slots.** Upgrades of one wren, heron or crane package to the same version take one slot
together, on however many deployments; each plain upgrade takes a slot of its own. So an
upgrade that joins a group already in the plan costs no slot.

**Allowed (rule 3).** A deployment whose windows include the plan's day and that is not
frozen on it; a package it runs; a released, not yanked version newer than the one it runs;
one upgrade per deployment and package; at most `slots` slots. Stage 3: once a deployment's
upgrades are carried out together, every requirement of an upgraded package holds, and every
requirement on one (`broken`).

**Rule 4 (stage 3).** Fewer than `slots` slots only when no set of upgrades of one deployment
that rule 3 lets join the plan together would close an open exposure. `closing` searches for
such a set exactly (see its docstring for why the search is complete and how it is pruned).

Two policies:
- "baseline" is stage 3's starting policy, exactly as written (`starting`). Stage 4 leaves
  off every exposure accepted on the plan's day (`_pairs`), for both policies and rule 4.
- "horizon" (the default) values an upgrade by the loss it avoids until the deployment's next
  plannable day (§11 weights over those days, counting a future overdue factor and the
  advisory's per-mille exploitation likelihood). It fills slots greedily with the option of
  highest value, keeping each upgrade rule 3 allows: a plain upgrade, or a group of
  non-plain upgrades of one package to one version, valued over every deployment that gains
  from it. Upgrades that join a chosen group are free and are added while they gain.
  Whatever slots remain go to the fewest-upgrade sets that close an exposure, so rule 4
  holds. The plan returned is the better of that plan and the starting policy's (with the
  same free joins) by that same value, so it is never below the starting policy by the
  model.

Speed: a package's plannable (released, not yanked) versions are cut into *segments*, runs of
consecutive versions inside exactly the same advisories, for valuing upgrades. The caches of
one plan request (`Ctx`) are dropped when its `check` ends.
"""
from __future__ import annotations

import bisect
import heapq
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
    found: dict = {}
    accepted = state.acceptances
    for deployment_id in sorted(state.deployments):
        if not plannable(state, deployment_id, day):
            continue
        here = state.open[deployment_id]
        skipped = {a for a in here
                   if accepted and (deployment_id, a) in accepted and
                   state.accepted_until(deployment_id, a, day) is not None}
        for pkg, ids in _grouped(state, deployment_id, here):
            ids = ids - skipped if skipped else ids     # stage 4: accepted on the plan's day
            if ids:
                found[(deployment_id, pkg)] = ids
    state.pair_cache = (state.changes, day, found)
    return found


def warm(state) -> None:
    """Build every deployment's grouping now (after an import or a restart), so the first
    plan after it does not."""
    for deployment_id, here in state.open.items():
        _grouped(state, deployment_id, here)


def _grouped(state, deployment_id: str, here: dict) -> list:
    """The deployment's open advisory ids by package, in package order. An advisory's
    package never changes, so the grouping is kept until the set of open ids changes."""
    keys = frozenset(here)
    cached = state.group_cache.get(deployment_id)
    if cached is not None and cached[0] == keys:
        return cached[1]
    groups: dict = {}
    for advisory_id, exposure in here.items():
        groups.setdefault((exposure["ecosystem"], exposure["package"]), set()).add(advisory_id)
    grouped = [(pkg, frozenset(ids)) for pkg, ids in sorted(groups.items())]
    state.group_cache[deployment_id] = (keys, grouped)
    return grouped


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
            if a in held or a in state.open[deployment_id]:
                continue                        # held, or open already and accepted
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

    def opened(self, opened: frozenset, criticality: int, gap: int, open_here: dict) -> float:
        """The loss of the exposures an upgrade opens: not those open already (accepted)."""
        total = 0.0
        for a in opened:
            if a in open_here:
                continue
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
                total -= self.opened(choice[1], criticality, gap,
                                    self.state.open[deployment_id])
        return total


# --- stage 3: plans being built, requirements and closing sets --------------------------

class Ctx:
    """Caches for one plan request: created when the request starts, shared with `check`
    of the same plan, and dropped when that check ends. Releases, yanks and scans cannot
    change in between, so nothing here outlives the state it was computed from."""

    def __init__(self, state, day: int):
        self.state, self.day = state, day
        self.stamp = (state.changes, day)
        self.keys: dict = {}            # (ecosystem, text) -> version key
        self.wanted: dict = {}          # (pkg, text) -> [(required pkg, (low, high))]
        self.newer: dict = {}           # (pkg, running text) -> [(key, text)], oldest first
        self.closes: dict = {}          # (pkg, running, advisory) -> [(key, text)]
        self.none: set = set()          # (deployment, advisory, fixed moves): no set, ever
        self.found: dict = {}           # full search key -> result
        self.pruned = False             # whether the last search that found nothing pruned
        self.reverse: dict = {}         # deployment -> {pkg: [(holder, range)]}
        self.running_keys: dict = {}    # deployment -> frozenset of what it runs
        self.ranges: dict | None = None # pkg -> every range any release requires of it
        self.shapes: dict = {}          # (pkg, version key) -> its shape in closing()

    def key(self, ecosystem: str, text: str) -> tuple:
        found = self.keys.get((ecosystem, text))
        if found is None:
            found = self.keys[(ecosystem, text)] = versions.key(ecosystem, text)
        return found

    def needs(self, pkg: tuple, text: str) -> list:
        found = self.wanted.get((pkg, text))
        if found is None:
            found = self.wanted[(pkg, text)] = self.state.needs(pkg, text)
        return found

    def alike(self, deployment_id: str) -> frozenset:
        """What the deployment runs, as a key shared by deployments that run the same."""
        found = self.running_keys.get(deployment_id)
        if found is None:
            found = self.running_keys[deployment_id] = frozenset(
                self.state.deployments[deployment_id]["packages"].items())
        return found

    def required_by(self, deployment_id: str) -> dict:
        """The requirements on each package the deployment runs, of the releases the other
        packages run now: {pkg: [(holder, range)]}."""
        found = self.reverse.get(deployment_id)
        if found is None:
            found = self.reverse[deployment_id] = {}
            running = self.state.deployments[deployment_id]["packages"]
            for holder, text in running.items():
                for dep, wanted in self.needs(holder, text):
                    if dep in running:
                        found.setdefault(dep, []).append((holder, wanted))
        return found

    def ranges_on(self, pkg: tuple) -> list:
        """Every distinct range that any release, of any package, requires of `pkg`."""
        if self.ranges is None:
            found: dict = {}
            for releases in self.state.releases.values():
                for release in releases.values():
                    for dep, wanted in release["needs"]:
                        found.setdefault(dep, {})[wanted] = None
            self.ranges = {dep: list(wanted) for dep, wanted in found.items()}
        return self.ranges.get(pkg, [])

    def newer_than(self, pkg: tuple, running: str) -> list:
        """Rule 3: released, not yanked versions newer than `running`, oldest first."""
        found = self.newer.get((pkg, running))
        if found is None:
            cache = self.state.option_cache.setdefault(pkg, {})
            found = cache.get(("newer", running))
            if found is None:
                targets = self.state.targets.get(pkg, [])
                first = bisect.bisect_right(targets, (self.key(pkg[0], running), HIGHEST))
                found = cache[("newer", running)] = targets[first:]
            self.newer[(pkg, running)] = found
        return found

    def targets(self, deployment_id: str, advisory_id: str, pkg: tuple) -> list:
        """The versions an upgrade may move to that close the exposure, oldest first."""
        running = _running(self.state, deployment_id, pkg)
        found = self.closes.get((pkg, running, advisory_id))
        if found is None:
            # Kept with the package's segments, which a release, yank or advisory drops.
            cache = self.state.option_cache.setdefault(pkg, {})
            found = cache.get(("closes", running, advisory_id))
            if found is None:
                state = self.state
                targets = state.targets.get(pkg, [])
                first = bisect.bisect_right(targets, (self.key(pkg[0], running), HIGHEST))
                cut = segments(state, pkg)
                found = []
                for k, (start, members) in enumerate(cut):
                    end = cut[k + 1][0] if k + 1 < len(cut) else len(targets)
                    if end > first and advisory_id not in members:
                        found.extend(targets[max(start, first):end])
                cache[("closes", running, advisory_id)] = found
            self.closes[(pkg, running, advisory_id)] = found
        return found


def context(state, day: int) -> Ctx:
    """The plan request's caches: those of a plan just made for `day`, or new ones."""
    ctx = getattr(state, "plan_ctx", None)
    if ctx is None or ctx.stamp != (state.changes, day):
        ctx = state.plan_ctx = Ctx(state, day)
    return ctx


class Plan:
    """A plan as it is built: its upgrades, the moves per deployment and the groups taken."""

    def __init__(self, slots: int, ctx: Ctx):
        self.slots, self.ctx = slots, ctx
        self.upgrades: list = []
        self.moves: dict = {}           # deployment -> {pkg: (key, text)}
        self.wants: dict = {}           # deployment -> {pkg: [(moved holder, range)]}
        self.groups: dict = {}          # non-plain pkg -> {version key}
        self.used = 0

    def cost(self, pkg: tuple, at: tuple) -> int:
        """The slots one more upgrade of `pkg` to `at` takes."""
        return 0 if pkg[0] != PLAIN and at in self.groups.get(pkg, ()) else 1

    def add(self, deployment_id: str, pkg: tuple, at: tuple, text: str) -> bool:
        """Add an upgrade; True when it starts a new non-plain group."""
        self.used += self.cost(pkg, at)
        fresh = pkg[0] != PLAIN and at not in self.groups.get(pkg, ())
        if pkg[0] != PLAIN:
            self.groups.setdefault(pkg, set()).add(at)
        self.moves.setdefault(deployment_id, {})[pkg] = (at, text)
        wants = self.wants.setdefault(deployment_id, {})
        for dep, wanted in self.ctx.needs(pkg, text):
            wants.setdefault(dep, []).append((pkg, wanted))
        self.upgrades.append(_upgrade(deployment_id, pkg, text))
        return fresh

    def moved(self, deployment_id: str, extra=None) -> dict:
        """The deployment's moves as {pkg: text}, with `extra` ({pkg: (key, text)})."""
        out = {pkg: text for pkg, (_, text) in self.moves.get(deployment_id, {}).items()}
        for pkg, (_, text) in (extra or {}).items():
            out[pkg] = text
        return out


def broken(ctx: Ctx, deployment_id: str, moves: dict):
    """Stage 3 rule 3: once the deployment's `moves` ({pkg: text}) are carried out, the
    first requirement of or on a moved package that does not hold, as (holder, required
    pkg, range), or None. Requirements between packages that do not move are not examined.
    Moved packages are taken in package order."""
    return next(failures(ctx, deployment_id, moves), None)


def failures(ctx: Ctx, deployment_id: str, moves: dict):
    """Every requirement `broken` examines that does not hold, in its order."""
    base = ctx.state.deployments[deployment_id]["packages"]
    reverse = ctx.required_by(deployment_id)
    for pkg in sorted(moves):
        text = moves[pkg]
        for dep, wanted in ctx.needs(pkg, text):
            have = moves.get(dep, base.get(dep))
            if have is None or not _inside(ctx.key(dep[0], have), (wanted,)):
                yield pkg, dep, wanted
        at = None
        for holder, wanted in reverse.get(pkg, ()):
            if holder in moves:
                continue                    # its new release's requirements are checked
            if at is None:
                at = ctx.key(pkg[0], text)
            if not _inside(at, (wanted,)):
                yield holder, pkg, wanted


def allows(ctx: Ctx, plan: Plan, deployment_id: str, pkg: tuple, at: tuple, text: str) -> bool:
    """Whether rule 3 lets one upgrade join `plan`, which rule 3 already allows. The caller
    has already chosen a released, not yanked version newer than the running one on a
    plannable deployment.

    Only requirements that involve the new upgrade can newly fail: those of its release,
    and those on its package, from a moved package's new release or a package left as it
    is. Every other requirement examined is examined, and holds, already."""
    mine = plan.moves.get(deployment_id, {})
    if pkg in mine or plan.used + plan.cost(pkg, at) > plan.slots:
        return False
    base = ctx.state.deployments[deployment_id]["packages"]
    for dep, wanted in ctx.needs(pkg, text):
        moved = mine.get(dep)
        have = moved[0] if moved is not None else \
            (ctx.key(dep[0], base[dep]) if dep in base else None)
        if have is None or not _inside(have, (wanted,)):
            return False
    for holder, wanted in ctx.required_by(deployment_id).get(pkg, ()):
        if holder not in mine and not _inside(at, (wanted,)):
            return False
    for _, wanted in plan.wants.get(deployment_id, {}).get(pkg, ()):
        if not _inside(at, (wanted,)):
            return False
    return True


def closing(ctx: Ctx, plan: Plan, deployment_id: str, advisory_id: str, pkg: tuple,  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
            fewest: bool = False):
    """Stage 3 rule 4: a set of upgrades of one deployment that rule 3 lets join `plan`
    together and that moves `pkg` to a version closing the exposure, as [(pkg, key, text)],
    or None. Packages the plan already moves there stay fixed.

    Exact: while a requirement is broken, any valid set must mend the first one either by
    moving the required package to a newer version inside the range or by moving the
    requiring package to any newer version, each package at most once; slots only grow as a
    set does, so a set over them is pruned. Visited sets are memoised. With `fewest`, sets
    are tried by size (iterative deepening), so the one returned has the fewest upgrades."""
    state = ctx.state
    running = state.deployments[deployment_id]["packages"]
    fixed = plan.moves.get(deployment_id, {})
    if pkg in fixed or pkg not in running:
        return None
    targets = ctx.targets(deployment_id, advisory_id, pkg)
    if not targets:
        return None
    moves = frozenset((p, at) for p, (at, _) in fixed.items())
    ctx.pruned = False
    free = plan.slots - plan.used
    if free <= 0 and (pkg[0] == PLAIN or not any(
            at in plan.groups.get(pkg, ()) for at, _ in targets)):
        ctx.pruned = True                   # the exposed package's move alone is too dear
        return None
    # The search reads only what the deployment runs, the plan's moves there, the
    # advisory, the free slots and the groups: deployments alike in those share results.
    alike = ctx.alike(deployment_id)
    if (alike, advisory_id, moves) in ctx.none:
        return None
    taken = frozenset((p, at) for p in running if p[0] != PLAIN
                      for at in plan.groups.get(p, ()))
    memo = (alike, advisory_id, moves, free, taken)
    if (memo, None) in ctx.found:
        ctx.pruned = True
        return None
    if (memo, fewest) in ctx.found:
        return ctx.found[(memo, fewest)]

    base = plan.moved(deployment_id)
    flags = {"pruned": False, "capped": False}
    shapes = ctx.shapes

    def shape(p, at, text):
        """What the rest of the search can tell about moving `p` to this version, but for
        its slot cost: its requirements, and whether each range any release requires of
        `p` holds for it. Versions of one shape succeed or fail alike at equal cost, and a
        dearer one fails wherever a cheaper one does (costs only add up to prune). So at
        a branch, versions of a shape are tried cheapest first, and once one has failed,
        those costing as much or more are not tried."""
        found = shapes.get((p, at))
        if found is None:
            found = shapes[(p, at)] = (p, tuple(ctx.needs(p, text)),
                                       tuple(_inside(at, (w,)) for w in ctx.ranges_on(p)))
        return found

    def ordered(choices):
        """`choices` [(p, key, text)] with each shape's versions together, at the place of
        its first, cheapest first, as (shape, cost, p, key, text)."""
        first: dict = {}
        out = []
        for index, (p, at, text) in enumerate(choices):
            kind = shape(p, at, text)
            cost = plan.cost(p, at)
            out.append((first.setdefault(kind, index), cost, index, kind, p, at, text))
        out.sort()
        return [(kind, cost, p, at, text) for _, cost, _, kind, p, at, text in out]

    lists: dict = {}

    def branches(holder, dep, wanted, chosen):
        """The ways to mend a broken requirement, ordered: move the required package into
        the range, or the holder to any newer version (each only if it may still move)."""
        movable_dep = dep in running and dep not in fixed and dep not in chosen
        movable_holder = holder not in fixed and holder not in chosen
        memo_key = (holder, dep, wanted, movable_dep, movable_holder)
        found = lists.get(memo_key)
        if found is None:
            choices = []
            if movable_dep:
                choices += [(dep, at, text) for at, text in ctx.newer_than(dep, running[dep])
                            if _inside(at, (wanted,))]
            if movable_holder:
                choices += [(holder, at, text)
                            for at, text in ctx.newer_than(holder, running[holder])]
            found = lists[memo_key] = ordered(choices)
        return found

    def tried(kind, cost, failed):
        """Whether a version of this shape costing no more has already failed here."""
        low = failed.get(kind)
        return low is not None and low <= cost

    reverse = ctx.required_by(deployment_id)
    fixed_wants = plan.wants.get(deployment_id, {})

    def after(problems, now, moved):
        """The failing requirements once `moved` joins the moves `now` (which has it):
        those not involving it stay as they were; those of it, and on it, are checked."""
        out = [f for f in problems if f[0] != moved and f[1] != moved]
        text = now[moved]
        for dep, wanted in ctx.needs(moved, text):
            have = now.get(dep, running.get(dep))
            if have is None or not _inside(ctx.key(dep[0], have), (wanted,)):
                out.append((moved, dep, wanted))
        at = ctx.key(moved[0], text)
        for holder, wanted in fixed_wants.get(moved, ()):     # the plan's own moves
            if not _inside(at, (wanted,)):
                out.append((holder, moved, wanted))
        for holder, held in now.items():                     # the set's moves
            if holder == moved or holder in fixed:
                continue
            for dep, wanted in ctx.needs(holder, held):
                if dep == moved and not _inside(at, (wanted,)):
                    out.append((holder, moved, wanted))
        for holder, wanted in reverse.get(moved, ()):
            if holder not in now and not _inside(at, (wanted,)):
                out.append((holder, moved, wanted))
        return out

    def search(chosen: dict, cost: int, cap, seen: set, now: dict, problems: list):
        ident = frozenset((p, at) for p, (at, _) in chosen.items())
        if ident in seen:
            return None
        seen.add(ident)
        if cost > free:
            flags["pruned"] = True
            return None
        if not problems:
            return chosen
        # A broken requirement whose required package cannot move any more (fixed, in the
        # set, or not run) is mended only by moving its holder: so that holder must move,
        # and if it cannot, no set grows from here. Each such holder adds one upgrade at
        # least, a bound on the set's size the cap can prune on.
        forced = set()
        for holder, dep, _ in problems:
            if dep in fixed or dep in chosen or dep not in running:
                if holder in fixed or holder in chosen:
                    return None
                forced.add(holder)
        if cap is not None and len(chosen) + max(1, len(forced)) > cap:
            flags["capped"] = True
            return None
        holder, dep, wanted = problems[0]
        failed: dict = {}
        for kind, extra, p, at, text in branches(holder, dep, wanted, chosen):
            if tried(kind, extra, failed):
                continue
            moved = {**now, p: text}
            found = search({**chosen, p: (at, text)}, cost + extra, cap, seen, moved,
                           after(problems, moved, p))
            if found is not None:
                return found
            failed[kind] = min(extra, failed.get(kind, extra))
        return None

    def run(cap):
        seen: set = set()
        failed: dict = {}
        for kind, extra, _, at, text in ordered([(pkg, at, text) for at, text in targets]):
            if tried(kind, extra, failed):
                continue
            moved = {**base, pkg: text}
            found = search({pkg: (at, text)}, extra, cap, seen, moved,
                           after([], moved, pkg))
            if found is not None:
                return found
            failed[kind] = min(extra, failed.get(kind, extra))
        return None

    found = run(None)
    if found is not None and fewest and len(found) > 1:
        # some set exists: the first of the fewest upgrades, trying sizes upwards
        for cap in range(1, len(found) + 1):
            smallest = run(cap)
            if smallest is not None:
                found = smallest
                break
    if found is None:
        if flags["pruned"]:
            ctx.pruned = True
            ctx.found[(memo, None)] = None
        else:
            ctx.none.add((alike, advisory_id, moves))
        return None
    result = [(p, at, text) for p, (at, text) in found.items()]
    ctx.found[(memo, fewest)] = result
    return result


# --- the starting policy ---------------------------------------------------------------

def entries(ctx: Ctx, day: int, pairs: dict) -> list:
    """§14's list: open exposures on deployments plannable on `day` that some version
    closes, heaviest first by §11 weight on `day`, then in §9 order. Entries are
    (-weight, deployment, advisory, package)."""
    state, out, factor = ctx.state, [], {}
    closes = ctx.closes
    for (deployment_id, pkg), held in pairs.items():
        running = _running(state, deployment_id, pkg)
        criticality = state.deployments[deployment_id]["criticality"]
        open_here = state.open[deployment_id]
        for advisory_id in held:
            targets = closes.get((pkg, running, advisory_id))
            if targets is None:
                targets = ctx.targets(deployment_id, advisory_id, pkg)
            if not targets:
                continue
            f = factor.get(advisory_id)
            if f is None:
                advisory = state.advisories[advisory_id]
                exploited = advisory["exploited_day"] is not None and \
                    advisory["exploited_day"] <= day
                f = factor[advisory_id] = advisory["severity"] * \
                    (EXPLOITED_FACTOR if exploited else 1)
            # §11 weight on the plan's day, as `weight` has it
            heavy = criticality * f * (OVERDUE_FACTOR
                                       if day > open_here[advisory_id]["fix_by"] else 1)
            out.append((-heavy, deployment_id, advisory_id, pkg))
    out.sort()
    return out


def _single(ctx: Ctx, plan: Plan, entry: tuple):
    """§14 with stage 3's change: the oldest version that closes the exposure and that
    rule 3 lets join the plan as one upgrade, as (key, text), or None."""
    _, deployment_id, advisory_id, pkg = entry
    if pkg in plan.moves.get(deployment_id, ()):
        return None
    full = plan.used >= plan.slots
    if full and pkg[0] == PLAIN:
        return None
    for at, text in ctx.targets(deployment_id, advisory_id, pkg):
        if full and at not in plan.groups.get(pkg, ()):
            continue
        if allows(ctx, plan, deployment_id, pkg, at, text):
            return at, text
    return None


def starting(ctx: Ctx, slots: int, listed: list) -> Plan:  # pylint: disable=too-many-locals,too-many-branches
    """Stage 3's starting policy. A walk goes down the list once, adding for each exposure
    the oldest version that closes it and that rule 3 allows. When a walk adds an upgrade,
    walk again. When it adds nothing, add the fewest-upgrade set that would close the first
    exposure some set closes, and walk again. Stop when there is none.

    Exact but faster than walking everything again: an exposure found not addable stays so
    until its deployment gains an upgrade or, when it was tried with every slot taken, its
    package gains a new group (slots are only ever used up; with a slot free, a failure is
    rule 3's requirements, which only the deployment's moves change). So a walk only
    revisits entries "dirtied" since they failed: those after the current position in this
    walk, the rest in the next."""
    plan = Plan(slots, ctx)
    by_deployment: dict = {}                     # deployment -> entries that failed since
    by_package: dict = {}                        # pkg -> entries that failed, slots full
    order = list(range(len(listed)))             # this walk's entries to try, in order
    now: list = []                               # heap: entries dirtied ahead in this walk
    later: set = set()                           # the next walk's
    pending = bytearray(b"\x01") * len(listed)   # queued in this walk
    failed: dict = {}                            # entry -> (deployment stamp, pruned, sum)
    stamp: dict = {}                             # deployment -> upgrades added on it
    group_stamp: dict = {}                       # pkg -> groups started

    moves = plan.moves

    def dirty(deployment_id, pkg, fresh, position):
        marked = by_deployment.pop(deployment_id, [])
        if fresh:
            marked += by_package.pop(pkg, [])
        full = plan.used >= slots
        for j in marked:
            entry = listed[j]
            if entry[3] in moves.get(entry[1], ()) or (full and entry[3][0] == PLAIN):
                continue                         # it can never be added on its own again
            if j > position and not pending[j]:
                pending[j] = 1
                heapq.heappush(now, j)
            elif j <= position:
                later.add(j)

    def add(deployment_id, pkg, at, text, position):
        fresh = plan.add(deployment_id, pkg, at, text)
        stamp[deployment_id] = stamp.get(deployment_id, 0) + 1
        if fresh:
            group_stamp[pkg] = group_stamp.get(pkg, 0) + 1
        dirty(deployment_id, pkg, fresh, position)

    groups, heappop = plan.groups, heapq.heappop
    while True:
        added, pointer, size = False, 0, len(order)
        while pointer < size or now:
            if now and (pointer >= size or now[0] < order[pointer]):
                index = heappop(now)
            else:
                index = order[pointer]
                pointer += 1
            if not pending[index]:
                continue
            pending[index] = 0
            entry = listed[index]
            deployment_id, pkg = entry[1], entry[3]
            mine = moves.get(deployment_id)
            if mine is not None and pkg in mine:
                continue
            if plan.used >= slots:
                if pkg[0] == PLAIN:
                    continue
                if pkg not in groups:
                    # Only a new group of its package can let it join: a move on its
                    # deployment cannot make a slot free.
                    by_package.setdefault(pkg, []).append(index)
                    continue
            choice = _single(ctx, plan, entry)
            if choice is not None:
                add(deployment_id, pkg, choice[0], choice[1], index)
                added = True
                continue
            by_deployment.setdefault(deployment_id, []).append(index)
            if plan.used >= slots:
                by_package.setdefault(pkg, []).append(index)
        if added:
            order = sorted(later)
            for j in order:
                pending[j] = 1
            later = set()
            continue
        made = None
        for index, entry in enumerate(listed):
            _, deployment_id, advisory_id, pkg = entry
            if pkg in plan.moves.get(deployment_id, ()):
                continue
            if plan.used >= slots and (pkg[0] == PLAIN or pkg not in plan.groups):
                continue                    # no set moving it can cost nothing
            running = ctx.state.deployments[deployment_id]["packages"]
            seen = failed.get(index)
            if seen is not None and seen[0] == stamp.get(deployment_id, 0) and \
                    (not seen[1] or seen[2] == sum(group_stamp.get(p, 0) for p in running)):
                continue
            found = closing(ctx, plan, deployment_id, advisory_id, pkg, fewest=True)
            if found is None:
                failed[index] = (stamp.get(deployment_id, 0), ctx.pruned,
                                 sum(group_stamp.get(p, 0) for p in running)
                                 if ctx.pruned else 0)
                continue
            made = (index, deployment_id, found)
            break
        if made is None:
            return plan
        index, deployment_id, found = made
        for pkg, at, text in found:
            add(deployment_id, pkg, at, text, len(listed))
        order = sorted(later)
        for j in order:
            pending[j] = 1
        later = set()


# --- the horizon policy ----------------------------------------------------------------

def _horizon(state, pairs: dict, values: Values) -> list:
    """Each pair finds its best target by value. A plain pair is an option of one slot. The
    non-plain pairs of one package whose best targets lie in the same segment form one group,
    an option of one slot worth the sum of their values, at the newest of their targets so
    that it is newer than what each of them runs. Returns the options, highest value first,
    as lists of upgrades."""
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
                gain -= values.opened(opened, criticality, gap, state.open[deployment_id])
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
    return [made for _, _, made in chosen]


def _assemble(ctx: Ctx, slots: int, options: list) -> Plan:
    """Fill a plan with the options in order, keeping each upgrade that rule 3 allows."""
    plan = Plan(slots, ctx)
    for made in options:
        if plan.used >= slots and all(plan.cost((u["ecosystem"], u["package"]),
                                                ctx.key(u["ecosystem"], u["version"]))
                                      for u in made):
            continue
        for u in made:
            pkg = (u["ecosystem"], u["package"])
            at = ctx.key(pkg[0], u["version"])
            if allows(ctx, plan, u["deployment_id"], pkg, at, u["version"]):
                plan.add(u["deployment_id"], pkg, at, u["version"])
    return plan


POLICIES = ("baseline", "horizon")


def policy_name() -> str:
    name = os.environ.get(POLICY_ENV, "horizon")
    return name if name in POLICIES else "horizon"


def plan(state, day: int, slots: int) -> list[dict]:
    """The day's upgrades under the configured policy. Recording the plan (`State.apply`)
    holds them to rules 3 and 4 with `check`."""
    ctx = context(state, day)
    pairs = _pairs(state, day)
    listed = entries(ctx, day, pairs)
    floor = starting(ctx, slots, listed)
    if policy_name() == "baseline":
        return floor.upgrades
    # Both candidates are completed for rule 4 before they are compared: completing can
    # add upgrades that close an exposure but are worth less than nothing.
    values = Values(state, day)
    horizon = _assemble(ctx, slots, _horizon(state, pairs, values))
    _join(ctx, pairs, horizon, values)
    _complete(ctx, horizon, listed)
    floor_plus = _rebuild(ctx, slots, floor.upgrades)
    _join(ctx, pairs, floor_plus, values)
    _complete(ctx, floor_plus, listed)
    horizon_worth = values.of_plan(horizon.upgrades, pairs)
    floor_worth = values.of_plan(floor_plus.upgrades, pairs)
    return horizon.upgrades if horizon_worth >= floor_worth else floor_plus.upgrades


def _rebuild(ctx: Ctx, slots: int, upgrades: list) -> Plan:
    plan_ = Plan(slots, ctx)
    for u in upgrades:
        pkg = (u["ecosystem"], u["package"])
        plan_.add(u["deployment_id"], pkg, ctx.key(pkg[0], u["version"]), u["version"])
    return plan_


def _join(ctx: Ctx, pairs: dict, plan_: Plan, values: Values) -> None:
    """Add free upgrades: a deployment joins a group already in the plan when rule 3 allows
    it, that closes one of its exposures, and it gains."""
    state = ctx.state
    for (deployment_id, pkg), held in pairs.items():
        if pkg[0] == PLAIN or pkg not in plan_.groups or \
                pkg in plan_.moves.get(deployment_id, ()):
            continue
        running = ctx.key(pkg[0], _running(state, deployment_id, pkg))
        best = None
        for at in sorted(plan_.groups[pkg]):
            if not running < at:
                continue
            members = values.members_at(pkg, at)
            if held <= members:
                continue
            gain = values.gain(deployment_id, held, members)
            if gain > 0 and (best is None or gain > best[0]):
                best = (gain, at)
        if best is None:
            continue
        text = state.releases[pkg][best[1]]["version"]
        if state.releases[pkg][best[1]]["yanked"] is None and \
                allows(ctx, plan_, deployment_id, pkg, best[1], text):
            plan_.add(deployment_id, pkg, best[1], text)


def _complete(ctx: Ctx, plan_: Plan, listed: list) -> None:
    """Rule 4: while slots remain, add the fewest-upgrade set that would close an exposure,
    in the list's order, until no set closes any."""
    changed = True
    while changed and plan_.used < plan_.slots:
        changed = False
        for _, deployment_id, advisory_id, pkg in listed:
            if plan_.used >= plan_.slots:
                break
            found = closing(ctx, plan_, deployment_id, advisory_id, pkg, fewest=True)
            if found is not None:
                for p, at, text in found:
                    plan_.add(deployment_id, p, at, text)
                changed = True


def check(state, day: int, slots: int, upgrades: list) -> None:  # pylint: disable=too-many-locals
    """Rules 3 and 4 of §1 as stage 3 has them, counted in slots, for a plan of `day`.
    Raises 422 on any breach."""
    taken = slots_taken(upgrades)
    if taken > slots:
        raise invalid(f"a plan of {slots} slots takes {taken}")
    ctx = context(state, day)
    built = Plan(slots, ctx)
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
        if pkg in built.moves.get(deployment_id, ()):
            raise invalid(f"{deployment_id} {pkg[0]} {pkg[1]} is upgraded twice")
        built.add(deployment_id, pkg, versions.key(pkg[0], upgrade["version"]),
                  upgrade["version"])
    for deployment_id in sorted(built.moves):
        problem = broken(ctx, deployment_id, built.moved(deployment_id))
        if problem is not None:
            holder, dep, _ = problem
            raise invalid(f"on {deployment_id}, a requirement of {holder[0]} {holder[1]} on "
                          f"{dep[1]} would not hold")
    try:
        if taken < slots:
            for (deployment_id, pkg), held in _pairs(state, day).items():
                for advisory_id in sorted(held):
                    if closing(ctx, built, deployment_id, advisory_id, pkg) is not None:
                        raise invalid(f"a plan leaves slots unused while {deployment_id} "
                                      f"{pkg[0]} {pkg[1]} could close {advisory_id}")
    finally:
        state.plan_ctx = None
