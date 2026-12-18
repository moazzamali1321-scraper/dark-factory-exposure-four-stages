"""The service's state and the rules that change it (spec §1, §3, §5–§11, stages 2–4).

State changes only by applying events. A live request, a restart's replay and an import all
use `State.apply`, so they share every state check. An event is the normalized request,
with tokens replaced by their hashes and a plan's upgrades included.

A package is its ecosystem and its name together: internally the pair `(ecosystem, name)`.
Versions compare by their ecosystem's sort key (`versions.key`); two texts with the same key
are the same version. Records keep each version as the request that gave it wrote it.

Stage 4 ("Exposures over time"). Requests are ordered by *moment*, `(day, seq)`: `seq` is the
order the service accepted them in. Every exposure ever made is a `Record` (its deployment,
advisory, package, opened and closed days, and the (day, version, via) of each day its version
or via changed). Only scans can be late: every other request keeps §3's stale rule, so its
day is at least the highest accepted day. A late scan rebuilds its deployment's records from
the scan's day (`_rebuild`); it never changes an existing record, it replaces them.

Reading the past. When the highest day rises, the list of exposures open at the end of the
day just finished is kept (a *base list*), as stage 3 kept it. A late scan that reaches back
to a finished day adds a *patch* for that day: the deployment's records as rebuilt, with the
`seq` of the scan. Day X as known now is its base list with every patch applied; day X as
known at the end of day K (`known`) is its base list with only the patches accepted before
the first request with a day greater than K. The only other thing a later request can change
about a finished day is `exploited`, by a flag with `since`; flags carry their `seq` too.
"""
from __future__ import annotations

import bisect
import hashlib
from collections import OrderedDict

from . import planner, validate, versions
from .errors import ApiError, conflict, invalid, not_found

FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))   # §9: severity floor, days to fix
EXPLOITED_FACTOR = 10                                # §11
OVERDUE_FACTOR = 5                                   # §11
LATE = 14                                            # stage 4: how far back a scan may be
KNOWN_CACHE = 256                                    # reads with `known` kept, at most

FEED, SCANNER, OPS = "feed", "scanner", "ops"


def token_hash(token: str) -> str:
    """Tokens are kept only as SHA-256 hashes."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def team_scope(team_id: str) -> str:
    return f"team:{team_id}"


def fix_by(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in FIX_BANDS if severity >= floor)


def inside(at: tuple, parsed_ranges: list) -> bool:
    """§3: whether version key `at` lies inside any of the ranges."""
    return any((low is None or at >= low) and (high is None or at < high)
               for low, high in parsed_ranges)


def parse_ranges(eco: str, ranges: list) -> list:
    return [(None if r["introduced"] is None else versions.key(eco, r["introduced"]),
             None if r["fixed"] is None else versions.key(eco, r["fixed"]))
            for r in ranges]


def named(pkg: tuple) -> dict:
    """How records name a package: its ecosystem beside its name."""
    return {"ecosystem": pkg[0], "package": pkg[1]}


def tops(running: dict, needs) -> dict:
    """Stage 3, "Top-level packages": for each package of `running` ({pkg: version text}),
    the names of the top-level packages from which it is reached along requirements between
    running packages, sorted, without repeats. `needs(pkg, text)` lists what the release
    the package runs requires, as [(pkg, parsed range)]. An edge exists whether or not the
    requirement holds."""
    edges = {pkg: [dep for dep, _ in needs(pkg, text) if dep in running]
             for pkg, text in running.items()}
    required = {dep for found in edges.values() for dep in found}
    via = {pkg: set() for pkg in running}
    for top in running:
        if top in required:
            continue
        seen, stack = set(), [top]
        while stack:
            pkg = stack.pop()
            if pkg in seen:
                continue
            seen.add(pkg)
            via[pkg].add(top[1])
            stack.extend(edges[pkg])
    return {pkg: sorted(names) for pkg, names in via.items()}


# Events that change no open exposure, advisory, acceptance or criticality, so never the §11
# summary (beyond the day, which its cache checks on its own).
QUIET = frozenset({"release", "yank", "freeze", "token", "plan"})


def stale(day: int, highest: int) -> None:
    if day < highest:
        raise conflict("stale_time", f"day {day} is before the highest accepted day {highest}")


class Record:  # pylint: disable=too-few-public-methods
    """One exposure, from the moment rule 2 starts to hold to the moment it stops. `changes`
    holds (day, version, via) for each day on which the version or via changed; the last
    entry of a day stands for the day. Once a rebuild has replaced a record, or the record
    has closed, nothing changes it again; a moment at the highest day changes only entries
    of that day."""

    __slots__ = ("d", "a", "eco", "name", "opened", "closed", "changes")

    def __init__(self, d, a, pkg, opened, changes):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self.d, self.a, self.eco, self.name = d, a, pkg[0], pkg[1]
        self.opened, self.closed, self.changes = opened, None, changes

    def open_at(self, day: int) -> bool:
        """Open at the end of `day`."""
        return self.opened <= day and (self.closed is None or self.closed > day)

    def at(self, day: int) -> tuple:
        """(day, version, via) in force at the end of `day`."""
        for change in reversed(self.changes):
            if change[0] <= day:
                return change
        return self.changes[0]

    def copy_until(self, day: int) -> "Record":
        """The record as it stood at the end of `day`, still open."""
        return Record(self.d, self.a, (self.eco, self.name), self.opened,
                      [c for c in self.changes if c[0] <= day])


def _record_key(record) -> tuple:
    return record.d, record.a


def _deployment_of(record) -> str:
    return record.d


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service knows. Not thread-safe: the caller holds the service lock."""

    def __init__(self):
        self.day = 0
        self.seq = 0                                   # the event being applied
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple, dict] = {}          # package -> version key -> release
        self.versions: dict[tuple, list] = {}          # package -> sorted [(key, text)]
        self.targets: dict[tuple, list] = {}           # the same, without yanked releases
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[tuple, list] = {}
        self.deployments_by_package: dict[tuple, set] = {}
        self.revisions: dict[str, list] = {}           # advisory -> [(day, seq, parsed|None, severity)]
        self.revision_days: dict[str, list] = {}       # advisory -> [day] of its revisions
        self.flag_seq: dict[str, int] = {}             # advisory -> seq of its exploit flag
        self.acceptances: dict[tuple, list] = {}       # (d, a) -> [(from, until, seq)]
        self.open: dict[str, dict] = {}                # d -> a -> exposure (the planner's view)
        self.held: dict[str, dict] = {}                # d -> a -> its open Record
        self.plans: dict[int, dict] = {}
        self.segments: dict[tuple, list] = {}          # planner caches, per package
        self.option_cache: dict[tuple, dict] = {}
        self.changes = 0                               # applied events, for read caches
        self.summary_changes = 0                       # applied events that could move §11
        self._summary = None
        self.pair_cache = None                         # planner: (changes, day, pairs)
        self.group_cache: dict[str, tuple] = {}        # planner: d -> (open ids, by package)
        self.plan_ctx = None
        self.floor = 0                                 # reads as_of an earlier day: 422
        self.late_floor = 0                            # scans before it 409, `known` 422
        self.touched: set[str] = set()                 # deployments whose open set changed
        self.list_days: list[int] = []                 # finished days with a base list
        self.day_lists: dict[int, list] = {}           # such a day -> records open at its end
        self.patches: dict[int, list] = {}             # finished day -> [(seq, d, records)]
        self.advance_days: list[int] = []              # each new highest day, in order
        self.advance_seqs: list[int] = []              # the seq of the event that set it
        self.flag_epoch = 0                            # flags applied: past `exploited` moved
        self.now_rows: dict[int, tuple] = {}           # day -> (patches, rows) as known now
        self.now_summaries: dict[int, tuple] = {}      # day -> (stamp, summary) as known now
        self.base_totals: dict[int, dict] = {}         # day -> per-advisory totals of its base
        self.known_cache: OrderedDict = OrderedDict()  # (kind, day, cut) -> rows or summary
        self.scope_of: dict[str, str] = {}             # current token hash -> caller scope
        self.hash_of: dict[str, str] = {}              # caller scope -> current token hash
        self.ever: set[str] = set()                    # every token hash ever held

    # ---- callers ------------------------------------------------------------------------

    def caller(self, token: str | None) -> str | None:
        """The caller scope a bearer token acts as, or None."""
        if token is None:
            return None
        return self.scope_of.get(token_hash(token))

    def _grant(self, scope: str, hashed: str) -> None:
        old = self.hash_of.get(scope)
        if old is not None:
            del self.scope_of[old]
        self.hash_of[scope] = hashed
        self.scope_of[hashed] = scope
        self.ever.add(hashed)

    # ---- applying events ----------------------------------------------------------------

    @classmethod
    def from_reset(cls, event: dict) -> "State":
        """A fresh state from a reset event (§4)."""
        state = cls()
        hashes = [event["feed"], event["scanner"], event["ops"]] + \
            [t["token_hash"] for t in event["teams"]]
        if len(set(hashes)) != len(hashes):
            raise invalid("tokens must be unique")
        state._grant(FEED, event["feed"])
        state._grant(SCANNER, event["scanner"])
        state._grant(OPS, event["ops"])
        for team in event["teams"]:
            state.teams[team["team_id"]] = {"team_id": team["team_id"]}
            state._grant(team_scope(team["team_id"]), team["token_hash"])
        for row in event["deployments"]:
            state.deployments[row["deployment_id"]] = {
                "deployment_id": row["deployment_id"], "team_id": row["team_id"],
                "criticality": row["criticality"], "windows": list(row["windows"]),
                "packages": {}, "last_scan_day": None, "freezes": [], "via": {},
                "history": [(0, row["criticality"], list(row["windows"]))],
                "scans": [], "scan_keys": [], "records": []}
            state.open[row["deployment_id"]] = {}
            state.held[row["deployment_id"]] = {}
        return state

    def check_time(self, kind: str, day: int) -> None:
        """§3, and stage 4's "Late scans": a scan may be up to 14 days before the highest
        accepted day, and not before the late floor of an imported document; every other
        request keeps §3."""
        if kind == "scan" and (day < self.day - LATE or day < self.late_floor):
            raise conflict("stale_time", f"day {day} is too far before the highest accepted "
                                         f"day {self.day}")
        if kind != "scan":
            stale(day, self.day)

    def apply(self, event: dict) -> tuple[int, dict]:
        """Apply one event. Returns (status, body), or raises ApiError and changes nothing."""
        kind = event["type"]
        handler = getattr(self, f"_apply_{kind}", None)
        if handler is None or kind in ("floor", "late_floor"):
            raise invalid(f"unknown event {kind!r}")
        self.check_time(kind, event["day"])
        self.seq = self.changes
        advancing = event["day"] > self.day
        before = self.touched
        self.touched = set()
        try:
            status, body = handler(event)
        except ApiError:
            self.touched = before | self.touched       # a refusal changes nothing
            raise
        if advancing:
            # The rows of deployments this event touched are worked out again too: its
            # changes all lie after the day that ends, so they leave that day's rows as
            # they were, and the next kept list needs them.
            self._finish_day(self.day, before | self.touched)
            self.advance_days.append(event["day"])
            self.advance_seqs.append(self.seq)
            self.day = event["day"]
        else:
            self.touched |= before
        self.changes += 1
        if kind not in QUIET:
            self.summary_changes += 1
        return status, body

    def apply_floor(self, event: dict) -> None:
        """Stage 3, "Upgrades": after an import of an earlier stage's document, reads as of a
        day before the document's highest day are refused. The event comes straight after
        the reset, before every other, and changes nothing else."""
        self.floor = event["day"]

    def apply_late_floor(self, event: dict) -> None:
        """Stage 4, "Upgrades": after an import of an earlier stage's document, a scan dated
        before the document's highest day is stale and `known` must be at least that day.
        The event comes after the reset and any floor event."""
        self.late_floor = event["day"]

    def _finish_day(self, today: int, touched: set) -> None:
        """The highest accepted day rises past `today`: keep the list of exposures open at
        its end, as known now (a base list). Only the rows of deployments whose exposures
        changed since the last kept list are worked out again. A record's closed day may
        already be later than `today`, set by the event that ends the day."""
        if touched:
            previous = self.day_lists[self.list_days[-1]] if self.list_days else []
            kept = [r for r in previous if r.d not in touched]
            for d in touched:
                kept.extend(r for r in self.deployments[d]["records"] if r.open_at(today))
            kept.sort(key=_record_key)
            self.list_days.append(today)
            self.day_lists[today] = kept
        # The day's summary totals, worked out once now that nothing dated `today` but a
        # late scan (a patch, taken out and put back by `past_summary`) can change them.
        criticality = {d: self.settings_at(d, today)[0] for d in self.deployments}
        self.base_totals[today] = self._totals(self.base_at(today), today, criticality)

    def release_of(self, pkg: tuple, text: str):
        """The release of `pkg` that is the same version as `text`, or None."""
        return self.releases.get(pkg, {}).get(versions.key(pkg[0], text))

    def _apply_release(self, event: dict):
        pkg, text, day = (event["ecosystem"], event["package"]), event["version"], event["day"]
        at = versions.key(pkg[0], text)
        if at in self.releases.get(pkg, {}):
            raise conflict("already_released", f"{pkg[0]} {pkg[1]} {text} is already released"
                                                f" (as {self.releases[pkg][at]['version']})")
        requires = [{"package": r["package"], "range": dict(r["range"])}
                    for r in event.get("requires", [])]
        needs = [((pkg[0], r["package"]), parse_ranges(pkg[0], [r["range"]])[0])
                 for r in requires]
        self.releases.setdefault(pkg, {})[at] = {"version": text, "day": day, "yanked": None,
                                                 "requires": requires, "needs": needs}
        self._forget(pkg)
        bisect.insort(self.versions.setdefault(pkg, []), (at, text))
        bisect.insort(self.targets.setdefault(pkg, []), (at, text))
        return 201, {"release": {**named(pkg), "version": text, "day": day,
                                 "requires": [{"package": r["package"],
                                               "range": dict(r["range"])} for r in requires]}}

    def needs(self, pkg: tuple, text: str) -> list:
        """Stage 3: what the release of `pkg` that `text` is the same version as requires,
        as [(required pkg, (low key, high key))]; [] when there is no such release."""
        release = self.release_of(pkg, text)
        return release["needs"] if release is not None else []

    def _apply_yank(self, event: dict):
        """Stage 2: from the yank on, no plan upgrades to the release."""
        pkg, day = (event["ecosystem"], event["package"]), event["day"]
        release = self.release_of(pkg, event["version"])
        if release is None:
            raise conflict("unknown_release",
                           f"{pkg[0]} {pkg[1]} {event['version']} has not been released")
        if release["yanked"] is not None:
            raise conflict("already_yanked", f"{pkg[0]} {pkg[1]} {release['version']} is "
                                             f"already yanked")
        release["yanked"] = day
        at = versions.key(pkg[0], release["version"])
        self.targets[pkg].remove((at, release["version"]))
        self._forget(pkg)
        return 200, {"yank": {**named(pkg), "version": release["version"], "day": day}}

    def _apply_freeze(self, event: dict):
        """Stage 2: the deployment gets no upgrade on any day from `from` to `until`."""
        deployment = self._deployment(event["deployment_id"])
        deployment["freezes"].append((event["from"], event["until"]))
        return 201, {"freeze": {"deployment_id": event["deployment_id"], "from": event["from"],
                                "until": event["until"], "day": event["day"]}}

    def frozen(self, deployment_id: str, day: int) -> bool:
        return any(start <= day <= end
                   for start, end in self.deployments[deployment_id]["freezes"])

    # ---- advisories ---------------------------------------------------------------------

    def _apply_advisory(self, event: dict):
        advisory_id = event["advisory_id"]
        if advisory_id in self.advisories:
            raise conflict("already_exists", f"advisory {advisory_id} already exists")
        pkg = (event["ecosystem"], event["package"])
        parsed = parse_ranges(pkg[0], event["ranges"])
        self.advisories[advisory_id] = {
            "advisory_id": advisory_id, **named(pkg),
            "ranges": [dict(r) for r in event["ranges"]],
            "severity": event["severity"], "likelihood": event["likelihood"],
            "published_day": event["day"], "exploited_day": None,
            "amended_day": None, "withdrawn_day": None, "parsed": parsed}
        self.revisions[advisory_id] = [(event["day"], self.seq, parsed, event["severity"])]
        self.revision_days[advisory_id] = [event["day"]]
        self.advisories_by_package.setdefault(pkg, []).append(advisory_id)
        self._forget(pkg)
        self._advisory_moment(advisory_id, event["day"])
        return 201, {"advisory": self.advisory_view(advisory_id)}

    def _live(self, advisory_id: str) -> dict:
        """The advisory, unless it is unknown (404) or withdrawn (`409 withdrawn`)."""
        advisory = self.advisories.get(advisory_id)
        if advisory is None:
            raise not_found(f"no advisory {advisory_id}")
        if advisory["withdrawn_day"] is not None:
            raise conflict("withdrawn", f"advisory {advisory_id} is withdrawn")
        return advisory

    def _apply_amendment(self, event: dict):
        """Stage 4: from its moment on, the advisory has the new ranges or severity."""
        advisory_id = event["advisory_id"]
        advisory = self._live(advisory_id)
        if event["ecosystem"] != advisory["ecosystem"]:
            raise invalid("an amendment's ranges are in its advisory's ecosystem")
        if "ranges" in event:
            advisory["ranges"] = [dict(r) for r in event["ranges"]]
            advisory["parsed"] = parse_ranges(advisory["ecosystem"], event["ranges"])
        if "severity" in event:
            advisory["severity"] = event["severity"]
        advisory["amended_day"] = event["day"]
        self._revise(advisory_id, event["day"], advisory["parsed"])
        return 200, {"advisory": self.advisory_view(advisory_id)}

    def _apply_withdrawal(self, event: dict):
        """Stage 4: from its moment on, the advisory exposes nothing."""
        advisory_id = event["advisory_id"]
        advisory = self._live(advisory_id)
        advisory["withdrawn_day"] = event["day"]
        advisory["parsed"] = []                 # the planner sees no coverage
        self._revise(advisory_id, event["day"], None)
        return 200, {"advisory": self.advisory_view(advisory_id)}

    def _revise(self, advisory_id: str, day: int, parsed) -> None:
        """A revision at the current moment: open and close exposures across the fleet, and
        move the planner's fix-by days to the current severity."""
        advisory = self.advisories[advisory_id]
        pkg = (advisory["ecosystem"], advisory["package"])
        self.revisions[advisory_id].append((day, self.seq, parsed, advisory["severity"]))
        self.revision_days[advisory_id].append(day)
        self._forget(pkg)
        self._advisory_moment(advisory_id, day)
        for deployment_id in self.deployments_by_package.get(pkg, ()):
            exposure = self.open[deployment_id].get(advisory_id)
            if exposure is not None:
                exposure["fix_by"] = fix_by(exposure["opened_day"], advisory["severity"])

    def covering(self, advisory_id: str):
        """What the advisory covers now: its parsed ranges, or None once withdrawn."""
        return self.revisions[advisory_id][-1][2]

    def severity_on(self, advisory_id: str, day: int) -> int:
        """The advisory's severity on `day`: of its last revision up to that day's end."""
        days = self.revision_days[advisory_id]
        return self.revisions[advisory_id][max(0, bisect.bisect_right(days, day) - 1)][3]

    def _apply_exploited(self, event: dict):
        """§7, and stage 4: withdrawn, then already exploited, then before publication."""
        advisory = self._live(event["advisory_id"])
        if advisory["exploited_day"] is not None:
            raise conflict("already_exploited", f"advisory {event['advisory_id']} is already "
                                                f"flagged exploited")
        since = event.get("since")
        if since is not None and since < advisory["published_day"]:
            raise conflict("before_publication", f"since {since} is before the advisory's "
                                                 f"publication on day "
                                                 f"{advisory['published_day']}")
        advisory["exploited_day"] = event["day"] if since is None else since
        self.flag_seq[event["advisory_id"]] = self.seq
        self.flag_epoch += 1
        return 200, {"advisory": self.advisory_view(event["advisory_id"])}

    # ---- deployments --------------------------------------------------------------------

    def _apply_scan(self, event: dict):
        deployment = self._deployment(event["deployment_id"])
        for row in event["packages"]:
            if self.release_of((row["ecosystem"], row["package"]), row["version"]) is None:
                raise conflict("unknown_release", f"{row['ecosystem']} {row['package']} "
                                                  f"{row['version']} has not been released")
        d, day = deployment["deployment_id"], event["day"]
        running = {(row["ecosystem"], row["package"]): row["version"]
                   for row in event["packages"]}
        scan = (day, self.seq, running, tops(running, self.needs))
        if day >= self.day:
            deployment["scans"].append(scan)
            deployment["scan_keys"].append((day, self.seq))
            self._set_current(deployment)
            check = set(self.held[d])
            for pkg in running:
                check.update(self.advisories_by_package.get(pkg, ()))
            covers = {a: self.covering(a) for a in check}
            self._step(d, self.held[d], deployment["records"], running, scan[3], day, check,
                       covers, True)
        else:
            at = bisect.bisect_right(deployment["scan_keys"], (day, self.seq))
            deployment["scans"].insert(at, scan)
            deployment["scan_keys"].insert(at, (day, self.seq))
            self._set_current(deployment)
            self._rebuild(d, day)
        return 200, {"deployment": self.deployment_view(d)}

    def _set_current(self, deployment: dict) -> None:
        """B6: what a deployment runs now is its scan with the highest (day, seq)."""
        d = deployment["deployment_id"]
        latest, _, running, via = deployment["scans"][-1]
        for name in deployment["packages"]:
            if name not in running:
                self.deployments_by_package[name].discard(d)
        for name in running:
            self.deployments_by_package.setdefault(name, set()).add(d)
        deployment["packages"] = running
        deployment["via"] = via
        deployment["last_scan_day"] = latest

    def _apply_change(self, event: dict):
        deployment = self._deployment(event["deployment_id"])
        if "criticality" in event:
            deployment["criticality"] = event["criticality"]
        if "windows" in event:
            deployment["windows"] = list(event["windows"])
        deployment["history"].append((event["day"], deployment["criticality"],
                                      list(deployment["windows"])))
        return 200, {"deployment": self.deployment_view(deployment["deployment_id"])}

    def _apply_token(self, event: dict):
        target = event["target"]
        if target.startswith("team:"):
            team_id = target[len("team:"):]
            if team_id not in self.teams:
                raise not_found(f"no team {team_id}")
            answer = {"team_id": team_id, "day": event["day"]}
        elif target in (FEED, SCANNER):
            answer = {"role": target, "day": event["day"]}
        else:
            raise invalid("a new token is for the feed, the scanner or a team")
        if event["token_hash"] in self.ever:
            raise conflict("token_taken", "that token is or has been held by a caller")
        self._grant(target, event["token_hash"])
        return 200, {"token": answer}

    def _apply_plan(self, event: dict):
        if event["day"] in self.plans:
            raise conflict("already_planned", f"day {event['day']} already has a plan")
        planner.check(self, event["day"], event["slots"], event["upgrades"])
        plan = {"day": event["day"], "slots": event["slots"],
                "upgrades": [dict(u) for u in event["upgrades"]]}
        self.plans[event["day"]] = plan
        return 201, {"plan": plan}

    def _apply_acceptance(self, event: dict):
        """Stage 4, "Accepted risk": the deployment must hold an exposure to the advisory
        that is open now. An unknown deployment is refused before that, as 404."""
        d, a = event["deployment_id"], event["advisory_id"]
        self._deployment(d)
        if a not in self.open[d]:
            raise conflict("not_exposed", f"{d} has no open exposure to {a}")
        self.acceptances.setdefault((d, a), []).append((event["day"], event["until"],
                                                        self.seq))
        return 201, {"acceptance": {"deployment_id": d, "advisory_id": a,
                                    "from": event["day"], "until": event["until"]}}

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int):
        """The highest `until` of the pair's acceptances covering `day`, or None."""
        best = None
        for start, end, _ in self.acceptances.get((deployment_id, advisory_id), ()):
            if start <= day <= end and (best is None or end > best):
                best = end
        return best

    def _forget(self, package: tuple) -> None:
        """Drop the planner's caches for a package whose releases or advisories changed."""
        self.segments.pop(package, None)
        self.option_cache.pop(package, None)

    def _deployment(self, deployment_id: str) -> dict:
        deployment = self.deployments.get(deployment_id)
        if deployment is None:
            raise not_found(f"no deployment {deployment_id}")
        return deployment

    # ---- exposures by moment ------------------------------------------------------------

    def _advisory_moment(self, advisory_id: str, day: int) -> None:
        """A publication, amendment or withdrawal at the current moment, for every
        deployment that runs the package now."""
        advisory = self.advisories[advisory_id]
        pkg = (advisory["ecosystem"], advisory["package"])
        covers = {advisory_id: self.covering(advisory_id)}
        for d in sorted(self.deployments_by_package.get(pkg, ())):
            deployment = self.deployments[d]
            self._step(d, self.held[d], deployment["records"], deployment["packages"],
                       deployment["via"], day, (advisory_id,), covers, True)

    def _step(self, d, held, records, running, via, day, check, covers, live):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
        """One moment for deployment `d`: open, update and close its exposures to the
        advisories in `check`, given what it runs and what each advisory covers (`covers`:
        parsed ranges, or None for nothing). `live`: the moment is the current one, so the
        planner's view of open exposures changes with it. Advisories are taken in id order,
        so the order records are made in never depends on hashing."""
        exposures = self.open[d] if live else None
        for a in sorted(check):
            advisory = self.advisories[a]
            pkg = (advisory["ecosystem"], advisory["package"])
            version = running.get(pkg)
            parsed = covers.get(a)
            holds = version is not None and parsed is not None and \
                inside(versions.key(pkg[0], version), parsed)
            record = held.get(a)
            if holds:
                entry = (day, version, via.get(pkg, []))
                if record is None:
                    record = held[a] = Record(d, a, pkg, day, [entry])
                    records.append(record)
                    self.touched.add(d)
                    if live:
                        exposures[a] = {**named(pkg), "version": version, "opened_day": day,
                                        "fix_by": fix_by(day, advisory["severity"])}
                    continue
                changes = record.changes
                if changes[-1][0] == day and len(changes) > 1:
                    changes.pop()               # the day's entry is worked out again
                if changes[-1][1:] != entry[1:]:
                    if changes[-1][0] == day:
                        changes[-1] = entry
                    else:
                        changes.append(entry)
                if live:
                    exposures[a]["version"] = version
            elif record is not None:
                record.closed = day
                del held[a]
                self.touched.add(d)
                if live:
                    del exposures[a]

    @staticmethod
    def _scan_until(deployment: dict, day: int):
        """The deployment's last scan up to the end of `day`, (day, seq, running, via), or
        None."""
        at = bisect.bisect_right(deployment["scan_keys"], (day, float("inf")))
        return deployment["scans"][at - 1] if at else None

    def _rebuild(self, d: str, late: int) -> None:  # pylint: disable=too-many-locals
        """A scan dated `late`, before the highest accepted day: work out the deployment's
        exposures again from the end of the day before, moment by moment, with every
        advisory as it was at each moment. Records that closed before `late` are kept as
        they are; every other one is replaced, so records referenced from earlier lists
        never change."""
        deployment = self.deployments[d]
        before = late - 1
        start = self._scan_until(deployment, before)
        held, records = {}, []
        for record in deployment["records"]:
            if record.closed is not None and record.closed <= before:
                records.append(record)
            elif record.opened <= before:
                copy = held[record.a] = record.copy_until(before)
                records.append(copy)
        running, via = (start[2], start[3]) if start else ({}, {})
        scans = [s for s in deployment["scans"] if s[0] >= late]
        packages = set(running)
        for scan in scans:
            packages.update(scan[2])
        covers, moments = {}, []
        for a in sorted({a for pkg in packages for a in self.advisories_by_package.get(pkg, ())}):
            revisions = self.revisions[a]
            upto = [r for r in revisions if r[0] <= before]
            covers[a] = upto[-1][2] if upto else None
            moments.extend((r[0], r[1], None, a, r[2]) for r in revisions if r[0] >= late)
        moments.extend((s[0], s[1], s, None, None) for s in scans)
        moments.sort(key=lambda m: (m[0], m[1]))
        for day, _, scan, a, parsed in moments:
            if scan is not None:
                running, via = scan[2], scan[3]
                check = set(held)
                for pkg in running:
                    check.update(self.advisories_by_package.get(pkg, ()))
                self._step(d, held, records, running, via, day, check, covers, False)
            else:
                covers[a] = parsed
                self._step(d, held, records, running, via, day, (a,), covers, False)
        deployment["records"] = records
        self.held[d] = held
        self.open[d] = {
            a: {"ecosystem": r.eco, "package": r.name, "version": r.changes[-1][1],
                "opened_day": r.opened,
                "fix_by": fix_by(r.opened, self.advisories[a]["severity"])}
            for a, r in sorted(held.items())}
        self.touched.add(d)
        for day in range(late, self.day):
            self.patches.setdefault(day, []).append(
                (self.seq, d, records, self._patch_delta(d, day, records)))

    def _patch_delta(self, d: str, day: int, records: list) -> dict:
        """What a patch of deployment `d` changes in `day`'s summary totals: its records open
        at the end of `day`, less `d`'s rows of the base list. Worked out once, here, so a
        read of what was known adds deltas instead of counting rows (`past_summary`)."""
        criticality = {d: self.settings_at(d, day)[0]}
        base = self.base_at(day)
        low = bisect.bisect_left(base, d, key=_deployment_of)
        high = bisect.bisect_right(base, d, key=_deployment_of)
        delta = self._totals([r for r in records if r.open_at(day)], day, criticality)
        for a, slot in self._totals(base[low:high], day, criticality).items():
            mine = delta.setdefault(a, [0, 0, 0])
            for k in range(3):
                mine[k] -= slot[k]
        return delta

    # ---- the present --------------------------------------------------------------------

    def exposure_view(self, deployment_id: str, advisory_id: str) -> dict:
        exposure = self.open[deployment_id][advisory_id]
        record = self.held[deployment_id][advisory_id]
        until = self.accepted_until(deployment_id, advisory_id, self.day)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": exposure["ecosystem"], "package": exposure["package"],
                "version": exposure["version"],
                "via": list(record.changes[-1][2]),
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": self.advisories[advisory_id]["exploited_day"] is not None,
                "overdue": self.day > exposure["fix_by"] and until is None,
                "accepted_until": until}

    def open_pairs(self, deployment_ids) -> list[tuple[str, str]]:
        """Open exposures of `deployment_ids` in (deployment_id, advisory_id) order."""
        return [(d, a) for d in sorted(deployment_ids) for a in sorted(self.open[d])]

    def page(self, deployment_ids, after: tuple | None, limit: int, eco: str | None = None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """(up to `limit` open exposures sorting after `after`, in ecosystem `eco` if given,
        whether more follow). Stops as soon as the page is full instead of listing
        everything."""
        rows = []
        for d in sorted(deployment_ids):
            if after is not None and d < after[0]:
                continue
            held = self.open[d]
            for a in sorted(held):
                if after is not None and (d, a) <= after:
                    continue
                if eco is not None and held[a]["ecosystem"] != eco:
                    continue
                if len(rows) == limit:
                    return rows, True
                rows.append((d, a))
        return rows, False

    def summary(self) -> dict:
        """§11 as of the highest accepted day. Cached until the day moves or an event that
        can change an exposure, an advisory, an acceptance or a criticality is applied."""
        stamp = (self.day, self.summary_changes)
        if self._summary is not None and self._summary[0] == stamp:
            return dict(self._summary[1])
        day, factor = self.day, {}
        count = overdue = exploited = risk = 0
        for d, held in self.open.items():
            criticality = self.deployments[d]["criticality"]
            for a, exposure in held.items():
                found = factor.get(a)
                if found is None:
                    advisory = self.advisories[a]
                    flagged = advisory["exploited_day"]
                    found = factor[a] = (
                        advisory["severity"] * (EXPLOITED_FACTOR if flagged is not None and
                                                flagged <= day else 1),
                        flagged is not None)
                count += 1
                exploited += found[1]
                if self.acceptances and self.accepted_until(d, a, day) is not None:
                    continue                    # accepted: not overdue, and weight 0
                late = day > exposure["fix_by"]
                overdue += late
                risk += criticality * found[0] * (OVERDUE_FACTOR if late else 1)
        result = {"day": day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": exploited, "risk": risk}
        self._summary = (stamp, result)
        return dict(result)

    # ---- the past (stage 3 "Reading the past", stage 4 "Reading what was known") --------

    def cut(self, known: int):
        """The seq of the first request accepted with a day greater than `known`, or None
        when there is none yet (`known` is the highest accepted day)."""
        at = bisect.bisect_right(self.advance_days, known)
        return self.advance_seqs[at] if at < len(self.advance_seqs) else None

    def base_at(self, day: int) -> list:
        """The base list of finished `day`: its records open at its end as known when the
        day finished, in (deployment_id, advisory_id) order."""
        at = bisect.bisect_right(self.list_days, day)
        return self.day_lists[self.list_days[at - 1]] if at else []

    def _latest_patches(self, day: int, cut) -> dict:
        """Deployment -> (records, summary delta) as last rebuilt before `cut`, from the
        patches of `day`."""
        latest = {}
        for seq, d, records, delta in self.patches.get(day, ()):
            if cut is None or seq < cut:
                latest[d] = (records, delta)
        return latest

    def rows_at(self, day: int, cut=None) -> list:
        """Records open at the end of finished `day` in (deployment_id, advisory_id) order:
        as known now (`cut` None), or as known before the request with seq `cut`. A read
        with a cut can never change, so it is kept in a bounded cache."""
        if cut is None:
            stamp = len(self.patches.get(day, ()))
            found = self.now_rows.get(day)
            if found is not None and found[0] == stamp:
                return found[1]
        else:
            found = self._known_get(("rows", day, cut))
            if found is not None:
                return found
        rows = self.base_at(day)
        latest = self._latest_patches(day, cut)
        if latest:
            rows = list(rows)
            for d in sorted(latest):
                low = bisect.bisect_left(rows, d, key=_deployment_of)
                high = bisect.bisect_right(rows, d, key=_deployment_of)
                rows[low:high] = sorted((r for r in latest[d][0] if r.open_at(day)),
                                        key=_record_key)
        if cut is None:
            self.now_rows[day] = (len(self.patches.get(day, ())), rows)
        else:
            self._known_put(("rows", day, cut), rows)
        return rows

    def _known_get(self, key):
        found = self.known_cache.get(key)
        if found is not None:
            self.known_cache.move_to_end(key)
        return found

    def _known_put(self, key, value) -> None:
        self.known_cache[key] = value
        while len(self.known_cache) > KNOWN_CACHE:
            self.known_cache.popitem(last=False)

    def exploited_at(self, advisory_id: str, day: int, cut=None) -> bool:
        """Whether the advisory was exploited on `day`, as flagged before `cut`."""
        flagged = self.advisories[advisory_id]["exploited_day"]
        return flagged is not None and flagged <= day and \
            (cut is None or self.flag_seq[advisory_id] < cut)

    def settings_at(self, deployment_id: str, day: int) -> tuple:
        """(criticality, windows) at the end of `day`: a change on `day` already applies."""
        history = self.deployments[deployment_id]["history"]
        found = history[0]
        for row in history:
            if row[0] > day:
                break
            found = row
        return found[1], found[2]

    def past_view(self, record: Record, day: int, cut=None) -> dict:
        """An exposure as it stood at the end of finished `day`."""
        d, a = record.d, record.a
        _, version, via = record.at(day)
        due = fix_by(record.opened, self.severity_on(a, day))
        until = self.accepted_until(d, a, day)
        return {"deployment_id": d, "advisory_id": a, "ecosystem": record.eco,
                "package": record.name, "version": version, "via": list(via),
                "opened_day": record.opened, "fix_by": due,
                "exploited": self.exploited_at(a, day, cut),
                "overdue": day > due and until is None, "accepted_until": until}

    def past_page(self, deployment_ids, after, limit: int, eco, day: int, cut=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """`page` as of the end of finished `day`."""
        wanted = set(deployment_ids)
        records = self.rows_at(day, cut)
        start = 0 if after is None else bisect.bisect_right(records, after, key=_record_key)
        rows = []
        for record in records[start:]:
            if record.d not in wanted or (eco is not None and record.eco != eco):
                continue
            if len(rows) == limit:
                return rows, True
            rows.append(record)
        return rows, False

    def _totals(self, rows, day: int, criticality: dict) -> dict:
        """Per advisory: [open, overdue, Σ criticality × overdue factor of the exposures not
        accepted], over `rows` at the end of `day`."""
        totals, allowed = {}, {}                # allowed: advisory -> days §9 gives to fix
        accepted = self.acceptances
        for record in rows:
            a = record.a
            slot = totals.get(a)
            if slot is None:
                slot = totals[a] = [0, 0, 0]
                allowed[a] = fix_by(0, self.severity_on(a, day))
            slot[0] += 1
            d = record.d
            if accepted and (d, a) in accepted and \
                    self.accepted_until(d, a, day) is not None:
                continue
            late = day > record.opened + allowed[a]
            slot[1] += late
            slot[2] += criticality[d] * (OVERDUE_FACTOR if late else 1)
        return totals

    def past_summary(self, day: int, cut=None) -> dict:  # pylint: disable=too-many-locals
        """§11 as of the end of finished `day`, with that day's criticality and severities;
        as known now, or before the request with seq `cut`. Each base list's totals per
        advisory are worked out once; patched deployments are taken out and put back."""
        if cut is None:
            stamp = (len(self.patches.get(day, ())), self.flag_epoch)
            found = self.now_summaries.get(day)
            if found is not None and found[0] == stamp:
                return dict(found[1])
        else:
            found = self._known_get(("summary", day, cut))
            if found is not None:
                return dict(found)
        totals = self.base_totals.get(day)
        if totals is None:
            criticality = {d: self.settings_at(d, day)[0] for d in self.deployments}
            totals = self.base_totals[day] = self._totals(self.base_at(day), day, criticality)
        latest = self._latest_patches(day, cut)
        if latest:
            totals = {a: list(slot) for a, slot in totals.items()}
            for _, delta in latest.values():    # each patched deployment's change
                for a, slot in delta.items():
                    mine = totals.setdefault(a, [0, 0, 0])
                    for k in range(3):
                        mine[k] += slot[k]
        count = overdue = exploited_open = risk = 0
        for a, (opened, late, weighed) in totals.items():
            count += opened
            overdue += late
            flagged = self.exploited_at(a, day, cut)
            exploited_open += opened if flagged else 0
            risk += self.severity_on(a, day) * (EXPLOITED_FACTOR if flagged else 1) * weighed
        found = {"day": day, "open_exposures": count, "overdue": overdue,
                 "exploited_open": exploited_open, "risk": risk}
        if cut is None:
            self.now_summaries[day] = ((len(self.patches.get(day, ())), self.flag_epoch),
                                       found)
        else:
            self._known_put(("summary", day, cut), found)
        return dict(found)

    def past_deployment(self, deployment_id: str, day: int) -> dict:
        """A deployment's record as it stood at the end of `day`, as known now."""
        deployment = self.deployments[deployment_id]
        level, windows = self.settings_at(deployment_id, day)
        scan = self._scan_until(deployment, day)
        running = scan[2] if scan else {}
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": level, "windows": list(windows),
                "packages": [{**named(p), "version": running[p]} for p in sorted(running)],
                "last_scan_day": scan[0] if scan else None}

    # ---- views and transfer -------------------------------------------------------------

    def deployment_view(self, deployment_id: str) -> dict:
        deployment = self.deployments[deployment_id]
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": deployment["criticality"],
                "windows": list(deployment["windows"]),
                "packages": [{**named(p), "version": deployment["packages"][p]}
                             for p in sorted(deployment["packages"])],
                "last_scan_day": deployment["last_scan_day"]}

    ADVISORY_FIELDS = ("advisory_id", "ecosystem", "package", "ranges", "severity",
                       "likelihood", "published_day", "exploited_day", "amended_day",
                       "withdrawn_day")

    def advisory_view(self, advisory_id: str) -> dict:
        advisory = self.advisories[advisory_id]
        return {k: ([dict(r) for r in advisory[k]] if k == "ranges" else advisory[k])
                for k in self.ADVISORY_FIELDS}

    def exposure_rows(self) -> dict:
        """The exposures an export carries: every open one in (deployment_id, advisory_id)
        order, and every closed one of the current records, by deployment, advisory and
        opened day. A closed one's `fix_by` takes the severity of the day it closed."""
        opened = [{"deployment_id": d, "advisory_id": a, **self.open[d][a]}
                  for d, a in self.open_pairs(self.deployments)]
        closed = []
        for d in sorted(self.deployments):
            for record in sorted((r for r in self.deployments[d]["records"]
                                  if r.closed is not None),
                                 key=lambda r: (r.a, r.opened, r.closed)):
                closed.append({"deployment_id": d, "advisory_id": record.a,
                               "ecosystem": record.eco, "package": record.name,
                               "version": record.changes[-1][1], "opened_day": record.opened,
                               "fix_by": fix_by(record.opened,
                                                self.severity_on(record.a, record.closed)),
                               "closed_day": record.closed})
        return {"open": opened, "closed": closed}


def check_event_shape(event) -> dict:  # pylint: disable=too-many-return-statements,too-many-branches
    """Validate an event from an imported document with the request validators."""
    if not isinstance(event, dict) or not isinstance(event.get("type"), str):
        raise invalid("an event must be an object with a type")
    kind = event["type"]
    body = {k: v for k, v in event.items() if k != "type"}
    if kind == "release":
        return {"type": kind, **validate.release_body(body)}
    if kind == "yank":
        return {"type": kind, **validate.yank_body(body)}
    if kind == "freeze":
        return {"type": kind, **validate.freeze_body(body)}
    if kind == "advisory":
        return {"type": kind, **validate.advisory_body(body)}
    if kind == "exploited":
        validate.obj(body, ("advisory_id", "day"), ("since",), what="an exploited event")
        rest = {k: v for k, v in body.items() if k != "advisory_id"}
        return {"type": kind, "advisory_id": validate.ident(body["advisory_id"], "advisory_id"),
                **validate.exploited_body(rest)}
    if kind == "amendment":
        validate.obj(body, ("advisory_id", "ecosystem", "day"), ("ranges", "severity"),
                     what="an amendment event")
        eco = validate.ecosystem(body)
        rest = {k: v for k, v in body.items() if k not in ("advisory_id", "ecosystem")}
        return {"type": kind, "advisory_id": validate.ident(body["advisory_id"], "advisory_id"),
                "ecosystem": eco, **validate.amendment_body(rest, eco)}
    if kind == "withdrawal":
        validate.obj(body, ("advisory_id", "day"), what="a withdrawal event")
        return {"type": kind, "advisory_id": validate.ident(body["advisory_id"], "advisory_id"),
                **validate.withdrawal_body({"day": body["day"]})}
    if kind == "acceptance":
        return {"type": kind, **validate.acceptance_body(body)}
    if kind in ("scan", "change"):
        rest = {k: v for k, v in body.items() if k != "deployment_id"}
        deployment_id = validate.ident(body.get("deployment_id"), "deployment_id")
        checked = validate.scan_body(rest) if kind == "scan" else validate.change_body(rest)
        return {"type": kind, "deployment_id": deployment_id, **checked}
    if kind == "token":
        validate.obj(body, ("target", "token_hash", "day"), what="a token event")
        if not isinstance(body["target"], str):
            raise invalid("a token event's target must be a string")
        return {"type": kind, "target": body["target"],
                "token_hash": hashed_token(body["token_hash"]),
                "day": validate.day(body["day"])}
    if kind == "plan":
        validate.obj(body, ("day", "slots", "upgrades"), what="a plan event")
        checked = validate.plan_body({"day": body["day"], "slots": body["slots"]})
        if not isinstance(body["upgrades"], list):
            raise invalid("a plan's upgrades must be a list")
        upgrades = []
        for row in body["upgrades"]:
            validate.obj(row, ("deployment_id", "ecosystem", "package", "version"),
                         what="an upgrade")
            eco = validate.ecosystem(row)
            upgrades.append({"deployment_id": validate.ident(row["deployment_id"],
                                                             "deployment_id"),
                             "ecosystem": eco, "package": validate.package(row["package"]),
                             "version": validate.version(row["version"], eco)})
        return {"type": kind, **checked, "upgrades": upgrades}
    raise invalid(f"unknown event type {kind!r}")


def hashed_token(value) -> str:
    if not isinstance(value, str) or len(value) != 64 or \
            any(c not in "0123456789abcdef" for c in value):
        raise invalid("a token hash must be 64 lowercase hex digits")
    return value


def reset_event(body: dict) -> dict:
    """A reset request body (validated) as an event: tokens become hashes."""
    return {"type": "reset",
            "teams": [{"team_id": t["team_id"], "token_hash": token_hash(t["token"])}
                      for t in body["teams"]],
            "deployments": [dict(d) for d in body["deployments"]],
            "feed": token_hash(body["feed_token"]),
            "scanner": token_hash(body["scanner_token"]),
            "ops": token_hash(body["ops_token"])}


def check_reset_event(event) -> dict:
    """Validate a reset event from an imported document."""
    validate.obj(event, ("type", "teams", "deployments", "feed", "scanner", "ops"),
                 what="the reset event")
    if event["type"] != "reset" or not isinstance(event["teams"], list):
        raise invalid("the first event must be the reset")
    teams = []
    for team in event["teams"]:
        validate.obj(team, ("team_id", "token_hash"), what="a team")
        teams.append({"team_id": team["team_id"], "token": team["token_hash"]})
    body = validate.reset_body({"teams": teams, "deployments": event["deployments"],
                                "feed_token": event["feed"], "scanner_token": event["scanner"],
                                "ops_token": event["ops"]})
    for value in [t["token"] for t in body["teams"]] + \
            [body["feed_token"], body["scanner_token"], body["ops_token"]]:
        hashed_token(value)
    return {"type": "reset",
            "teams": [{"team_id": t["team_id"], "token_hash": t["token"]}
                      for t in body["teams"]],
            "deployments": body["deployments"], "feed": body["feed_token"],
            "scanner": body["scanner_token"], "ops": body["ops_token"]}


__all__ = ["State", "ApiError", "token_hash", "team_scope", "reset_event"]
