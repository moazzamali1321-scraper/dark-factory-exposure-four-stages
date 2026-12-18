"""The service's state and the rules that change it (spec §1, §3, §5–§11, stages 2 and 3).

State changes only by applying events. A live request, a restart's replay and an import all
use `State.apply`, so they share every state check. An event is the normalized request,
with tokens replaced by their hashes and a plan's upgrades included.

A package is its ecosystem and its name together: internally the pair `(ecosystem, name)`.
Versions compare by their ecosystem's sort key (`versions.key`); two texts with the same key
are the same version. Records keep each version as the request that gave it wrote it.

Stage 3 keeps the past, all derived from the same events: each deployment's attribute
history and scan history (with the `via` of each scan), and for every finished day the
sorted list of exposures open at its end. Reads `as_of` an earlier day use these.
"""
from __future__ import annotations

import bisect
import hashlib

from . import planner, validate, versions
from .errors import ApiError, conflict, invalid, not_found

FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))   # §9: severity floor, days to fix
EXPLOITED_FACTOR = 10                                # §11
OVERDUE_FACTOR = 5                                   # §11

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


# Events that change no open exposure, advisory or criticality, so never the §11 summary
# (beyond the day, which its cache checks on its own).
QUIET = frozenset({"release", "yank", "freeze", "token", "plan"})


def stale(day: int, highest: int) -> None:
    if day < highest:
        raise conflict("stale_time", f"day {day} is before the highest accepted day {highest}")


class State:  # pylint: disable=too-many-instance-attributes
    """Everything the service knows. Not thread-safe: the caller holds the service lock."""

    def __init__(self):
        self.day = 0
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple, dict] = {}          # package -> version key -> release
        self.versions: dict[tuple, list] = {}          # package -> sorted [(key, text)]
        self.targets: dict[tuple, list] = {}           # the same, without yanked releases
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[str, list] = {}
        self.deployments_by_package: dict[str, set] = {}
        self.open: dict[str, dict] = {}                # deployment -> advisory -> exposure
        self.closed: list[dict] = []                   # exposures that have closed
        self.plans: dict[int, dict] = {}
        self.segments: dict[str, list] = {}            # planner caches, per package
        self.option_cache: dict[str, dict] = {}
        self.changes = 0                               # applied events, for read caches
        self.summary_changes = 0                       # applied events that could move §11
        self._summary = None
        self.pair_cache = None                         # planner: (changes, day, pairs)
        self.floor = 0                                 # reads as_of an earlier day: 422
        self.records: dict[tuple, list] = {}           # (d, a) -> its open exposure's record
        self.opened_today: list[list] = []             # records opened on `self.day`
        self.closed_today: list[list] = []             # records closed on `self.day`
        self.list_days: list[int] = []                 # finished days whose list changed
        self.day_lists: dict[int, list] = {}           # such a day -> records open at its end
        self.past_summaries: dict[int, dict] = {}      # finished day -> its summary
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
                "scans": [], "scan_days": []}
            state.open[row["deployment_id"]] = {}
        return state

    def apply(self, event: dict) -> tuple[int, dict]:
        """Apply one event. Returns (status, body), or raises ApiError and changes nothing."""
        kind = event["type"]
        handler = getattr(self, f"_apply_{kind}", None)
        if handler is None or kind == "floor":
            raise invalid(f"unknown event {kind!r}")
        stale(event["day"], self.day)
        advancing = event["day"] > self.day
        if advancing:
            finished = (self.opened_today, self.closed_today)
            self.opened_today, self.closed_today = [], []
        try:
            status, body = handler(event)
        except ApiError:
            if advancing:                       # a refusal changes nothing
                self.opened_today, self.closed_today = finished
            raise
        if advancing:
            self._finish_day(self.day, *finished)
        self.day = max(self.day, event["day"])
        self.changes += 1
        if kind not in QUIET:
            self.summary_changes += 1
        return status, body

    def apply_floor(self, event: dict) -> None:
        """Stage 3, "Upgrades": after an import of an earlier stage's document, reads as of a
        day before the document's highest day are refused. The event comes straight after
        the reset, before every other, and changes nothing else."""
        self.floor = event["day"]

    def _finish_day(self, today: int, opened: list, closed: list) -> None:
        """The highest accepted day has risen past `today`: no request for it can come any
        more, so the list of exposures open at its end is final. Kept only when it changed.
        A record's closed day may already be later than `today`; it was open at its end."""
        if not opened and not closed:
            return
        previous = self.day_lists[self.list_days[-1]] if self.list_days else []
        kept = [r for r in previous if r[6] is None or r[6] > today]
        kept.extend(r for r in opened if r[6] is None or r[6] > today)
        kept.sort(key=_record_key)
        self.list_days.append(today)
        self.day_lists[today] = kept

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

    def _apply_advisory(self, event: dict):
        advisory_id = event["advisory_id"]
        if advisory_id in self.advisories:
            raise conflict("already_exists", f"advisory {advisory_id} already exists")
        pkg = (event["ecosystem"], event["package"])
        advisory = {"advisory_id": advisory_id, **named(pkg),
                    "ranges": [dict(r) for r in event["ranges"]],
                    "severity": event["severity"], "likelihood": event["likelihood"],
                    "published_day": event["day"], "exploited_day": None,
                    "parsed": parse_ranges(pkg[0], event["ranges"])}
        self.advisories[advisory_id] = advisory
        self.advisories_by_package.setdefault(pkg, []).append(advisory_id)
        self._forget(pkg)
        for deployment_id in sorted(self.deployments_by_package.get(pkg, ())):
            self._reevaluate(deployment_id, {pkg}, event["day"])
        return 201, {"advisory": self.advisory_view(advisory_id)}

    def _apply_exploited(self, event: dict):
        advisory = self.advisories.get(event["advisory_id"])
        if advisory is None:
            raise not_found(f"no advisory {event['advisory_id']}")
        if advisory["exploited_day"] is not None:
            raise conflict("already_exploited", f"advisory {event['advisory_id']} is already "
                                                f"flagged exploited")
        advisory["exploited_day"] = event["day"]
        return 200, {"advisory": self.advisory_view(event["advisory_id"])}

    def _apply_scan(self, event: dict):
        deployment = self._deployment(event["deployment_id"])
        for row in event["packages"]:
            if self.release_of((row["ecosystem"], row["package"]), row["version"]) is None:
                raise conflict("unknown_release", f"{row['ecosystem']} {row['package']} "
                                                  f"{row['version']} has not been released")
        before = deployment["packages"]
        after = {(row["ecosystem"], row["package"]): row["version"] for row in event["packages"]}
        for name in before:
            if name not in after:
                self.deployments_by_package[name].discard(deployment["deployment_id"])
        for name in after:
            self.deployments_by_package.setdefault(name, set()).add(deployment["deployment_id"])
        deployment["packages"] = after
        deployment["last_scan_day"] = event["day"]
        deployment["via"] = tops(after, self.needs)
        deployment["scans"].append((event["day"], after, deployment["via"]))
        deployment["scan_days"].append(event["day"])
        self._reevaluate(deployment["deployment_id"], set(before) | set(after), event["day"])
        return 200, {"deployment": self.deployment_view(deployment["deployment_id"])}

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

    def _forget(self, package: tuple) -> None:
        """Drop the planner's caches for a package whose releases or advisories changed."""
        self.segments.pop(package, None)
        self.option_cache.pop(package, None)

    def _deployment(self, deployment_id: str) -> dict:
        deployment = self.deployments.get(deployment_id)
        if deployment is None:
            raise not_found(f"no deployment {deployment_id}")
        return deployment

    # ---- exposures ----------------------------------------------------------------------

    def _reevaluate(self, deployment_id: str, packages: set, day: int) -> None:
        """Open, update and close the deployment's exposures to advisories on `packages`
        (§1 rule 2, §9). An exposure that keeps holding keeps its opened day and fix-by."""
        deployment = self.deployments[deployment_id]
        held = self.open[deployment_id]
        for pkg in packages:
            running = deployment["packages"].get(pkg)
            at = None if running is None else versions.key(pkg[0], running)
            for advisory_id in self.advisories_by_package.get(pkg, ()):
                advisory = self.advisories[advisory_id]
                holds = at is not None and inside(at, advisory["parsed"])
                exposure = held.get(advisory_id)
                if holds and exposure is None:
                    held[advisory_id] = {**named(pkg), "version": running,
                                         "opened_day": day,
                                         "fix_by": fix_by(day, advisory["severity"])}
                    record = [deployment_id, advisory_id, pkg[0], pkg[1], day,
                              held[advisory_id]["fix_by"], None]
                    self.records[(deployment_id, advisory_id)] = record
                    self.opened_today.append(record)
                elif holds:
                    exposure["version"] = running
                elif exposure is not None:
                    del held[advisory_id]
                    self.closed.append({"deployment_id": deployment_id,
                                        "advisory_id": advisory_id, **exposure,
                                        "closed_day": day})
                    record = self.records.pop((deployment_id, advisory_id))
                    record[6] = day
                    self.closed_today.append(record)

    def exposure_view(self, deployment_id: str, advisory_id: str) -> dict:
        exposure = self.open[deployment_id][advisory_id]
        pkg = (exposure["ecosystem"], exposure["package"])
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": exposure["ecosystem"], "package": exposure["package"],
                "version": exposure["version"],
                "via": list(self.deployments[deployment_id]["via"].get(pkg, [])),
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": self.advisories[advisory_id]["exploited_day"] is not None,
                "overdue": self.day > exposure["fix_by"]}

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

    def weight(self, deployment_id: str, advisory_id: str, day: int) -> int:
        """§11: an open exposure's weight on `day`."""
        exposure = self.open[deployment_id][advisory_id]
        advisory = self.advisories[advisory_id]
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
        return (self.deployments[deployment_id]["criticality"] * advisory["severity"]
                * (EXPLOITED_FACTOR if exploited else 1)
                * (OVERDUE_FACTOR if day > exposure["fix_by"] else 1))

    def summary(self) -> dict:
        """§11 as of the highest accepted day. Cached until the day moves or an event that
        can change an exposure, an advisory or a criticality is applied."""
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
                late = day > exposure["fix_by"]
                count += 1
                overdue += late
                exploited += found[1]
                # §11, as `weight` has it
                risk += criticality * found[0] * (OVERDUE_FACTOR if late else 1)
        result = {"day": day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": exploited, "risk": risk}
        self._summary = (stamp, result)
        return dict(result)

    # ---- the past (stage 3, "Reading the past") ------------------------------------------

    def open_at(self, day: int) -> list:
        """Records of the exposures open at the end of finished `day` (< `self.day`), in
        (deployment_id, advisory_id) order."""
        at = bisect.bisect_right(self.list_days, day)
        return self.day_lists[self.list_days[at - 1]] if at else []

    def settings_at(self, deployment_id: str, day: int) -> tuple:
        """(criticality, windows) at the end of `day`: a change on `day` already applies."""
        history = self.deployments[deployment_id]["history"]
        found = history[0]
        for row in history:
            if row[0] > day:
                break
            found = row
        return found[1], found[2]

    def scan_at(self, deployment_id: str, day: int):
        """The deployment's last scan up to the end of `day`, (day, packages, via), or None."""
        deployment = self.deployments[deployment_id]
        at = bisect.bisect_right(deployment["scan_days"], day)
        return deployment["scans"][at - 1] if at else None

    def past_view(self, record: list, day: int) -> dict:
        """An exposure as it stood at the end of finished `day`."""
        deployment_id, advisory_id, eco, name, opened, due, _ = record
        scan = self.scan_at(deployment_id, day)
        pkg = (eco, name)
        exploited = self.advisories[advisory_id]["exploited_day"]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": eco, "package": name, "version": scan[1][pkg],
                "via": list(scan[2].get(pkg, [])), "opened_day": opened, "fix_by": due,
                "exploited": exploited is not None and exploited <= day,
                "overdue": day > due}

    def past_page(self, deployment_ids, after, limit: int, eco, day: int):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """`page` as of the end of finished `day`."""
        wanted = set(deployment_ids)
        records = self.open_at(day)
        start = 0 if after is None else bisect.bisect_right(records, after, key=_record_key)
        rows = []
        for record in records[start:]:
            if record[0] not in wanted or (eco is not None and record[2] != eco):
                continue
            if len(rows) == limit:
                return rows, True
            rows.append(record)
        return rows, False

    def past_summary(self, day: int) -> dict:
        """§11 as of the end of finished `day`, with that day's criticality; computed on its
        first read and kept, since nothing can change a finished day."""
        found = self.past_summaries.get(day)
        if found is None:
            weights = {d: self.settings_at(d, day)[0] for d in self.deployments}
            count = overdue = exploited_open = risk = 0
            for deployment_id, advisory_id, _, _, _, due, _ in self.open_at(day):
                advisory = self.advisories[advisory_id]
                flagged = advisory["exploited_day"] is not None and \
                    advisory["exploited_day"] <= day
                late = day > due
                count += 1
                overdue += late
                exploited_open += flagged
                risk += (weights[deployment_id] * advisory["severity"]
                         * (EXPLOITED_FACTOR if flagged else 1)
                         * (OVERDUE_FACTOR if late else 1))
            found = {"day": day, "open_exposures": count, "overdue": overdue,
                     "exploited_open": exploited_open, "risk": risk}
            self.past_summaries[day] = found
        return dict(found)

    def past_deployment(self, deployment_id: str, day: int) -> dict:
        """A deployment's record as it stood at the end of `day`."""
        deployment = self.deployments[deployment_id]
        level, windows = self.settings_at(deployment_id, day)
        scan = self.scan_at(deployment_id, day)
        running = scan[1] if scan else {}
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": level, "windows": list(windows),
                "packages": [{**named(p), "version": running[p]} for p in sorted(running)],
                "last_scan_day": scan[0] if scan else None}

    # ---- views --------------------------------------------------------------------------

    def deployment_view(self, deployment_id: str) -> dict:
        deployment = self.deployments[deployment_id]
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": deployment["criticality"],
                "windows": list(deployment["windows"]),
                "packages": [{**named(p), "version": deployment["packages"][p]}
                             for p in sorted(deployment["packages"])],
                "last_scan_day": deployment["last_scan_day"]}

    def advisory_view(self, advisory_id: str) -> dict:
        advisory = self.advisories[advisory_id]
        return {k: (list(map(dict, v)) if k == "ranges" else v)
                for k, v in advisory.items() if k != "parsed"}


def _record_key(record) -> tuple:
    return record[0], record[1]


def check_event_shape(event) -> dict:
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
        validate.obj(body, ("advisory_id", "day"), what="an exploited event")
        return {"type": kind, "advisory_id": validate.ident(body["advisory_id"], "advisory_id"),
                **validate.exploited_body({"day": body["day"]})}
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
