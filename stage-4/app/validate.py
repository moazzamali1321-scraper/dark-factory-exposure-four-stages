"""Strict input validation (spec §3, §4; stage 2 ecosystems and versions; stage 3
requirements and integer query parameters). Every failure is `422 validation_failed`.

The validators return normalized copies of request bodies. The same functions check the
events of an imported document, so an import can never hold what a request could not.
Versions are checked in their package's ecosystem (`versions.key`).
"""
from __future__ import annotations

import hashlib
import json
import re

from . import versions
from .errors import invalid

ECOSYSTEMS = versions.ECOSYSTEMS
PLAIN = "plain"
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

MAX_SLOTS = 1000
MAX_RANGES = 10
MAX_REQUIRES = 10


# --- JSON ------------------------------------------------------------------------------

def _no_duplicates(pairs):
    seen = {}
    for name, value in pairs:
        if name in seen:
            raise invalid(f"field {name!r} appears twice")
        seen[name] = value
    return seen


def _no_constants(name):
    raise invalid(f"{name} is not valid JSON")


def parse_json(raw: bytes):
    """Parse a request body. Duplicate keys, NaN/Infinity and invalid UTF-8 are refused."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise invalid("the body is not UTF-8") from None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except ValueError:
        raise invalid("the body is not valid JSON") from None
    except RecursionError:
        raise invalid("the body is nested too deeply") from None


def request_digest(value) -> str:
    """What a stored response remembers of its request: a hash of its canonical JSON, so a
    token in a request body is never kept in plain text."""
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def canonical(value) -> str:
    """One text per JSON value: key order and whitespace do not matter (§12 'same body')."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# --- primitives ------------------------------------------------------------------------

def is_int(value) -> bool:
    """A JSON integer: Python's bool is an int, and is not one here."""
    return type(value) is int  # pylint: disable=unidiomatic-typecheck


def obj(value, required: tuple, optional: tuple = (), what: str = "body") -> dict:
    """An object with every `required` field, possibly `optional` ones, and nothing else."""
    if not isinstance(value, dict):
        raise invalid(f"{what} must be an object")
    allowed = set(required) | set(optional)
    for name in value:
        if name not in allowed:
            raise invalid(f"{what} has a field that is not named for it: {name!r}")
    for name in required:
        if name not in value:
            raise invalid(f"{what} is missing {name!r}")
    return value


def integer(value, name: str, low: int | None = None, high: int | None = None) -> int:
    if not is_int(value):
        raise invalid(f"{name} must be an integer")
    if (low is not None and value < low) or (high is not None and value > high):
        raise invalid(f"{name} is out of range")
    return value


def day(value) -> int:
    return integer(value, "day", low=0)


def string(value, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise invalid(f"{name} must be a non-empty string")
    return value


def ident(value, name: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise invalid(f"{name} is not a valid id")
    return value


def package(value, name: str = "package") -> str:
    if not isinstance(value, str) or not PACKAGE_RE.fullmatch(value):
        raise invalid(f"{name} is not a valid package name")
    return value


def ecosystem(body: dict) -> str:
    """Stage 2: a body's optional `ecosystem`. Without it the package is in plain; any value
    that is not one of the four ecosystems (null and "" included) is refused."""
    if "ecosystem" not in body:
        return PLAIN
    value = body["ecosystem"]
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise invalid("ecosystem must be plain, wren, heron or crane")
    return value


def version(value, eco: str = PLAIN, name: str = "version") -> str:
    """A version of ecosystem `eco`, kept as written."""
    if versions.key(eco, value) is None:
        raise invalid(f"{name} is not a {eco} version")
    return value


def windows(value) -> list[int]:
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for one in value:
        integer(one, "a window", 0, 6)
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def criticality(value) -> int:
    return integer(value, "criticality", 1, 5)


def ranges(value, eco: str = PLAIN) -> list[dict]:
    """Ranges whose bounds are versions of the advisory's ecosystem."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_RANGES:
        raise invalid(f"ranges must hold 1 to {MAX_RANGES} ranges")
    out = []
    for one in value:
        obj(one, ("introduced", "fixed"), what="a range")
        introduced, fixed = one["introduced"], one["fixed"]
        if introduced is not None:
            version(introduced, eco, "introduced")
        if fixed is not None:
            version(fixed, eco, "fixed")
        if introduced is not None and fixed is not None and \
                not versions.key(eco, introduced) < versions.key(eco, fixed):
            raise invalid("a range's introduced must be older than its fixed")
        out.append({"introduced": introduced, "fixed": fixed})
    return out


# --- request bodies --------------------------------------------------------------------

def reset_body(body) -> dict:
    """§4 reset. Ids and tokens unique, every deployment's team listed."""
    obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise invalid("teams and deployments must be lists")
    tokens = [string(body[k], k) for k in ("feed_token", "scanner_token", "ops_token")]
    teams = []
    for team in body["teams"]:
        obj(team, ("team_id", "token"), what="a team")
        teams.append({"team_id": ident(team["team_id"], "team_id"),
                      "token": string(team["token"], "token")})
        tokens.append(team["token"])
    team_ids = [t["team_id"] for t in teams]
    if len(set(team_ids)) != len(team_ids):
        raise invalid("team ids must be unique")
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    deployments = []
    for row in body["deployments"]:
        obj(row, ("deployment_id", "team_id", "criticality", "windows"), what="a deployment")
        team_id = ident(row["team_id"], "team_id")
        if team_id not in team_ids:
            raise invalid(f"deployment {row['deployment_id']!r} names an unlisted team")
        deployments.append({"deployment_id": ident(row["deployment_id"], "deployment_id"),
                            "team_id": team_id, "criticality": criticality(row["criticality"]),
                            "windows": windows(row["windows"])})
    ids = [d["deployment_id"] for d in deployments]
    if len(set(ids)) != len(ids):
        raise invalid("deployment ids must be unique")
    return {"teams": teams, "deployments": deployments, "feed_token": tokens[0],
            "scanner_token": tokens[1], "ops_token": tokens[2]}


def requires(value, eco: str, own: str) -> list[dict]:
    """Stage 3: a release's `requires`. Up to 10 entries, each naming another package of the
    release's ecosystem at most once, with a range of that ecosystem's versions. Kept in the
    order sent, with range text as written."""
    if not isinstance(value, list):
        raise invalid("requires must be a list")
    if len(value) > MAX_REQUIRES:
        raise invalid(f"requires holds at most {MAX_REQUIRES} requirements")
    out, named = [], set()
    for one in value:
        obj(one, ("package", "range"), what="a requirement")
        name = package(one["package"], "a requirement's package")
        if name == own:
            raise invalid("a release cannot require its own package")
        if name in named:
            raise invalid(f"package {name!r} is required twice")
        named.add(name)
        bounds = ranges([one["range"]], eco)[0]
        out.append({"package": name, "range": bounds})
    return out


def release_body(body) -> dict:
    obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
    eco = ecosystem(body)
    name = package(body["package"])
    return {"ecosystem": eco, "package": name,
            "version": version(body["version"], eco), "day": day(body["day"]),
            "requires": requires(body["requires"], eco, name) if "requires" in body else []}


def yank_body(body) -> dict:
    """Stage 2 `POST /yanks`: names a release the way a release does, without `requires`."""
    obj(body, ("package", "version", "day"), ("ecosystem",))
    eco = ecosystem(body)
    return {"ecosystem": eco, "package": package(body["package"]),
            "version": version(body["version"], eco), "day": day(body["day"])}


def advisory_body(body) -> dict:
    obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
        ("ecosystem",))
    eco = ecosystem(body)
    return {"advisory_id": ident(body["advisory_id"], "advisory_id"), "ecosystem": eco,
            "package": package(body["package"]), "ranges": ranges(body["ranges"], eco),
            "severity": integer(body["severity"], "severity", 0, 100),
            "likelihood": integer(body["likelihood"], "likelihood", 0, 1000),
            "day": day(body["day"])}


def exploited_body(body) -> dict:
    """§7, and stage 4 "Exploits found late": an optional `since`, an integer from 0 to the
    flag's `day`."""
    obj(body, ("day",), ("since",))
    out = {"day": day(body["day"])}
    if "since" in body:
        out["since"] = integer(body["since"], "since", 0, out["day"])
    return out


def amendment_body(body, eco: str) -> dict:
    """Stage 4: `day` and at least one of `ranges` (in the advisory's ecosystem) and
    `severity`, each as in §7."""
    obj(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment needs ranges or severity")
    out = {"day": day(body["day"])}
    if "ranges" in body:
        out["ranges"] = ranges(body["ranges"], eco)
    if "severity" in body:
        out["severity"] = integer(body["severity"], "severity", 0, 100)
    return out


def withdrawal_body(body) -> dict:
    """Stage 4: a withdrawal carries `day` only."""
    obj(body, ("day",))
    return {"day": day(body["day"])}


def acceptance_body(body) -> dict:
    """Stage 4 `POST /acceptances`: `until` is a day, at least `day`."""
    obj(body, ("deployment_id", "advisory_id", "until", "day"))
    out = {"deployment_id": ident(body["deployment_id"], "deployment_id"),
           "advisory_id": ident(body["advisory_id"], "advisory_id"),
           "day": day(body["day"])}
    out["until"] = integer(body["until"], "until", low=0)
    if out["until"] < out["day"]:
        raise invalid("until must be at least day")
    return out


def scan_body(body) -> dict:
    obj(body, ("day", "packages"))
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    running = {}
    for row in body["packages"]:
        obj(row, ("package", "version"), ("ecosystem",), what="a package")
        eco = ecosystem(row)
        name = package(row["package"])
        if (eco, name) in running:
            raise invalid(f"package {eco} {name!r} is listed twice")
        running[(eco, name)] = version(row["version"], eco)
    return {"day": day(body["day"]),
            "packages": [{"ecosystem": e, "package": p, "version": running[(e, p)]}
                         for e, p in sorted(running)]}


def change_body(body) -> dict:
    obj(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    out = {"day": day(body["day"])}
    if "criticality" in body:
        out["criticality"] = criticality(body["criticality"])
    if "windows" in body:
        out["windows"] = windows(body["windows"])
    return out


TOKEN_ROLES = ("feed", "scanner")


def token_body(body) -> dict:
    """§5: `token`, `day` and exactly one of `role` (feed or scanner) and `team_id`."""
    obj(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    out = {"token": string(body["token"], "token"), "day": day(body["day"])}
    if "role" in body:
        if body["role"] not in TOKEN_ROLES:
            raise invalid("role must be feed or scanner")
        out["role"] = body["role"]
    else:
        out["team_id"] = ident(body["team_id"], "team_id")
    return out


def freeze_body(body) -> dict:
    """Stage 2 `POST /freezes`: `from` at least `day`, `until` at least `from`."""
    obj(body, ("deployment_id", "from", "until", "day"))
    deployment_id = ident(body["deployment_id"], "deployment_id")
    today = day(body["day"])
    start = integer(body["from"], "from", low=0)
    end = integer(body["until"], "until", low=0)
    if start < today:
        raise invalid("from must be at least day")
    if end < start:
        raise invalid("until must be at least from")
    return {"deployment_id": deployment_id, "from": start, "until": end, "day": today}


def digest_form(route: str, body):
    """What a retry's digest covers (§12): the body as sent, except that `ecosystem` with
    the value "plain" is dropped from a release, advisory or yank body and from each scan
    entry, and `requires` with the value [] is dropped from a release body. A request an
    earlier stage's client could have sent is therefore hashed exactly as that stage's
    service hashed it; naming plain, or requiring nothing, is the same body as leaving it
    out. A non-empty `requires` stays exactly as sent, order included."""
    def drop(row):
        if isinstance(row, dict) and row.get("ecosystem") == PLAIN:
            return {k: v for k, v in row.items() if k != "ecosystem"}
        return row
    if route == "releases":
        body = drop(body)
        if isinstance(body, dict) and body.get("requires") == [] and \
                isinstance(body["requires"], list):
            return {k: v for k, v in body.items() if k != "requires"}
        return body
    if route in ("advisories", "yanks"):
        return drop(body)
    if route == "scans" and isinstance(body, dict) and isinstance(body.get("packages"), list):
        return {**body, "packages": [drop(row) for row in body["packages"]]}
    return body


def plan_body(body) -> dict:
    obj(body, ("day", "slots"))
    return {"day": day(body["day"]), "slots": integer(body["slots"], "slots", 0, MAX_SLOTS)}


def bounded(text: str, name: str, low: int, high: int) -> int:
    """Stage 3: an integer query parameter from `low` to `high`. Non-empty ASCII digits;
    leading zeros are stripped and the rest is compared with `high` as text before any
    conversion, so no length of input reaches `int()` out of range."""
    if not isinstance(text, str) or not text or not text.isascii() or not text.isdigit():
        raise invalid(f"{name} must be an integer from {low} to {high}")
    digits = text.lstrip("0") or "0"
    bound = str(high)
    if len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound):
        raise invalid(f"{name} must be an integer from {low} to {high}")
    value = int(digits)
    if value < low:
        raise invalid(f"{name} must be an integer from {low} to {high}")
    return value


def idempotency_key(value) -> str:
    """§12: 1 to 200 characters."""
    if value is None or not 1 <= len(value) <= 200:
        raise invalid("Idempotency-Key must be 1 to 200 characters")
    return value
