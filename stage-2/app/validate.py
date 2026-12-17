"""Strict input validation (spec §3, §4). Every failure is `422 validation_failed`.

The validators return normalized copies of request bodies. The same functions check the
events of an imported document, so an import can never hold what a request could not.
"""
from __future__ import annotations

import hashlib
import json
import re

from .errors import invalid

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

MAX_SLOTS = 1000
MAX_RANGES = 10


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


def parse_version(text) -> tuple[int, int, int] | None:
    """A version as comparable numbers, or None when `text` is not a version (§3)."""
    if not isinstance(text, str):
        return None
    found = VERSION_RE.fullmatch(text)
    if not found:
        return None
    return int(found.group(1)), int(found.group(2)), int(found.group(3))


def version(value, name: str = "version") -> str:
    if parse_version(value) is None:
        raise invalid(f"{name} is not a version")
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


def ranges(value) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_RANGES:
        raise invalid(f"ranges must hold 1 to {MAX_RANGES} ranges")
    out = []
    for one in value:
        obj(one, ("introduced", "fixed"), what="a range")
        introduced, fixed = one["introduced"], one["fixed"]
        if introduced is not None:
            version(introduced, "introduced")
        if fixed is not None:
            version(fixed, "fixed")
        if introduced is not None and fixed is not None and \
                not parse_version(introduced) < parse_version(fixed):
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


def release_body(body) -> dict:
    obj(body, ("package", "version", "day"))
    return {"package": package(body["package"]), "version": version(body["version"]),
            "day": day(body["day"])}


def advisory_body(body) -> dict:
    obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    return {"advisory_id": ident(body["advisory_id"], "advisory_id"),
            "package": package(body["package"]), "ranges": ranges(body["ranges"]),
            "severity": integer(body["severity"], "severity", 0, 100),
            "likelihood": integer(body["likelihood"], "likelihood", 0, 1000),
            "day": day(body["day"])}


def exploited_body(body) -> dict:
    obj(body, ("day",))
    return {"day": day(body["day"])}


def scan_body(body) -> dict:
    obj(body, ("day", "packages"))
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    running = {}
    for row in body["packages"]:
        obj(row, ("package", "version"), what="a package")
        name = package(row["package"])
        if name in running:
            raise invalid(f"package {name!r} is listed twice")
        running[name] = version(row["version"])
    return {"day": day(body["day"]),
            "packages": [{"package": p, "version": running[p]} for p in sorted(running)]}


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


def plan_body(body) -> dict:
    obj(body, ("day", "slots"))
    return {"day": day(body["day"]), "slots": integer(body["slots"], "slots", 0, MAX_SLOTS)}


def idempotency_key(value) -> str:
    """§12: 1 to 200 characters."""
    if value is None or not 1 <= len(value) <= 200:
        raise invalid("Idempotency-Key must be 1 to 200 characters")
    return value
