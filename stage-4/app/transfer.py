"""State transfer (spec §13, stage 2 and stage 4 "Upgrades"): the export document and its
import.

The document is `{"format", "version", "body", "digest"}`. The digest is SHA-256 over the
canonical JSON of the rest, so the service recognises its own documents in any container
built from this source. It is a recognition and integrity check, not a secret.

This service exports format version 4. It imports version 4, version 3 (the stage-3
service's document), version 2 (stage 2's) and version 1 (stage 1's). A version 1 document
has no ecosystems: each of its events is held to the stage-1 shape and then given
`"ecosystem": "plain"` wherever it names a package. A version 2 or 1 document has no
requirements: each release event is given `"requires": []`. No earlier document has
amendments, withdrawals, acceptances, flags with `since` or a late floor. Stored responses
are kept exactly as the exporting service sent them, so a retry repeats them byte for byte.

Floors. Reads of the past (stage 3) start at the floor: after an import of a version 2 or 1
document, the document's highest day. The floor is an event of its own, straight after the
reset, as stage 3 has it. After an import of any earlier stage's document, a scan dated
before its highest day is stale and `known` must be at least that day: the late floor, a
`late_floor` event straight after the imported events, since it binds only what comes after
them. Both are kept in the log, survive a restart and travel in an export.

An import never trusts the document's derived data. Every event passes the request
validators and is replayed through `State.apply`, so it meets every state check a live
request meets, plans included. The recomputed exposures and day must then match what the
document says, or the import is refused and nothing changes. Exposures are compared as
sets of rows: the stage 1–3 services listed closed exposures in an order that depended on
the process's hash seed, so their order carries no meaning.
"""
from __future__ import annotations

import hashlib

from . import validate
from .errors import ApiError, invalid
from .state import State, check_event_shape, check_reset_event

FORMAT = "exposure-export"
VERSION = 4
STAGE_3_VERSION = 3
STAGE_2_VERSION = 2
STAGE_1_VERSION = 1
STORED_STATUSES = (200, 201, 404, 409)
PLAIN = "plain"
STAGE_4_EVENTS = ("amendment", "withdrawal", "acceptance", "late_floor")


def _digest(fmt, version, body) -> str:
    text = validate.canonical({"format": fmt, "version": version, "body": body})
    return hashlib.sha256(("exposure-export\n" + text).encode("utf-8")).hexdigest()


def _stage_1_exposures(exposures: dict) -> dict:
    """Exposure rows as the stage-1 service wrote them: without an ecosystem."""
    return {part: [{k: v for k, v in row.items() if k != "ecosystem"} for row in rows]
            for part, rows in exposures.items()}


def export(events: list, state: State, responses: list) -> dict:
    body = {"events": events, "day": state.day, "exposures": state.exposure_rows(),
            "responses": sorted(responses, key=lambda r: (r["scope"], r["key"]))}
    return {"format": FORMAT, "version": VERSION, "body": body,
            "digest": _digest(FORMAT, VERSION, body)}


def _lift_stage_3(event):
    """A stage-3 event in this service's shape: nothing changes, but nothing of stage 4 may
    appear in it."""
    if not isinstance(event, dict) or not isinstance(event.get("type"), str):
        raise invalid("an event must be an object with a type")
    if event["type"] in STAGE_4_EVENTS or (event["type"] == "exploited" and "since" in event):
        raise invalid("an earlier stage's document has no amendments, withdrawals, "
                      "acceptances or late flags")
    return event


def _lift_stage_2(event):
    """A stage-2 event in the stage-3 shape: a release requires nothing. A stage-2 event
    never carries `requires`, and there is no floor event in a stage-2 document."""
    event = _lift_stage_3(event)
    if event["type"] == "floor":
        raise invalid("an earlier stage's document has no floor")
    if event["type"] == "release":
        if "requires" in event:
            raise invalid("an earlier stage's document has no requirements")
        return {**event, "requires": []}
    return event


def _lift(event):
    """A stage-1 event in the stage-2 shape: every package it names is in plain. A
    stage-1 event never names an ecosystem, and has no yanks or freezes."""
    if not isinstance(event, dict) or not isinstance(event.get("type"), str):
        raise invalid("an event must be an object with a type")
    kind = event["type"]
    if "ecosystem" in event or kind in ("yank", "freeze"):
        raise invalid("a stage-1 document has no ecosystems, yanks or freezes")
    if kind in ("release", "advisory"):
        return {**event, "ecosystem": PLAIN}
    if kind in ("scan", "plan"):
        field = "packages" if kind == "scan" else "upgrades"
        rows = event.get(field)
        if not isinstance(rows, list):
            return event                        # refused by the shape check
        lifted = []
        for row in rows:
            if not isinstance(row, dict) or "ecosystem" in row:
                raise invalid("a stage-1 document has no ecosystems")
            lifted.append({**row, "ecosystem": PLAIN})
        return {**event, field: lifted}
    return event


LIFTS = {STAGE_1_VERSION: lambda e: _lift_stage_2(_lift(e)), STAGE_2_VERSION: _lift_stage_2,
         STAGE_3_VERSION: _lift_stage_3, VERSION: lambda e: e}


def _floors(version: int, rest: list, state: State) -> tuple[list, list]:
    """The floor event at the start of a version 3 or 4 document, applied, and the events
    after it."""
    if version in (STAGE_3_VERSION, VERSION) and rest and isinstance(rest[0], dict) and \
            rest[0].get("type") == "floor":
        event = check_floor_event(rest[0])
        state.apply_floor(event)
        return [event], rest[1:]
    return [], rest


def _rows(exposures) -> list:
    """Exposure rows as a sorted list of canonical texts, part by part."""
    if not isinstance(exposures, dict):
        return [exposures]
    return {part: sorted(validate.canonical(row) for row in rows)
            if isinstance(rows, list) else rows for part, rows in exposures.items()}


def load(document) -> tuple[list, list, State]:  # pylint: disable=too-many-branches
    """(events, responses, state) of a document this service, or an earlier stage's
    service, produced. Raises 422."""
    validate.obj(document, ("format", "version", "body", "digest"), what="the document")
    version = document["version"]
    if document["format"] != FORMAT or not validate.is_int(version) or version not in LIFTS:
        raise invalid("the document is not an export of this service")
    if not isinstance(document["digest"], str) or \
            document["digest"] != _digest(document["format"], version, document["body"]):
        raise invalid("the document is not an export of this service")
    body = validate.obj(document["body"], ("events", "day", "exposures", "responses"),
                        what="the document body")
    events = body["events"]
    if not isinstance(events, list) or not events:
        raise invalid("the document holds no events")
    checked = [check_reset_event(events[0])]
    state = State.from_reset(checked[0])
    floors, rest = _floors(version, events[1:], state)
    late = None
    for number, raw in enumerate(rest, start=1 + len(floors)):
        if version == VERSION and isinstance(raw, dict) and raw.get("type") == "late_floor":
            event = check_floor_event(raw, "late_floor")
            if late is not None or event["day"] > state.day:
                raise invalid(f"event {number} is a late floor that cannot be here")
            state.apply_late_floor(event)
            late = event
            checked.append(event)
            continue
        event = check_event_shape(LIFTS[version](raw))
        if event["type"] in ("floor", "late_floor"):
            raise invalid(f"event {number} is a floor after other events")
        try:
            state.apply(event)
        except ApiError as error:
            raise invalid(f"event {number} does not apply: {error.message}") from None
        checked.append(event)
    if not validate.is_int(body["day"]) or body["day"] != state.day:
        raise invalid("the document's day does not match its events")
    if any(f["day"] > state.day for f in floors):
        raise invalid("the document's floor is after its day")
    recomputed = state.exposure_rows()
    if version == STAGE_1_VERSION:
        recomputed = _stage_1_exposures(recomputed)
    if _rows(body["exposures"]) != _rows(recomputed):
        raise invalid("the document's exposures do not match its events")
    if version in (STAGE_1_VERSION, STAGE_2_VERSION):
        floors = [{"type": "floor", "day": state.day}]
        state.apply_floor(floors[0])
    if version != VERSION:
        late = {"type": "late_floor", "day": state.day}
        state.apply_late_floor(late)
        checked.append(late)
    return checked[:1] + floors + checked[1:], _responses(body["responses"], state), state


def check_floor_event(event, kind: str = "floor") -> dict:
    validate.obj(event, ("type", "day"), what="a floor event")
    return {"type": kind, "day": validate.day(event["day"])}


def _responses(rows, state: State) -> list:
    """Stored §12 responses: their shape, their callers and their uniqueness. Bodies are
    kept exactly as stored."""
    if not isinstance(rows, list):
        raise invalid("responses must be a list")
    scopes = {"feed", "scanner", "ops"} | {f"team:{t}" for t in state.teams}
    seen, out = set(), []
    for row in rows:
        validate.obj(row, ("scope", "key", "path", "request", "status", "body"),
                     what="a stored response")
        if row["scope"] not in scopes:
            raise invalid("a stored response names an unknown caller")
        validate.idempotency_key(row["key"] if isinstance(row["key"], str) else None)
        if not isinstance(row["path"], str) or not row["path"].startswith("/"):
            raise invalid("a stored response has no path")
        if not isinstance(row["request"], str) or len(row["request"]) != 64 or \
                any(c not in "0123456789abcdef" for c in row["request"]):
            raise invalid("a stored response has no request digest")
        if row["status"] not in STORED_STATUSES or not validate.is_int(row["status"]) or \
                not isinstance(row["body"], dict):
            raise invalid("a stored response has an invalid status or body")
        if (row["scope"], row["key"]) in seen:
            raise invalid("a stored response is repeated")
        seen.add((row["scope"], row["key"]))
        out.append({k: row[k] for k in ("scope", "key", "path", "request", "status", "body")})
    return out
