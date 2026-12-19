"""State transfer (spec §13): the export document and its import.

The document is `{"format", "version", "body", "digest"}`. The digest is SHA-256 over the
canonical JSON of the rest, so the service recognises its own documents in any container
built from this source. It is a recognition and integrity check, not a secret.

An import never trusts the document's derived data. Every event passes the request
validators and is replayed through `State.apply`, so it meets every state check a live
request meets, plans included. The recomputed exposures and day must then match what the
document says, or the import is refused and nothing changes. Exposures are compared as rows
in any order, duplicates counted: closed exposures are listed in an order that depends on
the process's hash seed, so their order carries no meaning.
"""
from __future__ import annotations

import hashlib

from . import validate
from .errors import ApiError, invalid
from .state import State, check_event_shape, check_reset_event

FORMAT = "exposure-export"
VERSION = 1
STORED_STATUSES = (200, 201, 404, 409)


def _digest(fmt, version, body) -> str:
    text = validate.canonical({"format": fmt, "version": version, "body": body})
    return hashlib.sha256(("exposure-export\n" + text).encode("utf-8")).hexdigest()


def _exposures(state: State) -> dict:
    return {"open": [{"deployment_id": d, "advisory_id": a, **state.open[d][a]}
                     for d, a in state.open_pairs(state.deployments)],
            "closed": [dict(row) for row in state.closed]}


def export(events: list, state: State, responses: list) -> dict:
    body = {"events": events, "day": state.day, "exposures": _exposures(state),
            "responses": sorted(responses, key=lambda r: (r["scope"], r["key"]))}
    return {"format": FORMAT, "version": VERSION, "body": body,
            "digest": _digest(FORMAT, VERSION, body)}


def load(document) -> tuple[list, list, State]:
    """(events, responses, state) of a document this service produced. Raises 422."""
    validate.obj(document, ("format", "version", "body", "digest"), what="the document")
    if document["format"] != FORMAT or document["version"] != VERSION:
        raise invalid("the document is not an export of this service")
    if not isinstance(document["digest"], str) or \
            document["digest"] != _digest(document["format"], document["version"],
                                          document["body"]):
        raise invalid("the document is not an export of this service")
    body = validate.obj(document["body"], ("events", "day", "exposures", "responses"),
                        what="the document body")
    events = body["events"]
    if not isinstance(events, list) or not events:
        raise invalid("the document holds no events")
    checked = [check_reset_event(events[0])]
    state = State.from_reset(checked[0])
    for number, raw in enumerate(events[1:], start=1):
        event = check_event_shape(raw)
        try:
            state.apply(event)
        except ApiError as error:
            raise invalid(f"event {number} does not apply: {error.message}") from None
        checked.append(event)
    if body["day"] != state.day or not validate.is_int(body["day"]):
        raise invalid("the document's day does not match its events")
    if _rows(body["exposures"]) != _rows(_exposures(state)):
        raise invalid("the document's exposures do not match its events")
    return checked, _responses(body["responses"], state), state


def _rows(exposures):
    """Exposures with each part's rows as a sorted list of canonical texts: equal for the
    same rows in any order, duplicates kept. Anything else is compared as it is."""
    if not isinstance(exposures, dict):
        return exposures
    return {part: sorted(validate.canonical(row) for row in rows)
            if isinstance(rows, list) else rows for part, rows in exposures.items()}


def _responses(rows, state: State) -> list:
    """Stored §12 responses: their shape, their callers and their uniqueness."""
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
