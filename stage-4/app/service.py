"""The service: who may call what, the order of checks, retries and state transfer.

`Service.handle` takes a parsed request and returns (status, body). It holds one lock for
the whole request, so check-then-act sequences are atomic under concurrent requests.
"""
from __future__ import annotations

import threading

from . import planner, transfer, validate
from .errors import ApiError, conflict, invalid, not_found
from .state import FEED, OPS, SCANNER, State, reset_event, stale, team_scope, token_hash
from .store import Store

FORBIDDEN = ApiError(403, "forbidden", "this caller may not make this call")
UNAUTHENTICATED = ApiError(401, "unauthenticated", "a known bearer token is required")


class Request:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """What the HTTP layer hands over. `body_error` is an ApiError raised at the body step
    when the raw body could not be read."""

    def __init__(self, method, route, params, query, token, key, raw, body_error=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self.method, self.route, self.params = method, route, params
        self.query, self.token, self.key = query, token, key
        self.raw, self.body_error = raw, body_error
        self.path = ""

    def body(self):
        if self.body_error is not None:
            raise self.body_error
        if not self.raw:
            raise invalid("a JSON body is required")
        return validate.parse_json(self.raw)


# route -> (callers allowed, needs an Idempotency-Key)
ROUTES = {
    ("POST", "releases"): ({FEED}, True),
    ("POST", "advisories"): ({FEED}, True),
    ("POST", "exploited"): ({FEED}, True),
    ("GET", "advisory"): ({OPS}, False),
    ("POST", "scans"): ({SCANNER}, True),
    ("POST", "changes"): ({OPS}, True),
    ("GET", "deployment"): ({OPS, "team"}, False),
    ("GET", "exposures"): ({OPS, "team"}, False),
    ("GET", "summary"): ({OPS}, False),
    ("POST", "tokens"): ({OPS}, True),
    ("POST", "plans"): ({OPS}, True),
    ("POST", "yanks"): ({FEED}, True),
    ("POST", "freezes"): ({OPS, "team"}, True),
    ("POST", "amendments"): ({FEED}, True),
    ("POST", "withdrawal"): ({FEED}, True),
    ("POST", "acceptances"): ({OPS, "team"}, True),
}


def _kind(scope: str) -> str:
    return "team" if scope.startswith("team:") else scope


class Service:
    def __init__(self, data_dir: str):
        self.lock = threading.Lock()
        self.store = Store(data_dir)
        self.state, self.responses = self._load()

    # ---- loading ------------------------------------------------------------------------

    def _load(self):
        """Rebuild memory from the log (startup, or after a failed commit)."""
        events = self.store.events()
        if not events:
            return State(), {}
        state = State.from_reset(events[0])
        for event in events[1:]:
            if event["type"] == "floor":
                state.apply_floor(event)
            elif event["type"] == "late_floor":
                state.apply_late_floor(event)
            else:
                state.apply(event)
        planner.warm(state)
        responses = {(r["scope"], r["key"]): r for r in self.store.responses()}
        return state, responses

    # ---- dispatch -----------------------------------------------------------------------

    def handle(self, request: Request) -> tuple[int, dict | None]:
        with self.lock:
            try:
                if request.route == "reset":
                    return self._reset(request)
                if request.route == "export":
                    return 200, transfer.export(self.store.events(), self.state,
                                                list(self.responses.values()))
                if request.route == "import":
                    return self._import(request)
                return self._call(request)
            except ApiError as error:
                return error.status, error.body()
            except Exception:
                # An unexpected failure may have left memory half-changed: rebuild it from
                # the committed log so it matches every response already sent.
                self.state, self.responses = self._load()
                raise

    def _call(self, request: Request):
        # §4 order: token, permission, path ids, body, repeated key, stale_time, state.
        scope = self.state.caller(request.token)
        if scope is None:
            raise UNAUTHENTICATED
        allowed, keyed = ROUTES[(request.method, request.route)]
        if _kind(scope) not in allowed:
            raise FORBIDDEN
        self._path_ids(request, scope)
        if request.method == "GET":
            return self._read(request, scope)
        command = self._command(request)
        key = validate.idempotency_key(request.key) if keyed else None
        canon = validate.request_digest(validate.digest_form(request.route, command[1]))
        stored = self.responses.get((scope, key))
        if stored is not None:
            if stored["path"] != request.path or stored["request"] != canon:
                raise conflict("idempotency_key_reuse",
                               "this key was used with a different request")
            return stored["status"], stored["body"]
        return self._execute(scope, key, request.path, canon, command[0])

    def _owned(self, scope: str, deployment_id: str) -> None:
        """A deployment named in a body: unknown, or another team's to a team, is 404."""
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None or (scope.startswith("team:") and
                                  team_scope(deployment["team_id"]) != scope):
            raise not_found(f"no deployment {deployment_id}")

    def _path_ids(self, request: Request, scope: str) -> None:
        if "deployment_id" in request.params:
            deployment = self.state.deployments.get(request.params["deployment_id"])
            if deployment is None or (scope.startswith("team:") and
                                      team_scope(deployment["team_id"]) != scope):
                raise not_found(f"no deployment {request.params['deployment_id']}")
        if "advisory_id" in request.params and \
                request.params["advisory_id"] not in self.state.advisories:
            raise not_found(f"no advisory {request.params['advisory_id']}")

    def _command(self, request: Request):
        """(event, the parsed body) for a POST. The body is validated here (§4 step 4)."""
        body = request.body()
        route, params = request.route, request.params
        if route == "releases":
            return {"type": "release", **validate.release_body(body)}, body
        if route == "advisories":
            return {"type": "advisory", **validate.advisory_body(body)}, body
        if route == "exploited":
            return {"type": "exploited", "advisory_id": params["advisory_id"],
                    **validate.exploited_body(body)}, body
        if route == "scans":
            return {"type": "scan", "deployment_id": params["deployment_id"],
                    **validate.scan_body(body)}, body
        if route == "changes":
            return {"type": "change", "deployment_id": params["deployment_id"],
                    **validate.change_body(body)}, body
        if route == "tokens":
            checked = validate.token_body(body)
            target = checked.get("role") or team_scope(checked["team_id"])
            return {"type": "token", "target": target, "token_hash": token_hash(
                checked["token"]), "day": checked["day"]}, body
        if route == "plans":
            return {"type": "plan", **validate.plan_body(body)}, body
        if route == "yanks":
            return {"type": "yank", **validate.yank_body(body)}, body
        if route == "freezes":
            return {"type": "freeze", **validate.freeze_body(body)}, body
        if route == "amendments":
            # The path check has passed, so the advisory and its ecosystem are known.
            eco = self.state.advisories[params["advisory_id"]]["ecosystem"]
            return {"type": "amendment", "advisory_id": params["advisory_id"],
                    "ecosystem": eco, **validate.amendment_body(body, eco)}, body
        if route == "withdrawal":
            return {"type": "withdrawal", "advisory_id": params["advisory_id"],
                    **validate.withdrawal_body(body)}, body
        if route == "acceptances":
            return {"type": "acceptance", **validate.acceptance_body(body)}, body
        raise not_found("no such endpoint")

    def _execute(self, scope, key, path, canon, event):
        """Steps 6–7, then store the outcome before answering (§12, §2)."""
        try:
            if event["type"] == "plan":
                stale(event["day"], self.state.day)
                if event["day"] in self.state.plans:
                    raise conflict("already_planned", f"day {event['day']} already has a plan")
                event = {**event, "upgrades": planner.plan(self.state, event["day"],
                                                           event["slots"])}
            elif event["type"] in ("freeze", "acceptance"):
                # Stage 2 /freezes, which stage 4 /acceptances follows (B3): stale, then
                # 404 for an unknown or foreign deployment, then the state checks.
                stale(event["day"], self.state.day)
                self._owned(scope, event["deployment_id"])
            status, body = self.state.apply(event)
        except ApiError as error:
            if error.status not in (404, 409):
                raise
            status, body, event = error.status, error.body(), None
        response = {"scope": scope, "key": key, "path": path, "request": canon,
                    "status": status, "body": body}
        try:
            self.store.record(event, response)
        except Exception:
            # Memory may be ahead of the log: rebuild it from what was committed.
            self.state, self.responses = self._load()
            raise
        self.responses[(scope, key)] = response
        return status, body

    # ---- reads --------------------------------------------------------------------------

    def _read(self, request: Request, scope: str):
        state, route = self.state, request.route
        if route == "deployment":
            # Stage 4 gives `known` only to /exposures and /summary (B5): here it is an
            # unknown parameter, ignored as stage 1 ignores every other.
            deployment_id = request.params["deployment_id"]
            as_of = self._present(self._as_of(request.query))
            if as_of is not None:
                return 200, {"deployment": state.past_deployment(deployment_id, as_of)}
            return 200, {"deployment": state.deployment_view(deployment_id)}
        if route == "advisory":
            return 200, {"advisory": state.advisory_view(request.params["advisory_id"])}
        if route == "summary":
            as_of = self._as_of(request.query)
            cut = self._known(request.query, as_of)
            as_of = self._present(as_of)
            if as_of is not None:
                return 200, state.past_summary(as_of, cut)
            return 200, state.summary()
        return 200, self._exposures(request.query, scope)

    def _as_of(self, query: dict):
        """Stage 3 `as_of`: a day from the floor to the highest accepted day, parsed by
        `validate.bounded`, or None when absent."""
        if "as_of" not in query:
            return None
        values = query["as_of"]
        if len(values) != 1:
            raise invalid("as_of is given more than once")
        state = self.state
        if state.day < state.floor:
            raise invalid("as_of is out of range")
        return validate.bounded(values[0], "as_of", state.floor, state.day)

    def _present(self, as_of):
        """None for the highest accepted day: the fleet as of that day is exactly the
        present one, so the present reads serve it."""
        return None if as_of is None or as_of == self.state.day else as_of

    def _known(self, query: dict, as_of):
        """Stage 4 `known`, checked after `as_of`: a day from `as_of` (and the late floor of
        an imported document) to the highest accepted day; 422 without `as_of` or when
        repeated. Returns the cut it reads at: the seq of the first request accepted with a
        day after `known`, or None when it reads the present knowledge (`known` is the
        highest accepted day, or absent)."""
        if "known" not in query:
            return None
        values = query["known"]
        if len(values) != 1:
            raise invalid("known is given more than once")
        if as_of is None:
            raise invalid("known needs as_of")
        state = self.state
        low = max(as_of, state.late_floor)
        if state.day < low:
            raise invalid("known is out of range")
        known = validate.bounded(values[0], "known", low, state.day)
        return state.cut(known)

    def _exposures(self, query: dict, scope: str) -> dict:
        """§9: open exposures in (deployment_id, advisory_id) order, paged. Stage 3: `as_of`
        is checked after `after`; the `deployment_id` check stays last, as in stage 2."""
        for name, values in query.items():
            if name in ("deployment_id", "limit", "after", "ecosystem", "as_of", "known") and \
                    len(values) != 1:
                raise invalid(f"{name} is given more than once")
        eco = None
        if "ecosystem" in query:
            eco = query["ecosystem"][0]
            if eco not in validate.ECOSYSTEMS:
                raise invalid("ecosystem must be plain, wren, heron or crane")
        limit = 100
        if "limit" in query:
            limit = validate.bounded(query["limit"][0], "limit", 1, 500)
        after = None
        if "after" in query:
            parts = query["after"][0].split("/")
            if len(parts) != 2 or not all(validate.ID_RE.fullmatch(p) for p in parts):
                raise invalid("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        as_of = self._as_of(query)
        cut = self._known(query, as_of)
        as_of = self._present(as_of)
        visible = [d for d, row in self.state.deployments.items()
                   if not scope.startswith("team:") or team_scope(row["team_id"]) == scope]
        if "deployment_id" in query:
            wanted = query["deployment_id"][0]
            if wanted not in visible:
                raise not_found(f"no deployment {wanted}")
            visible = [wanted]
        if as_of is not None:
            records, more = self.state.past_page(visible, after, limit, eco, as_of, cut)
            return {"exposures": [self.state.past_view(r, as_of, cut) for r in records],
                    "has_more": more}
        page, more = self.state.page(visible, after, limit, eco)
        return {"exposures": [self.state.exposure_view(d, a) for d, a in page],
                "has_more": more}

    # ---- test endpoints -----------------------------------------------------------------

    def _reset(self, request: Request):
        body = validate.reset_body(request.body())
        event = reset_event(body)
        state = State.from_reset(event)
        self.store.replace([event], [])
        self.state, self.responses = state, {}
        return 204, None

    def _import(self, request: Request):
        document = request.body()
        events, responses, state = transfer.load(document)
        planner.warm(state)                     # derived planner data, rebuilt on import
        self.store.replace(events, responses)
        self.state = state
        self.responses = {(r["scope"], r["key"]): r for r in responses}
        return 204, None

