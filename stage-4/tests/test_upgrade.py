"""[F1] Stage 2 and stage 3 "Upgrades": the state of a real stage-1 or stage-2 service moves
into this one.

The stage-1 service runs from the `stage-1/` folder beside this one, unchanged and without
writing into it. A short quarter is played against it with keyed requests, including a
keyed `POST /tokens` (whose body holds a token) and a keyed scan whose packages are not in
name order. Its export is imported here; then every keyed request is sent again and must get
back the bytes the stage-1 service sent, status included. The quarter then carries on.
"""
from __future__ import annotations

import hashlib
import json
import os
import unittest

from support import FEED, OPS, ROOT, SCANNER, Service, fleet

STAGE_1 = ROOT.parent / "stage-1"
STAGE_2 = ROOT.parent / "stage-2"
PAST = ("/exposures", "/summary", "/deployments/d1")


def body_of(raw: bytes):
    return json.loads(raw) if raw else None


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def signed(document: dict) -> dict:
    """The document with its digest recomputed (to test checks other than the digest)."""
    text = canonical({k: document[k] for k in ("format", "version", "body")})
    return {**document,
            "digest": hashlib.sha256(("exposure-export\n" + text).encode()).hexdigest()}


@unittest.skipUnless((STAGE_1 / "app" / "__main__.py").exists(),
                     "the stage-1 folder is not beside this one")
class Upgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = Service(env={"PYTHONDONTWRITEBYTECODE": "1"}, root=STAGE_1)
        cls.new = Service()

    @classmethod
    def tearDownClass(cls):
        cls.old.stop()
        cls.new.stop()

    def send(self, service, method, path, body, token, key):
        headers = {"Authorization": f"Bearer {token}"}
        if key is not None:
            headers["Idempotency-Key"] = key
        data = None if body is None else json.dumps(body).encode()
        status, raw, _ = service.raw(method, path, data, headers)
        return status, raw

    def play(self):
        """A short quarter on the stage-1 service. Returns the keyed requests with the exact
        answers they got."""
        self.old.reset(fleet(deployments=3))
        sent = []

        def keyed(method, path, body, token, key):
            got = self.send(self.old, method, path, body, token, key)
            sent.append(((method, path, body, token, key), got))
            return got

        for v in ("1.0.0", "1.1.0", "1.2.0"):
            keyed("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED,
                  f"rel-{v}")
            keyed("POST", "/releases", {"package": "abc", "version": v, "day": 0}, FEED,
                  f"rel-abc-{v}")
        keyed("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED,
              "rel-again")                                                   # stored 409
        keyed("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                      "severity": 75, "likelihood": 100, "day": 1}, FEED,
              "adv-1")
        # packages not in name order: the stage-1 digest covers them as sent
        keyed("POST", "/deployments/d1/scans", {"day": 2, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"package": "abc", "version": "1.0.0"}]},
            SCANNER, "scan-unsorted")
        keyed("POST", "/deployments/d2/scans", {"day": 2, "packages": [
            {"package": "libz", "version": "1.1.0"}]}, SCANNER, "scan-d2")
        keyed("POST", "/advisories/A1/exploited", {"day": 3}, FEED, "exploited")
        keyed("POST", "/deployments/d1/changes", {"day": 3, "criticality": 5}, OPS, "change")
        # a new token: the body holds its plain text
        keyed("POST", "/tokens", {"team_id": "t1", "token": "test-team-t1-rotated", "day": 3},
              OPS, "token-t1")
        keyed("POST", "/tokens", {"team_id": "t9", "token": "test-team-t9", "day": 3}, OPS,
              "token-unknown")                                               # stored 404
        keyed("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 1}, FEED,
              "rel-stale")                                                   # stored 409
        keyed("POST", "/plans", {"day": 4, "slots": 1}, OPS, "plan-4")
        return sent

    def test_a_stage_1_export_imports_and_repeats_every_response_byte_for_byte(self):
        sent = self.play()
        for (_, path, _, _, key), (status, raw) in sent:
            self.assertNotIn(b'"ecosystem"', raw, (path, key))     # stage-1 answers
        statuses = {key: status for (_, _, _, _, key), (status, _) in sent}
        self.assertEqual((statuses["rel-again"], statuses["token-unknown"],
                          statuses["rel-stale"], statuses["plan-4"]), (409, 404, 409, 201))
        status, raw, _ = self.old.raw("GET", "/_test/export")
        self.assertEqual(status, 200)
        document = body_of(raw)
        self.assertEqual(document["version"], 1)
        self.assertEqual(self.new.call("POST", "/_test/import", document)[0], 204)

        for (method, path, body, token, key), answer in sent:
            self.assertEqual(self.send(self.new, method, path, body, token, key), answer,
                             (path, key))
        # stage 3: the past before the document's highest day (4) is not there to read
        for path in PAST:
            self.assertEqual(self.new.call("GET", f"{path}?as_of=3", token=OPS)[0], 422, path)
            self.assertEqual(self.new.call("GET", f"{path}?as_of=4", token=OPS)[0], 200, path)

        # the same key with another body is still a reuse
        self.assertEqual(self.new.call("POST", "/releases", {"package": "libz",
                                                             "version": "1.1.0", "day": 4},
                                       FEED, key="rel-1.0.0")[1]["error"]["code"],
                         "idempotency_key_reuse")
        # naming plain is the same body as the stage-1 request
        self.assertEqual(self.send(self.new, "POST", "/releases",
                                   {"ecosystem": "plain", "package": "libz",
                                    "version": "1.0.0", "day": 0}, FEED, "rel-1.0.0"),
                         sent[0][1])

        # the quarter carries on, in plain
        deployment = self.new.call("GET", "/deployments/d1", token=OPS)[1]["deployment"]
        self.assertEqual(deployment["packages"],
                         [{"ecosystem": "plain", "package": "abc", "version": "1.0.0"},
                          {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(self.new.call("GET", "/summary", token=OPS)[1],
                         self.old.call("GET", "/summary", token=OPS)[1])
        self.assertEqual(self.new.call("POST", "/plans", {"day": 4, "slots": 1}, OPS,
                                       key="plan-again")[1]["error"]["code"],
                         "already_planned")
        self.assertEqual(self.new.call("POST", "/deployments/d2/scans", {"day": 5, "packages": [
            {"package": "libz", "version": "1.2.0"}]}, SCANNER)[0], 200)
        self.assertEqual(self.new.call("GET", "/summary", token=OPS)[1]["day"], 5)
        rotated = self.new.call("GET", "/deployments/d1", token="test-team-t1-rotated")
        self.assertEqual(rotated[0], 200)
        self.assertEqual(self.new.call("GET", "/deployments/d1", token="test-team-t1")[0], 401)

        # and its own export (format 3) moves again
        status, raw, _ = self.new.raw("GET", "/_test/export")
        exported = body_of(raw)
        self.assertEqual(exported["version"], 4)
        again = Service()
        try:
            self.assertEqual(again.call("POST", "/_test/import", exported), (204, None))
            for (method, path, body, token, key), answer in sent:
                self.assertEqual(self.send(again, method, path, body, token, key), answer,
                                 (path, key))
            for path in PAST:        # the floor moves with it; day 5 came after the import
                self.assertEqual(again.call("GET", f"{path}?as_of=3", token=OPS)[0], 422)
                self.assertEqual(again.call("GET", f"{path}?as_of=4", token=OPS)[0], 200)
                self.assertEqual(again.call("GET", f"{path}?as_of=5", token=OPS),
                                 again.call("GET", path, token=OPS))
        finally:
            again.stop()

    def test_only_documents_this_service_or_stage_1_produced_import(self):
        self.play()
        document = body_of(self.old.raw("GET", "/_test/export")[1])
        before = self.new.call("POST", "/_test/reset", fleet(deployments=1))
        self.assertEqual(before[0], 204)
        tampered = json.loads(json.dumps(document))
        tampered["body"]["day"] += 1
        three = signed({**document, "version": 3})
        with_ecosystem = json.loads(json.dumps(document))
        release = next(e for e in with_ecosystem["body"]["events"] if e["type"] == "release")
        release["ecosystem"] = "plain"
        with_yank = json.loads(json.dumps(document))
        with_yank["body"]["events"].append({"type": "yank", "package": "libz",
                                            "version": "1.0.0", "day": 4})
        for bad in (tampered, three, signed(with_ecosystem), signed(with_yank)):
            got = self.new.call("POST", "/_test/import", bad)
            self.assertEqual((got[0], got[1]["error"]["code"]), (422, "validation_failed"))
        # nothing changed: still the one-deployment reset
        self.assertEqual(self.new.call("GET", "/deployments/d2", token=OPS)[0], 404)



def without_via(answer):
    """An answer without stage 3's via and stage 4's accepted_until (null after an import)."""
    status, body = answer
    if isinstance(body, dict) and "exposures" in body:
        assert all(row.get("accepted_until") is None for row in body["exposures"])
    if isinstance(body, dict) and "exposures" in body:
        body = {**body, "exposures": [{k: v for k, v in row.items()
                                       if k not in ("via", "accepted_until")}
                                      for row in body["exposures"]]}
    return status, body


@unittest.skipUnless((STAGE_2 / "app" / "__main__.py").exists(),
                     "the stage-2 folder is not beside this one")
class UpgradeFromStage2(unittest.TestCase):
    """Stage 3 "Upgrades": a stage-2 export imports, repeats its answers, and carries on;
    reads of the past start at the document's highest day."""

    @classmethod
    def setUpClass(cls):
        cls.old = Service(env={"PYTHONDONTWRITEBYTECODE": "1"}, root=STAGE_2)
        cls.new = Service()

    @classmethod
    def tearDownClass(cls):
        cls.old.stop()
        cls.new.stop()

    send = Upgrade.send

    def play(self):
        self.old.reset(fleet(deployments=3))
        sent = []

        def keyed(method, path, body, token, key):
            got = self.send(self.old, method, path, body, token, key)
            sent.append(((method, path, body, token, key), got))
            return got

        for v in ("1.0.0", "1.1.0", "1.2.0"):
            keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": v,
                                        "day": 0}, FEED, f"rel-wren-{v}")
        for v in ("1.0", "1.1"):
            keyed("POST", "/releases", {"ecosystem": "heron", "package": "foo", "version": v,
                                        "day": 0}, FEED, f"rel-heron-{v}")
        keyed("POST", "/releases", {"package": "abc", "version": "1.0.0", "day": 0}, FEED,
              "rel-plain")
        keyed("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "wren",
                                      "package": "libz",
                                      "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                                      "severity": 80, "likelihood": 300, "day": 1}, FEED,
              "adv-1")
        keyed("POST", "/advisories", {"advisory_id": "A2", "ecosystem": "heron",
                                      "package": "foo",
                                      "ranges": [{"introduced": None, "fixed": "1.1"}],
                                      "severity": 40, "likelihood": 10, "day": 1}, FEED,
              "adv-2")
        keyed("POST", "/deployments/d1/scans", {"day": 2, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0+b1"},
            {"ecosystem": "heron", "package": "foo", "version": "1.0"},
            {"package": "abc", "version": "1.0.0"}]}, SCANNER, "scan-d1")
        keyed("POST", "/deployments/d2/scans", {"day": 2, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0"}]}, SCANNER, "scan-d2")
        keyed("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.1.0",
                                 "day": 2}, FEED, "yank")
        keyed("POST", "/freezes", {"deployment_id": "d2", "from": 3, "until": 3, "day": 2},
              OPS, "freeze")
        keyed("POST", "/advisories/A2/exploited", {"day": 3}, FEED, "exploited")
        keyed("POST", "/deployments/d1/changes", {"day": 3, "criticality": 5}, OPS, "change")
        keyed("POST", "/tokens", {"team_id": "t1", "token": "test-team-t1-rotated", "day": 3},
              OPS, "token-t1")
        keyed("POST", "/releases", {"package": "abc", "version": "0.9.0", "day": 1}, FEED,
              "rel-stale")                                                   # stored 409
        keyed("POST", "/plans", {"day": 4, "slots": 2}, OPS, "plan-4")
        return sent

    def test_a_stage_2_export_imports_repeats_its_answers_and_carries_on(self):
        sent = self.play()
        statuses = {key: status for (_, _, _, _, key), (status, _) in sent}
        self.assertEqual((statuses["rel-stale"], statuses["plan-4"], statuses["yank"]),
                         (409, 201, 200))
        status, raw, _ = self.old.raw("GET", "/_test/export")
        self.assertEqual(status, 200)
        document = body_of(raw)
        self.assertEqual(document["version"], 2)
        self.assertEqual(self.new.call("POST", "/_test/import", document)[0], 204)

        # every stored answer comes back byte for byte: releases still without requires
        for (method, path, body, token, key), answer in sent:
            self.assertEqual(self.send(self.new, method, path, body, token, key), answer,
                             (path, key))
        for path in ("/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/d2"):
            self.assertEqual(without_via(self.new.call("GET", path, token=OPS)),
                             self.old.call("GET", path, token=OPS), path)
        # releases it imported require nothing, so each exposed package brings itself in
        self.assertEqual({(r["package"], tuple(r["via"])) for r in
                          self.new.call("GET", "/exposures", token=OPS)[1]["exposures"]},
                         {("libz", ("libz",)), ("foo", ("foo",))})
        # the past starts at the document's highest day, 4
        for path in PAST:
            for day in ("0", "3", "0003"):
                self.assertEqual(self.new.call("GET", f"{path}?as_of={day}", token=OPS)[0], 422,
                                 (path, day))
            self.assertEqual(self.new.call("GET", f"{path}?as_of=4", token=OPS),
                             self.new.call("GET", path, token=OPS), path)

        # the quarter carries on with requirements
        self.assertEqual(self.new.call("POST", "/releases", {
            "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 5,
            "requires": [{"package": "libz", "range": {"introduced": None,
                                                       "fixed": "1.2.0"}}]}, FEED)[0], 201)
        self.assertEqual(self.new.call("POST", "/deployments/d1/scans", {"day": 5, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"}]}, SCANNER)[0], 200)
        rows = self.new.call("GET", "/exposures?deployment_id=d1", token=OPS)[1]["exposures"]
        self.assertEqual([(r["package"], r["via"]) for r in rows], [("libz", ["api"])])
        past = self.new.call("GET", "/exposures?deployment_id=d1&as_of=4",
                             token=OPS)[1]["exposures"]
        self.assertEqual([(r["package"], r["via"]) for r in past],
                         [("libz", ["libz"]), ("foo", ["foo"])])
        self.assertEqual(self.new.call("GET", "/deployments/d1?as_of=4",
                                       token=OPS)[1]["deployment"]["last_scan_day"], 2)
        # d1's libz cannot move: api 1.0.0 needs it below 1.2.0, and no api is newer. So a
        # plan of three slots takes one, for d2, which runs no api
        plan = self.new.call("POST", "/plans", {"day": 6, "slots": 3}, OPS)
        self.assertEqual(plan[0], 201, plan)
        self.assertEqual([(u["deployment_id"], u["package"], u["version"])
                          for u in plan[1]["plan"]["upgrades"]], [("d2", "libz", "1.2.0")])

        # its own export (format 3) keeps the floor, and moves again
        exported = body_of(self.new.raw("GET", "/_test/export")[1])
        self.assertEqual(exported["version"], 4)
        self.assertEqual(exported["body"]["events"][1], {"type": "floor", "day": 4})
        again = Service()
        try:
            self.assertEqual(again.call("POST", "/_test/import", exported), (204, None))
            for (method, path, body, token, key), answer in sent:
                self.assertEqual(self.send(again, method, path, body, token, key), answer,
                                 (path, key))
            for path in PAST:
                self.assertEqual(again.call("GET", f"{path}?as_of=3", token=OPS)[0], 422)
                for day in (4, 5, 6):
                    self.assertEqual(again.call("GET", f"{path}?as_of={day}", token=OPS),
                                     self.new.call("GET", f"{path}?as_of={day}", token=OPS),
                                     (path, day))
        finally:
            again.stop()

    def test_forged_documents_are_refused(self):
        self.play()
        stage_2 = body_of(self.old.raw("GET", "/_test/export")[1])
        self.assertEqual(self.new.call("POST", "/_test/import", stage_2)[0], 204)
        own = body_of(self.new.raw("GET", "/_test/export")[1])
        events = own["body"]["events"]
        self.assertEqual(events[1], {"type": "floor", "day": 4})

        def changed(document, change):
            copy = json.loads(json.dumps(document))
            change(copy["body"]["events"])
            return signed(copy)

        forged = [
            changed(own, lambda e: e.append(e.pop(1))),                  # floor not first
            changed(own, lambda e: e[1].update(day=9)),                  # after the last day
            changed(own, lambda e: e.insert(1, {"type": "floor", "day": 2})),  # two floors
            changed(own, lambda e: e[1].update(extra=1)),                # an unknown field
            changed(own, lambda e: e[1].update(day=-1)),                 # not a day
            changed(stage_2, lambda e: e.insert(1, {"type": "floor", "day": 4})),  # in stage 2
            changed(stage_2, lambda e: next(x for x in e if x["type"] == "release").update(
                requires=[{"package": "zz", "range": {"introduced": None, "fixed": None}}])),
        ]
        self.new.reset(fleet(deployments=1))
        for number, bad in enumerate(forged):
            got = self.new.call("POST", "/_test/import", bad)
            self.assertEqual((got[0], got[1]["error"]["code"]), (422, "validation_failed"),
                             number)
        self.assertEqual(self.new.call("GET", "/deployments/d2", token=OPS)[0], 404)


STAGE_3 = ROOT.parent / "stage-3"
MANY = ("pa", "pb", "pc", "pd", "pe", "pf", "pg", "ph")


def closing_quarter(service, send):
    """A short quarter in which one scan closes exposures of eight packages at once: the
    stage 1-3 services list those closures in an order that depends on the hash seed. Keyed
    requests are recorded as ((method, path, body, token, key), (status, raw))."""
    service.reset(fleet(deployments=3))
    sent = []

    def keyed(method, path, body, token, key):
        got = send(service, method, path, body, token, key)
        sent.append(((method, path, body, token, key), got))
        return got

    for package in MANY:
        for version in ("1.0.0", "2.0.0"):
            keyed("POST", "/releases", {"package": package, "version": version, "day": 0},
                  FEED, f"rel-{package}-{version}")
        keyed("POST", "/advisories", {
            "advisory_id": f"A-{package}", "package": package,
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 60,
            "likelihood": 100, "day": 0}, FEED, f"adv-{package}")
    keyed("POST", "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": p, "version": "1.0.0"} for p in MANY]}, SCANNER, "scan-1")
    keyed("POST", "/deployments/d2/scans", {"day": 1, "packages": [
        {"package": p, "version": "1.0.0"} for p in MANY[:3]]}, SCANNER, "scan-2")
    keyed("POST", "/deployments/d1/scans", {"day": 3, "packages": [
        {"package": p, "version": "2.0.0"} for p in reversed(MANY)]}, SCANNER, "scan-3")
    keyed("POST", "/deployments/d1/scans", {"day": 4, "packages": [
        {"package": p, "version": "1.0.0"} for p in MANY[:2]]}, SCANNER, "scan-4")
    keyed("POST", "/advisories/A-pa/exploited", {"day": 4}, FEED, "flag")
    keyed("POST", "/releases", {"package": "pa", "version": "0.9.0", "day": 1}, FEED,
          "rel-stale")                                                    # a stored 409
    keyed("POST", "/plans", {"day": 5, "slots": 1}, OPS, "plan-5")
    return sent


@unittest.skipUnless((STAGE_3 / "app" / "__main__.py").exists(),
                     "the stage-3 folder is not beside this one")
class UpgradeFromStage3(unittest.TestCase):
    """Stage 4 "Upgrades": a stage-3 export imports under any hash seed, repeats its
    answers and carries on; scans before its highest day are stale, and `known` starts
    there. The importer compares exposures without regard to their order."""

    @classmethod
    def setUpClass(cls):
        cls.old = Service(env={"PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "1"},
                          root=STAGE_3)
        cls.new = Service(env={"PYTHONHASHSEED": "2"})

    @classmethod
    def tearDownClass(cls):
        cls.old.stop()
        cls.new.stop()

    send = Upgrade.send

    def test_a_stage_3_export_imports_repeats_its_answers_and_carries_on(self):
        sent = closing_quarter(self.old, self.send)
        statuses = {key: status for (*_, key), (status, _) in sent}
        self.assertEqual((statuses["scan-3"], statuses["rel-stale"], statuses["plan-5"]),
                         (200, 409, 201))
        document = body_of(self.old.raw("GET", "/_test/export")[1])
        self.assertEqual(document["version"], 3)
        self.assertEqual(len(document["body"]["exposures"]["closed"]), 8)
        got = self.new.call("POST", "/_test/import", document)
        self.assertEqual(got, (204, None))
        for (method, path, body, token, key), answer in sent:
            self.assertEqual(self.send(self.new, method, path, body, token, key), answer,
                             (path, key))
        for path in ("/exposures?limit=500", "/summary", "/deployments/d1",
                     "/exposures?limit=500&as_of=3", "/summary?as_of=2"):
            self.assertEqual(without_via(self.new.call("GET", path, token=OPS)),
                             without_via(self.old.call("GET", path, token=OPS)), path)

        # the late floor: a scan before day 5 is stale, as is `known` before day 5
        self.assertEqual(self.new.call("POST", "/deployments/d3/scans", {"day": 4, "packages": [
            {"package": "pa", "version": "1.0.0"}]}, SCANNER)[1]["error"]["code"], "stale_time")
        for path in ("/exposures", "/summary"):
            got = self.new.call("GET", f"{path}?as_of=4&known=4", token=OPS)
            self.assertEqual((got[0], got[1]["error"]["code"]), (422, "validation_failed"))
            self.assertEqual(self.new.call("GET", f"{path}?as_of=4&known=5", token=OPS)[0], 200)
        self.assertEqual(self.new.call("POST", "/deployments/d3/scans", {"day": 5, "packages": [
            {"package": "pa", "version": "1.0.0"}]}, SCANNER)[0], 200)

        # stage 4 carries on: an acceptance, an amendment, a late scan after the floor
        self.assertEqual(self.new.call("POST", "/acceptances", {
            "deployment_id": "d3", "advisory_id": "A-pa", "until": 9, "day": 6}, OPS)[0], 201)
        self.assertEqual(self.new.call("POST", "/advisories/A-pb/amendments",
                                       {"day": 6, "severity": 95}, FEED)[0], 200)
        self.assertEqual(self.new.call("POST", "/deployments/d2/scans", {"day": 5, "packages": [
            {"package": "pa", "version": "2.0.0"}]}, SCANNER)[0], 200)

        # its own export (format 4) keeps both floors, survives a kill -9 and moves again
        exported = body_of(self.new.raw("GET", "/_test/export")[1])
        self.assertEqual(exported["version"], 4)
        events = exported["body"]["events"]
        self.assertEqual(events[1]["type"], "release")              # stage 3 has no floor
        floor_at = events.index({"type": "late_floor", "day": 5})
        self.assertEqual(len(events) - floor_at - 1, 4)             # the four after it
        reads = {q: self.new.call("GET", q, token=OPS) for q in
                 ("/exposures?limit=500", "/summary", "/exposures?as_of=5&known=6")}
        self.new.restart_hard()
        for query, answer in reads.items():
            self.assertEqual(self.new.call("GET", query, token=OPS), answer, query)
        self.assertEqual(self.new.call("POST", "/deployments/d3/scans", {"day": 4, "packages": [
            {"package": "pa", "version": "1.0.0"}]}, SCANNER)[0], 409)
        again = Service(env={"PYTHONHASHSEED": "3"})
        try:
            self.assertEqual(again.call("POST", "/_test/import", exported), (204, None))
            for query, answer in reads.items():
                self.assertEqual(again.call("GET", query, token=OPS), answer, query)
            got = again.call("GET", "/exposures?as_of=4&known=4", token=OPS)
            self.assertEqual(got[0], 422)
            got = again.call("POST", "/deployments/d3/scans", {"day": 4, "packages": [
                {"package": "pa", "version": "1.0.0"}]}, SCANNER)
            self.assertEqual((got[0], got[1]["error"]["code"]), (409, "stale_time"))
            again.restart_hard()                # and across a kill of the importer
            self.assertEqual(again.call("GET", "/exposures?as_of=4&known=4",
                                        token=OPS)[0], 422)
        finally:
            again.stop()

    def test_a_close_of_many_packages_round_trips_across_hash_seeds(self):
        for seed in ("4", "5"):
            source = Service(env={"PYTHONHASHSEED": seed})
            try:
                closing_quarter(source, self.send)
                document = body_of(source.raw("GET", "/_test/export")[1])
                self.assertEqual(document["version"], 4)
                self.new.reset(fleet(deployments=1))
                self.assertEqual(self.new.call("POST", "/_test/import", document), (204, None),
                                 seed)
                self.assertEqual(body_of(self.new.raw("GET", "/_test/export")[1]), document)
            finally:
                source.stop()

    def test_a_document_whose_closures_are_out_of_order_imports(self):
        closing_quarter(self.old, self.send)
        document = body_of(self.old.raw("GET", "/_test/export")[1])
        closed = document["body"]["exposures"]["closed"]
        for order in (list(reversed(closed)), sorted(closed, key=canonical)):
            copy = json.loads(json.dumps(document))
            copy["body"]["exposures"]["closed"] = order
            self.new.reset(fleet(deployments=1))
            self.assertEqual(self.new.call("POST", "/_test/import", signed(copy)), (204, None))
        # but a row that is not there, or one too many, is still refused
        for change in (lambda rows: rows.pop(), lambda rows: rows.append(dict(rows[0])),
                       lambda rows: rows[0].update(closed_day=2)):
            copy = json.loads(json.dumps(document))
            change(copy["body"]["exposures"]["closed"])
            got = self.new.call("POST", "/_test/import", signed(copy))
            self.assertEqual((got[0], got[1]["error"]["code"]), (422, "validation_failed"))

    def test_forged_documents_are_refused(self):
        closing_quarter(self.old, self.send)
        stage_3 = body_of(self.old.raw("GET", "/_test/export")[1])
        self.assertEqual(self.new.call("POST", "/_test/import", stage_3)[0], 204)
        own = body_of(self.new.raw("GET", "/_test/export")[1])
        late = own["body"]["events"].index({"type": "late_floor", "day": 5})

        def changed(document, change):
            copy = json.loads(json.dumps(document))
            change(copy["body"]["events"])
            return signed(copy)

        def flagged_since(events):
            flag = next(x for x in events if x["type"] == "exploited")
            flag["since"] = flag["day"]

        acceptance = {"type": "acceptance", "deployment_id": "d1", "advisory_id": "A-pa",
                      "until": 6, "day": 5}
        forged = [
            changed(own, lambda e: e.insert(late, dict(e[late]))),        # two late floors
            changed(own, lambda e: e[late].update(day=6)),                 # after its day
            changed(own, lambda e: e[late].update(extra=1)),               # an unknown field
            changed(own, lambda e: e.insert(1, e.pop(late))),              # before its events
            changed(stage_3, lambda e: e.append({"type": "late_floor", "day": 5})),
            changed(stage_3, lambda e: e.append(acceptance)),
            changed(stage_3, lambda e: e.append({"type": "withdrawal", "advisory_id": "A-pa",
                                                 "day": 5})),
            changed(stage_3, lambda e: e.append({"type": "amendment", "advisory_id": "A-pa",
                                                 "ecosystem": "plain", "day": 5,
                                                 "severity": 1})),
            changed(stage_3, flagged_since),
        ]
        self.new.reset(fleet(deployments=1))
        for number, bad in enumerate(forged):
            got = self.new.call("POST", "/_test/import", bad)
            self.assertEqual((got[0], got[1]["error"]["code"]), (422, "validation_failed"),
                             number)
        self.assertEqual(self.new.call("GET", "/deployments/d2", token=OPS)[0], 404)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
