"""[F1] Stage 2 "Upgrades": the state of a real stage-1 service moves into this one.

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

        # and its own export (format 2) moves again
        status, raw, _ = self.new.raw("GET", "/_test/export")
        exported = body_of(raw)
        self.assertEqual(exported["version"], 2)
        again = Service()
        try:
            self.assertEqual(again.call("POST", "/_test/import", exported)[0], 204)
            for (method, path, body, token, key), answer in sent:
                self.assertEqual(self.send(again, method, path, body, token, key), answer,
                                 (path, key))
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


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
