"""[R2] Durability across a kill with no shutdown, and state transfer (spec §2, §12, §13)."""
from __future__ import annotations

import copy
import hashlib
import json
import unittest

from support import FEED, OPS, SCANNER, Service

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 100, "day": 0}


def populate(service: Service) -> None:
    service.reset()
    for v in ("1.0.0", "1.2.0"):
        service.call("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED)
    service.call("POST", "/advisories", A1, FEED)
    service.call("POST", "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, SCANNER)
    service.call("POST", "/advisories/A1/exploited", {"day": 2}, FEED)
    service.call("POST", "/deployments/d2/changes", {"day": 2, "windows": [1]}, OPS)
    service.call("POST", "/tokens", {"team_id": "t1", "token": "test-t1-new", "day": 2}, OPS)
    service.call("POST", "/plans", {"day": 2, "slots": 2}, OPS)


def snapshot(service: Service, team_token="test-t1-new") -> dict:
    return {"summary": service.call("GET", "/summary", token=OPS),
            "exposures": service.call("GET", "/exposures", token=OPS),
            "d1": service.call("GET", "/deployments/d1", token=team_token),
            "d2": service.call("GET", "/deployments/d2", token=OPS),
            "a1": service.call("GET", "/advisories/A1", token=OPS)}


def resign(document: dict) -> dict:
    """Recompute a document's digest: anyone can, so it must not be what keeps state safe."""
    text = json.dumps({"format": document["format"], "version": document["version"],
                       "body": document["body"]}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)
    document["digest"] = hashlib.sha256(("exposure-export\n" + text).encode()).hexdigest()
    return document


class Restart(unittest.TestCase):
    def setUp(self):
        self.service = Service()

    def tearDown(self):
        self.service.stop()

    def test_state_and_stored_responses_survive_kill_9(self):
        populate(self.service)
        before = snapshot(self.service)
        ok = self.service.call("POST", "/releases", {"package": "libz", "version": "2.0.0",
                                                     "day": 3}, FEED, key="ok")
        refused = self.service.call("POST", "/releases", {"package": "libz",
                                                          "version": "1.0.0", "day": 1},
                                    FEED, key="stale")
        self.assertEqual(refused[1]["error"]["code"], "stale_time")
        self.service.restart_hard()
        after = snapshot(self.service)
        self.assertEqual(after["exposures"], before["exposures"])
        self.assertEqual(after["d1"], before["d1"])
        self.assertEqual(after["summary"][1]["day"], 3)
        self.assertEqual(self.service.call("POST", "/releases", {
            "package": "libz", "version": "2.0.0", "day": 3}, FEED, key="ok"), ok)
        self.assertEqual(self.service.call("POST", "/releases", {
            "package": "libz", "version": "1.0.0", "day": 1}, FEED, key="stale"), refused)
        # the rotated-out team token stays dead after the restart
        self.assertEqual(self.service.call("GET", "/deployments/d1",
                                           token="test-team-t1")[0], 401)
        self.assertEqual(self.service.call("POST", "/plans", {"day": 3, "slots": 0},
                                           OPS)[0], 201)
        self.service.restart_hard()
        self.assertEqual(self.service.call("POST", "/plans", {"day": 3, "slots": 0},
                                           OPS)[1]["error"]["code"], "already_planned")


class Transfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.target = Service(), Service()

    @classmethod
    def tearDownClass(cls):
        cls.source.stop()
        cls.target.stop()

    def setUp(self):
        populate(self.source)
        self.source.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                               "day": 0}, FEED, key="refused")
        status, self.document = self.source.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.target.reset()
        self.target.call("POST", "/releases", {"package": "keep", "version": "1.0.0",
                                               "day": 0}, FEED)
        self.target_before = self.target.call("GET", "/_test/export")[1]

    def assert_refused(self, document):
        status, body = self.target.call("POST", "/_test/import", document)
        self.assertEqual(status, 422, body)
        self.assertEqual(body["error"]["code"], "validation_failed")
        self.assertEqual(self.target.call("GET", "/_test/export")[1], self.target_before)

    def test_round_trip(self):
        self.assertEqual(self.target.call("POST", "/_test/import", self.document)[0], 204)
        self.assertEqual(snapshot(self.target), snapshot(self.source))
        # stored responses and tokens moved too
        self.assertEqual(self.target.call("POST", "/releases", {
            "package": "libz", "version": "1.0.0", "day": 0}, FEED, key="refused")[1]["error"]
            ["code"], "stale_time")
        self.assertEqual(self.target.call("GET", "/deployments/d1",
                                          token="test-team-t1")[0], 401)
        self.assertNotIn("test-t1-new", json.dumps(self.document))
        # and survive a kill of the importing service
        self.target.restart_hard()
        self.assertEqual(snapshot(self.target), snapshot(self.source))

    def test_foreign_and_tampered_documents(self):
        self.assert_refused({"teams": []})
        self.assert_refused({**self.document, "format": "other"})
        tampered = copy.deepcopy(self.document)
        tampered["body"]["day"] = 99
        self.assert_refused(tampered)

    def test_forged_documents_with_a_valid_digest(self):
        """[R2] A recomputed digest does not get invalid state in."""
        def forged(change):
            document = copy.deepcopy(self.document)
            change(document["body"])
            return resign(document)

        events = self.document["body"]["events"]
        scan = next(i for i, e in enumerate(events) if e["type"] == "scan")
        plan = next(i for i, e in enumerate(events) if e["type"] == "plan")
        cases = [
            # a scan of a version never released
            lambda b: b["events"][scan]["packages"][0].update(version="7.7.7"),
            # an id that breaks the id rules
            lambda b: b["events"][scan].update(deployment_id="bad id"),
            # a plan that breaks rule 3 (a version that is not newer)
            lambda b: b["events"][plan]["upgrades"].append(
                {"deployment_id": "d1", "package": "libz", "version": "1.0.0"}),
            # a plan that breaks rule 4 (drops an upgrade it had room for)
            lambda b: b["events"][plan].update(upgrades=[]),
            # a duplicate token planted for another caller
            lambda b: b["events"].append({"type": "token", "target": "scanner",
                                          "token_hash": b["events"][0]["ops"], "day": 2}),
            # derived exposures that the events do not produce
            lambda b: b["exposures"]["open"][0].update(fix_by=999),
            # days that go backwards
            lambda b: b["events"].append({"type": "release", "package": "libz",
                                          "version": "3.0.0", "day": 0}),
            # a stored response for a caller that does not exist
            lambda b: b["responses"].append({**b["responses"][0], "scope": "team:t99"}),
            # an unknown event type
            lambda b: b["events"].append({"type": "grant", "day": 3}),
        ]
        for change in cases:
            self.assert_refused(forged(change))


if __name__ == "__main__":
    unittest.main()
