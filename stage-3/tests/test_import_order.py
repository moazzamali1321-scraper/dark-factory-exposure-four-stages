"""[R2] [F1] An export imports in a process with another hash seed, and from stages 1 and 2.

One scan that closes several packages lists the closed exposures in the order the exporting
process happened to close them, which follows that process's hash seed (and, for a stage-1
document, how stage 1 named packages). The import compares exposures as rows in any order.
These tests pin that, and that a forged set of rows is still refused when the document is
re-signed with the real digest.
"""
from __future__ import annotations

import hashlib
import json
import os
import unittest

from support import FEED, OPS, ROOT, SCANNER, Service, fleet

STAGE_1 = ROOT.parent / "stage-1"
STAGE_2 = ROOT.parent / "stage-2"
NAMES = ("alder", "birch", "cedar", "elm", "hazel", "larch", "maple", "rowan")
MISMATCH = "the document's exposures do not match its events"


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def signed(document: dict) -> dict:
    """The document with its digest recomputed the way the service computes it."""
    text = canonical({k: document[k] for k in ("format", "version", "body")})
    return {**document,
            "digest": hashlib.sha256(("exposure-export\n" + text).encode()).hexdigest()}


def rows(exposures: dict) -> dict:
    return {part: sorted(canonical(row) for row in part_rows)
            for part, part_rows in exposures.items()}


def seeded(seed: int, **extra) -> dict:
    return {"PYTHONHASHSEED": str(seed), **extra}


def send(service, method, path, body, token, key):
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": key}
    data = None if body is None else json.dumps(body).encode()
    status, raw, _ = service.raw(method, path, data, headers)
    return status, raw


def export(service) -> dict:
    status, raw, _ = service.raw("GET", "/_test/export")
    assert status == 200, status
    return json.loads(raw)


def play(service) -> list:
    """A quarter in stage-1 request shapes: one scan of d1 closes eight packages at once,
    and d2 keeps two open. Returns the keyed requests with the exact answers they got."""
    service.reset(fleet(deployments=2))
    sent = []

    def keyed(method, path, body, token, key):
        got = send(service, method, path, body, token, key)
        sent.append(((method, path, body, token, key), got))

    for name in NAMES:
        for version in ("1.0.0", "1.2.0"):
            keyed("POST", "/releases", {"package": name, "version": version, "day": 0},
                  FEED, f"rel-{name}-{version}")
    for number, name in enumerate(NAMES):
        keyed("POST", "/advisories", {"advisory_id": f"A{number}", "package": name,
                                      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                      "severity": 50, "likelihood": 100, "day": 1}, FEED,
              f"adv-{number}")
    keyed("POST", "/deployments/d1/scans", {"day": 2, "packages": [
        {"package": name, "version": "1.0.0"} for name in NAMES]}, SCANNER, "scan-open")
    keyed("POST", "/deployments/d2/scans", {"day": 2, "packages": [
        {"package": name, "version": "1.0.0"} for name in NAMES[:2]]}, SCANNER, "scan-d2")
    keyed("POST", "/deployments/d1/scans", {"day": 3, "packages": [
        {"package": name, "version": "1.2.0"} for name in NAMES]}, SCANNER, "scan-close")
    keyed("POST", "/releases", {"package": "alder", "version": "2.0.0", "day": 1}, FEED,
          "rel-stale")                                                       # stored 409
    statuses = [answer[0] for _, answer in sent]
    assert statuses == [201] * 24 + [200] * 3 + [409], statuses
    return sent


class Moves(unittest.TestCase):
    def moves(self, old_root, old_seed, new_seed, version):
        """Play on a service at `old_root` under `old_seed`, import its export into this
        stage under `new_seed`: 204, every answer again byte for byte, and the same rows.
        Returns whether the closed rows came back in another order."""
        old = Service(env=seeded(old_seed, PYTHONDONTWRITEBYTECODE="1"), root=old_root)
        new = Service(env=seeded(new_seed))
        try:
            sent = play(old)
            document = export(old)
            self.assertEqual(document["version"], version)
            self.assertEqual(len(document["body"]["exposures"]["closed"]), len(NAMES))
            got = new.call("POST", "/_test/import", document)
            self.assertEqual(got[0], 204, got)
            for (method, path, body, token, key), answer in sent:
                self.assertEqual(send(new, method, path, body, token, key), answer,
                                 (path, key))
            self.assertEqual(new.call("GET", "/summary", token=OPS)[1],
                             old.call("GET", "/summary", token=OPS)[1])
            again = export(new)
            self.assertEqual(again["version"], 3)
            ours = again["body"]["exposures"]
            if version == 1:
                ours = {part: [{k: v for k, v in row.items() if k != "ecosystem"}
                               for row in part_rows] for part, part_rows in ours.items()}
            self.assertEqual(rows(ours), rows(document["body"]["exposures"]))
            return [canonical(row) for row in ours["closed"]] != \
                [canonical(row) for row in document["body"]["exposures"]["closed"]]
        finally:
            old.stop()
            new.stop()

    def test_an_export_imports_under_another_hash_seed(self):
        reordered = [self.moves(ROOT, a, b, 3) for a, b in ((1, 2), (3, 4))]
        # the seeds show the old fault: the importer closed the rows in another order
        self.assertTrue(any(reordered), reordered)

    @unittest.skipUnless((STAGE_1 / "app" / "__main__.py").exists(),
                         "the stage-1 folder is not beside this one")
    def test_a_stage_1_export_with_many_closures_imports_under_any_seed(self):
        reordered = [self.moves(STAGE_1, 1, b, 1) for b in (1, 2)]
        self.assertTrue(any(reordered), reordered)

    @unittest.skipUnless((STAGE_2 / "app" / "__main__.py").exists(),
                         "the stage-2 folder is not beside this one")
    def test_a_stage_2_export_with_many_closures_imports_under_another_seed(self):
        reordered = [self.moves(STAGE_2, 1, b, 2) for b in (1, 2)]
        self.assertTrue(any(reordered), reordered)


class Rows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.service = Service()

    @classmethod
    def tearDownClass(cls):
        cls.service.stop()

    def setUp(self):
        play(self.service)
        self.document = export(self.service)
        # the tests' signing is the service's own: a re-signed copy is unchanged
        self.assertEqual(signed(self.document), self.document)

    def changed(self, change) -> dict:
        document = json.loads(json.dumps(self.document))
        change(document["body"]["exposures"])
        return signed(document)

    def test_rows_in_any_order_import(self):
        self.assertEqual(self.service.call("POST", "/_test/import", self.document)[0], 204)
        closed = self.document["body"]["exposures"]["closed"]
        self.assertNotEqual(closed[::-1], closed)
        for change in (lambda e: e["closed"].reverse(),
                       lambda e: (e["closed"].reverse(), e["open"].reverse())):
            got = self.service.call("POST", "/_test/import", self.changed(change))
            self.assertEqual(got[0], 204, got)
            self.assertEqual(rows(export(self.service)["body"]["exposures"]),
                             rows(self.document["body"]["exposures"]))

    def test_forged_rows_are_refused(self):
        def moved(e):
            row = e["closed"].pop()
            del row["closed_day"]
            e["open"].append(row)

        cases = {
            "a closed row dropped": lambda e: e["closed"].pop(),
            "a closed row twice": lambda e: e["closed"].append(dict(e["closed"][0])),
            "a closed row in place of another": lambda e: e["closed"].__setitem__(
                1, dict(e["closed"][0])),
            "a changed closed day": lambda e: e["closed"][0].update(closed_day=2),
            "a closed row moved to open": moved,
            "an extra field": lambda e: e["closed"][0].update(extra=1),
            "closed not a list": lambda e: e.update(closed={}),
            "no closed part": lambda e: e.pop("closed"),
        }
        before = export(self.service)
        for name, change in cases.items():
            with self.subTest(name):
                got = self.service.call("POST", "/_test/import", self.changed(change))
                self.assertEqual((got[0], got[1]["error"]["code"], got[1]["error"]["message"]),
                                 (422, "validation_failed", MISMATCH))
        self.assertEqual(export(self.service), before)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
