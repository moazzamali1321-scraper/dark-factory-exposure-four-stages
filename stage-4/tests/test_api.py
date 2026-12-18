"""Contract tests against a running service process: spec §3–§13 as carried into stage 2."""
from __future__ import annotations

import json
import unittest

from support import FEED, OPS, SCANNER, Service, fleet

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 100, "day": 0}


class ServiceCase(unittest.TestCase):
    service: Service

    @classmethod
    def setUpClass(cls):
        cls.service = Service()

    @classmethod
    def tearDownClass(cls):
        cls.service.stop()

    def setUp(self):
        self.service.reset()

    def call(self, *args, **kwargs):
        return self.service.call(*args, **kwargs)

    def assertError(self, got, status, code):  # pylint: disable=invalid-name
        self.assertEqual(got[0], status, got)
        self.assertEqual(got[1]["error"]["code"], code, got)
        self.assertIsInstance(got[1]["error"]["message"], str)

    def libz(self, day=0):
        for v in ("1.0.0", "1.2.0"):
            self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": v,
                                                             "day": day}, FEED)[0], 201)
        self.assertEqual(self.call("POST", "/advisories", {**A1, "day": day}, FEED)[0], 201)
        self.assertEqual(self.call("POST", "/deployments/d1/scans", {
            "day": day, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCANNER)[0], 200)


class Validation(ServiceCase):
    def test_versions(self):
        for bad in ("1.2", "01.2.3", "1.2.3.4", "1.2.3 ", "1.2.-3", "1234567890.0.0", "a.b.c",
                    "1.2.3\n", 123, None):
            got = self.call("POST", "/releases", {"package": "libz", "version": bad,
                                                  "day": 0}, FEED)
            self.assertError(got, 422, "validation_failed")
        self.assertEqual(self.call("POST", "/releases", {"package": "libz",
                                                         "version": "0.999999999.10",
                                                         "day": 0}, FEED)[0], 201)

    def test_versions_compare_as_numbers(self):
        for v in ("1.9.0", "1.10.0"):
            self.call("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED)
        self.call("POST", "/advisories", {**A1, "ranges": [{"introduced": None,
                                                            "fixed": "1.10.0"}]}, FEED)
        self.call("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz", "version": "1.9.0"}]}, SCANNER)
        plan = self.call("POST", "/plans", {"day": 0, "slots": 1}, OPS)[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain",
                                             "package": "libz", "version": "1.10.0"}])

    def test_types_fields_and_duplicates(self):
        cases = [{"package": "libz", "version": "1.0.0", "day": True},
                 {"package": "libz", "version": "1.0.0", "day": 1.0},
                 {"package": "libz", "version": "1.0.0", "day": -1},
                 {"package": "libz", "version": "1.0.0"},
                 {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
                 {"package": "Libz", "version": "1.0.0", "day": 0},
                 [1, 2]]
        for body in cases:
            self.assertError(self.call("POST", "/releases", body, FEED), 422,
                             "validation_failed")
        dup = b'{"package": "libz", "version": "1.0.0", "day": 0, "day": 1}'
        for raw in (dup, b'{"package": "libz", "version": "1.0.0", "day": NaN}', b"{",
                    b"\xff\xfe"):
            status, body, _ = self.service.raw("POST", "/releases", raw, {
                "Authorization": f"Bearer {FEED}", "Idempotency-Key": "x",
                "Content-Type": "application/json"})
            self.assertEqual(status, 422)
            self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")

    def test_ranges(self):
        bad = [[], [{"introduced": "1.2.0", "fixed": "1.2.0"}],
               [{"introduced": "1.3.0", "fixed": "1.2.0"}], [{"introduced": None}],
               [{"introduced": None, "fixed": None, "x": 1}],
               [{"introduced": None, "fixed": None}] * 11]
        for ranges in bad:
            self.assertError(self.call("POST", "/advisories", {**A1, "ranges": ranges}, FEED),
                             422, "validation_failed")
        got = self.call("POST", "/advisories",
                        {**A1, "ranges": [{"introduced": None, "fixed": None}]}, FEED)
        self.assertEqual(got[0], 201)
        self.assertIsNone(got[1]["advisory"]["exploited_day"])
        self.assertEqual(got[1]["advisory"]["published_day"], 0)

    def test_reset_rejects_invalid_and_keeps_state(self):
        self.libz()
        for body in ({**fleet(), "feed_token": "test-team-t1"},
                     {**fleet(), "deployments": [{"deployment_id": "d1", "team_id": "zz",
                                                  "criticality": 1, "windows": [0]}]},
                     {**fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1",
                                                  "criticality": 6, "windows": [0]}]},
                     {**fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1",
                                                  "criticality": 1, "windows": [0, 0]}]}):
            self.assertError(self.call("POST", "/_test/reset", body), 422, "validation_failed")
        self.assertEqual(len(self.call("GET", "/exposures", token=OPS)[1]["exposures"]), 1)

    def test_scan_rules(self):
        self.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)
        twice = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}] * 2}
        self.assertError(self.call("POST", "/deployments/d1/scans", twice, SCANNER), 422,
                         "validation_failed")
        unknown = {"day": 0, "packages": [{"package": "libz", "version": "9.0.0"}]}
        self.assertError(self.call("POST", "/deployments/d1/scans", unknown, SCANNER), 409,
                         "unknown_release")
        got = self.call("GET", "/deployments/d1", token=OPS)[1]["deployment"]
        self.assertIsNone(got["last_scan_day"])
        self.assertEqual(got["packages"], [])


class Authorization(ServiceCase):
    def test_order_401_403_404_422(self):
        self.assertError(self.call("POST", "/plans", {"day": "x"}), 401, "unauthenticated")
        self.assertError(self.call("POST", "/plans", {"day": "x"}, "nope"), 401,
                         "unauthenticated")
        self.assertError(self.call("POST", "/plans", {"day": "x"}, FEED), 403, "forbidden")
        self.assertError(self.call("POST", "/deployments/zz/scans", {"day": "x"}, SCANNER),
                         404, "not_found")
        self.assertError(self.call("POST", "/deployments/d1/scans", {"day": "x"}, FEED), 403,
                         "forbidden")
        self.assertError(self.call("POST", "/deployments/d1/scans", {"day": "x"}, SCANNER),
                         422, "validation_failed")

    def test_team_sees_only_its_own(self):
        self.libz()
        self.assertEqual(self.call("GET", "/deployments/d1", token="test-team-t1")[0], 200)
        self.assertError(self.call("GET", "/deployments/d1", token="test-team-t2"), 404,
                         "not_found")
        self.assertError(self.call("GET", "/exposures?deployment_id=d1",
                                   token="test-team-t2"), 404, "not_found")
        self.assertEqual(self.call("GET", "/exposures", token="test-team-t2")[1],
                         {"exposures": [], "has_more": False})
        self.assertError(self.call("GET", "/summary", token="test-team-t1"), 403, "forbidden")
        self.assertError(self.call("GET", "/advisories/A1", token="test-team-t1"), 403,
                         "forbidden")
        self.assertEqual(self.call("GET", "/advisories/A1", token=OPS)[0], 200)

    def test_after_cursor_does_not_reveal_other_teams(self):
        """[R2] A team's answer is the same for another team's real id and an unknown id."""
        self.libz()
        for path in ("/deployments/d2/scans", "/deployments/d3/scans"):
            self.call("POST", path, {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER)
        team = "test-team-t2"   # owns d2
        real = self.call("GET", "/exposures?after=d1/A1", token=team)
        unknown = self.call("GET", "/exposures?after=d0zz/A1", token=team)
        self.assertEqual(real, unknown)
        self.assertEqual([e["deployment_id"] for e in real[1]["exposures"]], ["d2"])
        self.assertEqual(self.call("GET", "/exposures?after=d3/A1", token=team),
                         self.call("GET", "/exposures?after=d3zz/A1", token=team))

    def test_token_rotation(self):
        got = self.call("POST", "/tokens", {"role": "feed", "token": "test-feed-2", "day": 0},
                        OPS)
        self.assertEqual(got, (200, {"token": {"role": "feed", "day": 0}}))
        self.assertError(self.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                                         "day": 0}, FEED), 401,
                         "unauthenticated")
        self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                                         "day": 0}, "test-feed-2")[0], 201)
        got = self.call("POST", "/tokens", {"team_id": "t1", "token": "test-t1-2", "day": 0},
                        OPS)
        self.assertEqual(got, (200, {"token": {"team_id": "t1", "day": 0}}))
        for taken in (FEED, OPS, "test-team-t2", "test-t1-2"):
            self.assertError(self.call("POST", "/tokens", {"role": "scanner", "token": taken,
                                                           "day": 0}, OPS), 409, "token_taken")
        self.assertError(self.call("POST", "/tokens", {"team_id": "t9", "token": "new",
                                                       "day": 0}, OPS), 404, "not_found")
        for body in ({"role": "ops", "token": "n", "day": 0},
                     {"role": "feed", "team_id": "t1", "token": "n", "day": 0},
                     {"token": "n", "day": 0}, {"feed": "x", "token": "n", "day": 0}):
            self.assertError(self.call("POST", "/tokens", body, OPS), 422, "validation_failed")


class Days(ServiceCase):
    def test_stale_time_and_highest_day(self):
        self.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, FEED)
        self.assertError(self.call("POST", "/releases", {"package": "libz", "version": "1.1.0",
                                                         "day": 4}, FEED), 409, "stale_time")
        # a refusal does not raise the highest day
        self.assertError(self.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                                         "day": 9}, FEED), 409,
                         "already_released")
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["day"], 5)
        self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": "1.1.0",
                                                         "day": 5}, FEED)[0], 201)


class Exposures(ServiceCase):
    def test_lifecycle_and_fix_by(self):
        self.libz(day=2)
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual(rows, [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                                 "version": "1.0.0", "via": ["libz"], "opened_day": 2,
                                 "fix_by": 32, "exploited": False, "overdue": False,
                                 "accepted_until": None}])
        # a change does not move fix_by; a later day makes it overdue
        self.call("POST", "/deployments/d1/changes", {"day": 40, "criticality": 5}, OPS)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["fix_by"], row["overdue"]), (32, True))
        summary = self.call("GET", "/summary", token=OPS)[1]
        self.assertEqual(summary, {"day": 40, "open_exposures": 1, "overdue": 1,
                                   "exploited_open": 0, "risk": 5 * 75 * 5})

    def test_version_change_inside_range_keeps_the_exposure(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.call("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED)
        self.call("POST", "/advisories", A1, FEED)
        for day, v in ((0, "1.0.0"), (3, "1.1.0")):
            self.call("POST", "/deployments/d1/scans", {"day": day, "packages": [
                {"package": "libz", "version": v}]}, SCANNER)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"], row["fix_by"]), ("1.1.0", 0, 30))
        # closes, then holds again: a new exposure
        for day, v in ((4, "1.2.0"), (6, "1.0.0")):
            self.call("POST", "/deployments/d1/scans", {"day": day, "packages": [
                {"package": "libz", "version": v}]}, SCANNER)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (6, 36))

    def test_publication_opens_exposures(self):
        self.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)
        self.call("POST", "/deployments/d1/scans", {"day": 1, "packages": [
            {"package": "libz", "version": "1.0.0"}]}, SCANNER)
        self.call("POST", "/advisories", {**A1, "severity": 95, "day": 3}, FEED)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (3, 10))

    def test_paging(self):
        self.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)
        for n in range(5):
            self.call("POST", "/advisories", {**A1, "advisory_id": f"A{n}"}, FEED)
        for d in ("d1", "d2", "d3"):
            self.call("POST", f"/deployments/{d}/scans", {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER)
        seen, after = [], None
        while True:
            path = "/exposures?limit=4" + (f"&after={after}" if after else "")
            page = self.call("GET", path, token=OPS)[1]
            seen += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
            if not page["has_more"]:
                break
            after = "/".join(seen[-1])
        self.assertEqual(seen, sorted(seen))
        self.assertEqual(len(seen), 15)
        for query in ("limit=0", "limit=501", "limit=x", "after=d1", "after=d1/A1/x",
                      "limit=1&limit=2"):
            self.assertError(self.call("GET", f"/exposures?{query}", token=OPS), 422,
                             "validation_failed")
        self.assertEqual(self.call("GET", "/exposures?unknown=1", token=OPS)[0], 200)
        self.assertError(self.call("GET", "/exposures?deployment_id=zz", token=OPS), 404,
                         "not_found")


class Retries(ServiceCase):
    def test_repeat_returns_first_response_and_changes_nothing(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.call("POST", "/releases", body, FEED, key="r1")
        again = self.call("POST", "/releases", {"day": 0, "version": "1.0.0",
                                                "package": "libz"}, FEED, key="r1")
        self.assertEqual(first, again)
        self.assertEqual(first[0], 201)
        self.assertError(self.call("POST", "/releases", {**body, "version": "1.1.0"}, FEED,
                                   key="r1"), 409, "idempotency_key_reuse")
        self.assertError(self.call("POST", "/advisories", A1, FEED, key="r1"), 409,
                         "idempotency_key_reuse")

    def test_refusal_is_replayed_and_before_stale(self):
        self.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)
        dup = {"package": "libz", "version": "1.0.0", "day": 1}
        first = self.call("POST", "/releases", dup, FEED, key="dup")
        self.assertError(first, 409, "already_released")
        self.call("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 5}, FEED)
        self.assertEqual(self.call("POST", "/releases", dup, FEED, key="dup"), first)
        plan = self.call("POST", "/plans", {"day": 5, "slots": 0}, OPS, key="p")
        self.call("POST", "/releases", {"package": "libz", "version": "3.0.0", "day": 9}, FEED)
        self.assertEqual(self.call("POST", "/plans", {"day": 5, "slots": 0}, OPS, key="p"),
                         plan)

    def test_missing_or_invalid_key(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertError(self.call("POST", "/releases", body, FEED, auto_key=False), 422,
                         "validation_failed")
        self.assertError(self.call("POST", "/releases", body, FEED, key="x" * 201), 422,
                         "validation_failed")
        self.assertEqual(self.call("POST", "/releases", body, FEED, key="x" * 200)[0], 201)

    def test_keys_are_scoped_to_the_caller_not_the_token(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.call("POST", "/releases", body, FEED, key="same")
        self.call("POST", "/tokens", {"role": "feed", "token": "test-feed-3", "day": 0}, OPS)
        self.assertEqual(self.call("POST", "/releases", body, "test-feed-3", key="same"), first)
        # another caller's identical key is its own
        got = self.call("POST", "/plans", {"day": 0, "slots": 0}, OPS, key="same")
        self.assertEqual(got[0], 201)


class Plans(ServiceCase):
    def test_plan_rules(self):
        self.libz()
        plan = self.call("POST", "/plans", {"day": 0, "slots": 3}, OPS)
        self.assertEqual(plan, (201, {"plan": {"day": 0, "slots": 3, "upgrades": [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
             "version": "1.2.0"}]}}))
        self.assertError(self.call("POST", "/plans", {"day": 0, "slots": 3}, OPS), 409,
                         "already_planned")
        for slots in (-1, 1001, "1"):
            self.assertError(self.call("POST", "/plans", {"day": 1, "slots": slots}, OPS), 422,
                             "validation_failed")

    def test_no_upgrade_outside_windows(self):
        body = fleet()
        body["deployments"][0]["windows"] = [3]
        self.service.reset(body)
        self.libz()
        self.assertEqual(self.call("POST", "/plans", {"day": 0, "slots": 3}, OPS)[1]["plan"]
                         ["upgrades"], [])
        self.assertEqual(len(self.call("POST", "/plans", {"day": 3, "slots": 3}, OPS)[1]
                             ["plan"]["upgrades"]), 1)


class Errors(ServiceCase):
    """[R2] Every error is §4 JSON."""

    def check_json_error(self, status, raw, want_status, want_code):
        self.assertEqual(status, want_status, raw)
        self.assertEqual(json.loads(raw)["error"]["code"], want_code)

    def test_unknown_route_and_method(self):
        status, raw, _ = self.service.raw("GET", "/nowhere")
        self.check_json_error(status, raw, 404, "not_found")
        status, raw, headers = self.service.raw("DELETE", "/releases")
        self.check_json_error(status, raw, 405, "method_not_allowed")
        status, raw, _ = self.service.raw("PUT", "/plans", b"{}", {"Content-Length": "2"})
        self.check_json_error(status, raw, 405, "method_not_allowed")

    def test_bad_content_length(self):
        auth = {"Authorization": f"Bearer {FEED}", "Idempotency-Key": "k"}
        status, raw, _ = self.service.raw("POST", "/releases", None, auth)
        self.check_json_error(status, raw, 422, "validation_failed")
        status, raw, _ = self.service.raw("POST", "/releases", None,
                                          {**auth, "Content-Length": "abc"})
        self.check_json_error(status, raw, 422, "validation_failed")
        status, raw, _ = self.service.raw("POST", "/releases", None,
                                          {**auth, "Content-Length": str(64 * 1024 * 1024)})
        self.check_json_error(status, raw, 422, "validation_failed")
        status, raw, _ = self.service.raw("POST", "/releases", None,
                                          {**auth, "Transfer-Encoding": "chunked"})
        self.check_json_error(status, raw, 422, "validation_failed")

    def test_malformed_request_line(self):
        import socket  # pylint: disable=import-outside-toplevel
        with socket.create_connection(("127.0.0.1", self.service.port), timeout=5) as sock:
            sock.sendall(b"GARBAGE\r\n\r\n")
            data = b""
            while chunk := sock.recv(4096):
                data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        self.assertIn(b" 422 ", head.split(b"\r\n")[0])
        self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")


class InternalError(unittest.TestCase):
    """[R2] An unexpected exception is a JSON 500 without a traceback."""

    def test_500_is_json_without_traceback(self):
        import threading  # pylint: disable=import-outside-toplevel
        import http.client  # pylint: disable=import-outside-toplevel
        from app import server  # pylint: disable=import-outside-toplevel

        class Broken:  # pylint: disable=too-few-public-methods
            def handle(self, request):
                raise RuntimeError("secret detail")

        handler = type("H", (server.Handler,), {"service": Broken()})
        httpd = server.Server(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            conn.request("GET", "/summary")
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 500)
            self.assertEqual(json.loads(raw), {"error": {"code": "internal",
                                                         "message": "internal error"}})
            self.assertNotIn(b"secret", raw)
            self.assertNotIn(b"Traceback", raw)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
