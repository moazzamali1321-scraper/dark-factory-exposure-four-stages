"""Test support: run the service as a real process and talk HTTP to it (stdlib only)."""
from __future__ import annotations

import http.client
import itertools
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
FEED, SCANNER, OPS = "test-feed", "test-scanner", "test-ops"
_keys = itertools.count(1)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def fleet(deployments: int = 3, teams: int = 2) -> dict:
    """A small reset body with synthetic tokens."""
    team_ids = [f"t{i + 1}" for i in range(teams)]
    return {"teams": [{"team_id": t, "token": f"test-team-{t}"} for t in team_ids],
            "deployments": [{"deployment_id": f"d{i + 1}", "team_id": team_ids[i % teams],
                             "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
                            for i in range(deployments)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


class Service:
    """The service in a child process, with its own data folder."""

    def __init__(self, env: dict | None = None, root: pathlib.Path = ROOT):
        """`root` is the service's folder: this stage's by default."""
        self.folder = tempfile.mkdtemp(prefix="exposure-test-")
        self.port = free_port()
        self.root = root
        self.env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.folder,
                    **(env or {})}
        self.process = None
        self.start()

    def start(self) -> None:
        self.process = subprocess.Popen([sys.executable, "-m", "app"], cwd=self.root,
                                        env=self.env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                if self.raw("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("the service did not become healthy")

    def kill(self) -> None:
        """A kill with no chance to shut down (SIGKILL / TerminateProcess)."""
        self.process.kill()
        self.process.wait()

    def restart_hard(self) -> None:
        self.kill()
        self.start()

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.kill()

    # ---- HTTP ---------------------------------------------------------------------------

    def raw(self, method, path, body: bytes | None = None, headers: dict | None = None,
            timeout: float = 10):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data, dict(resp.getheaders())
        finally:
            conn.close()

    def call(self, method, path, body=None, token=None, key=None, auto_key=True,
             timeout: float = 10):
        """(status, parsed JSON or None)."""
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if method == "POST" and key is None and auto_key and not path.startswith("/_test/"):
            key = f"k{next(_keys)}"
        if key is not None:
            headers["Idempotency-Key"] = key
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        status, raw, _ = self.raw(method, path, data, headers, timeout)
        return status, (json.loads(raw) if raw else None)

    def reset(self, body=None):
        status, _ = self.call("POST", "/_test/reset", body or fleet())
        assert status == 204, status
