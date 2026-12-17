"""Durable storage: an append-only SQLite log of events and the stored responses of §12.

Every write is one transaction committed with `synchronous=FULL` before the response that
depends on it is sent. After a `kill -9` the log replays to the same state (spec §2).
"""
from __future__ import annotations

import json
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS responses (
    scope TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, request TEXT NOT NULL,
    status INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (scope, key));
"""


def _dump(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


class Store:
    """The log. Not thread-safe: the service lock serializes every call."""

    def __init__(self, folder: str):
        os.makedirs(folder, exist_ok=True)
        self.db = sqlite3.connect(os.path.join(folder, "exposure.sqlite3"),
                                  isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)

    def events(self) -> list[dict]:
        return [json.loads(body) for (body,) in
                self.db.execute("SELECT body FROM events ORDER BY seq")]

    def responses(self) -> list[dict]:
        return [{"scope": s, "key": k, "path": p, "request": r, "status": st,
                 "body": json.loads(b)} for s, k, p, r, st, b in
                self.db.execute("SELECT scope, key, path, request, status, body "
                                "FROM responses")]

    def record(self, event: dict | None, response: dict | None) -> None:
        """Commit one event and/or one stored response in a single transaction."""
        with self._transaction():
            if event is not None:
                self.db.execute("INSERT INTO events (body) VALUES (?)", (_dump(event),))
            if response is not None:
                self._insert_response(response)

    def replace(self, events: list[dict], responses: list[dict]) -> None:
        """Replace everything (reset, import) atomically."""
        with self._transaction():
            self.db.execute("DELETE FROM events")
            self.db.execute("DELETE FROM responses")
            self.db.executemany("INSERT INTO events (body) VALUES (?)",
                                [(_dump(e),) for e in events])
            for response in responses:
                self._insert_response(response)

    def _insert_response(self, r: dict) -> None:
        self.db.execute("INSERT INTO responses (scope, key, path, request, status, body) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (r["scope"], r["key"], r["path"], r["request"], r["status"],
                         _dump(r["body"])))

    def _transaction(self):
        return _Transaction(self.db)


class _Transaction:  # pylint: disable=too-few-public-methods
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, kind, value, traceback):
        if kind is None:
            self.db.execute("COMMIT")
        else:
            self.db.execute("ROLLBACK")
        return False
