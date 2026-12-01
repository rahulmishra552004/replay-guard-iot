"""Small thread-safe wrapper around SQLite."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path


class Database:
    def __init__(self, path: Path, schema: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False, timeout=10,
                                    isolation_level=None)          # autocommit mode
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")               # readers don't block the writer
        self.conn.execute("PRAGMA busy_timeout=10000")
        with self._lock:
            self.conn.executescript(schema)

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self._lock:
            return self.conn.execute(sql, params).lastrowid

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    @contextmanager
    def transaction(self):
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    # key/value helpers (values stored as JSON)
    def get_kv(self, table: str, key: str, default=None):
        row = self.one(f"SELECT value FROM {table} WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def set_kv(self, table: str, key: str, value) -> None:
        self.execute(f"INSERT INTO {table}(key, value) VALUES(?, ?) "
                     f"ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, json.dumps(value)))
