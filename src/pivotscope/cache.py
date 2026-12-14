"""Tiny SQLite response cache with TTL (safe for concurrent asyncio use)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


class Cache:
    def __init__(self, directory: str | Path, ttl: int = 21600, enabled: bool = True) -> None:
        self.ttl = ttl
        self.enabled = enabled
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        if enabled:
            d = Path(directory)
            d.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(d / "cache.sqlite3"), check_same_thread=False)
            self._db.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, ts REAL, v TEXT)")
            self._db.commit()

    @staticmethod
    def key(*parts: Any) -> str:
        return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()

    def get(self, key: str) -> Any | None:
        if not self._db:
            return None
        with self._lock:
            row = self._db.execute("SELECT ts, v FROM kv WHERE k=?", (key,)).fetchone()
        if not row or time.time() - row[0] > self.ttl:
            return None
        return json.loads(row[1])

    def set(self, key: str, value: Any) -> None:
        if not self._db:
            return
        with self._lock:
            self._db.execute("REPLACE INTO kv VALUES (?,?,?)", (key, time.time(), json.dumps(value)))
            self._db.commit()

    def clear(self) -> int:
        if not self._db:
            return 0
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) FROM kv").fetchone()[0]
            self._db.execute("DELETE FROM kv")
            self._db.commit()
        return int(n)

    def close(self) -> None:
        if self._db:
            self._db.close()
            self._db = None
