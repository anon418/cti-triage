"""Experimental cache for optional LLM enrichment.

Not part of the default local-first internal exposure workflow.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

_SCHEMA = """\
CREATE TABLE IF NOT EXISTS llm_cache (
    key TEXT NOT NULL,
    prompt_type TEXT NOT NULL,
    response TEXT NOT NULL,
    model TEXT NOT NULL,
    token_count INTEGER,
    created_at TEXT NOT NULL,
    PRIMARY KEY (key, prompt_type)
);
CREATE INDEX IF NOT EXISTS idx_llm_cache_created ON llm_cache(created_at);
"""

_UPSERT = """\
INSERT INTO llm_cache (key, prompt_type, response, model, token_count, created_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(key, prompt_type) DO UPDATE SET
    response = excluded.response,
    model = excluded.model,
    token_count = excluded.token_count,
    created_at = excluded.created_at
"""


@dataclass
class CacheEntry:
    key: str
    prompt_type: str
    response: str
    model: str
    created_at: str
    token_count: int | None = None


class LlmCache:
    def __init__(self, path: str = "llm_cache.db", ttl_hours: int = 24) -> None:
        self._path = path
        self._ttl_hours = ttl_hours
        self._conn = sqlite3.connect(self._path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def get(self, key: str, prompt_type: str) -> CacheEntry | None:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(hours=max(self._ttl_hours, 0))
        ).isoformat()
        row = self._conn.execute(
            "SELECT * FROM llm_cache WHERE key=? AND prompt_type=? AND created_at > ?",
            (key, prompt_type, cutoff),
        ).fetchone()
        if not row:
            return None
        return CacheEntry(
            key=row["key"],
            prompt_type=row["prompt_type"],
            response=row["response"],
            model=row["model"],
            created_at=row["created_at"],
            token_count=row["token_count"],
        )

    def put(
        self,
        key: str,
        prompt_type: str,
        response: str,
        model: str,
        token_count: int | None = None,
    ) -> None:
        created_at = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            _UPSERT,
            (key, prompt_type, response, model, token_count, created_at),
        )
        self._conn.commit()

    def cleanup(self) -> int:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(hours=max(self._ttl_hours, 0))
        ).isoformat()
        cursor = self._conn.execute("DELETE FROM llm_cache WHERE created_at < ?", (cutoff,))
        self._conn.commit()
        return cursor.rowcount

    def stats(self) -> dict[str, int]:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(hours=max(self._ttl_hours, 0))
        ).isoformat()
        total = self._conn.execute("SELECT COUNT(*) FROM llm_cache").fetchone()[0]
        fresh = self._conn.execute(
            "SELECT COUNT(*) FROM llm_cache WHERE created_at > ?",
            (cutoff,),
        ).fetchone()[0]
        return {"total": total, "fresh": fresh}

    def close(self) -> None:
        self._conn.close()
