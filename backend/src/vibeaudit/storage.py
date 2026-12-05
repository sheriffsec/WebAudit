"""SQLite storage for scan metadata and already-masked findings."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from vibeaudit.models import Finding, ScanRun
from vibeaudit.masking import mask_model, mask_text


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "data" / "vibeaudit.sqlite3"


class Storage:
    def __init__(self, path: Path = DEFAULT_DATABASE_PATH) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self.session() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    level INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    finding_type TEXT NOT NULL,
                    url TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS findings_run_idx ON findings(run_id);
                CREATE TABLE IF NOT EXISTS ai_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def save_run(self, run: ScanRun) -> ScanRun:
        safe_run = mask_model(run)
        with self.session() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO runs(id, target_name, target_url, level, status, payload) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (safe_run.id, safe_run.target_name, safe_run.target_url, safe_run.level, safe_run.status, safe_run.model_dump_json()),
            )
            connection.execute("DELETE FROM findings WHERE run_id = ?", (safe_run.id,))
            for finding in safe_run.findings:
                connection.execute(
                    "INSERT INTO findings(id, run_id, finding_type, url, payload) VALUES (?, ?, ?, ?, ?)",
                    (finding.id, run.id, finding.finding_type, finding.url, finding.model_dump_json()),
                )
        return safe_run

    def get_run(self, run_id: str) -> ScanRun | None:
        with self.session() as connection:
            row = connection.execute("SELECT payload FROM runs WHERE id = ?", (run_id,)).fetchone()
        return ScanRun.model_validate_json(row["payload"]) if row else None

    def list_runs(self, target_name: str | None = None) -> list[ScanRun]:
        query = "SELECT payload FROM runs"
        params: tuple[str, ...] = ()
        if target_name is not None:
            query += " WHERE target_name = ?"
            params = (target_name,)
        query += " ORDER BY rowid DESC"
        with self.session() as connection:
            rows = connection.execute(query, params).fetchall()
        return [ScanRun.model_validate_json(row["payload"]) for row in rows]

    def add_ai_cache(self, cache_key: str, payload: dict[str, object], created_at: str) -> None:
        with self.session() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO ai_cache(cache_key, payload, created_at) VALUES (?, ?, ?)",
                (cache_key, mask_text(json.dumps(payload)), created_at),
            )

    def get_ai_cache(self, cache_key: str) -> dict[str, object] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM ai_cache WHERE cache_key = ?", (cache_key,)).fetchone()
        return json.loads(row["payload"]) if row else None
