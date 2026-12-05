"""Local user accounts and opaque SQLite-backed browser sessions."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator


DEMO_EMAIL = "demo@vibeaudit.local"
DEMO_PASSWORD = "VibeAuditDemo!2026"
PASSWORD_ITERATIONS = 310_000
SESSION_HOURS = 8


class AuthStore:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self.session() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS web_users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS web_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS web_sessions_user_idx ON web_sessions(user_id);
                """
            )
        self._seed_demo_user()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=5)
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

    @staticmethod
    def _hash_password(password: str, *, salt: bytes | None = None) -> str:
        chosen_salt = salt or secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), chosen_salt, PASSWORD_ITERATIONS)
        return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${chosen_salt.hex()}${digest.hex()}"

    @staticmethod
    def _verify_password(password: str, encoded: str) -> bool:
        try:
            algorithm, iterations, salt_hex, digest_hex = encoded.split("$", 3)
            if algorithm != "pbkdf2_sha256":
                return False
            actual = AuthStore._hash_password(password, salt=bytes.fromhex(salt_hex)).split("$", 3)[3]
            return hmac.compare_digest(actual, digest_hex) and int(iterations) == PASSWORD_ITERATIONS
        except (ValueError, TypeError):
            return False

    def _seed_demo_user(self) -> None:
        import uuid

        with self.session() as connection:
            exists = connection.execute("SELECT 1 FROM web_users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
            if not exists:
                connection.execute(
                    "INSERT INTO web_users(id, email, password_hash, is_demo, created_at) VALUES (?, ?, ?, 1, ?)",
                    (str(uuid.uuid4()), DEMO_EMAIL, self._hash_password(DEMO_PASSWORD), datetime.now(timezone.utc).isoformat()),
                )

    def create_user(self, email: str, password: str) -> dict[str, object] | None:
        import uuid

        normalized_email = email.strip().lower()
        try:
            with self.session() as connection:
                connection.execute(
                    "INSERT INTO web_users(id, email, password_hash, is_demo, created_at) VALUES (?, ?, ?, 0, ?)",
                    (str(uuid.uuid4()), normalized_email, self._hash_password(password), datetime.now(timezone.utc).isoformat()),
                )
                row = connection.execute("SELECT id, email, is_demo FROM web_users WHERE email = ?", (normalized_email,)).fetchone()
        except sqlite3.IntegrityError:
            return None
        return dict(row) if row else None

    def authenticate(self, email: str, password: str) -> dict[str, object] | None:
        with self.session() as connection:
            row = connection.execute(
                "SELECT id, email, password_hash, is_demo FROM web_users WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
        if row is None or not self._verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "email": row["email"], "is_demo": bool(row["is_demo"])}

    def create_session(self, user_id: str) -> tuple[str, str]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expiry = datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
        with self.session() as connection:
            connection.execute(
                "INSERT INTO web_sessions(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (token_hash, user_id, expiry.isoformat()),
            )
        return raw_token, expiry.isoformat()

    def get_session_user(self, raw_token: str) -> dict[str, object] | None:
        if not raw_token or len(raw_token) > 128:
            return None
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self.session() as connection:
            row = connection.execute(
                "SELECT u.id, u.email, u.is_demo, s.expires_at FROM web_sessions s "
                "JOIN web_users u ON u.id = s.user_id WHERE s.token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is not None and datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
                connection.execute("DELETE FROM web_sessions WHERE token_hash = ?", (token_hash,))
                return None
        if row is None:
            return None
        return {"id": row["id"], "email": row["email"], "is_demo": bool(row["is_demo"])}

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self.session() as connection:
            connection.execute("DELETE FROM web_sessions WHERE token_hash = ?", (token_hash,))
