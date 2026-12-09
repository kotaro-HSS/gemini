"""SQLite storage for OAuth 2.1 clients, hashed tokens, auth codes, and rate limits."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any


def hash_secret(value: str) -> str:
    """Return SHA-256 hex digest of a token or authorization code."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class OAuthStore:
    """Persistent SQLite store with 0600 file permissions."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT,
                    redirect_uris TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    family_id TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS rate_limits (
                    key TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until INTEGER NOT NULL DEFAULT 0
                );
                """
            )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def count_clients(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM clients").fetchone()
            return int(row["cnt"]) if row else 0

    def register_client(
        self,
        client_id: str,
        client_name: str,
        redirect_uris: list[str],
        auth_method: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO clients (client_id, client_name, redirect_uris, token_endpoint_auth_method, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (client_id, client_name, json.dumps(redirect_uris), auth_method, int(time.time())),
            )

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()
            if not row:
                return None
            return {
                "client_id": row["client_id"],
                "client_name": row["client_name"],
                "redirect_uris": json.dumps(row["redirect_uris"]) if False else json.loads(row["redirect_uris"]),
                "token_endpoint_auth_method": row["token_endpoint_auth_method"],
            }

    def save_auth_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str | None,
        ttl_seconds: int,
    ) -> None:
        expires_at = int(time.time()) + ttl_seconds
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_codes (code_hash, client_id, redirect_uri, code_challenge, resource, expires_at, used)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (hash_secret(code), client_id, redirect_uri, code_challenge, resource, expires_at),
            )

    def consume_auth_code(self, code: str) -> dict[str, Any] | None:
        """Atomically fetch and mark an auth code as used. Returns None if not found or already used."""
        code_h = hash_secret(code)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM auth_codes WHERE code_hash = ?", (code_h,)).fetchone()
            if not row or row["used"] != 0:
                return None
            conn.execute("UPDATE auth_codes SET used = 1 WHERE code_hash = ?", (code_h,))
            return dict(row)

    def save_tokens(
        self,
        access_token: str,
        refresh_token: str,
        client_id: str,
        family_id: str,
        resource: str | None,
        access_ttl: int,
        refresh_ttl: int,
    ) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO access_tokens (token_hash, client_id, resource, expires_at, revoked)
                VALUES (?, ?, ?, ?, 0)
                """,
                (hash_secret(access_token), client_id, resource, now + access_ttl),
            )
            conn.execute(
                """
                INSERT INTO refresh_tokens (token_hash, client_id, family_id, resource, expires_at, used, revoked)
                VALUES (?, ?, ?, ?, ?, 0, 0)
                """,
                (hash_secret(refresh_token), client_id, family_id, resource, now + refresh_ttl),
            )

    def verify_access_token(self, token: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM access_tokens WHERE token_hash = ? AND revoked = 0 AND expires_at > ?",
                (hash_secret(token), now),
            ).fetchone()
            return dict(row) if row else None

    def rotate_refresh_token(self, refresh_token: str) -> tuple[str, dict[str, Any] | None]:
        """
        Validate refresh token for rotation.
        Returns (status, row_dict):
          - ("ok", row) if valid and unused (marks it used)
          - ("reused", row) if already used/revoked -> revokes all tokens for that client_id
          - ("invalid", None) if not found or expired
        """
        now = int(time.time())
        rt_hash = hash_secret(refresh_token)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?", (rt_hash,)).fetchone()
            if not row:
                return ("invalid", None)
            if row["used"] != 0 or row["revoked"] != 0:
                # Reuse detected: revoke all tokens for this client
                conn.execute("UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],))
                conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],))
                return ("reused", dict(row))
            if row["expires_at"] <= now:
                return ("invalid", None)
            conn.execute("UPDATE refresh_tokens SET used = 1 WHERE token_hash = ?", (rt_hash,))
            return ("ok", dict(row))

    def check_rate_limit(self, key: str) -> tuple[bool, int]:
        """Return (is_locked, remaining_seconds)."""
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute("SELECT locked_until FROM rate_limits WHERE key = ?", (key,)).fetchone()
            if row and row["locked_until"] > now:
                return (True, int(row["locked_until"] - now))
            return (False, 0)

    def record_failed_attempt(self, key: str, max_attempts: int, lockout_seconds: int) -> bool:
        """Increment failed attempts; return True if now locked out."""
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute("SELECT attempts, locked_until FROM rate_limits WHERE key = ?", (key,)).fetchone()
            attempts = (row["attempts"] + 1) if row else 1
            locked_until = 0
            if attempts >= max_attempts:
                locked_until = now + lockout_seconds
                attempts = 0
            conn.execute(
                """
                INSERT INTO rate_limits (key, attempts, locked_until) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET attempts = excluded.attempts, locked_until = excluded.locked_until
                """,
                (key, attempts, locked_until),
            )
            return locked_until > now

    def reset_rate_limit(self, key: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM rate_limits WHERE key = ?", (key,))
