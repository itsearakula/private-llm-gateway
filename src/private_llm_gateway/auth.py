from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from private_llm_gateway.config import BootstrapKeyConfig


def hash_api_key(plaintext: str, salt: str | None = None) -> str:
    """Hash an API key with salted SHA-256: sha256$<salt>$<hex>."""
    s = salt or secrets.token_hex(16)
    digest = hashlib.sha256(f"{s}:{plaintext}".encode()).hexdigest()
    return f"sha256${s}${digest}"


def verify_api_key(plaintext: str, stored_hash: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "sha256":
        return False
    _, salt, expected = parts
    actual = hashlib.sha256(f"{salt}:{plaintext}".encode()).hexdigest()
    return hmac.compare_digest(actual, expected)


def generate_api_key() -> str:
    return f"plg_{secrets.token_urlsafe(32)}"


@dataclass
class UserPrincipal:
    key_id: str
    user_id: str
    group: str
    role: str
    allowed_models: list[str]
    max_tokens_per_day: int | None
    max_budget_usd_per_day: float | None
    active: bool = True

    def can_use_model(self, model_alias: str) -> bool:
        return "*" in self.allowed_models or model_alias in self.allowed_models


class KeyStore:
    """SQLite-backed per-user hashed API key store."""

    def __init__(self, sqlite_path: str | Path) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sqlite_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    user_group TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    allowed_models TEXT NOT NULL,
                    max_tokens_per_day INTEGER,
                    max_budget_usd_per_day REAL,
                    key_hash TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                )
                """
            )

    def create_key(
        self,
        *,
        user_id: str,
        group: str = "default",
        role: str = "user",
        allowed_models: list[str] | None = None,
        max_tokens_per_day: int | None = None,
        max_budget_usd_per_day: float | None = None,
        key_id: str | None = None,
        plaintext_key: str | None = None,
        prehashed_key: str | None = None,
    ) -> tuple[str, str | None]:
        """Create and store a hashed API key. Returns (key_id, plaintext_key_if_generated)."""
        kid = key_id or f"key_{secrets.token_hex(6)}"
        if prehashed_key:
            key_hash = prehashed_key
            raw_key = None
        else:
            raw_key = plaintext_key or generate_api_key()
            key_hash = hash_api_key(raw_key)

        models = allowed_models if allowed_models is not None else ["*"]
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO api_keys (
                    key_id, user_id, user_group, role, allowed_models,
                    max_tokens_per_day, max_budget_usd_per_day, key_hash, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    kid,
                    user_id,
                    group,
                    role,
                    json.dumps(models),
                    max_tokens_per_day,
                    max_budget_usd_per_day,
                    key_hash,
                    now,
                ),
            )
        return kid, raw_key

    def bootstrap_from_config(self, items: list[BootstrapKeyConfig]) -> None:
        for item in items:
            if item.key_hash:
                self.create_key(
                    key_id=item.key_id,
                    user_id=item.user_id,
                    group=item.group,
                    role=item.role,
                    allowed_models=item.allowed_models,
                    max_tokens_per_day=item.max_tokens_per_day,
                    max_budget_usd_per_day=item.max_budget_usd_per_day,
                    prehashed_key=item.key_hash,
                )
            else:
                raw = item.plaintext_key or (
                    os.environ.get(item.key_env) if item.key_env else None
                )
                if raw:
                    self.create_key(
                        key_id=item.key_id,
                        user_id=item.user_id,
                        group=item.group,
                        role=item.role,
                        allowed_models=item.allowed_models,
                        max_tokens_per_day=item.max_tokens_per_day,
                        max_budget_usd_per_day=item.max_budget_usd_per_day,
                        plaintext_key=raw,
                    )

    def authenticate(self, bearer_token: str) -> UserPrincipal | None:
        if not bearer_token:
            return None
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM api_keys WHERE active = 1").fetchall()
        for row in rows:
            if verify_api_key(bearer_token, row["key_hash"]):
                return UserPrincipal(
                    key_id=row["key_id"],
                    user_id=row["user_id"],
                    group=row["user_group"],
                    role=row["role"],
                    allowed_models=json.loads(row["allowed_models"]),
                    max_tokens_per_day=row["max_tokens_per_day"],
                    max_budget_usd_per_day=row["max_budget_usd_per_day"],
                    active=bool(row["active"]),
                )
        return None

    def list_keys(self) -> list[dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT key_id, user_id, user_group, role, allowed_models,
                       max_tokens_per_day, max_budget_usd_per_day, active, created_at
                FROM api_keys ORDER BY created_at DESC
                """
            ).fetchall()
        return [
            {
                "key_id": r["key_id"],
                "user_id": r["user_id"],
                "group": r["user_group"],
                "role": r["role"],
                "allowed_models": json.loads(r["allowed_models"]),
                "max_tokens_per_day": r["max_tokens_per_day"],
                "max_budget_usd_per_day": r["max_budget_usd_per_day"],
                "active": bool(r["active"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def revoke_key(self, key_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET active = 0 WHERE key_id = ?", (key_id,)
            )
            return cur.rowcount > 0
