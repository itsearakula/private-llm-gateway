from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def sha256_json(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass
class AuditEntry:
    id: str
    timestamp: str
    user_id: str
    key_id: str
    group: str
    endpoint: str
    model_alias: str
    upstream_provider: str
    upstream_model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    estimated_cost_usd: float
    latency_ms: float
    status_code: int
    policy_decision: str
    policy_reason: str
    pii_redacted_counts: dict[str, int] = field(default_factory=dict)
    request_hash: str = ""
    response_hash: str = ""
    request_body: str | None = None
    response_body: str | None = None
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""

    def compute_hash(self) -> str:
        data = asdict(self)
        data.pop("entry_hash", None)
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


class AuditLogger:
    """Append-only, hash-chained JSONL + SQLite audit logger. Zero body retention by default."""

    def __init__(
        self,
        sqlite_path: str | Path,
        jsonl_path: str | Path,
        *,
        enabled: bool = True,
        store_bodies: bool = False,
    ) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.jsonl_path = Path(jsonl_path)
        self.enabled = enabled
        self.store_bodies = store_bodies
        self._lock = threading.Lock()
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sqlite_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    user_group TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    model_alias TEXT NOT NULL,
                    upstream_provider TEXT NOT NULL,
                    upstream_model TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    total_tokens INTEGER NOT NULL,
                    estimated_cost_usd REAL NOT NULL,
                    latency_ms REAL NOT NULL,
                    status_code INTEGER NOT NULL,
                    policy_decision TEXT NOT NULL,
                    policy_reason TEXT NOT NULL,
                    pii_redacted_counts TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_hash TEXT NOT NULL,
                    request_body TEXT,
                    response_body TEXT,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_user_ts ON audit_logs(user_id, timestamp)"
            )

    def _last_hash(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row["entry_hash"] if row else GENESIS_HASH

    def record(
        self,
        *,
        user_id: str,
        key_id: str,
        group: str,
        endpoint: str,
        model_alias: str,
        upstream_provider: str,
        upstream_model: str,
        prompt_tokens: int,
        completion_tokens: int,
        estimated_cost_usd: float,
        latency_ms: float,
        status_code: int,
        policy_decision: str,
        policy_reason: str = "",
        pii_redacted_counts: dict[str, int] | None = None,
        request_payload: Any = None,
        response_payload: Any = None,
    ) -> AuditEntry | None:
        if not self.enabled:
            return None

        req_hash = sha256_json(request_payload) if request_payload is not None else ""
        resp_hash = sha256_json(response_payload) if response_payload is not None else ""
        req_body = (
            json.dumps(request_payload, default=str)
            if self.store_bodies and request_payload is not None
            else None
        )
        resp_body = (
            json.dumps(response_payload, default=str)
            if self.store_bodies and response_payload is not None
            else None
        )

        with self._lock:
            with self._connect() as conn:
                prev = self._last_hash(conn)
                entry = AuditEntry(
                    id=f"aud_{uuid.uuid4().hex[:16]}",
                    timestamp=datetime.now(UTC).isoformat(),
                    user_id=user_id,
                    key_id=key_id,
                    group=group,
                    endpoint=endpoint,
                    model_alias=model_alias,
                    upstream_provider=upstream_provider,
                    upstream_model=upstream_model,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=prompt_tokens + completion_tokens,
                    estimated_cost_usd=round(estimated_cost_usd, 8),
                    latency_ms=round(latency_ms, 2),
                    status_code=status_code,
                    policy_decision=policy_decision,
                    policy_reason=policy_reason,
                    pii_redacted_counts=pii_redacted_counts or {},
                    request_hash=req_hash,
                    response_hash=resp_hash,
                    request_body=req_body,
                    response_body=resp_body,
                    prev_hash=prev,
                )
                entry.entry_hash = entry.compute_hash()

                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        id, timestamp, user_id, key_id, user_group, endpoint,
                        model_alias, upstream_provider, upstream_model,
                        prompt_tokens, completion_tokens, total_tokens,
                        estimated_cost_usd, latency_ms, status_code,
                        policy_decision, policy_reason, pii_redacted_counts,
                        request_hash, response_hash, request_body, response_body,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry.id,
                        entry.timestamp,
                        entry.user_id,
                        entry.key_id,
                        entry.group,
                        entry.endpoint,
                        entry.model_alias,
                        entry.upstream_provider,
                        entry.upstream_model,
                        entry.prompt_tokens,
                        entry.completion_tokens,
                        entry.total_tokens,
                        entry.estimated_cost_usd,
                        entry.latency_ms,
                        entry.status_code,
                        entry.policy_decision,
                        entry.policy_reason,
                        json.dumps(entry.pii_redacted_counts, sort_keys=True),
                        entry.request_hash,
                        entry.response_hash,
                        entry.request_body,
                        entry.response_body,
                        entry.prev_hash,
                        entry.entry_hash,
                    ),
                )

            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(entry), sort_keys=True) + "\n")

            return entry

    def get_daily_usage(self, user_id: str) -> tuple[int, float]:
        """Return (total_tokens_today_utc, total_cost_usd_today_utc) for user."""
        day_prefix = datetime.now(UTC).strftime("%Y-%m-%d")
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(total_tokens), 0) AS tokens,
                       COALESCE(SUM(estimated_cost_usd), 0.0) AS cost
                FROM audit_logs
                WHERE user_id = ? AND timestamp LIKE ? AND policy_decision = 'allow'
                """,
                (user_id, f"{day_prefix}%"),
            ).fetchone()
            return int(row["tokens"]), float(row["cost"])

    def verify_sqlite(self) -> tuple[bool, int, str]:
        """Verify the entire SQLite audit hash chain."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        for idx, row in enumerate(rows):
            entry = AuditEntry(
                id=row["id"],
                timestamp=row["timestamp"],
                user_id=row["user_id"],
                key_id=row["key_id"],
                group=row["user_group"],
                endpoint=row["endpoint"],
                model_alias=row["model_alias"],
                upstream_provider=row["upstream_provider"],
                upstream_model=row["upstream_model"],
                prompt_tokens=row["prompt_tokens"],
                completion_tokens=row["completion_tokens"],
                total_tokens=row["total_tokens"],
                estimated_cost_usd=row["estimated_cost_usd"],
                latency_ms=row["latency_ms"],
                status_code=row["status_code"],
                policy_decision=row["policy_decision"],
                policy_reason=row["policy_reason"],
                pii_redacted_counts=json.loads(row["pii_redacted_counts"]),
                request_hash=row["request_hash"],
                response_hash=row["response_hash"],
                request_body=row["request_body"],
                response_body=row["response_body"],
                prev_hash=row["prev_hash"],
                entry_hash=row["entry_hash"],
            )
            if entry.prev_hash != expected_prev:
                return False, idx, f"Broken prev_hash at row {idx} ({entry.id})"
            if entry.compute_hash() != entry.entry_hash:
                return False, idx, f"Tampered entry_hash at row {idx} ({entry.id})"
            expected_prev = entry.entry_hash
        return True, len(rows), "OK"

    def verify_jsonl(self) -> tuple[bool, int, str]:
        """Verify the entire JSONL audit hash chain."""
        if not self.jsonl_path.exists():
            return True, 0, "OK (empty)"
        expected_prev = GENESIS_HASH
        count = 0
        with self.jsonl_path.open("r", encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                entry = AuditEntry(**raw)
                if entry.prev_hash != expected_prev:
                    return False, idx, f"Broken prev_hash at line {idx + 1} ({entry.id})"
                if entry.compute_hash() != entry.entry_hash:
                    return False, idx, f"Tampered entry_hash at line {idx + 1} ({entry.id})"
                expected_prev = entry.entry_hash
                count += 1
        return True, count, "OK"
