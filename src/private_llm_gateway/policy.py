from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from private_llm_gateway.audit import AuditLogger
from private_llm_gateway.auth import UserPrincipal
from private_llm_gateway.config import PolicyConfig


@dataclass
class PolicyDecision:
    allowed: bool
    decision: str  # "allow" | "deny" | "pending_approval"
    reason: str = ""
    status_code: int = 200
    approval_id: str | None = None


@dataclass
class ApprovalRecord:
    approval_id: str
    status: str  # "pending" | "approved" | "denied" | "consumed"
    user_id: str
    group: str
    model_alias: str
    tool_name: str
    tool_arguments_hash: str
    summary: str
    reason: str
    created_at: str
    resolved_at: str | None = None
    resolved_by: str | None = None
    resolution_note: str | None = None
    payload_preview: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "status": self.status,
            "user_id": self.user_id,
            "group": self.group,
            "model_alias": self.model_alias,
            "tool_name": self.tool_name,
            "tool_arguments_hash": self.tool_arguments_hash,
            "summary": self.summary,
            "reason": self.reason,
            "created_at": self.created_at,
            "resolved_at": self.resolved_at,
            "resolved_by": self.resolved_by,
            "resolution_note": self.resolution_note,
            "payload_preview": self.payload_preview,
        }


class ApprovalStore:
    """SQLite-backed approval queue (inspired by agent-pay-guard)."""

    def __init__(
        self,
        sqlite_path: str | Path,
        *,
        webhook_url: str | None = None,
        webhook_secret: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.webhook_url = webhook_url or None
        self.webhook_secret = webhook_secret or None
        self._http_client = http_client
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
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    user_group TEXT NOT NULL,
                    model_alias TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    tool_arguments_hash TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    payload_preview TEXT,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    resolved_by TEXT,
                    resolution_note TEXT
                )
                """
            )

    def _row_to_record(self, row: sqlite3.Row) -> ApprovalRecord:
        preview = json.loads(row["payload_preview"]) if row["payload_preview"] else None
        return ApprovalRecord(
            approval_id=row["approval_id"],
            status=row["status"],
            user_id=row["user_id"],
            group=row["user_group"],
            model_alias=row["model_alias"],
            tool_name=row["tool_name"],
            tool_arguments_hash=row["tool_arguments_hash"],
            summary=row["summary"],
            reason=row["reason"],
            created_at=row["created_at"],
            resolved_at=row["resolved_at"],
            resolved_by=row["resolved_by"],
            resolution_note=row["resolution_note"],
            payload_preview=preview,
        )

    def create(
        self,
        *,
        user_id: str,
        group: str,
        model_alias: str,
        tool_name: str,
        tool_arguments: Any,
        reason: str,
        summary: str = "",
        payload_preview: dict[str, Any] | None = None,
    ) -> ApprovalRecord:
        aid = f"apr_{uuid.uuid4().hex[:14]}"
        arg_hash = hashlib.sha256(
            json.dumps(tool_arguments, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        now = datetime.now(UTC).isoformat()
        desc = summary or f"Tool call '{tool_name}' requested by {user_id}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, status, user_id, user_group, model_alias,
                    tool_name, tool_arguments_hash, summary, reason, payload_preview, created_at
                ) VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    user_id,
                    group,
                    model_alias,
                    tool_name,
                    arg_hash,
                    desc,
                    reason,
                    json.dumps(payload_preview) if payload_preview is not None else None,
                    now,
                ),
            )
        return self.get(aid)  # type: ignore[return-value]

    def get(self, approval_id: str) -> ApprovalRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return self._row_to_record(row) if row else None

    def list(self, status: str | None = None) -> list[ApprovalRecord]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC"
                ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def resolve(
        self,
        approval_id: str,
        *,
        approve: bool,
        resolved_by: str = "cli",
        note: str = "",
    ) -> ApprovalRecord | None:
        rec = self.get(approval_id)
        if not rec or rec.status != "pending":
            return rec
        new_status = "approved" if approve else "denied"
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?
                WHERE approval_id = ? AND status = 'pending'
                """,
                (new_status, now, resolved_by, note, approval_id),
            )
        return self.get(approval_id)

    def consume_if_approved(self, approval_id: str, *, user_id: str) -> tuple[bool, str]:
        """Atomically verify an approval is approved for this user and mark it consumed."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if not row:
                return False, f"Approval {approval_id} not found"
            if row["user_id"] != user_id:
                return False, f"Approval {approval_id} belongs to another user"
            if row["status"] != "approved":
                return False, f"Approval {approval_id} is '{row['status']}', not 'approved'"
            conn.execute(
                "UPDATE approvals SET status = 'consumed' WHERE approval_id = ? AND status = 'approved'",
                (approval_id,),
            )
        return True, "Approved"

    def pending_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM approvals WHERE status = 'pending'"
            ).fetchone()
            return int(row["cnt"])

    async def notify_webhook(self, event: str, record: ApprovalRecord) -> bool:
        if not self.webhook_url:
            return False
        payload = {"event": event, "approval": record.to_dict()}
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.webhook_secret:
            sig = hmac.new(
                self.webhook_secret.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
            headers["X-PLG-Signature"] = f"sha256={sig}"

        try:
            if self._http_client is not None:
                resp = await self._http_client.post(
                    self.webhook_url, content=body, headers=headers, timeout=5.0
                )
                return resp.status_code < 400
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(self.webhook_url, content=body, headers=headers)
                return resp.status_code < 400
        except httpx.HTTPError:
            return False


class PolicyEngine:
    """Evaluates per-user key scopes, group/model rules, daily token/budget caps, and tool approvals."""

    def __init__(
        self,
        config: PolicyConfig,
        audit: AuditLogger,
        approvals: ApprovalStore,
    ) -> None:
        self.config = config
        self.audit = audit
        self.approvals = approvals

    def evaluate_request(
        self,
        principal: UserPrincipal,
        model_alias: str,
        *,
        approval_id: str | None = None,
    ) -> PolicyDecision:
        # 1. Per-key model scope
        if not principal.can_use_model(model_alias):
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason=f"API key '{principal.key_id}' is not scoped for model '{model_alias}'",
                status_code=403,
            )

        # 2. Group-level model rules
        for rule in self.config.group_rules:
            if rule.group == principal.group:
                if model_alias in rule.blocked_models:
                    return PolicyDecision(
                        allowed=False,
                        decision="deny",
                        reason=f"Model '{model_alias}' is blocked for group '{principal.group}'",
                        status_code=403,
                    )
                if rule.allowed_models and model_alias not in rule.allowed_models:
                    return PolicyDecision(
                        allowed=False,
                        decision="deny",
                        reason=f"Group '{principal.group}' is restricted to models {rule.allowed_models}",
                        status_code=403,
                    )

        # 3. Daily token and budget caps
        used_tokens, used_cost = self.audit.get_daily_usage(principal.user_id)
        max_tokens = (
            principal.max_tokens_per_day
            if principal.max_tokens_per_day is not None
            else self.config.default_max_tokens_per_day
        )
        if max_tokens is not None and used_tokens >= max_tokens:
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason=f"Daily token cap exceeded ({used_tokens}/{max_tokens} tokens)",
                status_code=429,
            )

        max_budget = (
            principal.max_budget_usd_per_day
            if principal.max_budget_usd_per_day is not None
            else self.config.default_max_budget_usd_per_day
        )
        if max_budget is not None and used_cost >= max_budget:
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason=f"Daily budget cap exceeded (${used_cost:.4f}/${max_budget:.2f})",
                status_code=429,
            )

        # 4. If caller passed X-Approval-Id, verify it is approved
        if approval_id:
            ok, msg = self.approvals.consume_if_approved(
                approval_id, user_id=principal.user_id
            )
            if not ok:
                return PolicyDecision(
                    allowed=False,
                    decision="deny",
                    reason=msg,
                    status_code=403,
                )

        return PolicyDecision(allowed=True, decision="allow")

    def match_approval_rule(self, tool_name: str) -> str | None:
        for rule in self.config.approval_rules:
            if fnmatch.fnmatch(tool_name, rule.pattern):
                return rule.reason
        return None
