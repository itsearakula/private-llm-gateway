from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field


class ServerConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8080
    admin_key_env: str = "PLG_ADMIN_KEY"
    admin_key: str | None = None

    def resolve_admin_key(self) -> str | None:
        if self.admin_key:
            return self.admin_key
        if self.admin_key_env:
            return os.environ.get(self.admin_key_env)
        return None


class StorageConfig(BaseModel):
    sqlite_path: str = "./data/gateway.db"
    audit_jsonl_path: str = "./data/audit.jsonl"


class AuditConfig(BaseModel):
    enabled: bool = True
    store_bodies: bool = False  # Zero data retention by default


class PIIConfig(BaseModel):
    enabled: bool = True
    reversible: bool = True
    entities: list[str] = Field(
        default_factory=lambda: [
            "PAN",
            "AADHAAR",
            "GSTIN",
            "PHONE",
            "EMAIL",
            "IFSC",
            "ACCOUNT",
        ]
    )


class UpstreamConfig(BaseModel):
    provider: Literal["vllm", "ollama", "openai_compatible", "azure_openai", "bedrock"]
    base_url: str | None = None
    model: str | None = None
    deployment: str | None = None
    api_version: str = "2024-08-01-preview"
    region: str = "us-east-1"
    api_key_env: str | None = None
    api_key: str | None = None
    aws_access_key_env: str = "AWS_ACCESS_KEY_ID"
    aws_secret_key_env: str = "AWS_SECRET_ACCESS_KEY"
    aws_session_token_env: str = "AWS_SESSION_TOKEN"
    extra_headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = 120.0
    cost_per_1k_prompt_usd: float = 0.0
    cost_per_1k_completion_usd: float = 0.0

    def resolve_api_key(self) -> str | None:
        if self.api_key:
            return self.api_key
        if self.api_key_env:
            return os.environ.get(self.api_key_env)
        return None


class GroupRule(BaseModel):
    group: str
    blocked_models: list[str] = Field(default_factory=list)
    allowed_models: list[str] = Field(default_factory=list)  # Empty = no allowlist restriction


class ApprovalRule(BaseModel):
    pattern: str  # fnmatch / glob pattern on tool name, e.g. "send_*", "wire_transfer"
    reason: str = "Tool call requires human approval"


class PolicyConfig(BaseModel):
    default_max_tokens_per_day: int | None = 500_000
    default_max_budget_usd_per_day: float | None = 25.0
    group_rules: list[GroupRule] = Field(default_factory=list)
    approval_rules: list[ApprovalRule] = Field(default_factory=list)
    webhook_url: str | None = None
    webhook_secret_env: str = "PLG_WEBHOOK_SECRET"
    webhook_secret: str | None = None

    def resolve_webhook_secret(self) -> str | None:
        if self.webhook_secret:
            return self.webhook_secret
        if self.webhook_secret_env:
            return os.environ.get(self.webhook_secret_env)
        return None


class BootstrapKeyConfig(BaseModel):
    key_id: str
    user_id: str
    group: str = "default"
    role: Literal["user", "admin"] = "user"
    allowed_models: list[str] = Field(default_factory=lambda: ["*"])
    max_tokens_per_day: int | None = None
    max_budget_usd_per_day: float | None = None
    key_hash: str | None = None
    key_env: str | None = None
    plaintext_key: str | None = None  # For local dev/testing only; hashed on load


class GatewayConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    pii: PIIConfig = Field(default_factory=PIIConfig)
    upstreams: dict[str, UpstreamConfig] = Field(default_factory=dict)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    api_keys: list[BootstrapKeyConfig] = Field(default_factory=list)


def load_config(path: str | Path) -> GatewayConfig:
    cfg_path = Path(path)
    if not cfg_path.exists():
        raise FileNotFoundError(f"Config file not found: {cfg_path}")
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return GatewayConfig.model_validate(raw)
