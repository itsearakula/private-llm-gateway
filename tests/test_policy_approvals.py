import hashlib
import hmac
import json

import httpx
from fastapi.testclient import TestClient

from private_llm_gateway.app import create_app
from private_llm_gateway.config import (
    ApprovalRule,
    BootstrapKeyConfig,
    GatewayConfig,
    GroupRule,
    PolicyConfig,
    ServerConfig,
    StorageConfig,
    UpstreamConfig,
)


def _make_config(tmp_path, webhook_url="http://webhook.local/hook"):
    return GatewayConfig(
        server=ServerConfig(admin_key="super-admin"),
        storage=StorageConfig(
            sqlite_path=str(tmp_path / "gw.db"),
            audit_jsonl_path=str(tmp_path / "audit.jsonl"),
        ),
        upstreams={
            "local-llama": UpstreamConfig(
                provider="ollama",
                base_url="http://mock-ollama/v1",
                model="llama3.1:8b",
                cost_per_1k_prompt_usd=0.0,
                cost_per_1k_completion_usd=0.0,
            ),
            "cloud-gpt": UpstreamConfig(
                provider="openai_compatible",
                base_url="http://mock-cloud/v1",
                model="gpt-4o",
                cost_per_1k_prompt_usd=10.0,
                cost_per_1k_completion_usd=10.0,
            ),
        },
        policy=PolicyConfig(
            default_max_tokens_per_day=1000,
            default_max_budget_usd_per_day=5.0,
            group_rules=[
                GroupRule(group="analysts", blocked_models=["cloud-gpt"]),
            ],
            approval_rules=[
                ApprovalRule(pattern="send_*", reason="Outbound messages need approval"),
            ],
            webhook_url=webhook_url,
            webhook_secret="whsec_test",
        ),
        api_keys=[
            BootstrapKeyConfig(
                key_id="k-analyst",
                user_id="analyst1",
                group="analysts",
                allowed_models=["*"],
                plaintext_key="plg_analyst_key",
            ),
            BootstrapKeyConfig(
                key_id="k-partner",
                user_id="partner1",
                group="partners",
                role="admin",
                allowed_models=["*"],
                max_tokens_per_day=100,
                plaintext_key="plg_partner_key",
            ),
        ],
    )


def test_group_block_and_token_cap(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "created": 1,
                "model": "gpt-4o",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 60, "completion_tokens": 50, "total_tokens": 110},
            },
        )

    cfg = _make_config(tmp_path, webhook_url=None)
    app = create_app(cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    client = TestClient(app)

    # Analyst is blocked from cloud-gpt by group rule
    r_block = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_analyst_key"},
        json={"model": "cloud-gpt", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r_block.status_code == 403
    assert "blocked for group 'analysts'" in r_block.json()["detail"]

    # Partner can call cloud-gpt once (uses 110 tokens > 100 daily cap), second call hits 429
    r1 = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_partner_key"},
        json={"model": "cloud-gpt", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r1.status_code == 200

    r2 = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_partner_key"},
        json={"model": "cloud-gpt", "messages": [{"role": "user", "content": "again"}]},
    )
    assert r2.status_code == 429
    assert "Daily token cap exceeded" in r2.json()["detail"]


def test_tool_call_approval_webhook_and_idempotent_consume(tmp_path):
    webhook_events = []

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://webhook.local/hook":
            sig = request.headers.get("x-plg-signature", "")
            expected = "sha256=" + hmac.new(b"whsec_test", request.content, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(sig, expected)
            webhook_events.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-tool",
                "object": "chat.completion",
                "created": 1,
                "model": "llama3.1:8b",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "send_email", "arguments": '{"to":"cfo@target.in"}'},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
            },
        )

    cfg = _make_config(tmp_path)
    app = create_app(cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    client = TestClient(app)

    # First call intercepts send_email -> 202 approval_required
    r = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_analyst_key"},
        json={"model": "local-llama", "messages": [{"role": "user", "content": "Send the memo"}]},
    )
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "approval_required"
    approval_id = body["approval_id"]
    assert len(webhook_events) == 1
    assert webhook_events[0]["event"] == "approval.created"

    # Retrying before approval is rejected
    r_early = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_analyst_key", "X-Approval-Id": approval_id},
        json={"model": "local-llama", "messages": [{"role": "user", "content": "Send the memo"}]},
    )
    assert r_early.status_code == 403

    # Admin approves via API
    r_apr = client.post(
        f"/v1/approvals/{approval_id}/approve",
        headers={"X-Admin-Key": "super-admin"},
        json={"resolved_by": "srinal", "note": "Verified recipient"},
    )
    assert r_apr.status_code == 200
    assert r_apr.json()["status"] == "approved"
    assert webhook_events[-1]["event"] == "approval.approved"

    # Retry with X-Approval-Id succeeds
    r_ok = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_analyst_key", "X-Approval-Id": approval_id},
        json={"model": "local-llama", "messages": [{"role": "user", "content": "Send the memo"}]},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "send_email"

    # Replaying the same consumed approval_id is blocked
    r_replay = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_analyst_key", "X-Approval-Id": approval_id},
        json={"model": "local-llama", "messages": [{"role": "user", "content": "Send the memo"}]},
    )
    assert r_replay.status_code == 403
    assert "consumed" in r_replay.json()["detail"]
