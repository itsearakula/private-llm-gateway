import json

import httpx
import pytest
from fastapi.testclient import TestClient

from private_llm_gateway.app import create_app
from private_llm_gateway.audit import AuditLogger
from private_llm_gateway.config import (
    BootstrapKeyConfig,
    GatewayConfig,
    PolicyConfig,
    ServerConfig,
    StorageConfig,
    UpstreamConfig,
)
from private_llm_gateway.upstreams import UpstreamRouter


def test_budget_cap_and_explicit_approval_deny_flow(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-cost",
                "object": "chat.completion",
                "created": 1,
                "model": "gpt-4o",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 500, "completion_tokens": 500, "total_tokens": 1000},
            },
        )

    cfg = GatewayConfig(
        server=ServerConfig(admin_key="adm"),
        storage=StorageConfig(
            sqlite_path=str(tmp_path / "gw.db"),
            audit_jsonl_path=str(tmp_path / "audit.jsonl"),
        ),
        upstreams={
            "expensive": UpstreamConfig(
                provider="openai_compatible",
                base_url="http://mock/v1",
                model="gpt-4o",
                cost_per_1k_prompt_usd=2.0,
                cost_per_1k_completion_usd=4.0,
            ),
        },
        policy=PolicyConfig(
            default_max_tokens_per_day=100_000,
            default_max_budget_usd_per_day=2.5,
        ),
        api_keys=[
            BootstrapKeyConfig(
                key_id="k1",
                user_id="u1",
                group="default",
                allowed_models=["*"],
                plaintext_key="plg_u1",
            ),
        ],
    )
    app = create_app(cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    client = TestClient(app)

    # First call costs $3.00 (> $2.50 budget cap) -> succeeds, second call blocked with 429
    assert client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_u1"},
        json={"model": "expensive", "messages": [{"role": "user", "content": "hi"}]},
    ).status_code == 200

    r2 = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_u1"},
        json={"model": "expensive", "messages": [{"role": "user", "content": "hi2"}]},
    )
    assert r2.status_code == 429
    assert "Daily budget cap exceeded" in r2.json()["detail"]

    # Explicit POST /v1/approvals (used by teams-deal-agent-starter) + redacts PII in summary
    r_cr = client.post(
        "/v1/approvals",
        headers={"Authorization": "Bearer plg_u1"},
        json={
            "tool_name": "send_email",
            "model": "expensive",
            "summary": "Send memo for PAN ABCDE1234F",
            "arguments": {"to": "cfo@target.in"},
        },
    )
    assert r_cr.status_code == 201
    apr = r_cr.json()
    assert "ABCDE1234F" not in apr["summary"]
    assert "[PAN_1]" in apr["summary"]

    # Admin denies it
    r_deny = client.post(
        f"/v1/approvals/{apr['approval_id']}/deny",
        headers={"X-Admin-Key": "adm"},
        json={"resolved_by": "srinal", "note": "Do not send"},
    )
    assert r_deny.status_code == 200
    assert r_deny.json()["status"] == "denied"

    # User can fetch status of their own approval
    r_get = client.get(
        f"/v1/approvals/{apr['approval_id']}",
        headers={"Authorization": "Bearer plg_u1"},
    )
    assert r_get.status_code == 200
    assert r_get.json()["resolution_note"] == "Do not send"


def test_audit_store_bodies_opt_in(tmp_path):
    logger = AuditLogger(
        tmp_path / "gw.db", tmp_path / "audit.jsonl", enabled=True, store_bodies=True
    )
    entry = logger.record(
        user_id="u1",
        key_id="k1",
        group="g1",
        endpoint="/v1/chat/completions",
        model_alias="local-llama",
        upstream_provider="ollama",
        upstream_model="llama3.1:8b",
        prompt_tokens=1,
        completion_tokens=1,
        estimated_cost_usd=0.0,
        latency_ms=10.0,
        status_code=200,
        policy_decision="allow",
        request_payload={"hello": "world"},
        response_payload={"ok": True},
    )
    assert entry is not None
    assert entry.request_body is not None and "world" in entry.request_body
    ok, n, _ = logger.verify_sqlite()
    assert ok and n == 1


@pytest.mark.asyncio
async def test_bedrock_embeddings_and_streaming():
    def handler(request: httpx.Request) -> httpx.Response:
        if "/invoke" in str(request.url):
            return httpx.Response(200, json={"embedding": [0.5, -0.5], "inputTextTokenCount": 4})
        return httpx.Response(
            200,
            json={
                "output": {"message": {"role": "assistant", "content": [{"text": "streamed bedrock"}]}},
                "stopReason": "end_turn",
                "usage": {"inputTokens": 3, "outputTokens": 2},
            },
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    router = UpstreamRouter(http_client=client)

    emb_up = UpstreamConfig(provider="bedrock", region="ap-south-1", model="amazon.titan-embed-text-v2:0")
    emb = await router.embeddings(emb_up, "bedrock-embed", {"model": "bedrock-embed", "input": ["hello"]})
    assert emb["data"][0]["embedding"] == [0.5, -0.5]
    assert emb["usage"]["total_tokens"] == 4

    chat_up = UpstreamConfig(provider="bedrock", region="ap-south-1", model="anthropic.claude-3-5-sonnet-20241022-v2:0")
    chunks = []
    async for ch in router.chat_completions_stream(
        chat_up, "bedrock-claude", {"model": "bedrock-claude", "messages": [{"role": "user", "content": "hi"}]}
    ):
        chunks.append(ch)
    await client.aclose()
    assert json.dumps(chunks).find("streamed bedrock") != -1
