import json

import httpx
from fastapi.testclient import TestClient

from private_llm_gateway.app import create_app
from private_llm_gateway.config import (
    BootstrapKeyConfig,
    GatewayConfig,
    PIIConfig,
    StorageConfig,
    UpstreamConfig,
)


def _setup_app(tmp_path, handler):
    cfg = GatewayConfig(
        storage=StorageConfig(
            sqlite_path=str(tmp_path / "gw.db"),
            audit_jsonl_path=str(tmp_path / "audit.jsonl"),
        ),
        pii=PIIConfig(enabled=True, reversible=True),
        upstreams={
            "local-llama": UpstreamConfig(
                provider="ollama",
                base_url="http://mock-ollama/v1",
                model="llama3.1:8b",
            ),
            "local-embed": UpstreamConfig(
                provider="ollama",
                base_url="http://mock-ollama/v1",
                model="nomic-embed-text",
            ),
        },
        api_keys=[
            BootstrapKeyConfig(
                key_id="k1",
                user_id="alice",
                group="deal-team",
                allowed_models=["*"],
                plaintext_key="plg_test_alice",
            )
        ],
    )
    return create_app(cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def test_chat_pii_redaction_and_streaming_and_embeddings_and_metrics(tmp_path):
    seen_upstream_prompts = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if str(request.url).endswith("/embeddings"):
            seen_upstream_prompts.append(body["input"])
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2, 0.3]}],
                    "model": "nomic-embed-text",
                    "usage": {"prompt_tokens": 8, "total_tokens": 8},
                },
            )

        msg = body["messages"][0]["content"]
        seen_upstream_prompts.append(msg)

        if body.get("stream"):
            # Echo placeholder split across chunks to verify StreamRestorer
            sse = (
                'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"llama3.1:8b","choices":[{"index":0,"delta":{"role":"assistant","content":"Verified [PA"},"finish_reason":null}]}\n\n'
                'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"llama3.1:8b","choices":[{"index":0,"delta":{"content":"N_1]!"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4}}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})

        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "created": 1,
                "model": "llama3.1:8b",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": f"Echo: {msg}"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 15, "completion_tokens": 10, "total_tokens": 25},
            },
        )

    app = _setup_app(tmp_path, handler)
    client = TestClient(app)

    # /health
    rh = client.get("/health")
    assert rh.status_code == 200
    assert rh.json()["zero_retention"] is True

    # /v1/models requires auth
    assert client.get("/v1/models").status_code == 401
    rm = client.get("/v1/models", headers={"Authorization": "Bearer plg_test_alice"})
    assert rm.status_code == 200
    assert {m["id"] for m in rm.json()["data"]} == {"local-llama", "local-embed"}

    # Non-streaming chat: upstream never sees raw PAN, client gets original PAN back
    rc = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_test_alice"},
        json={
            "model": "local-llama",
            "messages": [{"role": "user", "content": "Check PAN ABCDE1234F"}],
        },
    )
    assert rc.status_code == 200
    assert "ABCDE1234F" not in seen_upstream_prompts[0]
    assert "[PAN_1]" in seen_upstream_prompts[0]
    assert "ABCDE1234F" in rc.json()["choices"][0]["message"]["content"]

    # Streaming chat: placeholder split across SSE chunks is restored cleanly
    rs = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer plg_test_alice"},
        json={
            "model": "local-llama",
            "stream": True,
            "messages": [{"role": "user", "content": "Check PAN ABCDE1234F"}],
        },
    )
    assert rs.status_code == 200
    stream_text = ""
    for line in rs.text.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            chunk = json.loads(line[6:])
            stream_text += chunk["choices"][0]["delta"].get("content", "")
    assert stream_text == "Verified ABCDE1234F!"

    # Embeddings: PII redacted before upstream
    re_resp = client.post(
        "/v1/embeddings",
        headers={"Authorization": "Bearer plg_test_alice"},
        json={"model": "local-embed", "input": "Email ceo@demo.in"},
    )
    assert re_resp.status_code == 200
    assert "ceo@demo.in" not in seen_upstream_prompts[-1]

    # Prometheus metrics
    rmet = client.get("/metrics")
    assert rmet.status_code == 200
    assert "plg_requests_total" in rmet.text
    assert 'plg_pii_redactions_total{entity="PAN"}' in rmet.text

    # Audit chain valid
    ok_sql, n_sql, _ = app.state.gateway.audit.verify_sqlite()
    ok_jsonl, n_jsonl, _ = app.state.gateway.audit.verify_jsonl()
    assert ok_sql and n_sql == 3
    assert ok_jsonl and n_jsonl == 3
