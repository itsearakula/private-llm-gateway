import json

import httpx
import pytest

from private_llm_gateway.config import UpstreamConfig
from private_llm_gateway.upstreams import UpstreamRouter


@pytest.mark.asyncio
async def test_azure_openai_routing():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["api_key"] = request.headers.get("api-key")
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-az",
                "object": "chat.completion",
                "created": 1,
                "model": "gpt-4o",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi azure"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
            },
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    router = UpstreamRouter(http_client=client)
    upstream = UpstreamConfig(
        provider="azure_openai",
        base_url="https://corp.openai.azure.com",
        deployment="gpt-4o-prod",
        api_version="2024-08-01-preview",
        api_key="az-secret",
    )
    res = await router.chat_completions(
        upstream, "azure-gpt4o", {"model": "azure-gpt4o", "messages": [{"role": "user", "content": "hi"}]}
    )
    await client.aclose()

    assert captured["url"] == "https://corp.openai.azure.com/openai/deployments/gpt-4o-prod/chat/completions?api-version=2024-08-01-preview"
    assert captured["api_key"] == "az-secret"
    assert res["choices"][0]["message"]["content"] == "hi azure"
    assert res["model"] == "azure-gpt4o"


@pytest.mark.asyncio
async def test_bedrock_converse_sigv4_and_tool_translation(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization", "")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "output": {
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"text": "Checking now."},
                            {"toolUse": {"toolUseId": "tu_1", "name": "send_email", "input": {"to": "a@b.com"}}},
                        ],
                    }
                },
                "stopReason": "tool_use",
                "usage": {"inputTokens": 20, "outputTokens": 15},
            },
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    router = UpstreamRouter(http_client=client)
    upstream = UpstreamConfig(
        provider="bedrock",
        region="ap-south-1",
        model="anthropic.claude-3-5-sonnet-20241022-v2:0",
    )
    res = await router.chat_completions(
        upstream,
        "bedrock-claude",
        {
            "model": "bedrock-claude",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "user", "content": "Email client."},
            ],
            "max_tokens": 100,
        },
    )
    await client.aclose()

    assert "bedrock-runtime.ap-south-1.amazonaws.com" in captured["url"]
    assert captured["auth"].startswith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/")
    assert captured["body"]["system"] == [{"text": "Be brief."}]
    assert res["choices"][0]["finish_reason"] == "tool_calls"
    assert res["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "send_email"
    assert res["usage"]["total_tokens"] == 35
