from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.parse
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx

from private_llm_gateway.config import UpstreamConfig


class UpstreamError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _sigv4_sign(
    *,
    method: str,
    url: str,
    body: bytes,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
) -> dict[str, str]:
    """Pure-Python AWS SigV4 request signer (no boto3 required)."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/-_.~")
    canonical_querystring = parsed.query

    now = datetime.now(UTC)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()

    headers: dict[str, str] = {
        "content-type": "application/json",
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if session_token:
        headers["x-amz-security-token"] = session_token

    sorted_keys = sorted(headers.keys())
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = f"{method.upper()}\n{canonical_uri}\n{canonical_querystring}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out_headers = {
        "Content-Type": "application/json",
        "X-Amz-Date": amz_date,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if session_token:
        out_headers["X-Amz-Security-Token"] = session_token
    return out_headers


def _openai_to_bedrock_converse(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate an OpenAI chat.completions request to AWS Bedrock Converse format."""
    system_blocks: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []

    for msg in payload.get("messages", []):
        role = msg.get("role", "user")
        content = msg.get("content") or ""
        if role == "system":
            system_blocks.append({"text": str(content)})
            continue
        bedrock_role = "assistant" if role == "assistant" else "user"
        blocks: list[dict[str, Any]] = []
        if content:
            blocks.append({"text": str(content)})
        for tc in msg.get("tool_calls", []) or []:
            fn = tc.get("function", {})
            args = fn.get("arguments", "{}")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            blocks.append(
                {
                    "toolUse": {
                        "toolUseId": tc.get("id", f"call_{uuid.uuid4().hex[:8]}"),
                        "name": fn.get("name", ""),
                        "input": args,
                    }
                }
            )
        if blocks:
            messages.append({"role": bedrock_role, "content": blocks})

    req: dict[str, Any] = {"messages": messages}
    if system_blocks:
        req["system"] = system_blocks

    inf_cfg: dict[str, Any] = {}
    if payload.get("max_tokens") is not None:
        inf_cfg["maxTokens"] = int(payload["max_tokens"])
    if payload.get("temperature") is not None:
        inf_cfg["temperature"] = float(payload["temperature"])
    if payload.get("top_p") is not None:
        inf_cfg["topP"] = float(payload["top_p"])
    if inf_cfg:
        req["inferenceConfig"] = inf_cfg

    if payload.get("tools"):
        tool_specs = []
        for t in payload["tools"]:
            fn = t.get("function", {})
            tool_specs.append(
                {
                    "toolSpec": {
                        "name": fn.get("name", ""),
                        "description": fn.get("description", ""),
                        "inputSchema": {"json": fn.get("parameters", {"type": "object"})},
                    }
                }
            )
        req["toolConfig"] = {"tools": tool_specs}

    return req


def _bedrock_converse_to_openai(data: dict[str, Any], model_alias: str) -> dict[str, Any]:
    """Translate an AWS Bedrock Converse response to OpenAI chat.completions format."""
    output_msg = data.get("output", {}).get("message", {})
    content_blocks = output_msg.get("content", [])
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []

    for block in content_blocks:
        if "text" in block:
            text_parts.append(block["text"])
        if "toolUse" in block:
            tu = block["toolUse"]
            tool_calls.append(
                {
                    "id": tu.get("toolUseId", f"call_{uuid.uuid4().hex[:8]}"),
                    "type": "function",
                    "function": {
                        "name": tu.get("name", ""),
                        "arguments": json.dumps(tu.get("input", {})),
                    },
                }
            )

    stop_reason = data.get("stopReason", "end_turn")
    finish_map = {
        "end_turn": "stop",
        "stop_sequence": "stop",
        "max_tokens": "length",
        "tool_use": "tool_calls",
    }
    usage = data.get("usage", {})
    prompt_tokens = int(usage.get("inputTokens", 0))
    completion_tokens = int(usage.get("outputTokens", 0))

    message: dict[str, Any] = {
        "role": "assistant",
        "content": "".join(text_parts) if text_parts else None,
    }
    if tool_calls:
        message["tool_calls"] = tool_calls

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model_alias,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": finish_map.get(stop_reason, "stop"),
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


class UpstreamRouter:
    """Routes OpenAI-compatible requests to vLLM, Ollama, Azure OpenAI, Bedrock Converse, or any OpenAI URL."""

    def __init__(self, http_client: httpx.AsyncClient | None = None) -> None:
        self._client = http_client

    async def _get_client(self, timeout: float) -> tuple[httpx.AsyncClient, bool]:
        if self._client is not None:
            return self._client, False
        return httpx.AsyncClient(timeout=timeout), True

    def _build_openai_target(
        self, upstream: UpstreamConfig, path: str
    ) -> tuple[str, dict[str, str]]:
        headers = {"Content-Type": "application/json", **upstream.extra_headers}
        if upstream.provider == "azure_openai":
            base = (upstream.base_url or "").rstrip("/")
            deployment = upstream.deployment or upstream.model or ""
            url = f"{base}/openai/deployments/{deployment}/{path.lstrip('/')}?api-version={upstream.api_version}"
            key = upstream.resolve_api_key()
            if key:
                headers["api-key"] = key
            return url, headers

        base = (upstream.base_url or "").rstrip("/")
        url = f"{base}/{path.lstrip('/')}"
        key = upstream.resolve_api_key()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return url, headers

    async def chat_completions(
        self,
        upstream: UpstreamConfig,
        model_alias: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        client, should_close = await self._get_client(upstream.timeout_seconds)
        try:
            if upstream.provider == "bedrock":
                return await self._bedrock_converse(client, upstream, model_alias, payload)

            url, headers = self._build_openai_target(upstream, "chat/completions")
            outbound = dict(payload)
            outbound["stream"] = False
            if upstream.model and upstream.provider != "azure_openai":
                outbound["model"] = upstream.model

            resp = await client.post(url, json=outbound, headers=headers)
            if resp.status_code >= 400:
                raise UpstreamError(resp.status_code, resp.text)
            data = resp.json()
            data["model"] = model_alias
            return data
        finally:
            if should_close:
                await client.aclose()

    async def chat_completions_stream(
        self,
        upstream: UpstreamConfig,
        model_alias: str,
        payload: dict[str, Any],
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield parsed OpenAI SSE chunk dicts from upstream."""
        client, should_close = await self._get_client(upstream.timeout_seconds)
        try:
            if upstream.provider == "bedrock":
                # Synthesize SSE chunks from Bedrock Converse response for uniform handling
                result = await self._bedrock_converse(client, upstream, model_alias, payload)
                choice = result["choices"][0]
                text = choice["message"].get("content") or ""
                yield {
                    "id": result["id"],
                    "object": "chat.completion.chunk",
                    "created": result["created"],
                    "model": model_alias,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": text},
                            "finish_reason": None,
                        }
                    ],
                }
                yield {
                    "id": result["id"],
                    "object": "chat.completion.chunk",
                    "created": result["created"],
                    "model": model_alias,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {},
                            "finish_reason": choice.get("finish_reason", "stop"),
                        }
                    ],
                    "usage": result.get("usage"),
                }
                return

            url, headers = self._build_openai_target(upstream, "chat/completions")
            outbound = dict(payload)
            outbound["stream"] = True
            if upstream.model and upstream.provider != "azure_openai":
                outbound["model"] = upstream.model

            async with client.stream("POST", url, json=outbound, headers=headers) as resp:
                if resp.status_code >= 400:
                    err_body = await resp.aread()
                    raise UpstreamError(resp.status_code, err_body.decode("utf-8", errors="replace"))
                async for line in resp.aiter_lines():
                    line = line.strip()
                    if not line or not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_str)
                        chunk["model"] = model_alias
                        yield chunk
                    except json.JSONDecodeError:
                        continue
        finally:
            if should_close:
                await client.aclose()

    async def embeddings(
        self,
        upstream: UpstreamConfig,
        model_alias: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        client, should_close = await self._get_client(upstream.timeout_seconds)
        try:
            if upstream.provider == "bedrock":
                return await self._bedrock_embed(client, upstream, model_alias, payload)

            url, headers = self._build_openai_target(upstream, "embeddings")
            outbound = dict(payload)
            if upstream.model and upstream.provider != "azure_openai":
                outbound["model"] = upstream.model
            resp = await client.post(url, json=outbound, headers=headers)
            if resp.status_code >= 400:
                raise UpstreamError(resp.status_code, resp.text)
            data = resp.json()
            data["model"] = model_alias
            return data
        finally:
            if should_close:
                await client.aclose()

    async def _bedrock_converse(
        self,
        client: httpx.AsyncClient,
        upstream: UpstreamConfig,
        model_alias: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        base = (
            upstream.base_url.rstrip("/")
            if upstream.base_url
            else f"https://bedrock-runtime.{upstream.region}.amazonaws.com"
        )
        model_id = urllib.parse.quote(upstream.model or "", safe=":")
        url = f"{base}/model/{model_id}/converse"
        converse_body = json.dumps(_openai_to_bedrock_converse(payload)).encode("utf-8")

        access_key = os.environ.get(upstream.aws_access_key_env, "")
        secret_key = os.environ.get(upstream.aws_secret_key_env, "")
        session_token = os.environ.get(upstream.aws_session_token_env)

        if access_key and secret_key:
            headers = _sigv4_sign(
                method="POST",
                url=url,
                body=converse_body,
                region=upstream.region,
                service="bedrock",
                access_key=access_key,
                secret_key=secret_key,
                session_token=session_token,
            )
        else:
            headers = {"Content-Type": "application/json"}
        headers.update(upstream.extra_headers)

        resp = await client.post(url, content=converse_body, headers=headers)
        if resp.status_code >= 400:
            raise UpstreamError(resp.status_code, resp.text)
        return _bedrock_converse_to_openai(resp.json(), model_alias)

    async def _bedrock_embed(
        self,
        client: httpx.AsyncClient,
        upstream: UpstreamConfig,
        model_alias: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        base = (
            upstream.base_url.rstrip("/")
            if upstream.base_url
            else f"https://bedrock-runtime.{upstream.region}.amazonaws.com"
        )
        model_id = urllib.parse.quote(upstream.model or "", safe=":")
        url = f"{base}/model/{model_id}/invoke"
        inputs = payload.get("input", "")
        if isinstance(inputs, str):
            inputs = [inputs]

        access_key = os.environ.get(upstream.aws_access_key_env, "")
        secret_key = os.environ.get(upstream.aws_secret_key_env, "")
        session_token = os.environ.get(upstream.aws_session_token_env)

        data_items = []
        total_tokens = 0
        for idx, text in enumerate(inputs):
            body = json.dumps({"inputText": str(text)}).encode("utf-8")
            if access_key and secret_key:
                headers = _sigv4_sign(
                    method="POST",
                    url=url,
                    body=body,
                    region=upstream.region,
                    service="bedrock",
                    access_key=access_key,
                    secret_key=secret_key,
                    session_token=session_token,
                )
            else:
                headers = {"Content-Type": "application/json"}
            resp = await client.post(url, content=body, headers=headers)
            if resp.status_code >= 400:
                raise UpstreamError(resp.status_code, resp.text)
            parsed = resp.json()
            data_items.append(
                {
                    "object": "embedding",
                    "index": idx,
                    "embedding": parsed.get("embedding", []),
                }
            )
            total_tokens += int(parsed.get("inputTextTokenCount", 0))

        return {
            "object": "list",
            "data": data_items,
            "model": model_alias,
            "usage": {"prompt_tokens": total_tokens, "total_tokens": total_tokens},
        }
