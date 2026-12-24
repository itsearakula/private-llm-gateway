from __future__ import annotations

import hmac
import json
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from private_llm_gateway import __version__
from private_llm_gateway.audit import AuditLogger
from private_llm_gateway.auth import KeyStore, UserPrincipal
from private_llm_gateway.config import GatewayConfig, UpstreamConfig
from private_llm_gateway.metrics import MetricsRegistry
from private_llm_gateway.pii import RedactionSession, StreamRestorer
from private_llm_gateway.policy import ApprovalStore, PolicyEngine
from private_llm_gateway.upstreams import UpstreamError, UpstreamRouter


class CreateApprovalRequest(BaseModel):
    tool_name: str
    model: str = "manual"
    summary: str = ""
    reason: str = "Explicit approval requested by agent"
    arguments: dict[str, Any] = Field(default_factory=dict)


class ResolveApprovalRequest(BaseModel):
    resolved_by: str = "admin"
    note: str = ""


class GatewayState:
    def __init__(
        self,
        config: GatewayConfig,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.keys = KeyStore(config.storage.sqlite_path)
        self.keys.bootstrap_from_config(config.api_keys)
        self.audit = AuditLogger(
            config.storage.sqlite_path,
            config.storage.audit_jsonl_path,
            enabled=config.audit.enabled,
            store_bodies=config.audit.store_bodies,
        )
        self.approvals = ApprovalStore(
            config.storage.sqlite_path,
            webhook_url=config.policy.webhook_url,
            webhook_secret=config.policy.resolve_webhook_secret(),
            http_client=http_client,
        )
        self.policy = PolicyEngine(config.policy, self.audit, self.approvals)
        self.router = UpstreamRouter(http_client=http_client)
        self.metrics = MetricsRegistry()


def _estimate_cost(
    upstream: UpstreamConfig, prompt_tokens: int, completion_tokens: int
) -> float:
    return (
        (prompt_tokens / 1000.0) * upstream.cost_per_1k_prompt_usd
        + (completion_tokens / 1000.0) * upstream.cost_per_1k_completion_usd
    )


def create_app(
    config: GatewayConfig,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    state = GatewayState(config, http_client=http_client)
    app = FastAPI(
        title="private-llm-gateway",
        version=__version__,
        description="OpenAI-compatible private LLM gateway with Indian PII redaction, hash-chained audit logs, and approval hooks.",
    )
    app.state.gateway = state

    def require_user(authorization: str | None = Header(default=None)) -> UserPrincipal:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid Authorization header (expected 'Bearer plg_...')",
            )
        token = authorization[7:].strip()
        principal = state.keys.authenticate(token)
        if not principal:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")
        return principal

    def require_admin(
        authorization: str | None = Header(default=None),
        x_admin_key: str | None = Header(default=None),
    ) -> str:
        configured_admin = config.server.resolve_admin_key()
        if configured_admin and x_admin_key and hmac.compare_digest(x_admin_key, configured_admin):
            return "admin-key"
        if authorization and authorization.startswith("Bearer "):
            principal = state.keys.authenticate(authorization[7:].strip())
            if principal and principal.role == "admin":
                return principal.user_id
        raise HTTPException(status_code=403, detail="Admin privileges required")

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "upstreams": sorted(config.upstreams.keys()),
            "audit_enabled": config.audit.enabled,
            "zero_retention": not config.audit.store_bodies,
            "pii_redaction_enabled": config.pii.enabled,
        }

    @app.get("/metrics")
    async def metrics() -> PlainTextResponse:
        body = state.metrics.render(pending_approvals=state.approvals.pending_count())
        return PlainTextResponse(
            content=body,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/v1/models")
    async def list_models(principal: UserPrincipal = Depends(require_user)) -> dict[str, Any]:
        data = []
        for alias, upstream in config.upstreams.items():
            decision = state.policy.evaluate_request(principal, alias)
            if decision.allowed:
                data.append(
                    {
                        "id": alias,
                        "object": "model",
                        "owned_by": upstream.provider,
                    }
                )
        return {"object": "list", "data": data}

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        principal: UserPrincipal = Depends(require_user),
        x_approval_id: str | None = Header(default=None),
    ) -> Any:
        t0 = time.perf_counter()
        payload: dict[str, Any] = await request.json()
        model_alias = str(payload.get("model", ""))
        stream = bool(payload.get("stream", False))

        upstream = config.upstreams.get(model_alias)
        if not upstream:
            raise HTTPException(status_code=404, detail=f"Unknown model alias '{model_alias}'")

        decision = state.policy.evaluate_request(
            principal, model_alias, approval_id=x_approval_id
        )
        if not decision.allowed:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            state.audit.record(
                user_id=principal.user_id,
                key_id=principal.key_id,
                group=principal.group,
                endpoint="/v1/chat/completions",
                model_alias=model_alias,
                upstream_provider=upstream.provider,
                upstream_model=upstream.model or upstream.deployment or "",
                prompt_tokens=0,
                completion_tokens=0,
                estimated_cost_usd=0.0,
                latency_ms=latency_ms,
                status_code=decision.status_code,
                policy_decision=decision.decision,
                policy_reason=decision.reason,
                request_payload=payload,
            )
            state.metrics.observe_request(
                endpoint="/v1/chat/completions",
                model_alias=model_alias,
                status_code=decision.status_code,
                latency_ms=latency_ms,
                policy_decision=decision.decision,
            )
            raise HTTPException(status_code=decision.status_code, detail=decision.reason)

        # PII redaction before upstream
        redactor = RedactionSession(
            enabled_entities=set(config.pii.entities) if config.pii.enabled else set(),
            reversible=config.pii.reversible,
        )
        outbound = dict(payload)
        if config.pii.enabled and "messages" in outbound:
            outbound["messages"] = redactor.redact_obj(outbound["messages"])

        if stream:
            return await _handle_streaming_chat(
                state=state,
                principal=principal,
                upstream=upstream,
                model_alias=model_alias,
                original_payload=payload,
                outbound_payload=outbound,
                redactor=redactor,
                t0=t0,
            )

        try:
            resp_data = await state.router.chat_completions(upstream, model_alias, outbound)
        except UpstreamError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            state.audit.record(
                user_id=principal.user_id,
                key_id=principal.key_id,
                group=principal.group,
                endpoint="/v1/chat/completions",
                model_alias=model_alias,
                upstream_provider=upstream.provider,
                upstream_model=upstream.model or upstream.deployment or "",
                prompt_tokens=0,
                completion_tokens=0,
                estimated_cost_usd=0.0,
                latency_ms=latency_ms,
                status_code=502,
                policy_decision="allow",
                policy_reason=f"upstream_error:{exc.status_code}",
                pii_redacted_counts=redactor.counts,
                request_payload=outbound,
            )
            state.metrics.observe_request(
                endpoint="/v1/chat/completions",
                model_alias=model_alias,
                status_code=502,
                latency_ms=latency_ms,
                policy_decision="allow",
                pii_counts=redactor.counts,
            )
            raise HTTPException(status_code=502, detail=f"Upstream error ({exc.status_code}): {exc.message}")

        usage = resp_data.get("usage", {}) or {}
        prompt_tokens = int(usage.get("prompt_tokens", 0))
        completion_tokens = int(usage.get("completion_tokens", 0))
        cost = _estimate_cost(upstream, prompt_tokens, completion_tokens)

        # Check tool_calls in response against approval rules (unless already approved)
        if not x_approval_id:
            for choice in resp_data.get("choices", []):
                msg = choice.get("message", {}) or {}
                for tc in msg.get("tool_calls", []) or []:
                    fn = tc.get("function", {}) or {}
                    tool_name = str(fn.get("name", ""))
                    approval_reason = state.policy.match_approval_rule(tool_name)
                    if approval_reason:
                        record = state.approvals.create(
                            user_id=principal.user_id,
                            group=principal.group,
                            model_alias=model_alias,
                            tool_name=tool_name,
                            tool_arguments=fn.get("arguments", "{}"),
                            reason=approval_reason,
                            payload_preview={"tool_name": tool_name, "tool_call_id": tc.get("id")},
                        )
                        await state.approvals.notify_webhook("approval.created", record)
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        state.audit.record(
                            user_id=principal.user_id,
                            key_id=principal.key_id,
                            group=principal.group,
                            endpoint="/v1/chat/completions",
                            model_alias=model_alias,
                            upstream_provider=upstream.provider,
                            upstream_model=upstream.model or upstream.deployment or "",
                            prompt_tokens=prompt_tokens,
                            completion_tokens=completion_tokens,
                            estimated_cost_usd=cost,
                            latency_ms=latency_ms,
                            status_code=202,
                            policy_decision="pending_approval",
                            policy_reason=f"{approval_reason} (approval_id={record.approval_id})",
                            pii_redacted_counts=redactor.counts,
                            request_payload=outbound,
                            response_payload=resp_data,
                        )
                        state.metrics.observe_request(
                            endpoint="/v1/chat/completions",
                            model_alias=model_alias,
                            status_code=202,
                            latency_ms=latency_ms,
                            prompt_tokens=prompt_tokens,
                            completion_tokens=completion_tokens,
                            policy_decision="pending_approval",
                            pii_counts=redactor.counts,
                        )
                        return JSONResponse(
                            status_code=202,
                            content={
                                "status": "approval_required",
                                "approval_id": record.approval_id,
                                "tool_name": tool_name,
                                "reason": approval_reason,
                                "approval": record.to_dict(),
                            },
                        )

        # Restore redacted PII in response if reversible
        final_resp = redactor.restore_obj(resp_data) if config.pii.enabled else resp_data
        latency_ms = (time.perf_counter() - t0) * 1000.0

        state.audit.record(
            user_id=principal.user_id,
            key_id=principal.key_id,
            group=principal.group,
            endpoint="/v1/chat/completions",
            model_alias=model_alias,
            upstream_provider=upstream.provider,
            upstream_model=upstream.model or upstream.deployment or "",
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            estimated_cost_usd=cost,
            latency_ms=latency_ms,
            status_code=200,
            policy_decision="approved" if x_approval_id else "allow",
            policy_reason=f"approval_id={x_approval_id}" if x_approval_id else "",
            pii_redacted_counts=redactor.counts,
            request_payload=outbound,
            response_payload=resp_data,
        )
        state.metrics.observe_request(
            endpoint="/v1/chat/completions",
            model_alias=model_alias,
            status_code=200,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            policy_decision="approved" if x_approval_id else "allow",
            pii_counts=redactor.counts,
        )
        return JSONResponse(status_code=200, content=final_resp)

    @app.post("/v1/embeddings")
    async def embeddings(
        request: Request,
        principal: UserPrincipal = Depends(require_user),
    ) -> JSONResponse:
        t0 = time.perf_counter()
        payload: dict[str, Any] = await request.json()
        model_alias = str(payload.get("model", ""))

        upstream = config.upstreams.get(model_alias)
        if not upstream:
            raise HTTPException(status_code=404, detail=f"Unknown model alias '{model_alias}'")

        decision = state.policy.evaluate_request(principal, model_alias)
        if not decision.allowed:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            state.audit.record(
                user_id=principal.user_id,
                key_id=principal.key_id,
                group=principal.group,
                endpoint="/v1/embeddings",
                model_alias=model_alias,
                upstream_provider=upstream.provider,
                upstream_model=upstream.model or upstream.deployment or "",
                prompt_tokens=0,
                completion_tokens=0,
                estimated_cost_usd=0.0,
                latency_ms=latency_ms,
                status_code=decision.status_code,
                policy_decision=decision.decision,
                policy_reason=decision.reason,
                request_payload=payload,
            )
            raise HTTPException(status_code=decision.status_code, detail=decision.reason)

        redactor = RedactionSession(
            enabled_entities=set(config.pii.entities) if config.pii.enabled else set(),
            reversible=False,
        )
        outbound = dict(payload)
        if config.pii.enabled and "input" in outbound:
            outbound["input"] = redactor.redact_obj(outbound["input"])

        try:
            resp_data = await state.router.embeddings(upstream, model_alias, outbound)
        except UpstreamError as exc:
            raise HTTPException(status_code=502, detail=f"Upstream error ({exc.status_code}): {exc.message}")

        usage = resp_data.get("usage", {}) or {}
        prompt_tokens = int(usage.get("prompt_tokens", usage.get("total_tokens", 0)))
        cost = _estimate_cost(upstream, prompt_tokens, 0)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        state.audit.record(
            user_id=principal.user_id,
            key_id=principal.key_id,
            group=principal.group,
            endpoint="/v1/embeddings",
            model_alias=model_alias,
            upstream_provider=upstream.provider,
            upstream_model=upstream.model or upstream.deployment or "",
            prompt_tokens=prompt_tokens,
            completion_tokens=0,
            estimated_cost_usd=cost,
            latency_ms=latency_ms,
            status_code=200,
            policy_decision="allow",
            pii_redacted_counts=redactor.counts,
            request_payload=outbound,
            response_payload=resp_data,
        )
        state.metrics.observe_request(
            endpoint="/v1/embeddings",
            model_alias=model_alias,
            status_code=200,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            policy_decision="allow",
            pii_counts=redactor.counts,
        )
        return JSONResponse(status_code=200, content=resp_data)

    # --- Approval Queue API (for CLI, webhooks, and agents like teams-deal-agent-starter) ---

    @app.post("/v1/approvals", status_code=201)
    async def create_approval(
        body: CreateApprovalRequest,
        principal: UserPrincipal = Depends(require_user),
    ) -> dict[str, Any]:
        # Redact any PII before storing preview
        redactor = RedactionSession(
            enabled_entities=set(config.pii.entities) if config.pii.enabled else set(),
            reversible=False,
        )
        safe_summary = redactor.redact_text(body.summary)
        safe_args = redactor.redact_obj(body.arguments)
        record = state.approvals.create(
            user_id=principal.user_id,
            group=principal.group,
            model_alias=body.model,
            tool_name=body.tool_name,
            tool_arguments=safe_args,
            reason=body.reason,
            summary=safe_summary,
            payload_preview={"tool_name": body.tool_name, "arguments": safe_args},
        )
        await state.approvals.notify_webhook("approval.created", record)
        return record.to_dict()

    @app.get("/v1/approvals")
    async def list_approvals(
        status: str | None = None,
        authorization: str | None = Header(default=None),
        x_admin_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        configured_admin = config.server.resolve_admin_key()
        is_admin = bool(
            configured_admin and x_admin_key and hmac.compare_digest(x_admin_key, configured_admin)
        )
        principal: UserPrincipal | None = None
        if not is_admin:
            if authorization and authorization.startswith("Bearer "):
                principal = state.keys.authenticate(authorization[7:].strip())
            if not principal:
                raise HTTPException(status_code=401, detail="Authentication required")
            is_admin = principal.role == "admin"

        records = state.approvals.list(status=status)
        if not is_admin and principal is not None:
            records = [r for r in records if r.user_id == principal.user_id]
        return {"approvals": [r.to_dict() for r in records]}

    @app.get("/v1/approvals/{approval_id}")
    async def get_approval(
        approval_id: str,
        authorization: str | None = Header(default=None),
        x_admin_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        configured_admin = config.server.resolve_admin_key()
        is_admin = bool(
            configured_admin and x_admin_key and hmac.compare_digest(x_admin_key, configured_admin)
        )
        principal: UserPrincipal | None = None
        if not is_admin:
            if authorization and authorization.startswith("Bearer "):
                principal = state.keys.authenticate(authorization[7:].strip())
            if not principal:
                raise HTTPException(status_code=401, detail="Authentication required")
            is_admin = principal.role == "admin"

        rec = state.approvals.get(approval_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Approval not found")
        if not is_admin and principal is not None and rec.user_id != principal.user_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        return rec.to_dict()

    @app.post("/v1/approvals/{approval_id}/approve")
    async def approve_request(
        approval_id: str,
        body: ResolveApprovalRequest,
        admin_actor: str = Depends(require_admin),
    ) -> dict[str, Any]:
        rec = state.approvals.resolve(
            approval_id,
            approve=True,
            resolved_by=body.resolved_by or admin_actor,
            note=body.note,
        )
        if not rec:
            raise HTTPException(status_code=404, detail="Approval not found")
        await state.approvals.notify_webhook("approval.approved", rec)
        return rec.to_dict()

    @app.post("/v1/approvals/{approval_id}/deny")
    async def deny_request(
        approval_id: str,
        body: ResolveApprovalRequest,
        admin_actor: str = Depends(require_admin),
    ) -> dict[str, Any]:
        rec = state.approvals.resolve(
            approval_id,
            approve=False,
            resolved_by=body.resolved_by or admin_actor,
            note=body.note,
        )
        if not rec:
            raise HTTPException(status_code=404, detail="Approval not found")
        await state.approvals.notify_webhook("approval.denied", rec)
        return rec.to_dict()

    return app


async def _handle_streaming_chat(
    *,
    state: GatewayState,
    principal: UserPrincipal,
    upstream: UpstreamConfig,
    model_alias: str,
    original_payload: dict[str, Any],
    outbound_payload: dict[str, Any],
    redactor: RedactionSession,
    t0: float,
) -> StreamingResponse:
    async def event_generator() -> AsyncIterator[str]:
        restorer = StreamRestorer(redactor)
        prompt_tokens = 0
        completion_tokens = 0
        collected_text: list[str] = []

        try:
            async for chunk in state.router.chat_completions_stream(
                upstream, model_alias, outbound_payload
            ):
                usage = chunk.get("usage")
                if isinstance(usage, dict):
                    prompt_tokens = int(usage.get("prompt_tokens", prompt_tokens))
                    completion_tokens = int(usage.get("completion_tokens", completion_tokens))

                for choice in chunk.get("choices", []):
                    delta = choice.get("delta", {}) or {}
                    content = delta.get("content")
                    if isinstance(content, str) and content:
                        collected_text.append(content)
                        delta["content"] = restorer.feed(content)

                yield f"data: {json.dumps(chunk)}\n\n"

            tail = restorer.flush()
            if tail:
                flush_chunk = {
                    "id": "chatcmpl-flush",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": model_alias,
                    "choices": [{"index": 0, "delta": {"content": tail}, "finish_reason": None}],
                }
                yield f"data: {json.dumps(flush_chunk)}\n\n"

            yield "data: [DONE]\n\n"
        finally:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            cost = _estimate_cost(upstream, prompt_tokens, completion_tokens)
            state.audit.record(
                user_id=principal.user_id,
                key_id=principal.key_id,
                group=principal.group,
                endpoint="/v1/chat/completions",
                model_alias=model_alias,
                upstream_provider=upstream.provider,
                upstream_model=upstream.model or upstream.deployment or "",
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                estimated_cost_usd=cost,
                latency_ms=latency_ms,
                status_code=200,
                policy_decision="allow",
                pii_redacted_counts=redactor.counts,
                request_payload=outbound_payload,
                response_payload={"streamed_text_len": sum(len(s) for s in collected_text)},
            )
            state.metrics.observe_request(
                endpoint="/v1/chat/completions",
                model_alias=model_alias,
                status_code=200,
                latency_ms=latency_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                policy_decision="allow",
                pii_counts=redactor.counts,
            )

    return StreamingResponse(event_generator(), media_type="text/event-stream")
