from __future__ import annotations

import threading
from collections import defaultdict


class MetricsRegistry:
    """Thread-safe Prometheus text exposition metrics without extra dependencies."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._tokens: dict[tuple[str, str], int] = defaultdict(int)
        self._pii_redactions: dict[str, int] = defaultdict(int)
        self._policy_decisions: dict[str, int] = defaultdict(int)
        self._latency_sum_ms: dict[str, float] = defaultdict(float)
        self._latency_count: dict[str, int] = defaultdict(int)

    def observe_request(
        self,
        *,
        endpoint: str,
        model_alias: str,
        status_code: int,
        latency_ms: float,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        policy_decision: str = "allow",
        pii_counts: dict[str, int] | None = None,
    ) -> None:
        with self._lock:
            self._requests[(endpoint, model_alias, str(status_code))] += 1
            self._policy_decisions[policy_decision] += 1
            self._latency_sum_ms[model_alias] += latency_ms
            self._latency_count[model_alias] += 1
            if prompt_tokens:
                self._tokens[(model_alias, "prompt")] += prompt_tokens
            if completion_tokens:
                self._tokens[(model_alias, "completion")] += completion_tokens
            if pii_counts:
                for entity, count in pii_counts.items():
                    self._pii_redactions[entity] += count

    def render(self, *, pending_approvals: int = 0) -> str:
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP plg_requests_total Total gateway HTTP requests.")
            lines.append("# TYPE plg_requests_total counter")
            for (ep, model, code), val in sorted(self._requests.items()):
                lines.append(
                    f'plg_requests_total{{endpoint="{ep}",model="{model}",status="{code}"}} {val}'
                )

            lines.append("# HELP plg_tokens_total Total LLM tokens processed.")
            lines.append("# TYPE plg_tokens_total counter")
            for (model, kind), val in sorted(self._tokens.items()):
                lines.append(f'plg_tokens_total{{model="{model}",type="{kind}"}} {val}')

            lines.append("# HELP plg_pii_redactions_total Total PII entities redacted before upstream.")
            lines.append("# TYPE plg_pii_redactions_total counter")
            for entity, val in sorted(self._pii_redactions.items()):
                lines.append(f'plg_pii_redactions_total{{entity="{entity}"}} {val}')

            lines.append("# HELP plg_policy_decisions_total Policy evaluation outcomes.")
            lines.append("# TYPE plg_policy_decisions_total counter")
            for decision, val in sorted(self._policy_decisions.items()):
                lines.append(f'plg_policy_decisions_total{{decision="{decision}"}} {val}')

            lines.append("# HELP plg_request_latency_ms_sum Sum of request latencies in milliseconds.")
            lines.append("# TYPE plg_request_latency_ms_sum counter")
            for model, val in sorted(self._latency_sum_ms.items()):
                lines.append(f'plg_request_latency_ms_sum{{model="{model}"}} {val:.2f}')

            lines.append("# HELP plg_request_latency_ms_count Count of timed requests.")
            lines.append("# TYPE plg_request_latency_ms_count counter")
            for model, val in sorted(self._latency_count.items()):
                lines.append(f'plg_request_latency_ms_count{{model="{model}"}} {val}')

            lines.append("# HELP plg_pending_approvals Current pending tool-call approvals.")
            lines.append("# TYPE plg_pending_approvals gauge")
            lines.append(f"plg_pending_approvals {pending_approvals}")

        return "\n".join(lines) + "\n"
