import json
import sqlite3

from private_llm_gateway.audit import AuditLogger


def test_hash_chain_and_zero_retention(tmp_path):
    db = tmp_path / "gw.db"
    jsonl = tmp_path / "audit.jsonl"
    logger = AuditLogger(db, jsonl, enabled=True, store_bodies=False)

    e1 = logger.record(
        user_id="alice",
        key_id="k1",
        group="analysts",
        endpoint="/v1/chat/completions",
        model_alias="local-llama",
        upstream_provider="ollama",
        upstream_model="llama3.1:8b",
        prompt_tokens=100,
        completion_tokens=50,
        estimated_cost_usd=0.0,
        latency_ms=120.5,
        status_code=200,
        policy_decision="allow",
        pii_redacted_counts={"PAN": 1},
        request_payload={"messages": [{"role": "user", "content": "secret"}]},
        response_payload={"choices": [{"message": {"content": "ok"}}]},
    )
    e2 = logger.record(
        user_id="alice",
        key_id="k1",
        group="analysts",
        endpoint="/v1/chat/completions",
        model_alias="local-llama",
        upstream_provider="ollama",
        upstream_model="llama3.1:8b",
        prompt_tokens=200,
        completion_tokens=100,
        estimated_cost_usd=0.01,
        latency_ms=80.0,
        status_code=200,
        policy_decision="allow",
    )

    assert e1 is not None and e2 is not None
    assert e2.prev_hash == e1.entry_hash
    # Zero data retention default: bodies must be None
    assert e1.request_body is None
    assert e1.response_body is None
    assert len(e1.request_hash) == 64

    sql_ok, sql_n, _ = logger.verify_sqlite()
    jsonl_ok, jsonl_n, _ = logger.verify_jsonl()
    assert sql_ok and sql_n == 2
    assert jsonl_ok and jsonl_n == 2

    tokens, cost = logger.get_daily_usage("alice")
    assert tokens == 450
    assert abs(cost - 0.01) < 1e-6


def test_tamper_detection_sqlite_and_jsonl(tmp_path):
    db = tmp_path / "gw.db"
    jsonl = tmp_path / "audit.jsonl"
    logger = AuditLogger(db, jsonl, enabled=True, store_bodies=False)

    logger.record(
        user_id="bob",
        key_id="k2",
        group="partners",
        endpoint="/v1/chat/completions",
        model_alias="bedrock-claude",
        upstream_provider="bedrock",
        upstream_model="claude",
        prompt_tokens=10,
        completion_tokens=10,
        estimated_cost_usd=0.001,
        latency_ms=50.0,
        status_code=200,
        policy_decision="allow",
    )

    # Tamper with SQLite row
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE audit_logs SET prompt_tokens = 9999")
    sql_ok, _, msg = logger.verify_sqlite()
    assert not sql_ok
    assert "Tampered" in msg

    # Tamper with JSONL line
    raw = json.loads(jsonl.read_text().strip())
    raw["user_id"] = "mallory"
    jsonl.write_text(json.dumps(raw) + "\n")
    jsonl_ok, _, jmsg = logger.verify_jsonl()
    assert not jsonl_ok
    assert "Tampered" in jmsg
