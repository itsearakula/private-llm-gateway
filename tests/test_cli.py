import json

from private_llm_gateway.cli import main
from private_llm_gateway.policy import ApprovalStore


def test_cli_keys_approvals_audit_and_redact(tmp_path, capsys):
    cfg_file = tmp_path / "config.yaml"
    db_path = tmp_path / "gw.db"
    jsonl_path = tmp_path / "audit.jsonl"
    cfg_file.write_text(
        f"""
storage:
  sqlite_path: "{db_path}"
  audit_jsonl_path: "{jsonl_path}"
upstreams: {{}}
""",
        encoding="utf-8",
    )

    # redact-test
    assert main(["redact-test", "PAN ABCDE1234F email a@b.in"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "[PAN_1]" in out["redacted"]
    assert out["counts"]["PAN"] == 1

    # keys create -> list -> revoke
    assert main(["-c", str(cfg_file), "keys", "create", "--user", "u1", "--group", "analysts", "--models", "local-llama"]) == 0
    created = json.loads(capsys.readouterr().out)
    assert created["api_key"].startswith("plg_")

    assert main(["-c", str(cfg_file), "keys", "list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1

    assert main(["-c", str(cfg_file), "keys", "revoke", created["key_id"]]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["revoked"] is True

    # approvals CLI
    apr_store = ApprovalStore(db_path)
    rec = apr_store.create(
        user_id="u1",
        group="analysts",
        model_alias="local-llama",
        tool_name="send_email",
        tool_arguments={"to": "x@y.com"},
        reason="Outbound",
    )
    assert main(["-c", str(cfg_file), "approvals", "list", "--status", "pending"]) == 0
    al = json.loads(capsys.readouterr().out)
    assert len(al) == 1 and al[0]["approval_id"] == rec.approval_id

    assert main(["-c", str(cfg_file), "approvals", "approve", rec.approval_id, "--by", "srinal"]) == 0
    approved = json.loads(capsys.readouterr().out)
    assert approved["status"] == "approved"

    # audit verify on empty log
    assert main(["-c", str(cfg_file), "audit", "verify"]) == 0
    ver = json.loads(capsys.readouterr().out)
    assert ver["sqlite"]["valid"] is True
    assert ver["jsonl"]["valid"] is True
