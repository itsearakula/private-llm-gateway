from __future__ import annotations

import argparse
import json
import sys

import uvicorn

from private_llm_gateway.app import create_app
from private_llm_gateway.audit import AuditLogger
from private_llm_gateway.auth import KeyStore
from private_llm_gateway.config import load_config
from private_llm_gateway.pii import RedactionSession
from private_llm_gateway.policy import ApprovalStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="plg",
        description="private-llm-gateway CLI: serve, manage keys, approvals, and verify audit logs.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default="config.yaml",
        help="Path to gateway YAML config (default: config.yaml)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # serve
    p_serve = sub.add_parser("serve", help="Start the FastAPI gateway server")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)

    # keys
    p_keys = sub.add_parser("keys", help="Manage per-user hashed API keys")
    keys_sub = p_keys.add_subparsers(dest="keys_cmd", required=True)

    p_kcreate = keys_sub.add_parser("create", help="Create a new API key")
    p_kcreate.add_argument("--user", required=True, help="User ID")
    p_kcreate.add_argument("--group", default="default", help="User group")
    p_kcreate.add_argument("--role", choices=["user", "admin"], default="user")
    p_kcreate.add_argument(
        "--models",
        default="*",
        help="Comma-separated allowed model aliases (default: *)",
    )
    p_kcreate.add_argument("--max-tokens", type=int, default=None)
    p_kcreate.add_argument("--max-budget", type=float, default=None)

    keys_sub.add_parser("list", help="List API keys (metadata only, never plaintext)")

    p_krevoke = keys_sub.add_parser("revoke", help="Revoke an API key by key_id")
    p_krevoke.add_argument("key_id")

    # approvals
    p_apr = sub.add_parser("approvals", help="Manage tool-call approval queue")
    apr_sub = p_apr.add_subparsers(dest="apr_cmd", required=True)

    p_alist = apr_sub.add_parser("list", help="List approvals")
    p_alist.add_argument("--status", choices=["pending", "approved", "denied", "consumed"], default=None)

    p_ashow = apr_sub.add_parser("show", help="Show an approval record")
    p_ashow.add_argument("approval_id")

    p_aapprove = apr_sub.add_parser("approve", help="Approve a pending tool call")
    p_aapprove.add_argument("approval_id")
    p_aapprove.add_argument("--by", default="cli-admin")
    p_aapprove.add_argument("--note", default="")

    p_adeny = apr_sub.add_parser("deny", help="Deny a pending tool call")
    p_adeny.add_argument("approval_id")
    p_adeny.add_argument("--by", default="cli-admin")
    p_adeny.add_argument("--note", default="")

    # audit
    p_aud = sub.add_parser("audit", help="Audit log operations")
    aud_sub = p_aud.add_subparsers(dest="aud_cmd", required=True)
    aud_sub.add_parser("verify", help="Verify hash-chain integrity of JSONL and SQLite audit logs")

    # redact-test
    p_red = sub.add_parser("redact-test", help="Test Indian PII redaction on a text snippet")
    p_red.add_argument("text", help="Text to redact")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "redact-test":
        session = RedactionSession(
            enabled_entities={"PAN", "AADHAAR", "GSTIN", "PHONE", "EMAIL", "IFSC", "ACCOUNT"},
            reversible=True,
        )
        redacted = session.redact_text(args.text)
        print(json.dumps({"redacted": redacted, "counts": session.counts}, indent=2))
        return 0

    cfg = load_config(args.config)

    if args.command == "serve":
        app = create_app(cfg)
        uvicorn.run(
            app,
            host=args.host or cfg.server.host,
            port=args.port or cfg.server.port,
        )
        return 0

    if args.command == "keys":
        store = KeyStore(cfg.storage.sqlite_path)
        if args.keys_cmd == "create":
            models = [m.strip() for m in args.models.split(",") if m.strip()]
            kid, raw = store.create_key(
                user_id=args.user,
                group=args.group,
                role=args.role,
                allowed_models=models,
                max_tokens_per_day=args.max_tokens,
                max_budget_usd_per_day=args.max_budget,
            )
            print(json.dumps({"key_id": kid, "api_key": raw, "user_id": args.user, "group": args.group}, indent=2))
            return 0
        if args.keys_cmd == "list":
            print(json.dumps(store.list_keys(), indent=2))
            return 0
        if args.keys_cmd == "revoke":
            ok = store.revoke_key(args.key_id)
            print(json.dumps({"key_id": args.key_id, "revoked": ok}))
            return 0 if ok else 1

    if args.command == "approvals":
        store = ApprovalStore(cfg.storage.sqlite_path)
        if args.apr_cmd == "list":
            print(json.dumps([r.to_dict() for r in store.list(status=args.status)], indent=2))
            return 0
        if args.apr_cmd == "show":
            rec = store.get(args.approval_id)
            if not rec:
                print(f"Approval {args.approval_id} not found", file=sys.stderr)
                return 1
            print(json.dumps(rec.to_dict(), indent=2))
            return 0
        if args.apr_cmd in ("approve", "deny"):
            rec = store.resolve(
                args.approval_id,
                approve=(args.apr_cmd == "approve"),
                resolved_by=args.by,
                note=args.note,
            )
            if not rec:
                print(f"Approval {args.approval_id} not found", file=sys.stderr)
                return 1
            print(json.dumps(rec.to_dict(), indent=2))
            return 0

    if args.command == "audit" and args.aud_cmd == "verify":
        aud = AuditLogger(cfg.storage.sqlite_path, cfg.storage.audit_jsonl_path)
        sql_ok, sql_n, sql_msg = aud.verify_sqlite()
        jsonl_ok, jsonl_n, jsonl_msg = aud.verify_jsonl()
        result = {
            "sqlite": {"valid": sql_ok, "entries": sql_n, "message": sql_msg},
            "jsonl": {"valid": jsonl_ok, "entries": jsonl_n, "message": jsonl_msg},
        }
        print(json.dumps(result, indent=2))
        return 0 if (sql_ok and jsonl_ok) else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
