from private_llm_gateway.auth import KeyStore, hash_api_key, verify_api_key


def test_key_hashing_and_store_lifecycle(tmp_path):
    db = tmp_path / "keys.db"
    store = KeyStore(db)

    h = hash_api_key("plg_secret_123")
    assert h.startswith("sha256$")
    assert verify_api_key("plg_secret_123", h)
    assert not verify_api_key("plg_wrong", h)

    kid, raw = store.create_key(
        user_id="analyst1",
        group="analysts",
        allowed_models=["local-llama"],
        max_tokens_per_day=10000,
    )
    assert raw is not None and raw.startswith("plg_")

    principal = store.authenticate(raw)
    assert principal is not None
    assert principal.user_id == "analyst1"
    assert principal.can_use_model("local-llama")
    assert not principal.can_use_model("azure-gpt4o")

    # Listing keys never returns plaintext or hash
    listed = store.list_keys()
    assert len(listed) == 1
    assert "key_hash" not in listed[0]
    assert "api_key" not in listed[0]

    assert store.revoke_key(kid)
    assert store.authenticate(raw) is None
