from private_llm_gateway.pii import (
    RedactionSession,
    StreamRestorer,
    verhoeff_generate_check_digit,
    verhoeff_validate,
)


def _make_synthetic_aadhaar(prefix11: str = "23456789012") -> str:
    return prefix11 + verhoeff_generate_check_digit(prefix11)


def test_verhoeff_validation():
    valid = _make_synthetic_aadhaar("34567890123")
    assert verhoeff_validate(valid)
    # Flip last digit -> must fail Verhoeff
    bad_last = str((int(valid[-1]) + 1) % 10)
    assert not verhoeff_validate(valid[:-1] + bad_last)


def test_indian_pii_redaction_and_reversal():
    aadhaar = _make_synthetic_aadhaar("23456789012")
    aadhaar_spaced = f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}"
    text = (
        f"Borrower PAN is ABCDE1234F, GSTIN 27ABCDE1234F1Z5, "
        f"Aadhaar {aadhaar_spaced}, phone +91-9876543210, "
        f"email founder@acme-demo.in, IFSC HDFC0001234, "
        f"and bank account 12345678901234."
    )

    session = RedactionSession(
        enabled_entities={"PAN", "AADHAAR", "GSTIN", "PHONE", "EMAIL", "IFSC", "ACCOUNT"},
        reversible=True,
    )
    redacted = session.redact_text(text)

    assert "ABCDE1234F" not in redacted
    assert "27ABCDE1234F1Z5" not in redacted
    assert aadhaar_spaced not in redacted
    assert "9876543210" not in redacted
    assert "founder@acme-demo.in" not in redacted
    assert "HDFC0001234" not in redacted
    assert "12345678901234" not in redacted

    assert "[GSTIN_1]" in redacted
    assert "[PAN_1]" in redacted
    assert "[AADHAAR_1]" in redacted
    assert "[PHONE_1]" in redacted
    assert "[EMAIL_1]" in redacted
    assert "[IFSC_1]" in redacted
    assert "[ACCOUNT_1]" in redacted

    # Reversible restore brings back exact originals
    restored = session.restore_text(redacted)
    assert restored == text


def test_invalid_verhoeff_12_digit_number_not_redacted_as_aadhaar():
    valid = _make_synthetic_aadhaar("45678901234")
    bad = valid[:-1] + str((int(valid[-1]) + 1) % 10)
    session = RedactionSession(enabled_entities={"AADHAAR"}, reversible=True)
    out = session.redact_text(f"Order ref {bad} vs Aadhaar {valid}")
    assert bad in out
    assert valid not in out
    assert "[AADHAAR_1]" in out


def test_non_reversible_session_keeps_placeholders():
    session = RedactionSession(enabled_entities={"PAN"}, reversible=False)
    redacted = session.redact_text("PAN: ABCDE1234F")
    assert redacted == "PAN: [PAN_1]"
    assert session.restore_text(redacted) == "PAN: [PAN_1]"


def test_stream_restorer_handles_split_placeholders():
    session = RedactionSession(enabled_entities={"PAN", "EMAIL"}, reversible=True)
    session.redact_text("Contact a@b.co with PAN ABCDE1234F")

    restorer = StreamRestorer(session)
    chunks = ["Hello ", "[EMA", "IL_1", "], your PAN ", "[PAN_", "1]", " is verified."]
    out = "".join(restorer.feed(c) for c in chunks) + restorer.flush()
    assert out == "Hello a@b.co, your PAN ABCDE1234F is verified."
