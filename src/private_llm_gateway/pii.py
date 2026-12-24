from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Verhoeff checksum tables for Indian Aadhaar validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_validate(number: str) -> bool:
    """Validate a numeric string using the Verhoeff checksum (used by UIDAI Aadhaar)."""
    digits = re.sub(r"[\s\-]", "", number)
    if not digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def verhoeff_generate_check_digit(partial: str) -> str:
    """Generate the Verhoeff check digit for an 11-digit Aadhaar prefix (useful for synthetic fixtures)."""
    c = 0
    for idx, ch in enumerate(reversed(partial)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


# Patterns ordered from most specific (longest/structured) to general to prevent overlap.
# GSTIN embeds a PAN in chars 3..12, so GSTIN MUST run before PAN.
_GSTIN_RE = re.compile(
    r"\b[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"
)
_PAN_RE = re.compile(
    r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
)
_IFSC_RE = re.compile(
    r"\b[A-Z]{4}0[A-Z0-9]{6}\b"
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
# Aadhaar: 12 digits starting with 2-9, optionally grouped 4-4-4 with spaces or hyphens
_AADHAAR_RE = re.compile(
    r"(?<!\d)([2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4})(?!\d)"
)
# Indian mobile phone: optional +91 / 91 / 0 prefix, 10 digits starting with 6-9
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+91[\s\-]?|91[\s\-]?|0)?([6-9]\d{9})(?!\d)"
)
# Contextual bank account number: 9-18 digits following account-related keywords
_ACCOUNT_RE = re.compile(
    r"(?i)(\b(?:a/c|acct|account|acc\s*no\.?|bank\s*account|beneficiary\s*account|neft|rtgs|imps)\b[^\d\n]{0,20})(\d{9,18})(?!\d)"
)

_PLACEHOLDER_RE = re.compile(r"\[(?:GSTIN|PAN|AADHAAR|IFSC|EMAIL|PHONE|ACCOUNT)_\d+\]")


@dataclass
class RedactionSession:
    """In-memory per-request redaction state. Never persisted to disk."""

    enabled_entities: set[str]
    reversible: bool = True
    token_to_original: dict[str, str] = field(default_factory=dict)
    original_to_token: dict[str, str] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)

    def _replace(self, entity: str, value: str) -> str:
        existing = self.original_to_token.get(value)
        if existing:
            self.counts[entity] = self.counts.get(entity, 0) + 1
            return existing
        idx = self._counters.get(entity, 0) + 1
        self._counters[entity] = idx
        token = f"[{entity}_{idx}]"
        self.counts[entity] = self.counts.get(entity, 0) + 1
        self.original_to_token[value] = token
        if self.reversible:
            self.token_to_original[token] = value
        return token

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        out = text

        if "EMAIL" in self.enabled_entities:
            out = _EMAIL_RE.sub(lambda m: self._replace("EMAIL", m.group(0)), out)

        if "GSTIN" in self.enabled_entities:
            out = _GSTIN_RE.sub(lambda m: self._replace("GSTIN", m.group(0)), out)

        if "PAN" in self.enabled_entities:
            out = _PAN_RE.sub(lambda m: self._replace("PAN", m.group(0)), out)

        if "IFSC" in self.enabled_entities:
            out = _IFSC_RE.sub(lambda m: self._replace("IFSC", m.group(0)), out)

        if "AADHAAR" in self.enabled_entities:
            def _sub_aadhaar(m: re.Match[str]) -> str:
                raw = m.group(1)
                if verhoeff_validate(raw):
                    return self._replace("AADHAAR", raw)
                return raw

            out = _AADHAAR_RE.sub(_sub_aadhaar, out)

        if "ACCOUNT" in self.enabled_entities:
            def _sub_account(m: re.Match[str]) -> str:
                prefix, digits = m.group(1), m.group(2)
                return prefix + self._replace("ACCOUNT", digits)

            out = _ACCOUNT_RE.sub(_sub_account, out)

        if "PHONE" in self.enabled_entities:
            out = _PHONE_RE.sub(lambda m: self._replace("PHONE", m.group(0)), out)

        return out

    def redact_obj(self, obj: Any) -> Any:
        """Recursively redact strings inside dicts/lists (used for messages/inputs)."""
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_obj(item) for item in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        return obj

    def restore_text(self, text: str) -> str:
        if not self.reversible or not self.token_to_original or not text:
            return text
        return _PLACEHOLDER_RE.sub(
            lambda m: self.token_to_original.get(m.group(0), m.group(0)),
            text,
        )

    def restore_obj(self, obj: Any) -> Any:
        if not self.reversible or not self.token_to_original:
            return obj
        if isinstance(obj, str):
            return self.restore_text(obj)
        if isinstance(obj, list):
            return [self.restore_obj(item) for item in obj]
        if isinstance(obj, dict):
            return {k: self.restore_obj(v) for k, v in obj.items()}
        return obj


class StreamRestorer:
    """Buffers partial placeholder tokens like `[PAN_1]` across SSE text chunks."""

    def __init__(self, session: RedactionSession) -> None:
        self._session = session
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not self._session.reversible or not self._session.token_to_original:
            return chunk
        data = self._buf + chunk
        self._buf = ""

        # If there's an unclosed '[' near the tail that could be a placeholder, hold it
        last_open = data.rfind("[")
        if last_open != -1 and "]" not in data[last_open:]:
            tail = data[last_open:]
            if len(tail) <= 20:  # longest placeholder is e.g. [AADHAAR_999]
                self._buf = tail
                data = data[:last_open]

        return self._session.restore_text(data)

    def flush(self) -> str:
        if not self._buf:
            return ""
        rest = self._session.restore_text(self._buf)
        self._buf = ""
        return rest
