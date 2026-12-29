import hashlib
import json

import pytest

from app.core.audit import AuditLogger, redact


@pytest.mark.parametrize("sample, secret", [
    ("my password is dont-log-this", "dont-log-this"),
    ("mật khẩu: khong-ghi-log", "khong-ghi-log"),
    ("Authorization: Bearer bearer-secret-value", "bearer-secret-value"),
    ("token ghp_123456789012345678901234567890123456", "ghp_123456789012345678901234567890123456"),
    ("connect https://alice:password123@db.example.test/private", "password123"),
])
def test_redact_common_secrets(sample, secret):
    assert secret not in redact(sample)
    assert "[REDACTED]" in redact(sample)


def test_redact_private_key_pem():
    pem = "-----BEGIN PRIVATE KEY-----\nprivate-key-material\n-----END PRIVATE KEY-----"
    result = redact(f"config={pem}")
    assert "private-key-material" not in result
    assert "[REDACTED]" in result


def test_audit_redacts_hash_preview_and_nested_purpose_fields(tmp_path):
    path = tmp_path / "audit.jsonl"
    raw_prompt = "my password is prompt-secret"
    logger = AuditLogger(path)
    logger.log(
        "tool_recommended", raw_prompt,
        purpose="mật khẩu: purpose-secret",
        details={"authorization": "Authorization: Bearer field-secret"},
    )

    record = json.loads(path.read_text(encoding="utf-8"))
    assert "prompt-secret" not in path.read_text(encoding="utf-8")
    assert "purpose-secret" not in path.read_text(encoding="utf-8")
    assert "field-secret" not in path.read_text(encoding="utf-8")
    assert record["prompt_sha256"] == hashlib.sha256(redact(raw_prompt).encode()).hexdigest()
    assert record["prompt_sha256"] != hashlib.sha256(raw_prompt.encode()).hexdigest()
    assert record["purpose"] == "[REDACTED]"
