"""Audit log dạng JSON Lines. Không ghi nguyên văn prompt có chứa secret."""
import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

_SECRET_PATTERNS = [
    re.compile(
        r"(?i)\b(?:my\s+)?(?:password|passwd|pwd|mật\s*khẩu|mat\s*khau|"
        r"api[_-]?key|secret|token)\b\s*(?::|=|\bis\b)\s*[^\s,;]+"
    ),
    re.compile(r"(?im)\b(?:authorization|proxy-authorization)\s*:\s*bearer\s+[^\s,;]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"),
    re.compile(r"(?i)(?:\b[a-z][a-z0-9+.-]*://)?[^/\s:@]+:[^/\s@]+@[^/\s]+"),
    re.compile(
        r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    ),
]
_lock = threading.Lock()


def redact(text: str) -> str:
    for rx in _SECRET_PATTERNS:
        text = rx.sub("[REDACTED]", text)
    return text


def _redact_fields(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {str(key): _redact_fields(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_fields(item) for item in value]
    return value


class AuditLogger:
    def __init__(self, path: str | Path, preview_chars: int = 200):
        self.path = Path(path)
        self.preview_chars = preview_chars

    def log(self, event: str, prompt: str, **fields) -> None:
        safe_prompt = redact(prompt)
        safe_fields = _redact_fields(fields)
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **safe_fields,
            "prompt_sha256": hashlib.sha256(safe_prompt.encode("utf-8")).hexdigest(),
            "prompt_preview": safe_prompt[: self.preview_chars],
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with _lock, self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass  # audit lỗi không được làm sập API; cân nhắc cảnh báo ở bản sau
        try:
            from app.core.database import get_database
            get_database().audit_event(None, event, record)
        except Exception:
            pass  # JSONL remains available if the database is temporarily unavailable.
