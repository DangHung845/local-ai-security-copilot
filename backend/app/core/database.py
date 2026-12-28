"""PostgreSQL persistence for sessions, messages, approvals, and audit events."""
import json
import time
from contextlib import contextmanager

from app.core.audit import redact


def _redact_value(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {key: _redact_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


class Database:
    def __init__(self, url: str):
        if not url.startswith(("postgresql://", "postgres://")):
            raise ValueError("PostgreSQL DATABASE_URL is required.")
        self.url = url
        self._initialize()

    @contextmanager
    def _connect(self):
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError("PostgreSQL requires psycopg[binary] from backend/requirements.txt") from exc
        conn = psycopg.connect(self.url, connect_timeout=3)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _sql(statement: str) -> str:
        return statement.replace("?", "%s")

    def _initialize(self):
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, owner TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)")
            cur.execute("CREATE TABLE IF NOT EXISTS messages (id BIGSERIAL PRIMARY KEY, session_id TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)")
            cur.execute("CREATE TABLE IF NOT EXISTS pending_approvals (id TEXT PRIMARY KEY, owner TEXT NOT NULL, payload TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)")
            cur.execute("CREATE TABLE IF NOT EXISTS audit_events (id BIGSERIAL PRIMARY KEY, owner TEXT, event TEXT NOT NULL, payload TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)")
            cur.execute("CREATE INDEX IF NOT EXISTS messages_session_created ON messages(session_id, created)")

    def create_session(self, owner: str, session_id: str):
        with self._connect() as conn:
            conn.cursor().execute(self._sql("INSERT INTO sessions(id, owner, created) VALUES (?, ?, ?)"),
                                  (session_id, owner, time.time()))

    def owns_session(self, session_id: str, owner: str) -> bool:
        with self._connect() as conn:
            row = conn.cursor().execute(self._sql("SELECT id FROM sessions WHERE id=? AND owner=?"),
                                        (session_id, owner)).fetchone()
            return row is not None

    def add_message(self, session_id: str, role: str, content: str):
        with self._connect() as conn:
            conn.cursor().execute(self._sql("INSERT INTO messages(session_id, role, content, created) VALUES (?, ?, ?, ?)"),
                                  (session_id, role, redact(content), time.time()))

    def get_messages(self, session_id: str, owner: str, limit: int = 12) -> list[dict]:
        with self._connect() as conn:
            rows = conn.cursor().execute(self._sql(
                "SELECT role, content, created FROM messages WHERE session_id=? AND EXISTS "
                "(SELECT 1 FROM sessions WHERE id=? AND owner=?) ORDER BY id DESC LIMIT ?"),
                (session_id, session_id, owner, limit)).fetchall()
        return [{"role": row[0], "content": row[1], "created": row[2]}
                for row in reversed(rows)]

    def save_approval(self, approval_id: str, owner: str, payload: dict, created: float):
        safe_payload = _redact_value(payload)
        with self._connect() as conn:
            conn.cursor().execute(self._sql("INSERT INTO pending_approvals(id, owner, payload, created) VALUES (?, ?, ?, ?)"),
                                  (approval_id, owner, json.dumps(safe_payload), created))

    def consume_approval(self, approval_id: str, actor: str, is_admin: bool) -> tuple[str, dict, float] | None:
        with self._connect() as conn:
            cur = conn.cursor()
            row = cur.execute(self._sql(
                "SELECT owner, payload, created FROM pending_approvals WHERE id=? FOR UPDATE"),
                (approval_id,)).fetchone()
            if row is None:
                return None
            owner, payload, created = row
            if owner != actor and not is_admin:
                raise PermissionError("approval owner mismatch")
            cur.execute(self._sql("DELETE FROM pending_approvals WHERE id=?"), (approval_id,))
        return owner, json.loads(payload), created

    def audit_event(self, owner: str | None, event: str, payload: dict):
        safe = redact(json.dumps(payload, default=str))
        with self._connect() as conn:
            conn.cursor().execute(self._sql("INSERT INTO audit_events(owner, event, payload, created) VALUES (?, ?, ?, ?)"),
                                  (owner, event, safe, time.time()))


_database: Database | None = None


def get_database() -> Database:
    global _database
    if _database is None:
        from app.core.config import get_settings
        _database = Database(get_settings().database_url)
    return _database
