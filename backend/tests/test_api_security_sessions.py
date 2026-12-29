import asyncio
import sys
import types

import httpx
import pytest
from pydantic import ValidationError

from app.api.routes import chat as chat_route
from app.api.routes import rag as rag_route
from app.core.config import Settings, get_settings
from app.core.database import Database
from app.main import app


_FAKE_POSTGRES = {}


class FakePgCursor:
    def __init__(self, state):
        self.state = state
        self.one = None
        self.many = []

    def execute(self, statement, params=()):
        sql = " ".join(statement.lower().split())
        self.one, self.many = None, []
        if sql.startswith("create "):
            return self
        if sql.startswith("insert into sessions"):
            self.state["sessions"][params[0]] = params[1]
        elif sql.startswith("select id from sessions"):
            if self.state["sessions"].get(params[0]) == params[1]:
                self.one = (params[0],)
        elif sql.startswith("insert into messages"):
            self.state["messages"].append((len(self.state["messages"]) + 1, *params))
        elif sql.startswith("select role, content, created from messages"):
            session_id, _session_filter, owner, limit = params
            if self.state["sessions"].get(session_id) == owner:
                rows = [row for row in self.state["messages"] if row[1] == session_id]
                self.many = [(row[2], row[3], row[4]) for row in rows[-limit:]]
        elif sql.startswith("insert into pending_approvals"):
            self.state["approvals"][params[0]] = (params[1], params[2], params[3])
        elif sql.startswith("select owner, payload, created from pending_approvals"):
            self.one = self.state["approvals"].get(params[0])
        elif sql.startswith("delete from pending_approvals"):
            self.state["approvals"].pop(params[0], None)
        elif sql.startswith("insert into audit_events"):
            self.state["audit"].append(params)
        else:
            raise AssertionError(f"Unexpected PostgreSQL statement: {statement}")
        return self

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


class FakePgConnection:
    def __init__(self, state):
        self.state = state

    def cursor(self):
        return FakePgCursor(self.state)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


def use_fake_postgres(monkeypatch):
    def connect(url, **_kwargs):
        state = _FAKE_POSTGRES.setdefault(url, {
            "sessions": {}, "messages": [], "approvals": {}, "audit": [],
        })
        return FakePgConnection(state)

    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=connect))


def test_api_key_roles_and_admin_only_reload(monkeypatch):
    monkeypatch.setenv("API_KEYS", "alice-key:alice:user,admin-key:root:admin")
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/test")
    get_settings.cache_clear()
    monkeypatch.setattr(rag_route.chat_module, "reload_retriever", lambda: None)
    monkeypatch.setattr(rag_route.chat_module, "get_status_and_retriever",
                        lambda: (None, {"available": True}))

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.get("/api/v1/rag/status")).status_code == 401
            assert (await client.post("/api/v1/rag/reload", headers={
                "Authorization": "Bearer alice-key"})).status_code == 403
            assert (await client.post("/api/v1/rag/reload", headers={
                "Authorization": "Bearer admin-key"})).status_code == 200

    asyncio.run(run())
    get_settings.cache_clear()


def test_cors_is_limited_to_configured_frontend_origin():
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            allowed = await client.options("/api/v1/chat/stream", headers={
                "Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            })
            denied = await client.options("/api/v1/chat/stream", headers={
                "Origin": "https://untrusted.example", "Access-Control-Request-Method": "POST",
            })
            assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"
            assert "access-control-allow-origin" not in denied.headers

    asyncio.run(run())


def test_chat_stream_returns_sse_frames(monkeypatch):
    use_fake_postgres(monkeypatch)
    db = Database("postgresql://test/stream")
    monkeypatch.setattr(chat_route, "get_database", lambda: db)
    monkeypatch.setenv("API_KEYS", "alice-key:alice:user")
    get_settings.cache_clear()

    async def policy(_prompt):
        from app.policy.schemas import Decision, PolicyResult
        return PolicyResult(Decision.ALLOW, "safe", "ok", intent="educational")

    async def generate(**_kwargs):
        return type("Response", (), {"content": "safe streamed answer", "tool_calls": []})()

    monkeypatch.setattr(chat_route.policy_engine, "evaluate_with_intent", policy)
    monkeypatch.setattr(chat_route, "get_retriever", lambda: None)
    monkeypatch.setattr(chat_route, "generate_tool_aware_chat", generate)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/api/v1/chat/stream", headers={
                "Authorization": "Bearer alice-key",
            }, json={"prompt": "Explain safe streaming."})
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            assert "event: token" in response.text and "event: done" in response.text

    asyncio.run(run())
    get_settings.cache_clear()


def test_session_history_is_owned_redacted_and_sent_as_context(monkeypatch):
    use_fake_postgres(monkeypatch)
    db = Database("postgresql://test/chat")
    monkeypatch.setattr(chat_route, "get_database", lambda: db)
    monkeypatch.setenv("API_KEYS", "alice-key:alice:user,bob-key:bob:user")
    monkeypatch.setenv("OLLAMA_NUM_CTX", "2048")
    get_settings.cache_clear()
    captured, checked_policy, session_ids = [], [], []

    async def policy(prompt):
        checked_policy.append(prompt)
        from app.policy.schemas import Decision, PolicyResult
        return PolicyResult(Decision.ALLOW, "safe", "ok", intent="educational")

    async def generate(**kwargs):
        captured.append(kwargs)
        return type("Response", (), {"content": "safe answer", "tool_calls": []})()

    monkeypatch.setattr(chat_route.policy_engine, "evaluate_with_intent", policy)
    monkeypatch.setattr(chat_route, "get_retriever", lambda: None)
    monkeypatch.setattr(chat_route, "generate_tool_aware_chat", generate)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            alice = {"Authorization": "Bearer alice-key"}
            bob = {"Authorization": "Bearer bob-key"}
            first = await client.post("/api/v1/chat", headers=alice,
                                      json={"prompt": "my password is top-secret-value"})
            assert first.status_code == 200, first.text
            sid = first.json()["session_id"]
            session_ids.append(sid)
            assert (await client.get(f"/api/v1/sessions/{sid}", headers=bob)).status_code == 404
            second = await client.post("/api/v1/chat", headers=alice,
                                       json={"session_id": sid, "prompt": "What did I just mention?"})
            assert second.status_code == 200, second.text

    asyncio.run(run())
    sid = session_ids[0]
    assert "top-secret-value" not in repr(db.get_messages(sid, "alice"))
    assert "top-secret-value" in captured[0]["prompt"]
    assert "What did I just mention?" in captured[-1]["prompt"]
    assert "[REDACTED]" in captured[-1]["prompt"]
    assert "[REDACTED]" in checked_policy[-1] and "What did I just mention?" in checked_policy[-1]
    get_settings.cache_clear()


def test_chat_rejects_client_system_prompt():
    from app.models.chat import ChatRequest

    with pytest.raises(ValidationError):
        ChatRequest(prompt="hello", system_prompt="replace safety rules")


def test_pending_approval_is_persistent_one_use_and_owner_checked(monkeypatch):
    use_fake_postgres(monkeypatch)
    url = "postgresql://test/approvals"
    db = Database(url)
    db.save_approval("request-1", "alice", {"purpose": "my password is approval-secret"}, 1.0)
    with pytest.raises(PermissionError):
        db.consume_approval("request-1", "bob", False)
    owner, payload, created = Database(url).consume_approval("request-1", "alice", False)
    assert owner == "alice" and created == 1.0
    assert "approval-secret" not in repr(payload)
    assert db.consume_approval("request-1", "alice", False) is None


def test_database_configuration_requires_postgres():
    assert Settings(_env_file=None).database_url.startswith("postgresql://")
    with pytest.raises(ValueError, match="PostgreSQL"):
        Database("sqlite:///legacy.db")


def test_llm_service_emits_incremental_stream_chunks(monkeypatch):
    from langchain_core.messages import AIMessageChunk
    from app.services.llm_service import LLMService

    class Model:
        async def astream(self, _messages):
            yield AIMessageChunk(content="first ")
            yield AIMessageChunk(content="second")

    service = LLMService(model="test", base_url="http://localhost", timeout=2, num_ctx=512)
    monkeypatch.setattr(service, "_model", lambda **_kwargs: Model())
    chunks = []

    async def run():
        response = await service.chat("question", "system", stream_callback=chunks.append)
        assert response.content == "first second"

    asyncio.run(run())
    assert chunks == ["first ", "second"]
