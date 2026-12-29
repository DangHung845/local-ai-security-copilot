import pytest

from app.api.routes import chat as chat_route


class InMemoryChatDatabase:
    """Route-test double; persistence behavior is covered by fake psycopg tests."""

    def __init__(self):
        self.owners = {}
        self.messages = {}

    def create_session(self, owner, session_id):
        self.owners[session_id] = owner
        self.messages[session_id] = []

    def owns_session(self, session_id, owner):
        return self.owners.get(session_id) == owner

    def add_message(self, session_id, role, content):
        self.messages.setdefault(session_id, []).append({"role": role, "content": content})

    def get_messages(self, session_id, owner, limit=12):
        if not self.owns_session(session_id, owner):
            return []
        return self.messages.get(session_id, [])[-limit:]


@pytest.fixture(autouse=True)
def fake_database_for_route_unit_tests(monkeypatch):
    test_database = InMemoryChatDatabase()
    monkeypatch.setattr(chat_route, "get_database", lambda: test_database)
