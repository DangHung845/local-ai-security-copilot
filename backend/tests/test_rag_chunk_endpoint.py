import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi import HTTPException  # noqa: E402

from app.api.routes import chat as chat_module  # noqa: E402
from app.api.routes import rag  # noqa: E402
from app.rag.chunker import Chunk  # noqa: E402


def _retriever():
    c = Chunk("a.md#0", "a.md", "Title", "nội dung", "trusted")
    return SimpleNamespace(store=SimpleNamespace(chunks=[c], by_id={"a.md#0": 0}))


def test_chunk_found(monkeypatch):
    monkeypatch.setattr(chat_module, "get_retriever", _retriever)
    r = asyncio.run(rag.rag_chunk(id="a.md#0"))
    assert r == {"chunk_id": "a.md#0", "source": "a.md", "heading": "Title", "text": "nội dung"}


def test_chunk_unknown_and_unavailable(monkeypatch):
    monkeypatch.setattr(chat_module, "get_retriever", _retriever)
    with pytest.raises(HTTPException) as e:
        asyncio.run(rag.rag_chunk(id="x"))
    assert e.value.status_code == 404
    monkeypatch.setattr(chat_module, "get_retriever", lambda: None)
    with pytest.raises(HTTPException) as e:
        asyncio.run(rag.rag_chunk(id="a.md#0"))
    assert e.value.status_code == 503
