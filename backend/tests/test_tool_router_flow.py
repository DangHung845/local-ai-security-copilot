from types import SimpleNamespace as NS
import asyncio

import pytest
from fastapi import HTTPException

from app.api.routes import chat as chat_route
from app.api.routes import tools as tools_route
from app.models.chat import ChatRequest
from app.policy import Decision
from app.services.llm_service import LLMConnectionError, LLMResponseError, LLMTimeoutError


def test_tool_intent_does_not_match_conceptual_nmap_question():
    assert not tools_route.should_offer_tool("nmap là gì?")
    assert tools_route.should_offer_tool("scan target 192.0.2.10")
    assert tools_route.should_offer_tool("phân tích log: Failed password for root from 192.0.2.2")


def _prepare_chat(monkeypatch, response, events):
    async def policy(_):
        return NS(decision=Decision.ALLOW, category="safe", reason="allowed", matched_rules=[],
                  hitl_required=False, intent="educational", intent_confidence=0.9)
    monkeypatch.setattr(chat_route.policy_engine, "evaluate_with_intent", policy)
    monkeypatch.setattr(chat_route, "get_retriever", lambda: None)
    monkeypatch.setattr(chat_route, "_audit", lambda: NS(log=lambda event, *_a, **kw: events.append((event, kw))))
    async def model(**_kwargs):
        if isinstance(response, Exception):
            raise response
        return response
    monkeypatch.setattr(chat_route, "generate_tool_aware_chat", model)


def test_rejected_tool_call_falls_back_to_text_and_audits(monkeypatch):
    events = []
    _prepare_chat(monkeypatch, NS(content="Nmap maps networks.", tool_calls=[{"name": "nmap_service_scan", "args": {}}]), events)
    async def reject(*_args, **_kwargs):
        raise HTTPException(403, "not allowed")
    monkeypatch.setattr(chat_route, "recommend_after_llm", reject)
    result = asyncio.run(chat_route.chat(ChatRequest(prompt="nmap là gì?")))
    assert result.answer == "Nmap maps networks."
    assert not result.hitl_required
    assert any(event == "tool_call_rejected" for event, _ in events)


@pytest.mark.parametrize("error, status", [
    (LLMTimeoutError("timeout"), 504),
    (LLMConnectionError("offline"), 503),
    (LLMResponseError("bad response"), 502),
])
def test_chat_preserves_llm_error_status(monkeypatch, error, status):
    _prepare_chat(monkeypatch, error, [])
    with pytest.raises(HTTPException) as raised:
        asyncio.run(chat_route.chat(ChatRequest(prompt="Explain a firewall.")))
    assert raised.value.status_code == status


def test_chat_generation_skips_tools_and_manuals_for_unrelated_prompt(monkeypatch):
    calls = {}
    async def capture(prompt, system, selected, *, allow_tool_calls=True):
        calls.update(prompt=prompt, system=system, tools=selected, enabled=allow_tool_calls)
        return NS(content="Answer", tool_calls=[])
    monkeypatch.setattr(tools_route.llm_service, "generate_chat_with_tools", capture)
    monkeypatch.setattr(tools_route, "_manual_context", lambda *_: pytest.fail("manual loaded for general question"))
    asyncio.run(tools_route.generate_tool_aware_chat("nmap là gì?", "base", allow_tool_calls=True))
    assert calls["tools"] is None and not calls["enabled"]
    assert calls["system"] == "base"


def test_eval_rag_disables_tool_routing(monkeypatch):
    from evaluation import eval_rag_qa

    captured = {}
    def fake_request(url, payload, timeout):
        captured.update(url=url, payload=payload)
        return {"answer": "ok", "sources": [], "model": "test", "decision": "allow"}
    monkeypatch.setattr(eval_rag_qa, "request_json", fake_request)
    eval_rag_qa.call_rag("http://app", "What is Nmap?", 10)
    assert captured["payload"]["tool_routing_enabled"] is False


def test_eval_baseline_uses_shared_llm_adapter(monkeypatch):
    from app.services.llm_service import LLMService
    from evaluation import eval_rag_qa

    captured = {}
    async def fake_generate(self, prompt, system_prompt=None, **kwargs):
        captured.update(model=self.model_name, base_url=self.base_url, num_ctx=self.num_ctx,
                        prompt=prompt, system=system_prompt, kwargs=kwargs)
        return "baseline"
    monkeypatch.setattr(LLMService, "generate", fake_generate)
    answer, sources, _ = eval_rag_qa.call_baseline("http://ollama", "test-model", "What is Nmap?", 12, 4096)
    assert answer == "baseline" and sources == []
    assert captured["model"] == "test-model" and captured["base_url"] == "http://ollama"
    assert captured["num_ctx"] == 4096
