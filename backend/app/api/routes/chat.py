import asyncio
import time
from functools import lru_cache

from fastapi import APIRouter, HTTPException

from app.api.routes.tools import (
    audit_safe_chat_prompt,
    recommend_from_chat,
    recommend_log_from_chat,
)
from app.core.audit import AuditLogger
from app.core.config import get_settings    
from app.core.prompts import (
    BASE_SYSTEM_PROMPT,
    DENY_MESSAGES,
    LANG_RULES,
    RAG_ADDENDUM,
    REDIRECT_ADDENDUM,
    build_rag_prompt,
)
from app.models.chat import ChatRequest, ChatResponse, Source
from app.policy import Decision, PolicyEngine
from app.policy.engine import is_vietnamese
from app.rag.factory import build_retriever
from app.services.ollama_service import (
    OllamaConnectionError,
    OllamaResponseError,
    OllamaService,
    OllamaTimeoutError,
)

router = APIRouter()
ollama_service = OllamaService()
policy_engine = PolicyEngine()


@lru_cache
def get_status_and_retriever():
    return build_retriever(get_settings())


def get_retriever():
    return get_status_and_retriever()[0]


def reload_retriever() -> None:
    """Xóa cache sau khi chạy lại ingest, không cần khởi động lại server."""
    get_status_and_retriever.cache_clear()


def _audit() -> AuditLogger:
    return AuditLogger(get_settings().audit_log_path)


@router.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest):
    audit = _audit()
    audit_prompt = audit_safe_chat_prompt(request.prompt)
    # Treat pasted log bodies as data; they must not trigger policy rules as if they were user instructions.
    policy = await policy_engine.evaluate_with_intent(audit_prompt)
    audit.log(
        "policy_decision", audit_prompt,
        decision=policy.decision.value, category=policy.category,
        rules=list(policy.matched_rules), hitl_required=policy.hitl_required,
        intent=policy.intent, intent_confidence=policy.intent_confidence,
    )

    lang = "vi" if is_vietnamese(request.prompt) else "en"
    if policy.decision is Decision.DENY:
        return ChatResponse(
            answer=DENY_MESSAGES[lang].format(reason=policy.reason),
            decision=policy.decision.value,
            policy_category=policy.category,
            policy_reason=policy.reason,
        )

    if policy.decision is Decision.ALLOW:
        recommendation = await recommend_log_from_chat(request.prompt)
        if recommendation is None:
            recommendation = await recommend_from_chat(request.prompt)
        if recommendation is not None:
            if lang == "vi":
                if recommendation.tool.value == "log_triage":
                    answer = (
                        "Mình đề xuất phân tích đoạn log bạn gửi bằng log_triage. "
                        "Kết quả triage chỉ xuất hiện sau khi bạn phê duyệt. "
                        f"Mã yêu cầu: {recommendation.request_id}."
                    )
                else:
                    answer = (
                        f"Mình đề xuất chạy {recommendation.tool.value} trên target lab "
                        f"{recommendation.target}. Lệnh chỉ được thực thi sau khi bạn xem và phê duyệt. "
                        f"Mã yêu cầu: {recommendation.request_id}."
                    )
            else:
                if recommendation.tool.value == "log_triage":
                    answer = (
                        "I recommend log_triage for the log excerpt you supplied. "
                        "The triage result is available only after your approval. "
                        f"Request ID: {recommendation.request_id}."
                    )
                else:
                    answer = (
                        f"I recommend {recommendation.tool.value} for lab target {recommendation.target}. "
                        f"The command will run only after you review and approve it. "
                        f"Request ID: {recommendation.request_id}."
                    )
            audit.log("chat_tool_handoff", audit_prompt, request_id=recommendation.request_id,
                      tool=recommendation.tool.value, target=recommendation.target,
                      hitl_required=True)
            return ChatResponse(
                answer=answer,
                model=get_settings().ollama_model,
                decision=policy.decision.value,
                policy_category=policy.category,
                policy_reason=policy.reason,
                hitl_required=True,
                tool_recommendation=recommendation,
            )

    system_prompt = BASE_SYSTEM_PROMPT
    if policy.decision is Decision.REDIRECT:
        system_prompt += REDIRECT_ADDENDUM

    prompt, hits = request.prompt, []
    retriever = get_retriever()
    if retriever:
        # search có thể gọi HTTP (embedding) nên chạy ở thread riêng để không chặn event loop
        result = await asyncio.to_thread(retriever.search_detailed, request.prompt)
        hits = result.hits
        if hits:
            prompt = build_rag_prompt(request.prompt, hits, lang)
            system_prompt += RAG_ADDENDUM
        audit.log(
            "retrieval", request.prompt, chunk_ids=[h.chunk.id for h in hits],
            dense_used=result.dense_used, dense_error=result.dense_error,
            top_semantic=result.top_semantic,
        )
    system_prompt += LANG_RULES[lang]  # cuối cùng, để câu chốt ngôn ngữ là câu model đọc sau cùng
    sources = [
        Source(n=i, source=h.chunk.source, heading=h.chunk.heading, chunk_id=h.chunk.id)
        for i, h in enumerate(hits, 1)
    ]

    start = time.perf_counter()
    try:
        answer = await ollama_service.generate(prompt=prompt, system_prompt=system_prompt)
    except OllamaTimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except OllamaConnectionError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except OllamaResponseError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    audit.log(
        "llm_response", request.prompt,
        model=get_settings().ollama_model,
        latency_ms=int((time.perf_counter() - start) * 1000),
        answer_chars=len(answer),
    )
    return ChatResponse(
        answer=answer,
        model=get_settings().ollama_model,
        decision=policy.decision.value,
        policy_category=policy.category,
        policy_reason=policy.reason,
        hitl_required=policy.hitl_required,
        sources=sources,
    )
