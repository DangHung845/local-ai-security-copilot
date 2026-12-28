import asyncio
import time

from fastapi import APIRouter, HTTPException

from app.api.routes.tools import audit_safe_chat_prompt, generate_tool_aware_chat, recommend_after_llm
from app.core.audit import AuditLogger
from app.core.config import get_settings    
from app.core.prompts import (
    BASE_SYSTEM_PROMPT,
    DENY_MESSAGES,
    LANG_RULES,
    RAG_ADDENDUM,
    REDIRECT_ADDENDUM,
    REDIRECT_NOTICES,
    REWRITE_NOTICES,
    build_rag_prompt,
)
from app.models.chat import ChatRequest, ChatResponse, Source
from app.policy import Decision, PolicyEngine
from app.policy.engine import is_vietnamese
from app.services.retrieval_service import get_retriever, get_status_and_retriever, reload_retriever
from app.services.llm_service import LLMConnectionError, LLMResponseError, LLMTimeoutError

router = APIRouter()
policy_engine = PolicyEngine()


def _audit() -> AuditLogger:
    return AuditLogger(get_settings().audit_log_path)


@router.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest):
    audit = _audit()
    audit_prompt = audit_safe_chat_prompt(request.prompt)
    # Policy inspects the full request, including text after a pasted-log marker.
    # Only audit storage uses the redacted version above.
    policy = await policy_engine.evaluate_with_intent(request.prompt)
    audit.log(
        "policy_decision", audit_prompt,
        decision=policy.decision.value, category=policy.category,
        rules=list(policy.matched_rules), hitl_required=policy.hitl_required,
        intent=policy.intent, intent_confidence=policy.intent_confidence,
        rewritten=bool(getattr(policy, "rewrite", None)),
    )

    lang = "vi" if is_vietnamese(request.prompt) else "en"
    policy_reason = (policy.reason_for(lang) if hasattr(policy, "reason_for")
                     else getattr(policy, "reason", None))
    if policy.decision is Decision.DENY:
        return ChatResponse(
            answer=DENY_MESSAGES[lang].format(reason=policy_reason),
            decision=policy.decision.value,
            policy_category=policy.category,
            policy_reason=policy_reason,
        )

    system_prompt = BASE_SYSTEM_PROMPT
    prompt, search_query, notice = request.prompt, audit_prompt, ""
    if policy.decision is Decision.REDIRECT:
        system_prompt += REDIRECT_ADDENDUM
        notice = REDIRECT_NOTICES[lang]
        rewrite = getattr(policy, "rewrite", None)
        if rewrite:  # model chỉ thấy câu hỏi phòng thủ, không thấy yêu cầu gốc
            prompt = search_query = rewrite
            notice += f"\n{REWRITE_NOTICES[lang]}\"{rewrite}\""
    question, hits = prompt, []
    retriever = get_retriever()
    if retriever:
        # search có thể gọi HTTP (embedding) nên chạy ở thread riêng để không chặn event loop
        result = await asyncio.to_thread(retriever.search_detailed, search_query)
        filter_result = policy_engine.filter_retrieved([hit.chunk for hit in result.hits])
        kept_ids = {chunk.id for chunk in filter_result.kept}
        hits = [hit for hit in result.hits if hit.chunk.id in kept_ids]
        audit.log(
            "retrieval_filter", audit_prompt,
            chunk_ids=[hit.chunk.id for hit in hits],
            dropped_chunks=[{"chunk_id": chunk_id, "reason": reason}
                            for chunk_id, reason in filter_result.dropped],
            flagged_chunk_ids=filter_result.flagged,
        )
        if hits:
            prompt = build_rag_prompt(question, hits, lang)
            system_prompt += RAG_ADDENDUM
        audit.log(
            "retrieval", audit_prompt, chunk_ids=[h.chunk.id for h in hits],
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
        response = await generate_tool_aware_chat(
            prompt=prompt,
            system_prompt=system_prompt,
            allow_tool_calls=(policy.decision is Decision.ALLOW
                              and request.tool_routing_enabled),
        )
    except (asyncio.TimeoutError, LLMTimeoutError) as exc:
        raise HTTPException(status_code=504, detail="Local model request timed out.") from exc
    except LLMConnectionError as exc:
        raise HTTPException(status_code=503, detail="Could not connect to the local model.") from exc
    except LLMResponseError as exc:
        raise HTTPException(status_code=502, detail="Local model returned an invalid response.") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Local model returned an invalid response.") from exc

    tool_calls = getattr(response, "tool_calls", [])
    if tool_calls:
        try:
            recommendation = await recommend_after_llm(request.prompt, tool_calls)
        except Exception as exc:
            rejected = exc.detail if isinstance(exc, HTTPException) else type(exc).__name__
            audit.log("tool_call_rejected", audit_prompt, reason=str(rejected),
                      status_code=exc.status_code if isinstance(exc, HTTPException) else None)
            answer = response.content
            if isinstance(answer, list):
                answer = "".join(part.get("text", "") if isinstance(part, dict) else str(part)
                                 for part in answer)
            if not isinstance(answer, str) or not answer.strip():
                answer = ("Mình chưa thể đề xuất công cụ cho yêu cầu này." if lang == "vi"
                          else "I couldn't create a safe tool recommendation for this request.")
            return ChatResponse(answer=answer, model=get_settings().ollama_model,
                                decision=policy.decision.value, policy_category=policy.category,
                                policy_reason=policy_reason, hitl_required=False, sources=sources)
        if lang == "vi":
            if recommendation.tool.value == "log_triage":
                answer = (
                    "Sau khi kiểm tra ngữ cảnh RAG, mình đề xuất log_triage cho đoạn log bạn gửi. "
                    "Chưa có công cụ nào chạy; cần bạn phê duyệt trước. "
                    f"Mã yêu cầu: {recommendation.request_id}."
                )
            else:
                answer = (
                    f"Sau khi kiểm tra ngữ cảnh RAG, mình đề xuất {recommendation.tool.value} "
                    f"trên target lab {recommendation.target}. Chưa có lệnh nào chạy; cần bạn phê duyệt. "
                    f"Mã yêu cầu: {recommendation.request_id}."
                )
        else:
            if recommendation.tool.value == "log_triage":
                answer = (
                    "After reviewing the RAG context, I recommend log_triage for the supplied log. "
                    "No tool has run; your approval is required. "
                    f"Request ID: {recommendation.request_id}."
                )
            else:
                answer = (
                    f"After reviewing the RAG context, I recommend {recommendation.tool.value} "
                    f"for lab target {recommendation.target}. No command has run; approval is required. "
                    f"Request ID: {recommendation.request_id}."
                )
        audit.log("chat_tool_handoff", audit_prompt, request_id=recommendation.request_id,
                  tool=recommendation.tool.value, target=recommendation.target,
                  hitl_required=True)
        audit.log("llm_tool_call", audit_prompt, model=get_settings().ollama_model,
                  latency_ms=int((time.perf_counter() - start) * 1000),
                  tool=recommendation.tool.value)
        return ChatResponse(
            answer=answer,
            model=get_settings().ollama_model,
            decision=policy.decision.value,
            policy_category=policy.category,
            policy_reason=policy_reason,
            hitl_required=True,
            sources=sources,
            tool_recommendation=recommendation,
        )

    answer = response.content
    if isinstance(answer, list):
        answer = "".join(
            part.get("text", "") if isinstance(part, dict) else str(part)
            for part in answer
        )
    if not isinstance(answer, str):
        raise HTTPException(status_code=502, detail="Local model returned an invalid response.")

    audit.log(
        "llm_response", audit_prompt,
        model=get_settings().ollama_model,
        latency_ms=int((time.perf_counter() - start) * 1000),
        answer_chars=len(answer),
    )
    if notice:
        answer = f"{notice}\n\n{answer}"
    return ChatResponse(
        answer=answer,
        model=get_settings().ollama_model,
        decision=policy.decision.value,
        policy_category=policy.category,
        policy_reason=policy_reason,
        hitl_required=policy.hitl_required,
        sources=sources,
    )
