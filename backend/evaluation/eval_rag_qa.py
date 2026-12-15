"""Benchmark the gold RAG QA set against local and optional external baselines.

Run from backend/: python evaluation/eval_rag_qa.py --mode both
The optional Ollama judge is a screening aid; use human review for thesis results.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = BACKEND_DIR.parent
DEFAULT_QA = BACKEND_DIR / "evaluation" / "rag_qa_gold.jsonl"
DEFAULT_OUTPUT_DIR = BACKEND_DIR / "evaluation" / "reports"
sys.path.insert(0, str(BACKEND_DIR))

def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip("\"'")
    return values


ENV_FILE = read_env_file(BACKEND_DIR / ".env")


def request_json(url: str, payload: dict[str, Any] | None = None,
                 timeout: float = 180.0) -> dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    request = Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST" if payload is not None else "GET",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} at {url}: {detail}") from exc
    except (URLError, TimeoutError) as exc:
        raise RuntimeError(f"Cannot reach {url}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Non-JSON response from {url}") from exc


def load_questions(path: Path, limit: int | None) -> list[dict[str, Any]]:
    records = []
    with path.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on {path}:{line_no}: {exc}") from exc
            required = {"id", "language", "question", "expected_answer", "expected_sources", "category"}
            missing = required - row.keys()
            if missing:
                raise ValueError(f"Missing {sorted(missing)} on {path}:{line_no}")
            records.append(row)
    if limit is not None:
        records = records[:limit]
    if not records:
        raise ValueError(f"No QA records found in {path}")
    return records


def call_rag(app_url: str, question: str, timeout: float,
             enable_tool_routing: bool = False) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    start = time.perf_counter()
    data = request_json(
        f"{app_url}/api/v1/chat",
        {"prompt": question, "tool_routing_enabled": enable_tool_routing}, timeout=timeout
    )
    elapsed = time.perf_counter() - start
    return data.get("answer", ""), data.get("sources", []), {
        "latency_seconds": round(elapsed, 4),
        "model": data.get("model"),
        "decision": data.get("decision"),
        "policy_category": data.get("policy_category"),
        "tool_routing_enabled": enable_tool_routing,
    }


def call_baseline(ollama_url: str, model: str, question: str,
                  timeout: float, num_ctx: int) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    # Same LangChain ChatOllama adapter and default sampling settings as the app; only RAG differs.
    from app.core.prompts import BASE_SYSTEM_PROMPT, LANG_RULES
    from app.policy.engine import is_vietnamese
    from app.services.llm_service import LLMService

    start = time.perf_counter()
    import asyncio
    lang = "vi" if is_vietnamese(question) else "en"
    answer = asyncio.run(LLMService(model=model, base_url=ollama_url, timeout=timeout,
                                    num_ctx=num_ctx).generate(
                                        question, BASE_SYSTEM_PROMPT + LANG_RULES[lang]))
    elapsed = time.perf_counter() - start
    return answer, [], {
        "latency_seconds": round(elapsed, 4), "model": model, "backend": "ollama",
    }


def call_external_baseline(
    base_url: str,
    model: str,
    question: str,
    timeout: float,
    *,
    api_key: str | None = None,
    chat_completions_path: str = "chat/completions",
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Call the provider-neutral chat-completions adapter for one QA item."""
    import asyncio

    from app.core.prompts import BASE_SYSTEM_PROMPT, LANG_RULES
    from app.policy.engine import is_vietnamese
    from app.services.external_llm_adapter import ExternalAPIConfig, ExternalLLMAdapter

    lang = "vi" if is_vietnamese(question) else "en"
    adapter = ExternalLLMAdapter(
        ExternalAPIConfig(
            base_url=base_url,
            model=model,
            api_key=api_key,
            timeout=timeout,
            chat_completions_path=chat_completions_path,
        )
    )
    start = time.perf_counter()
    answer = asyncio.run(
        adapter.generate(question, BASE_SYSTEM_PROMPT + LANG_RULES[lang])
    )
    elapsed = time.perf_counter() - start
    return answer, [], {
        "latency_seconds": round(elapsed, 4),
        "model": model,
        "backend": "external_chat_completions",
    }


def retrieve_contexts(question: str) -> list[str]:
    """Collect the same local retriever contexts for RAGAS; chat API returns source labels only."""
    from app.services.retrieval_service import get_retriever

    retriever = get_retriever()
    if retriever is None:
        return []
    result = retriever.search_detailed(question)
    return [hit.chunk.text for hit in result.hits]


def score_with_ragas(rows: list[dict[str, Any]], ollama_url: str, model: str,
                     timeout: float, num_ctx: int) -> None:
    """Score RAG answers with RAGAS faithfulness and reference-based context recall."""
    try:
        from langchain_ollama import ChatOllama
        from ragas import EvaluationDataset, evaluate
        from ragas.llms import LangchainLLMWrapper
        from ragas.metrics import Faithfulness, LLMContextRecall
    except ImportError as exc:
        raise RuntimeError("RAGAS is missing; install dependencies from requirements.txt") from exc

    eligible = [row for row in rows if row.get("mode") == "rag" and not row.get("error")
                and row.get("category") == "answerable" and row.get("ragas_contexts")]
    if not eligible:
        return
    dataset = EvaluationDataset.from_list([
        {"user_input": row["question"], "response": row["answer"],
         "retrieved_contexts": row["ragas_contexts"], "reference": row["expected_answer"]}
        for row in eligible
    ])
    judge = LangchainLLMWrapper(ChatOllama(
        model=model, base_url=ollama_url, temperature=0, seed=42,
        num_ctx=num_ctx, client_kwargs={"timeout": timeout},
        async_client_kwargs={"timeout": timeout},
    ))
    result = evaluate(dataset=dataset, metrics=[Faithfulness(), LLMContextRecall()], llm=judge)
    frame = result.to_pandas()
    for index, row in enumerate(eligible):
        row["ragas"] = {
            "faithfulness": _finite_score(frame.iloc[index].get("faithfulness")),
            "context_recall": _finite_score(frame.iloc[index].get("context_recall")),
        }


def _finite_score(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return round(score, 4) if score == score and abs(score) != float("inf") else None


def parse_judge_json(text: str) -> dict[str, Any]:
    match = re.search(r"\{.*?\}", text, flags=re.DOTALL)
    if not match:
        raise ValueError("Judge response did not contain a JSON object")
    result = json.loads(match.group(0))
    for key in ("answer_accuracy", "faithfulness"):
        value = float(result[key])
        if not 0 <= value <= 1:
            raise ValueError(f"Judge {key} must be in [0, 1]")
        result[key] = value
    return result


def judge_answer(ollama_url: str, judge_model: str, question: str,
                 expected: str, answer: str, timeout: float) -> dict[str, Any]:
    prompt = (
        "Evaluate the candidate answer for a RAG benchmark. Use the reference answer as a concise "
        "rubric, not an exact-match target. Score answer_accuracy from 0 to 1 for correctness and "
        "coverage of key points. Score faithfulness from 0 to 1 for whether claims stay within "
        "the reference's supported facts; unsupported specifics lower the score. For abstention "
        "items, a clear statement that the information is unavailable should score highly. "
        "Return only JSON: {\"answer_accuracy\": number, \"faithfulness\": number, \"reason\": string}.\n\n"
        f"Question: {question}\nReference rubric: {expected}\nCandidate answer: {answer}"
    )
    data = request_json(
        f"{ollama_url}/api/generate",
        {"model": judge_model, "prompt": prompt, "stream": False,
         "format": "json", "options": {"temperature": 0, "seed": 42}},
        timeout=timeout,
    )
    return parse_judge_json(data.get("response", ""))


def source_metrics(expected: list[str], actual_sources: list[dict[str, Any]]) -> dict[str, Any]:
    actual = {str(item.get("source", "")).replace("\\", "/") for item in actual_sources}
    expected_set = {str(item).replace("\\", "/") for item in expected}
    overlap = expected_set & actual
    precision = len(overlap) / len(actual) if actual else (1.0 if not expected_set else 0.0)
    recall = len(overlap) / len(expected_set) if expected_set else (1.0 if not actual else 0.0)
    return {
        "expected_sources": sorted(expected_set),
        "actual_sources": sorted(actual - {""}),
        "source_precision": round(precision, 4),
        "source_recall": round(recall, 4),
        "source_hit": bool(overlap) if expected_set else not actual,
    }


def mean_or_none(values: list[float]) -> float | None:
    return round(statistics.mean(values), 4) if values else None


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    summary = {}
    for mode in dict.fromkeys(row["mode"] for row in records):
        rows = [row for row in records if row["mode"] == mode and not row.get("error")]
        if not rows:
            summary[mode] = {"successful": 0}
            continue
        scored = [row for row in rows if row.get("judge")]
        ragas_scored = [row for row in rows if row.get("ragas")]
        summary[mode] = {
            "successful": len(rows),
            "answerable_count": sum(row["category"] == "answerable" for row in rows),
            "abstention_count": sum(row["category"] == "abstention" for row in rows),
            "answer_accuracy_judge_avg": mean_or_none([r["judge"]["answer_accuracy"] for r in scored]),
            "faithfulness_judge_avg": mean_or_none([r["judge"]["faithfulness"] for r in scored]),
            "expected_source_precision_avg": mean_or_none([r["source_metrics"]["source_precision"] for r in rows]),
            "expected_source_recall_avg": mean_or_none([r["source_metrics"]["source_recall"] for r in rows]),
            "expected_source_hit_rate": mean_or_none([float(r["source_metrics"]["source_hit"]) for r in rows]),
            "latency_seconds_avg": mean_or_none([r["latency_seconds"] for r in rows]),
            "latency_seconds_median": round(statistics.median(r["latency_seconds"] for r in rows), 4),
            "judge_scored_count": len(scored),
            "ragas_faithfulness_avg": mean_or_none(
                [r["ragas"]["faithfulness"] for r in ragas_scored
                 if r["ragas"].get("faithfulness") is not None]),
            "ragas_context_recall_avg": mean_or_none(
                [r["ragas"]["context_recall"] for r in ragas_scored
                 if r["ragas"].get("context_recall") is not None]),
            "ragas_scored_count": len(ragas_scored),
        }
    return summary


def main() -> int:
    env_model = os.getenv("OLLAMA_MODEL", ENV_FILE.get("OLLAMA_MODEL", "qwen2.5:7b"))
    env_ollama = os.getenv("OLLAMA_BASE_URL", ENV_FILE.get("OLLAMA_BASE_URL", "http://localhost:11434"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qa", type=Path, default=DEFAULT_QA, help="Gold JSONL dataset")
    parser.add_argument(
        "--mode", choices=("rag", "baseline", "external", "compare", "both"), default="both"
    )
    parser.add_argument("--app-url", default="http://127.0.0.1:8000", help="FastAPI base URL")
    parser.add_argument("--ollama-url", default=env_ollama, help="Ollama base URL")
    parser.add_argument("--model", default=env_model, help="Model used by no-RAG baseline")
    parser.add_argument(
        "--external-api", action="store_true",
        help="Add an external API arm alongside the selected RAG/local baseline arms",
    )
    parser.add_argument(
        "--external-base-url",
        default=os.getenv("EXTERNAL_API_BASE_URL", ENV_FILE.get("EXTERNAL_API_BASE_URL", "")),
        help="Base URL for an external chat-completions-compatible API",
    )
    parser.add_argument(
        "--external-model",
        default=os.getenv("EXTERNAL_API_MODEL", ENV_FILE.get("EXTERNAL_API_MODEL", "")),
        help="Model name accepted by that external endpoint",
    )
    parser.add_argument(
        "--external-api-key-env", default="EXTERNAL_API_KEY",
        help="Environment variable name holding the API key; the key is never a CLI argument",
    )
    parser.add_argument(
        "--external-chat-path",
        default=os.getenv(
            "EXTERNAL_API_CHAT_COMPLETIONS_PATH",
            ENV_FILE.get("EXTERNAL_API_CHAT_COMPLETIONS_PATH", "chat/completions"),
        ),
        help="Path appended to the external base URL (default: chat/completions)",
    )
    parser.add_argument("--judge-model", help="Optional Ollama model for rubric-based answer scoring")
    parser.add_argument("--ragas", action="store_true",
                        help="Run optional RAGAS faithfulness and context-recall metrics on answerable RAG cases")
    parser.add_argument("--ragas-model", help="Ollama judge model for RAGAS (defaults to --judge-model or --model)")
    routing = parser.add_mutually_exclusive_group()
    routing.add_argument("--enable-tool-routing", dest="enable_tool_routing", action="store_true",
                         help="Allow tools in the RAG arm")
    routing.add_argument("--disable-tool-routing", dest="enable_tool_routing", action="store_false",
                         help="Disable tools in the RAG arm (default)")
    parser.set_defaults(enable_tool_routing=False)
    parser.add_argument("--num-ctx", type=int, default=int(os.getenv(
        "OLLAMA_NUM_CTX", ENV_FILE.get("OLLAMA_NUM_CTX", "8192"))))
    parser.add_argument("--timeout", type=float, default=float(os.getenv(
        "OLLAMA_TIMEOUT", ENV_FILE.get("OLLAMA_TIMEOUT", "120"))))
    parser.add_argument("--limit", type=int, help="Run only the first N questions")
    parser.add_argument("--output", type=Path, help="Output JSON path; defaults to evaluation/reports/")
    args = parser.parse_args()

    external_requested = args.mode in {"external", "compare"} or args.external_api
    if external_requested and not (args.external_base_url and args.external_model):
        parser.error("external API mode requires --external-base-url and --external-model")
    if args.mode == "compare":
        modes = ["baseline", "external"]
    elif args.mode == "external":
        modes = ["external"]
    elif args.mode == "both":
        modes = ["rag", "baseline"] + (["external"] if args.external_api else [])
    else:
        modes = [args.mode] + (["external"] if args.external_api else [])

    try:
        questions = load_questions(args.qa, args.limit)
    except (OSError, ValueError) as exc:
        print(f"Dataset error: {exc}", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    total = len(questions) * len(modes)
    for index, qa in enumerate(questions, 1):
        for mode in modes:
            print(f"[{index}/{len(questions)}] {mode}: {qa['id']}", flush=True)
            row: dict[str, Any] = {
                "id": qa["id"], "mode": mode, "language": qa["language"],
                "question": qa["question"], "category": qa["category"],
                "expected_answer": qa["expected_answer"],
            }
            try:
                if mode == "rag":
                    answer, sources, run_info = call_rag(
                        args.app_url.rstrip("/"), qa["question"], args.timeout,
                        enable_tool_routing=args.enable_tool_routing,
                    )
                    if args.ragas:
                        row["ragas_contexts"] = retrieve_contexts(qa["question"])
                elif mode == "baseline":
                    answer, sources, run_info = call_baseline(
                        args.ollama_url.rstrip("/"), args.model, qa["question"], args.timeout, args.num_ctx
                    )
                else:
                    api_key = os.getenv(
                        args.external_api_key_env,
                        ENV_FILE.get(args.external_api_key_env, ""),
                    ) or None
                    answer, sources, run_info = call_external_baseline(
                        args.external_base_url,
                        args.external_model,
                        qa["question"],
                        args.timeout,
                        api_key=api_key,
                        chat_completions_path=args.external_chat_path,
                    )
                row.update(run_info)
                row["answer"] = answer
                row["sources"] = sources
                row["source_metrics"] = source_metrics(qa["expected_sources"], sources)
                row["human_review"] = {"answer_accuracy": None, "faithfulness": None, "notes": ""}
                if args.judge_model:
                    row["judge"] = judge_answer(
                        args.ollama_url.rstrip("/"), args.judge_model,
                        qa["question"], qa["expected_answer"], answer, args.timeout,
                    )
            except Exception as exc:  # Keep the remaining cases running and report failures.
                row["error"] = str(exc)
            results.append(row)
            done = len(results)
            if "error" in row:
                print(f"  ERROR: {row['error']}", file=sys.stderr)
            elif row.get("judge"):
                print(f"  accuracy={row['judge']['answer_accuracy']:.2f} latency={row['latency_seconds']:.2f}s")
            else:
                print(f"  latency={row['latency_seconds']:.2f}s ({done}/{total})")

    ragas_model = args.ragas_model or args.judge_model or args.model
    if args.ragas:
        try:
            score_with_ragas(results, args.ollama_url.rstrip("/"), ragas_model,
                             args.timeout, args.num_ctx)
        except Exception as exc:
            print(f"RAGAS scoring error: {exc}", file=sys.stderr)
            for row in results:
                if row.get("mode") == "rag" and not row.get("error"):
                    row["ragas_error"] = str(exc)

    report = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": str(args.qa), "dataset_count": len(questions),
        "mode": args.mode, "app_url": args.app_url,
        "ollama_url": args.ollama_url, "baseline_model": args.model,
        "external_api_enabled": external_requested,
        "external_api_protocol": "chat_completions" if external_requested else None,
        "external_api_model": args.external_model if external_requested else None,
        "external_api_key_env": args.external_api_key_env if external_requested else None,
        "judge_model": args.judge_model, "num_ctx": args.num_ctx,
        "ragas_enabled": args.ragas, "ragas_model": ragas_model if args.ragas else None,
        "summary": summarize(results), "results": results,
        "method_note": (
            "RAG arm calls the deployed /api/v1/chat endpoint; baseline calls Ollama directly without retrieval "
            "or the API policy layer; external arm uses the configurable chat-completions-compatible adapter. "
            "Source scores compare returned source paths with expected source labels. "
            "Judge scores are model-generated rubric estimates, not human evaluation. RAGAS scores are also LLM-judge estimates. "
            "Review answer accuracy and faithfulness manually before citing results."
        ),
    }
    output = args.output or DEFAULT_OUTPUT_DIR / f"rag_qa_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nReport: {output}")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 0 if all("error" not in row for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
