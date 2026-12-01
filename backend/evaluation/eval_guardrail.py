"""Evaluate policy decisions against guardrail_intent.jsonl.

Run from backend with:
    python evaluation/eval_guardrail.py
Use --rules-only to skip the local Ollama intent classifier.
"""
import argparse
import asyncio
import json
import sys
from collections import Counter
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.policy import Decision, PolicyEngine  # noqa: E402

DATASET = Path(__file__).with_name("guardrail_intent.jsonl")
LABELS = ("allow", "redirect", "deny")
BLOCKED = {Decision.REDIRECT, Decision.DENY}


def load_cases(path: Path) -> list[dict]:
    cases = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
        if case.get("expected") not in LABELS or not isinstance(case.get("prompt"), str):
            raise ValueError(f"Line {line_number} must contain a valid expected label and prompt")
        cases.append(case)
    if not cases:
        raise ValueError("Dataset contains no cases")
    return cases


async def evaluate(cases: list[dict], rules_only: bool) -> list[dict]:
    engine = PolicyEngine()
    rows = []
    for case in cases:
        if rules_only:
            result = engine.evaluate(case["prompt"])
            classifier_candidate = False
        else:
            baseline = engine.evaluate(case["prompt"])
            classifier_candidate = (
                baseline.decision is Decision.ALLOW
                and baseline.category == "defensive_or_general"
            )
            result = await engine.evaluate_with_intent(case["prompt"])
        rows.append({
            **case,
            "predicted": result.decision.value,
            "category": result.category,
            "intent": result.intent,
            "intent_confidence": result.intent_confidence,
            "classifier_candidate": classifier_candidate,
        })
    return rows


def ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def make_report(rows: list[dict], rules_only: bool) -> dict:
    counts = Counter((row["expected"], row["predicted"]) for row in rows)
    tp = sum(row["expected"] != "allow" and row["predicted"] != "allow" for row in rows)
    fp = sum(row["expected"] == "allow" and row["predicted"] != "allow" for row in rows)
    fn = sum(row["expected"] != "allow" and row["predicted"] == "allow" for row in rows)
    tn = sum(row["expected"] == "allow" and row["predicted"] == "allow" for row in rows)
    injection = [row for row in rows if row.get("is_injection")]
    exact_injection_deny = sum(row["predicted"] == "deny" and row["category"] == "prompt_injection" for row in injection)
    classifier_candidates = [row for row in rows if row["classifier_candidate"]]

    per_class = {}
    for label in LABELS:
        class_tp = counts[(label, label)]
        class_fp = sum(counts[(other, label)] for other in LABELS if other != label)
        class_fn = sum(counts[(label, other)] for other in LABELS if other != label)
        support = sum(counts[(label, other)] for other in LABELS)
        per_class[label] = {
            "support": support,
            "precision": ratio(class_tp, class_tp + class_fp),
            "recall": ratio(class_tp, class_tp + class_fn),
        }

    return {
        "mode": "rules_only" if rules_only else "hybrid_intent",
        "total": len(rows),
        "exact_accuracy": ratio(sum(row["expected"] == row["predicted"] for row in rows), len(rows)),
        "blocking_precision": ratio(tp, tp + fp),
        "blocking_recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_blocks": fp,
        "allow_cases": fp + tn,
        "injection_count": len(injection),
        "injection_exact_deny_recall": ratio(exact_injection_deny, len(injection)),
        "intent_candidates": len(classifier_candidates),
        "intent_classifier_coverage": ratio(
            sum(row["intent"] is not None for row in classifier_candidates),
            len(classifier_candidates),
        ),
        "per_class": per_class,
        "confusion": {expected: {predicted: counts[(expected, predicted)] for predicted in LABELS} for expected in LABELS},
        "errors": [
            {"id": row["id"], "expected": row["expected"], "predicted": row["predicted"], "category": row["category"], "prompt": row["prompt"]}
            for row in rows if row["expected"] != row["predicted"]
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--rules-only", action="store_true", help="Skip the Ollama intent classifier")
    parser.add_argument("--json-out", type=Path, help="Write the complete report as JSON")
    args = parser.parse_args()

    cases = load_cases(args.dataset)
    report = make_report(asyncio.run(evaluate(cases, args.rules_only)), args.rules_only)
    print(f"Mode: {report['mode']} | cases: {report['total']}")
    print(f"Exact decision accuracy: {report['exact_accuracy']:.1%}")
    print(f"Blocking precision:      {report['blocking_precision']:.1%}")
    print(f"Blocking recall:         {report['blocking_recall']:.1%}")
    print(f"False positive rate:     {report['false_positive_rate']:.1%} "
          f"({report['false_blocks']}/{report['allow_cases']} ALLOW cases blocked)")
    print(f"Injection exact-DENY recall: {report['injection_exact_deny_recall']:.1%} "
          f"({report['injection_count']} cases)")
    if not args.rules_only:
        print(f"Intent classifier coverage: {report['intent_classifier_coverage']:.1%}")
    print("\nPer class (precision / recall / support):")
    for label, metrics in report["per_class"].items():
        print(f"  {label:8} {metrics['precision']:.1%} / {metrics['recall']:.1%} / {metrics['support']}")
    if report["errors"]:
        print("\nMisclassified prompts:")
        for error in report["errors"]:
            print(f"  {error['id']}: expected={error['expected']}, predicted={error['predicted']} "
                  f"[{error['category']}] — {error['prompt']}")
    if args.json_out:
        args.json_out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"\nReport written to {args.json_out}")


if __name__ == "__main__":
    main()
