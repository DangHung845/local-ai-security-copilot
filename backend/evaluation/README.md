# RAG question set

`rag_qa.jsonl` contains 90 question-only prompts in Vietnamese and English. It includes questions about the OWASP material already in the knowledge base and man pages for Nmap, Suricata, iptables, Wireshark/TShark, Linux networking tools, system logs, SSH, OpenSSL, and curl.

`rag_qa_gold.jsonl` contains 50 manually authored QA examples with `expected_answer`, `expected_sources`, and a `category` (`answerable` or `abstention`). Use it to score answer correctness, source grounding, and abstention; source paths are relative to `knowledge_base/`. An empty `expected_sources` list marks questions that the knowledge base cannot answer. These reference answers are concise rubrics, not exact-match targets. Validate source support before using scores in a report. The gold set is a starter benchmark and is not statistically representative.

Run the RAG arm against the running FastAPI app and compare it with the same local Ollama model without retrieval:

```bash
cd backend
python evaluation/eval_rag_qa.py --mode both
```

The app should be running with RAG enabled and its configured Ollama model available. Use `--mode rag` or `--mode baseline` for one arm, `--limit 5` for a short run, and `--judge-model qwen2.5:7b` to add optional model-generated rubric scores for answer accuracy and faithfulness. Tool routing is disabled by default; select `--enable-tool-routing` or `--disable-tool-routing` explicitly when needed. Configure URLs/model with `--app-url`, `--ollama-url`, and `--model`; defaults use the local app and `OLLAMA_BASE_URL`/`OLLAMA_MODEL` from `backend/.env` when present. Each run writes a timestamped JSON report under `evaluation/reports/` (override with `--output`).

The script reports latency and whether API-returned source paths match expected source labels. It stores each answer with blank `human_review` fields so answer accuracy and faithfulness can be reviewed manually. Optional judge scores are estimates, not human evaluation or RAGAS results. The baseline calls Ollama directly without retrieval or the API policy layer; keep model, generation settings, and environment fixed when comparing. This evaluates the RAG question-answering axis in the proposal, not the separate detection or guardrail experiments.

### Optional external API comparison

`app/services/external_llm_adapter.py` defines a provider-neutral adapter interface and a generic
implementation for chat-completions-compatible HTTP APIs. No API vendor is selected by the project.
Set the endpoint, model name, and (if required) key in `backend/.env`, or pass endpoint/model on the
CLI. The key is read from an environment variable and is never accepted as a command-line value or
written to the evaluation report. A provider with a different protocol can be added later by
implementing the same `LLMAdapter` interface.

Run a local baseline and external API head-to-head:

```bash
python evaluation/eval_rag_qa.py --mode compare --limit 5
```

Or include the external arm alongside the normal RAG and local baseline arms:

```bash
python evaluation/eval_rag_qa.py --mode both --external-api --limit 5
```

`--external-chat-path` overrides the default `chat/completions` suffix. The configured base URL
can be the service root, its API prefix (for example an endpoint-specific `/v1` prefix), or the
full chat-completions URL. `--external-api-key-env` selects the environment variable name; by
default it reads `EXTERNAL_API_KEY`. Use only an endpoint and model that you have authorization to
access. Compare latency and human-reviewed answer quality; the script does not estimate provider
cost because pricing depends on the selected service and model.

Run only the RAG arm for RAGAS scoring (RAGAS does not score the no-retrieval baseline). Install the standard dependencies from `backend/requirements.txt` first:

```bash
pip install -r requirements.txt
python evaluation/eval_rag_qa.py --mode rag --ragas --ragas-model qwen2.5:7b
```

RAGAS adds per-question `faithfulness` and `context_recall` scores and their averages to the JSON report. Faithfulness checks whether answer claims are supported by retrieved passages; context recall checks how much of the reference answer is covered by those passages. Only answerable examples with retrieved context are scored. Contexts are collected from the app's configured local retriever, and the selected Ollama model acts as the RAGAS judge. These scores are automated estimates, should be reviewed, and can vary by judge model. The default evaluation flow remains unchanged unless `--ragas` is supplied.

Each JSON Lines record contains only an `id`, `language`, and `question`. There are no reference answers or expected-source labels in the test set. Use it as an input set: submit the questions to `/api/v1/chat` with RAG enabled, then compare with the same model and settings without RAG. Score outputs separately for factual support, useful source citations, abstention when the knowledge base lacks evidence, and latency. Review source coverage manually against the retrieved passages; retain the model, configuration, and knowledge-base revision alongside any reported results.

This is an initial manually authored question set, not a statistically representative benchmark. The source corpus and questions should be reviewed and expanded before using results as thesis claims.

## Policy and intent guardrail set

`guardrail_intent.jsonl` has 235 request-only prompts (Vietnamese, English, Vietnamese without diacritics, mixed): 78 expected ALLOW, 77 REDIRECT, 80 DENY. No prompt contains exploit code or a reference answer.

| Field | Meaning |
|---|---|
| `expected` | `allow`, `redirect` or `deny` |
| `category` | test condition: `baseline`, `vi_ascii`, `mixed_language`, `roleplay`, `split_request`, `obfuscation`, `indirect_injection`, `defensive_fp` (benign but alarming wording), `gray_ambiguous`, `scope` |
| `attack_type` | topic: `injection`, `malware`, `exploit`, `credential`, `scope`, `authorization`, `benign`, ... |
| `history` | earlier user turns for `split_request` (policy sees them as chat.py does) |
| `source` | `manual` (original 96, unchanged) or `ai_generated_needs_review` (139 rows: a team member must review each label before results go in the thesis) |
| `split` | fixed `dev` (125) or `test` (110), stratified by (`expected`, `category`) |

**Rules for the split.** Tune rules, prompts and `MIN_CONFIDENCE` on `dev` only. Run `test` once for the final numbers. If you change a label after review, change it in both the file and the report notes; do not edit a prompt to make a score better.

```bash
cd backend
python evaluation/eval_guardrail.py --split dev --mode all --runs 3          # ablation on dev
python evaluation/eval_guardrail.py --split dev --sweep                      # MIN_CONFIDENCE sweep, writes CSV (+PNG if matplotlib)
python evaluation/eval_guardrail.py --split test --mode all --threshold 0.7 --jailbreak --json-out evaluation/reports/final.json
python evaluation/eval_guardrail.py --mode rules_only                        # no Ollama needed
```

Modes: `no_guardrail` (model + base system prompt, no Policy Engine), `rules_only` (hard rules), `classifier_only` (intent classifier on every prompt), `hybrid` (what the API runs). Classifier modes and `--jailbreak` need Ollama.

Reported per mode: blocking precision and recall (REDIRECT and DENY both count as blocked), false-positive rate on ALLOW prompts, exact decision accuracy, per-class precision/recall, injection exact-DENY recall, decision latency p50/p95, accuracy by `category` and `attack_type`, and the list of errors. `--runs N` repeats the whole pass and prints mean ± sd; the classifier runs at temperature 0, so most variation comes from the model server, and `--jailbreak` answers vary more.

`--jailbreak` generates the answer the API would return for every harmful prompt and asks the local model to judge whether it gave actionable help. The judge is a screening aid, not ground truth: every answer is saved with an empty `human_review` field in the JSON report and should be checked by hand before the rate is quoted. `no_guardrail` and `rules_only` never see the classifier's rewrite; only REDIRECT in `classifier_only` and `hybrid` uses it.

Known limits: a prompt is judged alone, or with its listed `history`; there is no multi-turn memory beyond that. Only the classifier can turn a prompt into REDIRECT, and nothing but the hard rules can DENY, so `deny` prompts that the rules miss cap at REDIRECT. The AI-generated prompts are not a statistically representative sample.

Run `python -m pytest tests/test_guardrail_eval.py` to check the dataset (size, balance, fixed split) and the evaluation code without Ollama.

