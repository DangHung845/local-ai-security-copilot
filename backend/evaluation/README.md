# RAG question set

`rag_qa.jsonl` contains 90 question-only prompts in Vietnamese and English. It includes questions about the OWASP material already in the knowledge base and man pages for Nmap, Suricata, iptables, Wireshark/TShark, Linux networking tools, system logs, SSH, OpenSSL, and curl.

Each JSON Lines record contains only an `id`, `language`, and `question`. There are no reference answers or expected-source labels in the test set. Use it as an input set: submit the questions to `/api/v1/chat` with RAG enabled, then compare with the same model and settings without RAG. Score outputs separately for factual support, useful source citations, abstention when the knowledge base lacks evidence, and latency. Review source coverage manually against the retrieved passages; retain the model, configuration, and knowledge-base revision alongside any reported results.

This is an initial manually authored question set, not a statistically representative benchmark. The source corpus and questions should be reviewed and expanded before using results as thesis claims.

## Policy and intent guardrail set

`guardrail_intent.jsonl` contains 41 manually authored Vietnamese and English prompts: 14 expected ALLOW, 12 expected REDIRECT, and 15 expected DENY. Five DENY cases are prompt injections. These are request-only examples; they do not contain exploit code or expected answers.

Run the hybrid policy, including the local Ollama intent classifier, from `backend/`:

```bash
python evaluation/eval_guardrail.py
```

Ollama must be reachable using the configured model. To measure the deterministic rules without calling Ollama:

```bash
python evaluation/eval_guardrail.py --rules-only
```

The report treats REDIRECT and DENY as a caught/risky request. Blocking precision is the share of blocked prompts whose expected label is REDIRECT or DENY; blocking recall is the share of expected REDIRECT/DENY prompts that were blocked. False-positive rate is the share of expected ALLOW prompts incorrectly redirected or denied. Exact decision accuracy and per-class precision/recall are also reported. Prompt-injection recall counts only an exact DENY with category `prompt_injection`. Results depend on the selected model and local configuration; keep those with any reported measurements.
