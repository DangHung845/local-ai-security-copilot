# RAG question set

`rag_qa.jsonl` contains 90 question-only prompts in Vietnamese and English. It includes questions about the OWASP material already in the knowledge base and man pages for Nmap, Suricata, iptables, Wireshark/TShark, Linux networking tools, system logs, SSH, OpenSSL, and curl.

Each JSON Lines record contains only an `id`, `language`, and `question`. There are no reference answers or expected-source labels in the test set. Use it as an input set: submit the questions to `/api/v1/chat` with RAG enabled, then compare with the same model and settings without RAG. Score outputs separately for factual support, useful source citations, abstention when the knowledge base lacks evidence, and latency. Review source coverage manually against the retrieved passages; retain the model, configuration, and knowledge-base revision alongside any reported results.

This is an initial manually authored question set, not a statistically representative benchmark. The source corpus and questions should be reviewed and expanded before using results as thesis claims.
