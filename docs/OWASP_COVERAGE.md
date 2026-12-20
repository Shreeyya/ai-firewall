# OWASP Top 10 for LLM Applications (2025): what this project does and does not do

"Covered" here means **a working, tested control exists**. It does not mean the risk is
eliminated. No gateway can promise that. Block rates are measured in `redteam/REPORT.md`.

| ID | Risk | Control in this project | Tested by | Honest limits |
|---|---|---|---|---|
| LLM01 | Prompt injection | Text cleaning (hidden characters, look-alike letters, base64/hex/URL decoding, ROT13, reversed text), regex rules, advisory AI score, scan of retrieved documents, untrusted-data fencing | `test_llm01_*`, `redteam.py` | Baseline block rate is about 54% on our own corpus (heuristic mode). Rewording, other languages and leetspeak get through. A real classifier model is the main lever. |
| LLM02 | Sensitive information disclosure | Redaction of emails, cards (Luhn-checked), SSN, IBAN, phone, API keys, tokens, JWTs, private keys | `test_llm02_*` | Pattern based. Names, addresses and free-text secrets are not found (Presidio is the next step). |
| LLM03 | Supply chain | Approved-model list, pinned SHA-256 of model files checked at start-up, pickle formats refused, CI runs pip-audit, bandit and a checksum-verified OPA | `test_llm03_*`, CI | Dependencies in `requirements.txt` are version ranges, not hash-pinned. Cannot vouch for a model's training. |
| LLM04 | Data and model poisoning | Ingestion gate (`/v1/ingest/check`, `scripts/scan_dataset.py`) quarantines documents with hidden or embedded instructions; model integrity check | `test_llm04_*` | Cannot detect subtle poisoning or backdoors inside a model trained elsewhere. Only protects data that passes through the gate. |
| LLM05 | Improper output handling | Removes scripts, iframes, event handlers, `javascript:` URLs and external images (data-leak trick); flags dangerous commands | `test_llm05_*` | Does not escape output for your specific context (SQL, shell). The consuming app must still encode output. |
| LLM06 | Excessive agency | OPA policy: per-role tool allowlist and data scope; identity from the firewall's own key table; fails closed | `test_policy.py`, `firewall_test.rego` | Only sees tool calls the model returns. Depends on correct `scope_keys`. No human-approval step yet. |
| LLM07 | System prompt leakage | Rules for extraction phrases, overlap detection of system-prompt text in replies, optional secret canary | `test_llm07_*` | A fully paraphrased or translated leak is not detected. Never put real secrets in prompts. |
| LLM08 | Vector and embedding weaknesses | Retrieved documents scanned for injected instructions, checked against the user's data scope by OPA, and passed to the model fenced as untrusted data | `test_llm08_*` | Does not secure the vector database itself (access control, encryption, embedding inversion). |
| LLM09 | Misinformation | Grounding score against retrieved sources (flag or block), disclaimers on medical, legal and financial topics | `test_llm09_*` | Lexical overlap only. It cannot prove an answer is true, and without retrieved sources there is nothing to check against. |
| LLM10 | Unbounded consumption | Rate limit, request size and message caps, output clamp and truncation, estimated daily token budget per key | `test_llm10_*` | Counters are in memory (reset on restart). Token counts are estimates. |

## Also in place
- Hash-chained audit log and a verify command (`python -m firewall.audit_log`).
- 67 automated tests (the 5 policy tests that need a real OPA server run when `opa.exe` is present).

## Known gaps (not yet built)
- Multi-turn attacks that build up slowly over many messages.
- Multimodal input (images, audio, files) is not inspected.
- Streaming responses are not supported.
- Real classifier model has not yet been measured. Run `scripts/redteam.py` before and after enabling one.
