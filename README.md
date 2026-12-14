# AI Firewall (open source LLM security gateway)

A web service that sits between your app and any LLM. It inspects every
message going in and every answer coming out. It exposes the same
OpenAI-style endpoint as the model, so an app only changes its base URL.

    App / agent  ->  [ AI FIREWALL ]  ->  LLM server (Ollama, vLLM, ...)
                       :8000                 :11434

## Run (Windows, in a VS Code terminal)
    py -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt
    pytest -q                              # 17 tests
    uvicorn main:app --port 8000           # leave running
    python scripts/try_it.py               # in a second terminal
    python -m firewall.audit_log decisions.jsonl   # verify the log chain

## Request flow
rate limit (LLM10) -> normalize (hidden Unicode, base64) -> fast rules
(LLM01/02/06/07) -> AI classifier (advisory) -> decision engine ->
backend -> output scan (redact PII/secrets, block leaks) -> hash-chained log

## AI inside a security tool: the rules
- Rules and policy code make the final decision. The AI only advises.
- The AI can raise risk or flag; it can never approve or unblock.
- It returns one number, is isolated, parsed strictly, and fails closed.
- Final AI score = max(cheap baseline, model score).

## Use a real model later
In `config.yaml`: set `backend.type: openai_compatible` (the LLM) and
`layers.ai_classifier.type: openai_compatible` (the classifier), pointing
`url` at Ollama / vLLM / llama.cpp. Set any layer `mode: log` to trial it.

## Tamper-evident log
Each record contains the hash of the previous one. Editing or deleting a
line breaks the chain. A local chain can be rewritten by someone who can
rewrite the whole file, so also set `audit_log.ship_url` to send records
to a separate collector the firewall cannot edit.

## Backlog
- [ ] OPA/Rego policy layer (per-role scope, tool allowlist) - LLM06
- [ ] Presidio replaces regex redaction
- [ ] Dockerfile + compose; egress deny-by-default
- [ ] OpenSearch / Wazuh / Grafana logging and alerts
- [ ] Honeytokens (Canarytokens) for credential-probing alerts
- [ ] garak / promptfoo red-team run, publish bypass rates
