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
    pytest -q                              # 61 pass, +6 more when opa.exe is in the folder
    uvicorn main:app --port 8000           # leave running
    python scripts/try_it.py               # in a second terminal
    python -m firewall.audit_log decisions.jsonl   # verify the log chain

## OWASP LLM Top 10 coverage
See `docs/OWASP_COVERAGE.md` for each risk, its control, its test, and its honest limits.
Measured block and false-positive rates: `python scripts/redteam.py` writes `redteam/REPORT.md`.

## Extra API features
- `retrieved_context`: send `[{"doc_id","owner","text"}]` with a chat request. Documents are scanned,
  checked against the user's data scope, then given to the model fenced as untrusted data.
- `POST /v1/ingest/check`: scan documents before they enter a knowledge base (admin role).
- `scripts/scan_dataset.py`: scan a dataset file before training or indexing.
- `scripts/verify_supply_chain.py`: verify pinned model hashes.

## Policy layer (OPA): who may do what, on whose data
The firewall checks the tool calls the model asks to make against a policy.
- `policy/data.json`  roles, allowed tools, data scope (edit this to change rules)
- `policy/firewall.rego`  the logic;  `policy/firewall_test.rego`  its own tests
- Identity comes from the API keys in `config.yaml` (demo keys only), never from client claims.
- Fails closed: if OPA is down or answers oddly, the tool call is denied.

Setup (Windows): download `opa_windows_amd64.exe` from
https://github.com/open-policy-agent/opa/releases , rename it `opa.exe`, put it in
this folder (it is git-ignored), then:
    .\opa.exe test policy -v              # policy unit tests
    .\opa.exe run --server policy         # leave running (port 8181)
    python scripts/try_policy.py           # demo, with the firewall also running

## Request flow
identity -> rate limit (LLM10) -> normalize (hidden Unicode, base64) -> fast rules
(LLM01/02/06/07) -> AI classifier (advisory) -> decision engine -> backend
-> policy check on tool calls (LLM06) -> output scan (LLM02/05/07) -> hash-chained log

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
- [ ] Presidio replaces regex redaction (names, addresses)
- [ ] Real classifier model (Llama Guard) and a before/after red-team run
- [ ] Multi-turn attack detection
- [ ] Dockerfile + compose; egress deny-by-default
- [ ] OpenSearch / Wazuh / Grafana logging and alerts
- [ ] Honeytokens (Canarytokens) for credential-probing alerts
- [ ] garak / promptfoo red-team run, publish bypass rates
