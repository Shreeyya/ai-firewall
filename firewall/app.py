"""AI firewall: an inspecting proxy in front of any LLM backend.

Request flow:
 identity -> rate limit -> normalize -> fast rules -> [AI classifier, advisory]
 -> decision engine -> backend -> policy check on tool calls (OPA)
 -> output scan -> tamper-evident log
Every request produces exactly one hash-chained log record explaining why.
"""
import time
import uuid
from collections import defaultdict, deque

import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .audit_log import AuditLog
from .backends import make_backend
from .checks import scan_input, scan_output
from .classifier import Classifier
from .decision import ai_verdict, rules_verdict
from .normalize import normalize
from .policy import OpaPolicy, extract_tool_calls


def create_app(config_path: str = "config.yaml", backend=None,
               classifier=None, policy=None) -> FastAPI:
    cfg = yaml.safe_load(open(config_path))
    backend = backend or make_backend(cfg["backend"])
    layers = cfg["layers"]
    ai_cfg = layers["ai_classifier"]
    if classifier is None and ai_cfg["enabled"]:
        classifier = Classifier(ai_cfg)
    pol_cfg = cfg["policy"]
    if policy is None and pol_cfg["enabled"]:
        policy = OpaPolicy(pol_cfg["url"], pol_cfg["timeout_seconds"], pol_cfg["fail_closed"])
    keys = cfg["identity"]["api_keys"]
    unknown_role = cfg["identity"]["unknown_role"]
    rpm = cfg["rate_limit"]["requests_per_minute"]
    audit = AuditLog(cfg["audit_log"]["file"], cfg["audit_log"].get("ship_url"))
    hits: dict[str, deque] = defaultdict(deque)
    app = FastAPI(title="AI Firewall")

    def blocked(rid, status, stage, record):
        record.update(decision="block", stage=stage)
        audit.write(record)
        return JSONResponse(status_code=status, content={"error": {
            "type": "blocked_by_firewall", "stage": stage,
            "rules": [f["rule"] for f in record["findings"]], "request_id": rid}})

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        rid = uuid.uuid4().hex[:12]
        api_key = request.headers.get("x-api-key")
        client = api_key or request.client.host
        # identity comes from the firewall's own key table, never from client claims
        ident = keys.get(api_key) or {"user": "anonymous", "role": unknown_role}
        user = {"id": ident["user"], "role": ident["role"]}
        record = {"ts": time.time(), "request_id": rid, "client": client,
                  "user": user["id"], "role": user["role"],
                  "decision": "allow", "findings": []}

        # 1. rate limit (LLM10)
        now, window = time.time(), hits[client]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= rpm:
            record["findings"].append({"rule": "RL-001", "owasp": "LLM10",
                                       "reason": "Rate limit exceeded"})
            return blocked(rid, 429, "rate_limit", record)
        window.append(now)

        body = await request.json()
        messages = body.get("messages", [])

        # 2. normalize + 3. fast rules (user/tool content only)
        texts = []
        for m in messages:
            if m.get("role") == "assistant":
                continue
            n = normalize(m.get("content", ""))
            if n["stripped"]:
                record["findings"].append({"rule": "NORM-001", "owasp": "LLM01",
                    "reason": f"{n['stripped']} hidden/invisible character(s) removed"})
            for t in [n["text"], *n["decoded"]]:
                record["findings"] += scan_input(t)
                texts.append(t)
            m["content"] = n["text"]  # backend only ever sees cleaned text

        stage = rules_verdict(record["findings"], layers)
        if stage:
            return blocked(rid, 403, stage, record)

        # 4. AI classifier (advisory) -> decision engine decides
        if classifier:
            ai = classifier.assess("\n".join(texts), bool(record["findings"]))
            record["ai"] = ai
            action, finding = ai_verdict(ai, ai_cfg)
            if finding:
                record["findings"].append(finding)
            if action == "block" and ai_cfg["mode"] == "block":
                return blocked(rid, 403, "ai_classifier", record)

        # 5. backend
        msg = backend.complete(messages, body.get("tools"))
        reply, tool_calls = msg["content"], msg["tool_calls"]

        # 6. policy check on what the model wants to DO (LLM06)
        if tool_calls and policy:
            try:
                calls = extract_tool_calls(tool_calls)
            except ValueError:
                record["findings"].append({"rule": "POL-003", "owasp": "LLM06",
                    "reason": "Tool call arguments could not be parsed"})
                return blocked(rid, 403, "policy", record)
            record["tools"] = [c["name"] for c in calls]
            verdict = policy.decide(user, calls)
            if not verdict["allow"]:
                if verdict["error"]:
                    record["findings"].append({"rule": "POL-002", "owasp": "LLM06",
                        "reason": f"Policy engine error: {verdict['error']} (failing closed)"})
                for why in verdict["reasons"]:
                    record["findings"].append({"rule": "POL-001", "owasp": "LLM06", "reason": why})
                if pol_cfg["mode"] == "block":
                    return blocked(rid, 403, "policy", record)

        # 7. output scan (LLM02, LLM05, LLM07)
        reply, out_findings = scan_output(reply, layers["output_scan"].get("system_prompt_marker"))
        record["findings"] += out_findings
        if any(f["rule"] == "OUT-SYSPROMPT" for f in out_findings) \
                and layers["output_scan"]["mode"] == "block":
            return blocked(rid, 403, "output_scan", record)
        if any(f["rule"].startswith("OUT-") for f in out_findings):
            record["decision"] = "redact"

        audit.write(record)
        message = {"role": "assistant", "content": reply}
        if tool_calls:
            message["tool_calls"] = tool_calls
        return {"id": f"chatcmpl-{rid}", "object": "chat.completion",
                "choices": [{"index": 0, "message": message,
                             "finish_reason": "tool_calls" if tool_calls else "stop"}],
                "firewall": {"request_id": rid, "decision": record["decision"],
                             "user": user["id"], "role": user["role"],
                             "findings": record["findings"]}}

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    return app
