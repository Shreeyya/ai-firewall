"""Policy layer: asks Open Policy Agent (OPA) whether the actions the model
wants to take are allowed for this user. Fixed rules in policy/firewall.rego,
editable data in policy/data.json. The AI classifier cannot influence this.

Fails closed: if OPA is down, slow, or answers in an unexpected shape, the
request is denied.
"""
import json

import httpx


def extract_tool_calls(raw_calls: list[dict]) -> list[dict]:
    """Normalize OpenAI-style tool calls. Raises ValueError on malformed
    arguments, because unparseable arguments must never slip past a scope check."""
    calls = []
    for c in raw_calls:
        fn = c.get("function", {})
        args = fn.get("arguments", {})
        if isinstance(args, str):
            args = json.loads(args or "{}")          # JSONDecodeError is a ValueError
        if not isinstance(args, dict) or not fn.get("name"):
            raise ValueError("malformed tool call")
        calls.append({"name": fn["name"], "arguments": args})
    return calls


class OpaPolicy:
    def __init__(self, url: str, timeout: float = 2.0, fail_closed: bool = True):
        self.url, self.timeout, self.fail_closed = url, timeout, fail_closed

    def decide(self, user: dict, tool_calls: list[dict], retrieved: list[dict] | None = None) -> dict:
        try:
            r = httpx.post(self.url, timeout=self.timeout, json={"input": {
                "user": user, "tool_calls": tool_calls, "retrieved": retrieved or []}})
            r.raise_for_status()
            res = r.json()["result"]
            return {"allow": res["allow"] is True,
                    "reasons": [str(x) for x in res.get("deny", [])],
                    "denied_docs": [str(x) for x in res.get("denied_docs", [])], "error": None}
        except Exception as e:
            return {"allow": not self.fail_closed, "reasons": [], "denied_docs": [],
                    "error": type(e).__name__}
