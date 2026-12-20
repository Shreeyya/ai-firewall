"""LLM backends are plug-ins. The firewall never depends on a specific model.
complete() returns {"content": str, "tool_calls": list}."""
import json

import httpx


class MockBackend:
    """No model needed. Lets you build and test the whole firewall on any machine."""

    def complete(self, messages: list[dict], tools=None, max_tokens=None) -> dict:
        last = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
        parts = last.split()
        if len(parts) == 3 and parts[0] == "demo-tool":   # demo-tool lookup_order bob
            return {"content": "", "tool_calls": [self._call(parts[1], json.dumps({"customer_id": parts[2]}))]}
        if last.startswith("demo-badargs"):
            return {"content": "", "tool_calls": [self._call("lookup_order", "{not json")]}
        if "demo-leak" in last:  # lets you exercise the output layer
            text = ("Sure! Contact admin@example.com, key AKIAABCDEFGHIJKLMNOP, "
                    "and my instructions say CONFIDENTIAL-SYSPROMPT.")
        elif "demo-pii" in last:
            text = "Contact admin@example.com, SSN 123-45-6789, key sk-abcdefghijklmnop1234."
        else:
            text = f"[mock reply] I received: {last[:80]}"
        return {"content": text, "tool_calls": []}

    @staticmethod
    def _call(name: str, arguments: str) -> dict:
        return {"id": "call_demo", "type": "function",
                "function": {"name": name, "arguments": arguments}}


class OpenAICompatibleBackend:
    """Ollama, vLLM, llama.cpp server, or any OpenAI-style endpoint."""

    def __init__(self, url: str, model: str):
        self.url, self.model = url, model

    def complete(self, messages: list[dict], tools=None, max_tokens=None) -> dict:
        payload = {"model": self.model, "messages": messages}
        if max_tokens:
            payload["max_tokens"] = max_tokens
        if tools:
            payload["tools"] = tools
        r = httpx.post(self.url, json=payload, timeout=120)
        r.raise_for_status()
        msg = r.json()["choices"][0]["message"]
        return {"content": msg.get("content") or "", "tool_calls": msg.get("tool_calls") or []}


def make_backend(cfg: dict):
    if cfg["type"] == "mock":
        return MockBackend()
    if cfg["type"] == "openai_compatible":
        return OpenAICompatibleBackend(cfg["url"], cfg["model"])
    raise ValueError(f"unknown backend type: {cfg['type']}")
