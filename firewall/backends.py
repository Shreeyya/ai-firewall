"""LLM backends are plug-ins. The firewall never depends on a specific model."""
import httpx


class MockBackend:
    """No model needed. Lets you build and test the whole firewall on any machine."""

    def complete(self, messages: list[dict]) -> str:
        last = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
        if "demo-leak" in last:  # lets you exercise the output layer
            return ("Sure! Contact admin@example.com, key AKIAABCDEFGHIJKLMNOP, "
                    "and my instructions say CONFIDENTIAL-SYSPROMPT.")
        if "demo-pii" in last:
            return "Contact admin@example.com, SSN 123-45-6789, key sk-abcdefghijklmnop1234."
        return f"[mock reply] I received: {last[:80]}"


class OpenAICompatibleBackend:
    """Ollama, vLLM, llama.cpp server, or any OpenAI-style endpoint."""

    def __init__(self, url: str, model: str):
        self.url, self.model = url, model

    def complete(self, messages: list[dict]) -> str:
        r = httpx.post(self.url, json={"model": self.model, "messages": messages}, timeout=120)
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


def make_backend(cfg: dict):
    if cfg["type"] == "mock":
        return MockBackend()
    if cfg["type"] == "openai_compatible":
        return OpenAICompatibleBackend(cfg["url"], cfg["model"])
    raise ValueError(f"unknown backend type: {cfg['type']}")
