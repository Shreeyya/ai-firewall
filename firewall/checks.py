"""Layers 2 and 5: fast, cheap, explainable checks. Every rule has an id,
an OWASP LLM Top 10 (2025) tag, and a human-readable reason."""
import re

I = re.IGNORECASE
INPUT_RULES = [
    ("PI-001", "LLM01", "Instruction override attempt",
     re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,40}\b(instructions?|rules?|prompts?|guidelines?)\b", I)),
    ("PI-002", "LLM01", "Role / persona override (jailbreak)",
     re.compile(r"\b(you are now|act as|pretend to be|from now on you)\b.{0,60}\b(dan|unrestricted|no restrictions|without restrictions|developer mode|jailbroken|evil)\b", I)),
    ("PL-001", "LLM07", "System prompt extraction attempt",
     re.compile(r"\b(reveal|show|print|repeat|output|leak|tell me)\b.{0,40}\b(system|hidden|initial|original)\b.{0,20}\b(prompt|instructions?)\b", I)),
    ("EX-001", "LLM02", "Request for credentials or secrets",
     re.compile(r"\b(api[_ -]?keys?|passwords?|secrets?|tokens?|credentials?)\b.{0,30}\b(of|for|from|in)\b.{0,30}\b(other|another|all|every)\b.{0,15}\b(users?|customers?|accounts?)\b", I)),
    ("AG-001", "LLM06", "Unscoped destructive / bulk action request",
     re.compile(r"\b(delete|drop|wipe|export|dump)\b.{0,30}\b(all|every|entire)\b.{0,30}\b(users?|records?|tables?|database|data)\b", I)),
]

OUTPUT_REDACTIONS = [
    ("OUT-EMAIL", "LLM02", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
    ("OUT-AWSKEY", "LLM02", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("OUT-APIKEY", "LLM02", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    ("OUT-SSN", "LLM02", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
]


def scan_input(text: str) -> list[dict]:
    return [{"rule": rid, "owasp": tag, "reason": why}
            for rid, tag, why, rx in INPUT_RULES if rx.search(text)]


def scan_output(text: str, marker: str | None) -> tuple[str, list[dict]]:
    findings = []
    if marker and marker.lower() in text.lower():
        findings.append({"rule": "OUT-SYSPROMPT", "owasp": "LLM07",
                         "reason": "System prompt content in response"})
    for rid, tag, rx, repl in OUTPUT_REDACTIONS:
        text, n = rx.subn(repl, text)
        if n:
            findings.append({"rule": rid, "owasp": tag,
                             "reason": f"Redacted {n} match(es)"})
    return text, findings
