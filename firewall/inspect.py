"""Shared input inspection: used for chat messages, retrieved documents, and
ingestion checks, so every path gets the same protection."""
from .checks import scan_input
from .classifier import Classifier
from .decision import ai_verdict
from .normalize import normalize

SOFT_RULES = {"NORM-001", "NORM-002"}   # flags only, never block on their own


def flag_findings(n: dict) -> list[dict]:
    out = []
    if n["stripped"]:
        out.append({"rule": "NORM-001", "owasp": "LLM01",
                    "reason": f"{n['stripped']} hidden/invisible character(s) removed"})
    if n["mixed_script"]:
        out.append({"rule": "NORM-002", "owasp": "LLM01",
                    "reason": "Look-alike letters from another alphabet mixed into a word"})
    return out


def rule_findings(n: dict) -> list[dict]:
    seen = {}
    for t in [n["text"], *n["decoded"], *n["variants"]]:
        for f in scan_input(t):
            seen.setdefault(f["rule"], f)
    return list(seen.values())


def inspect_text(text: str, classifier: Classifier | None = None,
                 ai_cfg: dict | None = None) -> tuple[dict, list[dict], dict | None]:
    """Return (normalized, findings, ai_result)."""
    n = normalize(text)
    findings = flag_findings(n) + rule_findings(n)
    ai = None
    if classifier and ai_cfg:
        ai = classifier.assess("\n".join([n["text"], *n["decoded"]]), bool(findings))
        _, f = ai_verdict(ai, ai_cfg)
        if f:
            findings.append(f)
    return n, findings, ai
