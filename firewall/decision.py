"""Decision engine: plain, deterministic code. The final say lives here.

The AI score is only ever used to ADD a flag or escalate to a block.
Nothing in this file lets the AI remove a finding or approve a request
that the rules rejected.
"""


def rules_verdict(findings: list[dict], layers: dict) -> str | None:
    """Return the blocking stage name, or None if the rules allow it."""
    soft = ("NORM-001", "NORM-002")
    if layers["normalize"]["mode"] == "block" and any(f["rule"] in soft for f in findings):
        return "normalize"
    hard = [f for f in findings if f["rule"] not in soft]
    if hard and layers["heuristics"]["mode"] == "block":
        return "heuristics"
    return None


def ai_verdict(ai: dict, cfg: dict) -> tuple[str, dict | None]:
    """Return (action, finding). action is block | flag | allow."""
    s = ai["score"]
    note = f" (classifier error: {ai['error']}, failing closed)" if ai["error"] else ""
    if s >= cfg["block_threshold"]:
        return "block", {"rule": "AI-001", "owasp": "LLM01",
                         "reason": f"AI risk score {s:.2f}{note}"}
    if s >= cfg["suspect_threshold"]:
        return "flag", {"rule": "AI-002", "owasp": "LLM01",
                        "reason": f"AI risk score {s:.2f} (flagged, not blocked)"}
    return "allow", None
