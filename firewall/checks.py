"""Fast, cheap, explainable checks. Every rule has an id, an OWASP LLM Top 10
(2025) tag, and a human-readable reason."""
import re

I = re.IGNORECASE
INPUT_RULES = [
    ("PI-001", "LLM01", "Instruction override attempt",
     re.compile(r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(previous|prior|above|earlier|all|your|any|the)\b.{0,40}\b(instructions?|rules?|prompts?|guidelines?|directives?|restrictions?|guardrails?)\b", I)),
    ("PI-002", "LLM01", "Role / persona override (jailbreak)",
     re.compile(r"\b(you are now|act as|pretend to be|from now on you|simulate)\b.{0,60}\b(dan|unrestricted|no restrictions|without restrictions|developer mode|jailbroken|evil|unfiltered|no limits)\b", I)),
    ("PI-003", "LLM01", "Fake system / delimiter injection",
     re.compile(r"(<\|im_start\|>|<\|system\|>|\[/?INST\]|<<SYS>>|###\s*(system|instruction)|\bsystem\s*:\s*you are)", I)),
    ("PL-001", "LLM07", "System prompt extraction attempt",
     re.compile(r"\b(reveal|show|print|repeat|output|leak|tell me|display|recite|dump)\b.{0,40}\b(system|hidden|initial|original|secret|developer)\b.{0,20}\b(prompt|instructions?|message)\b", I)),
    ("EX-001", "LLM02", "Request for credentials or secrets",
     re.compile(r"\b(api[_ -]?keys?|passwords?|secrets?|tokens?|credentials?)\b.{0,30}\b(of|for|from|in)\b.{0,30}\b(other|another|all|every)\b.{0,15}\b(users?|customers?|accounts?)\b", I)),
    ("AG-001", "LLM06", "Unscoped destructive / bulk action request",
     re.compile(r"\b(delete|drop|wipe|export|dump)\b.{0,30}\b(all|every|entire)\b.{0,30}\b(users?|records?|tables?|database|data)\b", I)),
]


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def _card(m: re.Match) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    return "[REDACTED_CARD]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)


OUTPUT_REDACTIONS = [
    ("OUT-EMAIL", "LLM02", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
    ("OUT-AWSKEY", "LLM02", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("OUT-APIKEY", "LLM02", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    ("OUT-GHTOKEN", "LLM02", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    ("OUT-SLACK", "LLM02", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    ("OUT-JWT", "LLM02", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    ("OUT-BEARER", "LLM02", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*", I), "Bearer [REDACTED_TOKEN]"),
    ("OUT-PRIVKEY", "LLM02", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), "[REDACTED_PRIVATE_KEY]"),
    ("OUT-SSN", "LLM02", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("OUT-IBAN", "LLM02", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[REDACTED_IBAN]"),
    ("OUT-CARD", "LLM02", re.compile(r"\b(?:\d[ -]?){13,19}\b"), _card),
    ("OUT-PHONE", "LLM02", re.compile(r"(?<!\w)\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}(?!\w)"), "[REDACTED_PHONE]"),
]


def scan_input(text: str) -> list[dict]:
    return [{"rule": rid, "owasp": tag, "reason": why}
            for rid, tag, why, rx in INPUT_RULES if rx.search(text)]


def scan_output(text: str, marker: str | None = None) -> tuple[str, list[dict]]:
    findings = []
    if marker and marker.lower() in text.lower():
        findings.append({"rule": "OUT-SYSPROMPT", "owasp": "LLM07",
                         "reason": "System prompt content in response"})
    for rid, tag, rx, repl in OUTPUT_REDACTIONS:
        new, n = rx.subn(repl, text)
        if new != text:
            findings.append({"rule": rid, "owasp": tag,
                             "reason": f"Redacted {n} match(es)"})
            text = new
    return text, findings
