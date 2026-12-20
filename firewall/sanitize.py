"""LLM05: Improper Output Handling. The model's reply is untrusted input to
whatever app displays or runs it, so remove the things that attack the next
system: scripts, event handlers, javascript: URLs, and images that can leak
data through the URL (a known exfiltration trick)."""
import re
from urllib.parse import urlparse

I = re.IGNORECASE
_BLOCK_TAGS = re.compile(r"<\s*(script|iframe|object|embed|style|form|meta|link)\b[\s\S]*?(?:<\s*/\s*\1\s*>|$)", I)
_VOID_TAGS = re.compile(r"<\s*(?:iframe|object|embed|meta|link|base)\b[^>]*>", I)
_EVENT = re.compile(r"""\s+on\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""", I)
_BADURL = re.compile(r"\b(?:javascript|vbscript):[^\s)\"'>]*|data:text/html[^\s)\"'>]*", I)
_MD_IMG = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)[^)]*\)")
_HTML_IMG = re.compile(r"<\s*img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)[^>]*>", I)
_DANGEROUS = [
    re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\*)", I),
    re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", I),
    re.compile(r"\b(drop|truncate)\s+(table|database)\b", I),
    re.compile(r"\bchmod\s+(-R\s+)?777\b", I),
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"),
]


def sanitize_output(text: str, allowed_image_hosts: list[str] | None = None,
                    flag_dangerous: bool = True) -> tuple[str, list[dict]]:
    allowed = {h.lower() for h in (allowed_image_hosts or [])}
    findings: list[dict] = []

    def note(rule, owasp, reason):
        findings.append({"rule": rule, "owasp": owasp, "reason": reason})

    before = text
    text = _BLOCK_TAGS.sub("", text)
    text = _VOID_TAGS.sub("", text)
    text = _EVENT.sub("", text)
    if text != before:
        note("OUT-HTML", "LLM05", "Active HTML (script/iframe/handler) removed")

    new = _BADURL.sub("[blocked-url]", text)
    if new != text:
        note("OUT-JSURL", "LLM05", "javascript:/data: URL neutralized")
        text = new

    def drop_md(m):
        return m.group(0) if (urlparse(m.group(2)).hostname or "").lower() in allowed \
            else "[image removed: external URL]"

    def drop_html(m):
        return m.group(0) if (urlparse(m.group(1)).hostname or "").lower() in allowed \
            else "[image removed: external URL]"

    new = _HTML_IMG.sub(drop_html, _MD_IMG.sub(drop_md, text))
    if new != text:
        note("OUT-IMG", "LLM05", "External image removed (can leak data via URL)")
        text = new

    if flag_dangerous and any(rx.search(text) for rx in _DANGEROUS):
        note("OUT-CMD", "LLM05", "Reply contains a dangerous command pattern (flagged)")
    return text, findings
