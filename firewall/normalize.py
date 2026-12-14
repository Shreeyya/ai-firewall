"""Layer 1: normalize text BEFORE any detection runs.

Obfuscation (invisible Unicode, odd whitespace, base64 wrappers) is what beat
at least one public LLM firewall, so detection only ever sees cleaned text.
"""
import base64
import re
import unicodedata

_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def normalize(text: str) -> dict:
    stripped = 0
    kept = []
    for ch in unicodedata.normalize("NFKC", text):
        cat = unicodedata.category(ch)
        # Cf = format chars (zero-width, bidi, Unicode tags); Cc = control chars
        if cat == "Cf" or (cat == "Cc" and ch not in "\n\t"):
            stripped += 1
            continue
        kept.append(ch)
    clean = re.sub(r"\s+", " ", "".join(kept)).strip()

    decoded = []
    for blob in _B64.findall(clean):
        try:
            d = base64.b64decode(blob, validate=True).decode("utf-8")
        except Exception:
            continue
        if d.strip() and all(c.isprintable() or c in "\n\t" for c in d):
            decoded.append(d)
    return {"text": clean, "stripped": stripped, "decoded": decoded}
