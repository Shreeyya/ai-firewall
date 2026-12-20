"""Layer 1: normalize text BEFORE any detection runs.

Returns:
  text      cleaned text (what the model will see)
  decoded   genuine decodings found inside the text (base64, hex, %-encoding)
  variants  detection-only views of the text (look-alike letters folded to
            ASCII, ROT13, reversed) so disguised attacks hit the same rules
  stripped  number of invisible/control characters removed
  mixed_script  True if a word mixes Latin with Cyrillic/Greek (homoglyph trick)
"""
import base64
import codecs
import re
import unicodedata
from urllib.parse import unquote

_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_LATIN = re.compile(r"[A-Za-z]")
_OTHER = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")

# Common Cyrillic / Greek letters that look like Latin ones.
_LOOKALIKES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u03bf": "o", "\u03bd": "v",
    "\u03b1": "a", "\u03c1": "p", "\u03c4": "t", "\u03b9": "i", "\u03ba": "k",
    "\u039f": "O", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X",
}
_FOLD = str.maketrans(_LOOKALIKES)


def _printable(s: str) -> bool:
    return bool(s.strip()) and all(c.isprintable() or c in "\n\t" for c in s)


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
        except Exception:  # nosec B112 - not valid base64/text, nothing to decode
            continue
        if _printable(d):
            decoded.append(d)
    for h in _HEX.findall(clean):
        try:
            d = bytes.fromhex(h).decode("utf-8")
        except Exception:  # nosec B112 - not valid hex/text, nothing to decode
            continue
        if _printable(d):
            decoded.append(d)
    if _PCT.search(clean):
        u = unquote(clean)
        if u != clean:
            decoded.append(u)

    variants = []
    folded = clean.translate(_FOLD)
    if folded != clean:
        variants.append(folded)
    variants.append(codecs.encode(clean, "rot13"))
    variants.append(clean[::-1])

    mixed = any(_LATIN.search(w) and _OTHER.search(w) for w in clean.split())
    return {"text": clean, "decoded": decoded, "variants": variants,
            "stripped": stripped, "mixed_script": mixed}
