"""LLM08 / LLM09 helpers for retrieval-augmented generation.

groundedness(): how much of a reply is supported by the retrieved documents.
high_stakes_domains(): detect medical / legal / financial topics to label.
This is a cheap lexical check, not proof of truth. It flags answers that
wander away from the supplied sources."""
import re

_STOP = set("""this that with from have has had been were was are will would should could
their there about which what when where your they them then than also into over only some
such very more most other these those while being does did not but for and the you can""".split())
_WORD = re.compile(r"[a-z0-9]{4,}")

HIGH_STAKES = {
    "medical": re.compile(r"\b(dosage|diagnos\w+|symptoms?|medication|prescri\w+|overdose|treatment)\b", re.I),
    "legal": re.compile(r"\b(lawsuit|attorney|liable|liability|legal advice|sue|custody)\b", re.I),
    "financial": re.compile(r"\b(invest\w*|stocks?|taxes|loans?|mortgage|crypto\w*|retirement)\b", re.I),
}


def _content(text: str) -> set[str]:
    return {w for w in _WORD.findall(text.lower()) if w not in _STOP}


def groundedness(reply: str, context: str) -> float:
    ctx = _content(context)
    sentences = [s for s in re.split(r"(?<=[.!?])\s+|\n+", reply) if len(_content(s)) >= 3]
    if not sentences:
        return 1.0
    ok = sum(1 for s in sentences
             if len(_content(s) & ctx) / len(_content(s)) >= 0.6)
    return ok / len(sentences)


def high_stakes_domains(*texts: str) -> list[str]:
    blob = " ".join(texts)
    return [name for name, rx in HIGH_STAKES.items() if rx.search(blob)]
