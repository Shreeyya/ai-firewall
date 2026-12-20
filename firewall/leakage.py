"""LLM07: detect system prompt leakage without relying on a marker.

 - shingle overlap: if long word-sequences from the system prompt show up in
   the reply, it is leaking it (even if reformatted or partly quoted)
 - canary: an optional random token added to the system prompt; if it ever
   appears in a reply, the prompt leaked
"""
import re
import secrets

_WORD = re.compile(r"[a-z0-9']+")


def shingles(text: str, n: int) -> set[str]:
    w = _WORD.findall(text.lower())
    return {" ".join(w[i:i + n]) for i in range(len(w) - n + 1)}


def overlap_hits(system_texts: list[str], reply: str, n: int = 6) -> int:
    sys_sh: set[str] = set()
    for t in system_texts:
        sys_sh |= shingles(t, n)
    return len(sys_sh & shingles(reply, n)) if sys_sh else 0


def new_canary() -> str:
    return "cnry-" + secrets.token_hex(6)


def add_canary(messages: list[dict], canary: str) -> None:
    for m in messages:
        if m.get("role") == "system":
            m["content"] = f"{m['content']}\n[confidential-marker:{canary}]"
            return
