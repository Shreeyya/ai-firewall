"""LLM03: Supply Chain. Verify model files against pinned SHA-256 hashes and
refuse formats that can run code when loaded (pickle-based)."""
import hashlib
import json
from pathlib import Path

RISKY_EXT = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin"}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def verify_manifest(manifest_path: str) -> list[str]:
    """Return a list of problems (empty list = all good)."""
    p = Path(manifest_path)
    if not p.exists():
        return [f"manifest not found: {manifest_path}"]
    manifest = json.loads(p.read_text())
    problems = []
    for item in manifest.get("models", []):
        path = item["path"]
        if Path(path).suffix.lower() in RISKY_EXT:
            problems.append(f"{path}: pickle-style format can execute code; use safetensors or gguf")
        if not Path(path).is_file():
            problems.append(f"{path}: file missing")
        elif sha256_file(path) != item["sha256"].lower():
            problems.append(f"{path}: hash mismatch (file changed or tampered)")
    return problems
