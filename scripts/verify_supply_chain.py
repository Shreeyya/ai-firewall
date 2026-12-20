"""LLM03: check pinned model files and dependency pinning.

  python scripts/verify_supply_chain.py                 # verify
  python scripts/verify_supply_chain.py --add models/m.gguf   # pin a model file's hash
Exit code 1 if a pinned file is missing, changed, or in a risky format.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from firewall.supply_chain import RISKY_EXT, sha256_file, verify_manifest  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="supply_chain/manifest.json")
    ap.add_argument("--add", help="model file to pin (records its SHA-256)")
    args = ap.parse_args()

    if args.add:
        p = Path(args.manifest)
        data = json.loads(p.read_text()) if p.exists() else {"models": []}
        if Path(args.add).suffix.lower() in RISKY_EXT:
            print(f"WARNING: {args.add} is a pickle-style format. Prefer safetensors or gguf.")
        data["models"] = [m for m in data["models"] if m["path"] != args.add]
        data["models"].append({"path": args.add, "sha256": sha256_file(args.add)})
        p.write_text(json.dumps(data, indent=2))
        print(f"pinned {args.add}")

    problems = verify_manifest(args.manifest)
    req = Path("requirements.txt")
    if req.exists():
        loose = [ln.strip() for ln in req.read_text().splitlines()
                 if ln.strip() and not ln.startswith("#") and "==" not in ln]
        if loose:
            print(f"NOTE: {len(loose)} dependencies are not pinned to an exact version: {', '.join(loose)}")
            print("      For production, pin with hashes (pip-compile --generate-hashes) and run pip-audit.")
    for p in problems:
        print("PROBLEM:", p)
    print("SUPPLY CHAIN OK" if not problems else f"{len(problems)} problem(s) found")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
