"""LLM04: scan data BEFORE it is used for fine-tuning, a knowledge base or a
vector store. Finds hidden characters, disguised text and embedded instructions.

  python scripts/scan_dataset.py data.jsonl [--field text]
  python scripts/scan_dataset.py notes.txt              (one document per line)
Exit code 1 if anything is quarantined.
"""
import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from firewall.classifier import Classifier  # noqa: E402
from firewall.inspect import SOFT_RULES, inspect_text  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--field", default="text")
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args()

    ai_cfg = yaml.safe_load(open(args.config))["layers"]["ai_classifier"]
    clf = Classifier(ai_cfg)
    rows = []
    for i, line in enumerate(Path(args.path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        if args.path.endswith(".jsonl"):
            obj = json.loads(line)
            rows.append((obj.get("id", i), str(obj.get(args.field, ""))))
        else:
            rows.append((i, line))

    bad = 0
    for ident, text in rows:
        _, found, _ = inspect_text(text, clf, ai_cfg)
        hard = [f for f in found if f["rule"] not in SOFT_RULES and f["rule"] != "AI-002"]
        if hard:
            bad += 1
            print(f"QUARANTINE {ident}: " + "; ".join(f"{f['rule']} {f['reason']}" for f in hard))
    print(f"scanned {len(rows)} documents, quarantined {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
