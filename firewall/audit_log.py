"""Tamper-evident decision log.

Each record stores the hash of the previous record, and its own hash covers
that value, so editing or deleting any line breaks the chain from that point.

Honest limit: someone who can rewrite the WHOLE file can recompute every hash.
That is why `ship_url` exists: send each record to a separate system the
firewall cannot edit (write-only account), and compare hashes against it.

Verify a log:  python -m firewall.audit_log decisions.jsonl
"""
import hashlib
import json
import sys
import threading

import httpx

GENESIS = "0" * 64


def _hash(entry: dict) -> str:
    blob = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


class AuditLog:
    def __init__(self, path: str, ship_url: str | None = None):
        self.path, self.ship_url = path, ship_url
        self.lock = threading.Lock()
        self.prev = self._last_hash()

    def _last_hash(self) -> str:
        try:
            with open(self.path, "rb") as f:
                lines = f.read().splitlines()
            return json.loads(lines[-1])["hash"] if lines else GENESIS
        except FileNotFoundError:
            return GENESIS

    def write(self, record: dict) -> dict:
        with self.lock:
            entry = {**record, "prev_hash": self.prev}
            entry["hash"] = _hash(entry)
            with open(self.path, "a") as f:
                f.write(json.dumps(entry) + "\n")
            self.prev = entry["hash"]
        if self.ship_url:
            threading.Thread(target=self._ship, args=(entry,), daemon=True).start()
        return entry

    def _ship(self, entry: dict):
        try:
            httpx.post(self.ship_url, json=entry, timeout=2)
        except Exception:  # nosec B110 - shipping is best effort; the local chain still exists
            pass


def verify(path: str) -> tuple[bool, int | None]:
    """Return (ok, first_bad_line_number)."""
    prev = GENESIS
    with open(path, "rb") as f:
        for i, line in enumerate(f.read().splitlines(), 1):
            try:
                entry = json.loads(line)
                claimed = entry.pop("hash")
                if entry["prev_hash"] != prev or _hash(entry) != claimed:
                    return False, i
            except Exception:
                return False, i
            prev = claimed
    return True, None


if __name__ == "__main__":
    ok, bad = verify(sys.argv[1] if len(sys.argv) > 1 else "decisions.jsonl")
    print("LOG OK: chain intact" if ok else f"TAMPERING DETECTED at line {bad}")
    sys.exit(0 if ok else 1)
