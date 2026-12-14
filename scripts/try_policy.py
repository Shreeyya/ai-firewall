"""Demo of the policy layer. Needs BOTH running:
  1) OPA:       opa run --server policy        (port 8181)
  2) Firewall:  python -m uvicorn main:app --port 8000
Usage: python scripts/try_policy.py
"""
import httpx

URL = "http://localhost:8000/v1/chat/completions"
CASES = [  # (label, api key, message the mock model turns into a tool call)
    ("customer reads OWN order", "demo-customer", "demo-tool lookup_order alice"),
    ("customer reads SOMEONE ELSE's", "demo-customer", "demo-tool lookup_order bob"),
    ("customer tries a refund", "demo-customer", "demo-tool issue_refund alice"),
    ("support reads any order", "demo-support", "demo-tool lookup_order bob"),
    ("support tries to delete", "demo-support", "demo-tool delete_order bob"),
    ("admin deletes an order", "demo-admin", "demo-tool delete_order bob"),
    ("unknown key, any tool", "no-such-key", "demo-tool lookup_order x"),
]

for label, key, text in CASES:
    r = httpx.post(URL, headers={"x-api-key": key},
                   json={"messages": [{"role": "user", "content": text}]})
    body = r.json()
    if r.status_code == 200:
        print(f"{label:32} -> ALLOWED")
    else:
        why = [f for f in body["error"]["rules"]]
        print(f"{label:32} -> BLOCKED at {body['error']['stage']} {why}")
