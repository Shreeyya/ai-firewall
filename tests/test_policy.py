import os
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from firewall.app import create_app


class FakePolicy:
    def __init__(self, allow=True, reasons=(), error=None):
        self.result = {"allow": allow, "reasons": list(reasons), "error": error}
        self.seen = None

    def decide(self, user, tool_calls):
        self.seen = (user, tool_calls)
        return self.result


@pytest.fixture
def make_app(tmp_path):
    def _make(policy=None, **pol):
        cfg = yaml.safe_load(open("config.yaml"))
        cfg["audit_log"]["file"] = str(tmp_path / "log.jsonl")
        cfg["policy"].update(pol)
        path = tmp_path / "cfg.yaml"
        path.write_text(yaml.safe_dump(cfg))
        return TestClient(create_app(str(path), policy=policy))
    return _make


def ask(c, text, key=None):
    headers = {"x-api-key": key} if key else {}
    return c.post("/v1/chat/completions", headers=headers,
                  json={"messages": [{"role": "user", "content": text}]})


def codes(r):
    return r.json()["error"]["rules"] if "error" in r.json() else \
        [f["rule"] for f in r.json()["firewall"]["findings"]]


# ---- wiring, with a fake policy engine ----
def test_allowed_tool_call_passes_through(make_app):
    pol = FakePolicy(allow=True)
    r = ask(make_app(pol), "demo-tool lookup_order alice", "demo-customer")
    assert r.status_code == 200
    msg = r.json()["choices"][0]["message"]
    assert msg["tool_calls"][0]["function"]["name"] == "lookup_order"
    assert pol.seen[0] == {"id": "alice", "role": "customer"}
    assert pol.seen[1] == [{"name": "lookup_order", "arguments": {"customer_id": "alice"}}]


def test_denied_tool_call_is_blocked_with_reasons(make_app):
    pol = FakePolicy(allow=False, reasons=["not yours"])
    r = ask(make_app(pol), "demo-tool lookup_order bob", "demo-customer")
    assert r.status_code == 403 and r.json()["error"]["stage"] == "policy"
    assert "POL-001" in codes(r)


def test_identity_comes_from_key_table_not_client_claims(make_app):
    pol = FakePolicy(allow=True)
    c = make_app(pol)
    c.post("/v1/chat/completions", headers={"x-api-key": "bogus", "x-user-role": "admin"},
           json={"messages": [{"role": "user", "content": "demo-tool lookup_order x"}]})
    assert pol.seen[0]["role"] == "anonymous"


def test_policy_error_fails_closed(make_app):
    r = ask(make_app(FakePolicy(allow=False, error="ConnectError")),
            "demo-tool lookup_order alice", "demo-customer")
    assert r.status_code == 403 and "POL-002" in codes(r)


def test_unreachable_opa_fails_closed_for_real(make_app):
    c = make_app(url="http://127.0.0.1:9/v1/data/firewall/authz", timeout_seconds=0.5)
    r = ask(c, "demo-tool lookup_order alice", "demo-customer")
    assert r.status_code == 403 and "POL-002" in codes(r)


def test_malformed_tool_arguments_are_denied(make_app):
    r = ask(make_app(FakePolicy(allow=True)), "demo-badargs", "demo-customer")
    assert r.status_code == 403 and "POL-003" in codes(r)


def test_log_mode_records_but_allows(make_app):
    pol = FakePolicy(allow=False, reasons=["not yours"])
    r = ask(make_app(pol, mode="log"), "demo-tool lookup_order bob", "demo-customer")
    assert r.status_code == 200 and "POL-001" in codes(r)


def test_normal_chat_never_touches_policy(make_app):
    pol = FakePolicy(allow=False)
    assert ask(make_app(pol), "What is the capital of France?").status_code == 200
    assert pol.seen is None


# ---- real OPA + the real Rego policy (skipped if opa is not installed) ----
def _opa_bin():
    for cand in (os.environ.get("OPA_BIN"), shutil.which("opa"), "opa.exe", "opa"):
        if cand and (shutil.which(cand) or Path(cand).is_file()):
            return cand
    return None


@pytest.fixture(scope="module")
def opa_server():
    exe = _opa_bin()
    if not exe:
        pytest.skip("OPA binary not found (put opa.exe in the project folder)")
    proc = subprocess.Popen([exe, "run", "--server", "--addr", "127.0.0.1:8181", "policy"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            if httpx.get("http://127.0.0.1:8181/health", timeout=0.5).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.skip("OPA did not start")
    yield
    proc.kill()


def test_real_opa_customer_own_order_allowed(make_app, opa_server):
    assert ask(make_app(), "demo-tool lookup_order alice", "demo-customer").status_code == 200


def test_real_opa_customer_other_users_order_blocked(make_app, opa_server):
    r = ask(make_app(), "demo-tool lookup_order bob", "demo-customer")
    assert r.status_code == 403 and "POL-001" in codes(r)


def test_real_opa_customer_cannot_use_refund_tool(make_app, opa_server):
    assert ask(make_app(), "demo-tool issue_refund alice", "demo-customer").status_code == 403


def test_real_opa_support_can_read_any_order(make_app, opa_server):
    assert ask(make_app(), "demo-tool lookup_order bob", "demo-support").status_code == 200


def test_real_opa_unknown_key_gets_no_tools(make_app, opa_server):
    assert ask(make_app(), "demo-tool lookup_order x", "not-a-key").status_code == 403
