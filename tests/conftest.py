import os
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest


def _opa_bin():
    for cand in (os.environ.get("OPA_BIN"), shutil.which("opa"), "opa.exe", "opa"):
        if cand and (shutil.which(cand) or Path(cand).is_file()):
            return cand
    return None


@pytest.fixture(scope="session")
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
