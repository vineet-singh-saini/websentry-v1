"""Start the REAL practice server and verify both vulnerable and secured results."""

import copy
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from main import load_profile, run_scan

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "profiles" / "demo.example.yml"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_server(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("Demo server did not start")


@pytest.mark.parametrize("secure", [False, True])
def test_live_lab_authorization(secure, tmp_path):
    port = free_port()
    command = [sys.executable, str(ROOT / "lab" / "demo_app.py"), "--port", str(port)]
    if secure:
        command.append("--secure")
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for_server(port)
        profile = copy.deepcopy(load_profile(str(PROFILE)))
        report = run_scan("http://127.0.0.1:" + str(port), profile, "both", str(tmp_path))
        auth = [f for f in report["findings"] if f["category"] == "Authorization"]
        cors = [f for f in report["findings"] if f["category"] == "CORS"]
        if secure:
            assert auth == []
            assert cors == []
        else:
            assert len(auth) == 2
            assert len(cors) == 1
        assert report["statistics"]["errors_or_inconclusive"] == 0
        assert (tmp_path / "websentry-report.html").exists()
        assert (tmp_path / "websentry-results.json").exists()
        contents = (tmp_path / "websentry-results.json").read_text(encoding="utf-8")
        assert "alice-demo-token" not in contents
        assert "bob-demo-token" not in contents
        assert "alice@example.invalid" not in contents
    finally:
        process.terminate()
        process.wait(timeout=5)
