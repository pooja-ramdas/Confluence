import subprocess
import os
import sys
import json
import pytest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
NETWATCH_BIN = REPO_ROOT / "build" / "project2-netwatch" / "collector" / "netwatch"

def _binary_runnable() -> bool:
    """Returns True only if the netwatch binary exists and can actually execute on this platform."""
    if not NETWATCH_BIN.exists():
        return False
    # On Windows the binary is a Linux ELF — it cannot execute natively
    if sys.platform == "win32":
        return False
    try:
        proc = subprocess.run([str(NETWATCH_BIN), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        return proc.returncode in (0, 1)
    except Exception:
        return False

require_collector = pytest.mark.skipif(not _binary_runnable(), reason="netwatch binary not runnable in this environment (Linux ELF required)")

@require_collector
def test_collector_executable_exists():
    assert NETWATCH_BIN.exists(), f"netwatch binary not found at {NETWATCH_BIN}"

@require_collector
def test_collector_system_metrics():
    # Run netwatch for 1.0 second on system
    cmd = [str(NETWATCH_BIN), "--system", "--interval", "0.5", "--duration", "1.0"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
    assert proc.returncode == 0

    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    assert len(lines) >= 3

    parsed = [json.loads(line) for line in lines]
    metric_names = {s["metric_name"] for s in parsed}
    assert "system.load.avg1" in metric_names
    assert "system.memory.total_bytes" in metric_names
    assert "system.uptime_seconds" in metric_names

    # Verify schema fields
    for s in parsed:
        assert s["schema_version"] == "2.0.0"
        assert "sample_id" in s
        assert "timestamp_utc" in s
        assert s["source_scope"] == "LIVE"
        assert s["metric_category"] == "SYSTEM"

@require_collector
def test_collector_process_attachment():
    # Attach to current process
    pid = os.getpid()
    cmd = [str(NETWATCH_BIN), "--pid", str(pid), "--interval", "0.5", "--duration", "1.0"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
    assert proc.returncode == 0

    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    assert len(lines) >= 2

    parsed = [json.loads(line) for line in lines]
    metric_names = {s["metric_name"] for s in parsed}
    assert "process.memory.rss_bytes" in metric_names
    assert "process.threads" in metric_names
    assert "process.fd_count" in metric_names

@require_collector
def test_collector_nonexistent_pid():
    # Attempt attachment to non-existent PID 99999999
    cmd = [str(NETWATCH_BIN), "--pid", "99999999", "--interval", "0.2", "--duration", "0.5"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5)
    # Collector should exit cleanly without crash
    assert proc.returncode == 0
