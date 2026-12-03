"""Seed sanitized historical CallTrace sessions from checked-in fault-run traces."""
import hashlib
import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = os.environ.get("CONFLUENCE_API_URL", "http://localhost:8000").rstrip("/")
TOKEN = os.environ.get("API_AUTH_TOKEN", "")
SCENARIOS = ("trace_leak.jsonl", "trace_bounds.jsonl", "trace_timeout.jsonl")


def safe_payload(value):
    if isinstance(value, dict):
        return {
            key: safe_payload(item)
            for key, item in value.items()
            if not any(word in key.lower() for word in ("secret", "token", "password", "credential", "authorization"))
        }
    if isinstance(value, list):
        return [safe_payload(item) for item in value]
    if isinstance(value, str) and ("/" in value or "\\" in value):
        name = Path(value.replace("\\", "/")).name
        return f"demo/sample_c_app/{name}" if name else value
    return value


def api_request(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        f"{API}{path}", data=body, method="POST" if body is not None else "GET",
        headers={"Content-Type": "application/json", "X-API-Key": TOKEN},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode())


def run_task2_demo():
    """Run the controlled Task 2 load and store its explicitly scripted demo series."""
    session_id = "public-demo-netwatch-task2"
    sessions = api_request("/api/v2/sessions?source_scope=DEMO&limit=200")
    if not any(item.get("session_id") == session_id for item in sessions):
        api_request("/api/v2/sessions/register", {
            "session_id": session_id, "host_id": "public-demo-node", "environment": "CONTROLLED_DEMO",
            "source_scope": "DEMO", "status": "COMPLETED",
            "config": {"origin": "Task 2 controlled workload", "metric_mode": "scripted demonstration values"},
        })
    existing = api_request(f"/api/v2/sessions/{session_id}/timeseries?limit=1")
    if existing.get("count", 0):
        print(f"{session_id}: already initialized ({existing['count']} sample(s) checked)")
        return

    def controlled_load():
        blocks = [bytearray(5 * 1024 * 1024) for _ in range(4)]
        with tempfile.TemporaryFile() as temp_file:
            temp_file.write(b"C" * (2 * 1024 * 1024))
            deadline = time.time() + 2
            count = 0
            while time.time() < deadline:
                count += sum(n * n for n in range(count % 100))
        del blocks

    workload = threading.Thread(target=controlled_load, daemon=True)
    workload.start()
    start = datetime.now(timezone.utc) - timedelta(seconds=2)
    samples = []
    for index in range(15):
        timestamp = (start + timedelta(seconds=index / 7)).isoformat()
        values = (
            ("system.cpu.utilization_pct", 94.5 if 8 <= index <= 10 else 15.0 + (index % 5) * 2.0, "percent", "SYSTEM", {}),
            ("network.rx_bytes_per_s", 15000000.0 if index == 9 else 50000.0, "bytes/s", "NETWORK", {"interface": "demo0"}),
            ("process.memory.rss_bytes", 45000000.0 + index * 1000000.0, "bytes", "PROCESS", {"pid": "101", "comm": "demo_app"}),
        )
        for name, value, unit, category, labels in values:
            samples.append({
                "session_id": session_id, "timestamp_utc": timestamp, "metric_name": name,
                "value": value, "unit": unit, "source_scope": "DEMO", "metric_category": category,
                "environment": "CONTROLLED_DEMO", "host_id": "public-demo-node",
                "labels": {**labels, "demo_mode": "scripted", "run_origin": "Task 2 controlled workload"},
            })
        time.sleep(0.15)
    workload.join()
    result = api_request("/api/v2/metrics/ingest", samples)
    print(f"{session_id}: HTTP API stored {result.get('ingested_count', 0)} explicitly scripted DEMO samples; API detected {result.get('anomalies_detected', 0)} anomaly record(s)")


def main():
    if not TOKEN:
        raise SystemExit("Set API_AUTH_TOKEN to the local backend token; no demo data was sent.")
    for filename in SCENARIOS:
        path = ROOT / "demo" / "sample_reports" / filename
        events = []
        scenario = filename[len("trace_"):-len(".jsonl")].replace("_", "-")
        session = f"public-demo-{scenario}"
        for line in path.read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            identity = f"{session}:{event['event_id']}".encode()
            event["event_id"] = hashlib.sha256(identity).hexdigest()[:32]
            event["session_id"] = session
            event["host_id"] = "public-demo-node"
            event["environment"] = "HISTORICAL_DEMO"
            event["pid"] = 101
            event["tid"] = 101
            event["payload"] = safe_payload(event.get("payload", {}))
            events.append(event)
        body = json.dumps(events).encode()
        request = urllib.request.Request(
            f"{API}/api/v1/traces/ingest", data=body, method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": TOKEN},
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                print(f"{session}: HTTP {response.status}; {len(events)} sanitized historical events")
        except urllib.error.HTTPError as error:
            if error.code == 409:
                print(f"{session}: already initialized")
            else:
                raise SystemExit(f"{session}: backend rejected initialization (HTTP {error.code})") from error
    run_task2_demo()


if __name__ == "__main__":
    main()
