"""Seed sanitized historical CallTrace sessions from checked-in fault-run traces."""
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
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


if __name__ == "__main__":
    main()
