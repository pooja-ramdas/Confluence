"""Idempotently initialize public demonstrations through authenticated APIs.

The container build provides genuine CallTrace-C and NetWatch C binaries. Cisco
replays are small sanitized samples prepared from the official dataset files.
API/admin credentials are read only from the backend process environment.
"""
import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
API = os.environ.get("CONFLUENCE_API_URL") or f"http://127.0.0.1:{os.environ.get('PORT', os.environ.get('API_PORT', '8000'))}"
API = API.rstrip("/")
API_TOKEN = os.environ.get("API_AUTH_TOKEN", "")
ADMIN_TOKEN = os.environ.get("ADMIN_AUTH_TOKEN", "")
CALLTRACE_BIN = Path(os.environ.get("CALLTRACE_DEMO_BIN", "/app/bin/calltrace-demo"))
NETWATCH_BIN = Path(os.environ.get("NETWATCH_BIN", "/app/bin/netwatch"))
TRACE_SCENARIOS = {
    "normal": "Normal execution",
    "nested": "Nested function execution",
    "timeout": "Function timeout",
    "leak": "Outstanding allocation / memory leak",
    "double_free": "Safely intercepted double free",
    "bounds": "Instrumented array bounds violation",
    "threads": "Multithreaded calls and memory operations",
    "combined": "Combined correlated runtime incident",
}
TRACE_IDS = {scenario: f"public-demo-trace-{scenario}" for scenario in TRACE_SCENARIOS}
CISCO_DEMO_SAMPLE_LIMIT = 300
NETWORK_SCENARIOS = [
    ("public-demo-collector-normal", "LIVE", "Normal application monitoring", "api"),
    ("public-demo-collector-cpu", "LIVE", "CPU-intensive application", "cpu"),
    ("public-demo-collector-memory-network", "LIVE", "Memory and network-intensive application", "memory-network"),
    ("public-demo-netwatch-baseline", "DEMO", "Stable baseline workload", "baseline"),
    ("public-demo-netwatch-cpu-spike", "DEMO", "CPU workload recording", "cpu"),
    ("public-demo-netwatch-memory-growth", "DEMO", "Increasing memory workload", "memory"),
    ("public-demo-netwatch-network-burst", "DEMO", "Loopback network burst", "network"),
    ("public-demo-netwatch-combined", "DEMO", "Combined CPU, memory, disk and network workload", "combined"),
]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def request(path, payload=None, token=None):
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(5):
        req = urllib.request.Request(f"{API}{path}", data=body, headers=headers, method="POST" if body else "GET")
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                raw = response.read()
                if response.headers.get("Content-Type", "").startswith("application/json"):
                    return json.loads(raw.decode())
                return raw
        except urllib.error.HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504}:
                raise
            if attempt == 4:
                raise
            time.sleep(min(2 ** attempt, 8))
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == 4:
                raise
            time.sleep(min(2 ** attempt, 8))


def wait_api():
    for _ in range(90):
        try:
            request("/ready")
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError("API did not become ready for public demo initialization")


def clean_string(value):
    if not isinstance(value, str):
        return value
    value = IPV4.sub("[redacted-address]", value)
    if "/" in value or "\\" in value:
        value = PureWindowsPath(value.replace("/", "\\")).name
        return f"demo/sample_c_app/{value}" if value else "demo/sample_c_app/source.c"
    return value


def safe_payload(value, pointers):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if any(word in key.lower() for word in ("secret", "token", "password", "credential", "authorization", "hostname", "host_name", "ip_address")):
                continue
            if key == "pointer" and item:
                pointers.setdefault(str(item), f"demo-allocation-{len(pointers) + 1:04d}")
                result[key] = pointers[str(item)]
            else:
                result[key] = safe_payload(item, pointers)
        return result
    if isinstance(value, list):
        return [safe_payload(item, pointers) for item in value]
    return clean_string(value)


def existing_trace_ids():
    return {item["session_id"] for item in request("/api/v1/traces/sessions?limit=500")}


def calltrace_events(scenario, session_id, source):
    events = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]
    tids = {}
    pointers = {}
    for event in events:
        old_event_id = event.get("event_id", str(event.get("sequence_number", "")))
        event["event_id"] = hashlib.sha256(f"{session_id}:{old_event_id}".encode()).hexdigest()[:32]
        event["session_id"] = session_id
        event["host_id"] = "public-demo-node"
        event["environment"] = f"PUBLIC DEMO / {TRACE_SCENARIOS[scenario]}"
        event["pid"] = 1
        raw_tid = str(event.get("tid", 1))
        tids.setdefault(raw_tid, len(tids) + 1)
        event["tid"] = tids[raw_tid]
        event["payload"] = safe_payload(event.get("payload", {}), pointers)
    return events


def initialize_trace_sessions():
    present = existing_trace_ids()
    missing = {scenario for scenario, sid in TRACE_IDS.items() if sid not in present}
    if not missing:
        print("CallTrace public sessions already initialized")
        return
    with tempfile.TemporaryDirectory(prefix="confluence-traces-") as temp:
        output = Path(temp)
        for scenario in TRACE_SCENARIOS:
            if scenario not in missing:
                continue
            trace = output / f"trace_{scenario}.jsonl"
            if CALLTRACE_BIN.is_file():
                result = subprocess.run([str(CALLTRACE_BIN), "--scenario", scenario, "--output", str(trace)], capture_output=True, text=True, timeout=20)
                if result.returncode != 0 or not trace.exists():
                    raise RuntimeError(f"CallTrace native scenario failed: {scenario} (exit {result.returncode})")
            else:
                trace = ROOT / "demo" / "sample_reports" / f"trace_{scenario}.jsonl"
                if not trace.is_file():
                    raise RuntimeError(f"No native trace artifact for scenario {scenario}")
            events = calltrace_events(scenario, TRACE_IDS[scenario], trace)
            if not events:
                raise RuntimeError(f"Native scenario produced no trace events: {scenario}")
            request("/api/v1/traces/ingest", events, API_TOKEN)
            investigation = request(f"/api/v1/rca/analyze?session_id={TRACE_IDS[scenario]}", {}, ADMIN_TOKEN)
            report = request(f"/api/v1/reports/{TRACE_IDS[scenario]}/pdf")
            if not report.startswith(b"%PDF"):
                raise RuntimeError(f"Trace PDF report was not generated: {scenario}")
            print(f"CallTrace {scenario}: {len(events)} actual events; {investigation.get('analysis_mode', 'analysis')} RCA; PDF generated")


def list_sessions(scope):
    return {item["session_id"]: item for item in request(f"/api/v2/sessions?source_scope={scope}&limit=500")}


def run_workload(kind):
    if kind == "api":
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                command = (proc / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="ignore")
                if "uvicorn" in command and "shared.api.app" in command:
                    return int(proc.name), None
            except (OSError, ValueError):
                continue
        return 1, None
    if kind == "cpu":
        code = "import time\nend=time.monotonic()+2.6\nx=1\nwhile time.monotonic()<end: x=(x*1664525+1013904223)&0xffffffff"
        return spawn([sys.executable, "-c", code])
    if kind == "memory":
        code = "import time\na=[]\nfor _ in range(6): a.append(bytearray(2*1024*1024)); time.sleep(.35)\ntime.sleep(1.5)"
        return spawn([sys.executable, "-c", code])
    if kind == "network":
        server = "import socket\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',0)); print(s.getsockname()[1],flush=True); s.listen(1); c,_=s.accept()\nwhile True:\n d=c.recv(65536)\n if not d: break\n c.sendall(d)\nc.close(); s.close()"
        server_proc = subprocess.Popen([sys.executable, "-c", server], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        port = int(server_proc.stdout.readline().strip())
        code = f"import socket,time\ns=socket.create_connection(('127.0.0.1',{port})); b=b'x'*32768\nfor _ in range(256):\n s.sendall(b); n=0\n while n<len(b): n+=len(s.recv(len(b)-n))\ntime.sleep(2.6); s.close()"
        client = spawn([sys.executable, "-c", code])
        return client[0], (client[1], server_proc)
    if kind == "memory-network":
        server = "import socket\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',0)); print(s.getsockname()[1],flush=True); s.listen(1); c,_=s.accept()\nwhile True:\n d=c.recv(65536)\n if not d: break\n c.sendall(d)\nc.close(); s.close()"
        server_proc = subprocess.Popen([sys.executable, "-c", server], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            port = int(server_proc.stdout.readline().strip())
        except (ValueError, OSError):
            server_proc.terminate()
            raise RuntimeError("NetWatch memory/network demo server failed to start")
        code = f"import socket,time\na=[bytearray(1024*1024) for _ in range(8)]; s=socket.create_connection(('127.0.0.1',{port})); b=b'x'*32768\nfor _ in range(64):\n s.sendall(b); n=0\n while n<len(b): n+=len(s.recv(len(b)-n))\ntime.sleep(2.6); s.close()"
        client = spawn([sys.executable, "-c", code])
        return client[0], (client[1], server_proc)
    if kind == "combined":
        code = "import math,tempfile,time,os\na=[bytearray(1024*1024) for _ in range(8)]\nf=tempfile.NamedTemporaryFile(delete=False); f.write(b'x'*2*1024*1024); f.close(); end=time.monotonic()+2.5\nx=0\nwhile time.monotonic()<end: x+=sum(i*i for i in range(500))\nos.unlink(f.name)"
        return spawn([sys.executable, "-c", code])
    return spawn([sys.executable, "-c", "import time; time.sleep(2.7)"])


def spawn(command):
    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return proc.pid, proc


def collector_samples(session_id, scope, name, workload):
    pid, child = run_workload(workload)
    output = Path(tempfile.gettempdir()) / f"{session_id}.jsonl"
    interface = "lo" if workload in {"network", "memory-network"} else next((p.name for p in Path("/sys/class/net").iterdir() if p.name != "lo"), "lo")
    command = [str(NETWATCH_BIN), "--system", "--pid", str(pid), "--interface", interface, "--disk", "--interval", "0.25", "--duration", "2.5", "--output", str(output), "--session-id", session_id]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError(f"NetWatch collector failed for {name}: exit {result.returncode}")
        if not output.exists():
            raise RuntimeError(f"NetWatch collector wrote no measurements for {name}")
        samples = []
        for line in output.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            sample = json.loads(line)
            labels = dict(sample.get("labels") or {})
            if "pid" in labels:
                labels["pid"] = "recorded-process"
            if "comm" in labels:
                labels["comm"] = name.lower().replace(" ", "-")
            if "interface" in labels:
                labels["interface"] = "loopback" if labels["interface"] == "lo" else "network-interface"
            if "device" in labels:
                labels["device"] = "recorded-block-device"
            sample.update({"source_scope": scope, "host_id": "public-demo-node", "environment": "RECORDED_COLLECTOR", "labels": labels})
            identity = f"{session_id}:{sample.get('timestamp_utc')}:{sample.get('metric_name')}:{sample.get('metric_category')}:{json.dumps(labels, sort_keys=True)}"
            sample["sample_id"] = hashlib.sha256(identity.encode()).hexdigest()[:32]
            labels["recording_name"] = name
            samples.append(sample)
        if not samples:
            raise RuntimeError(f"NetWatch collector emitted no metric samples for {name}")
        return samples
    finally:
        children = child if isinstance(child, (tuple, list)) else (child,)
        for process in children:
            if not process:
                continue
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
        try:
            output.unlink()
        except FileNotFoundError:
            pass


def initialize_collector_sessions():
    existing = {scope: list_sessions(scope) for scope in {item[1] for item in NETWORK_SCENARIOS}}
    for session_id, scope, name, workload in NETWORK_SCENARIOS:
        current = existing[scope].get(session_id)
        complete = False
        if current:
            stats = request(f"/api/v2/sessions/{session_id}/timeseries?limit=5000")
            time_steps = {sample.get("timestamp_utc") for sample in stats.get("samples", [])}
            if len(time_steps) >= 5:
                print(f"NetWatch {session_id}: already stored ({stats['count']} samples, {len(time_steps)} time steps)")
                complete = True
        if not complete:
            started = request("/api/v2/sessions/register", {
                "session_id": session_id, "host_id": "public-demo-node", "environment": "RECORDED_COLLECTOR",
                "source_scope": scope, "status": "ACTIVE",
                "config": {"name": name, "recording_origin": "measured by native NetWatch C collector", "public_demo": True},
            }, API_TOKEN)
            if started.get("session_id") != session_id:
                raise RuntimeError(f"NetWatch session registration failed: {session_id}")
            samples = collector_samples(session_id, scope, name, workload)
            response = request("/api/v2/metrics/ingest", samples, API_TOKEN)
            if response.get("ingested_count") != len(samples):
                raise RuntimeError(f"NetWatch did not ingest every measured sample: {session_id}")
            request("/api/v2/sessions/register", {
                "session_id": session_id, "host_id": "public-demo-node", "environment": "RECORDED_COLLECTOR",
                "source_scope": scope, "status": "COMPLETED",
                "config": {"name": name, "recording_origin": "measured by native NetWatch C collector", "public_demo": True},
            }, API_TOKEN)
            print(f"NetWatch {scope}/{name}: {len(samples)} actual measurements; {response.get('anomalies_detected', 0)} detected anomalies")
        else:
            request("/api/v2/sessions/register", {
                "session_id": session_id, "host_id": "public-demo-node", "environment": "RECORDED_COLLECTOR",
                "source_scope": scope, "status": "COMPLETED",
                "config": {"name": name, "recording_origin": "measured by native NetWatch C collector", "public_demo": True},
            }, API_TOKEN)
        try:
            investigation = request(f"/api/v2/sessions/{session_id}/investigation")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            investigation = request(f"/api/v2/rca/network/{session_id}", None, ADMIN_TOKEN)
        pdf = request(f"/api/v2/reports/{session_id}/pdf")
        if not pdf.startswith(b"%PDF"):
            raise RuntimeError(f"NetWatch PDF report was not generated: {session_id}")
        print(f"NetWatch {scope}/{name}: {investigation.get('analysis_mode', 'analysis')} RCA; PDF generated")


def initialize_cisco_sessions():
    sys.path.insert(0, str(ROOT / "project2-netwatch"))
    from replay_engine import ReplayController

    descriptions = {
        "cisco_baseline": "Cisco baseline / no anomalies",
        "cisco_bgp_clear": "Cisco BGP clear / labeled event window",
        "cisco_port_transceiver": "Cisco port flap / transceiver pull",
        "cisco_port_admin_shutdown": "Cisco port flap / administrative shutdown",
    }
    for artifact, name in descriptions.items():
        session_id = f"public-{artifact.replace('_', '-')}"
        artifact_path = ROOT / "demo" / "public_samples" / f"{artifact}.jsonl"
        if not artifact_path.is_file():
            raise RuntimeError(f"Sanitized Cisco sample artifact is missing: {artifact_path.name}")
        # Keep each public replay small enough for the free persistent database,
        # while retaining real, ordered measurements from the licensed source.
        records = [json.loads(line) for line in artifact_path.read_text(encoding="utf-8").splitlines() if line.strip()][:CISCO_DEMO_SAMPLE_LIMIT]
        count = len(records)
        current = list_sessions("CISCO_REPLAY").get(session_id)
        stored = request(f"/api/v2/sessions/{session_id}/timeseries?limit=5000") if current else {"count": 0}
        if stored.get("count", 0) < len(records):
            request("/api/v2/sessions/register", {
                "session_id": session_id, "host_id": "cisco-public-lab", "environment": "CISCO_CDL_PERMISSIVE_1_0",
                "source_scope": "CISCO_REPLAY", "status": "ACTIVE",
                "config": {"name": name, "public_demo": True, "provenance": "Cisco Innovation Edge telemetry dataset", "dataset_commit": "476974db933f789d311029da9fef4c09dbe914eb", "license": "CDLA-Permissive-1.0", "label_limitations": "Scenario labels are the dataset case-file ground truth; unlabeled samples are not asserted as normal."},
            }, API_TOKEN)
            replay = ReplayController(session_id=session_id, speed_multiplier=1000, backend_url=f"{API}/api/v2/metrics/ingest", auth_token=API_TOKEN, batch_size=200)
            count = replay.replay_samples(iter(records))
            if count != len(records):
                raise RuntimeError(f"Cisco replay failed to ingest all actual samples: {session_id}")
            stored = request(f"/api/v2/sessions/{session_id}/timeseries?limit={len(records)}")
            if stored.get("count", 0) != len(records):
                raise RuntimeError(f"Cisco replay stored {stored.get('count', 0)} of {len(records)} expected samples: {session_id}")
            print(f"Cisco replay {name}: {count} actual source measurements stored")
        else:
            print(f"Cisco replay {session_id}: {stored['count']} source measurements already stored")
        request("/api/v2/sessions/register", {
            "session_id": session_id, "host_id": "cisco-public-lab", "environment": "CISCO_CDL_PERMISSIVE_1_0",
            "source_scope": "CISCO_REPLAY", "status": "COMPLETED",
            "config": {"name": name, "public_demo": True, "provenance": "Cisco Innovation Edge telemetry dataset", "dataset_commit": "476974db933f789d311029da9fef4c09dbe914eb", "license": "CDLA-Permissive-1.0", "label_limitations": "Scenario labels are the dataset case-file ground truth; unlabeled samples are not asserted as normal."},
        }, API_TOKEN)
        try:
            investigation = request(f"/api/v2/sessions/{session_id}/investigation")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            investigation = request(f"/api/v2/rca/network/{session_id}", None, ADMIN_TOKEN)
        pdf = request(f"/api/v2/reports/{session_id}/pdf")
        if not pdf.startswith(b"%PDF"):
            raise RuntimeError(f"Cisco report was not generated: {session_id}")
        print(f"Cisco replay {name}: {count} parsed source measurements, {investigation.get('analysis_mode', 'analysis')} RCA, PDF generated")


def main():
    if not API_TOKEN or not ADMIN_TOKEN:
        raise SystemExit("API_AUTH_TOKEN and ADMIN_AUTH_TOKEN must be set in the backend environment")
    wait_api()
    initialize_trace_sessions()
    initialize_collector_sessions()
    initialize_cisco_sessions()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-public-artifacts", action="store_true",
                        help="After seeding, refresh frontend snapshots from the public API (source checkout only)")
    args = parser.parse_args()
    main()
    if args.refresh_public_artifacts:
        subprocess.run([sys.executable, str(ROOT / "scripts" / "refresh_public_recorded_artifacts.py"),
                        "--api-base", API], check=True)
