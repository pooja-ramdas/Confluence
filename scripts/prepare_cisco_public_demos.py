"""Extract small, sanitized public replays from the licensed Cisco source files.

Run after `datasets.cisco_downloader` has fetched the files in `datasets/raw`.
The raw archives stay local; only the sampled normalized records are versioned.
"""
import hashlib
import json
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NETWATCH = ROOT / "project2-netwatch"
sys.path.insert(0, str(NETWATCH))
from datasets.cisco_parser import parse_ground_truth_file, stream_cisco_csv  # noqa: E402

RAW = NETWATCH / "datasets" / "raw"
OUTPUT = ROOT / "demo" / "public_samples"
MAX_ROWS = 200_000


def epoch(text: str) -> int:
    return int(datetime.strptime(text, "%m/%d/%y %H:%M").replace(
        tzinfo=timezone(timedelta(hours=-7))
    ).timestamp())


def port_events():
    events = []
    for line in (RAW / "portflap_casedata.txt").read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) < 6 or not cells[1] or not cells[4] or not cells[5]:
            continue
        if "transceiver" not in cells[1].lower() and "admin down" not in cells[1].lower():
            continue
        try:
            events.append({"name": cells[1], "start": epoch(cells[4]), "end": epoch(cells[5])})
        except ValueError:
            continue
    return events


def extract(dataset_file, session_id, start=None, end=None, ground_truth=None):
    selected = {}
    for sample in stream_cisco_csv(
        RAW / dataset_file, session_id=session_id, ground_truth_path=ground_truth,
        max_rows=MAX_ROWS,
    ):
        source_time = int(datetime.fromisoformat(sample["timestamp_utc"]).timestamp())
        if start is not None and not start <= source_time <= end:
            continue
        if start is None and not selected:
            start = source_time
            end = source_time + 180
        elif start is not None and end is not None and source_time > end:
            continue
        producer = str(sample.get("host_id") or "unknown")
        bucket = source_time // 10
        key = (producer, sample["metric_name"], bucket)
        previous = selected.get(key)
        is_labeled = bool(sample.get("labels", {}).get("ground_truth_anomaly"))
        was_labeled = bool(previous and previous.get("labels", {}).get("ground_truth_anomaly"))
        if previous and (was_labeled or not is_labeled):
            continue
        selected[key] = sample

    producers = sorted({key[0] for key in selected})
    aliases = {producer: f"cisco-node-{index + 1:02d}" for index, producer in enumerate(producers)}
    records = []
    for (producer, metric, _bucket), sample in sorted(selected.items(), key=lambda item: item[1]["timestamp_utc"]):
        safe = dict(sample)
        safe["sample_id"] = hashlib.sha256(
            f"{session_id}:{producer}:{metric}:{sample['timestamp_utc']}".encode()
        ).hexdigest()[:32]
        safe["host_id"] = aliases[producer]
        labels = dict(safe.get("labels") or {})
        labels["producer"] = aliases[producer]
        labels.pop("encoding_path", None)
        labels["dataset_commit"] = "476974db933f789d311029da9fef4c09dbe914eb"
        safe["labels"] = labels
        safe["environment"] = "CISCO_CDL_PERMISSIVE_1_0"
        records.append(safe)
    return records


def write(name, records):
    if not records:
        raise RuntimeError(f"No actual mapped samples selected for {name}")
    path = OUTPUT / f"{name}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(item, separators=(",", ":")) + "\n" for item in records), encoding="utf-8")
    print(f"{path.name}: {len(records)} actual samples, {len({r['timestamp_utc'] for r in records})} timestamps")


def main():
    required = ["baseline_no_anomaly.csv.gz", "bgpclear.csv.zip", "portflaptypes.csv.gz", "bgpclear_ground_truth.txt", "portflap_casedata.txt"]
    missing = [name for name in required if not (RAW / name).exists()]
    if missing:
        raise SystemExit("Missing Cisco source file(s): " + ", ".join(missing))
    write("cisco_baseline", extract("baseline_no_anomaly.csv.gz", "public-cisco-baseline"))

    ground_truth = parse_ground_truth_file(RAW / "bgpclear_ground_truth.txt")
    if not ground_truth:
        raise RuntimeError("Cisco BGP ground-truth file has no events")
    event = ground_truth[0]
    bgp = extract("bgpclear.csv.zip", "public-cisco-bgp-clear", event.start_epoch - 30, event.end_epoch + 30, RAW / "bgpclear_ground_truth.txt")
    if not any(item.get("labels", {}).get("ground_truth_anomaly") for item in bgp):
        raise RuntimeError("Selected Cisco BGP interval did not contain labeled source samples")
    write("cisco_bgp_clear", bgp)

    cases = port_events()
    transceiver = next((item for item in cases if "transceiver on local port" in item["name"].lower()), None)
    admin = next((item for item in cases if "admin down  local port" in item["name"].lower()), None)
    if not transceiver or not admin:
        raise RuntimeError("Expected transceiver-pull and admin-shutdown events are absent from Cisco case file")
    parsed = {}
    for case, artifact in ((transceiver, "cisco_port_transceiver"), (admin, "cisco_port_admin_shutdown")):
        records = extract("portflaptypes.csv.gz", f"public-{artifact}", case["start"], case["end"])
        if not records:
            raise RuntimeError(f"Cisco port event has no source telemetry: {case['name']}")
        for item in records:
            item["labels"]["ground_truth_anomaly"] = True
            item["labels"]["ground_truth_event"] = case["name"]
        parsed[artifact] = records
    write("cisco_port_transceiver", parsed["cisco_port_transceiver"])
    write("cisco_port_admin_shutdown", parsed["cisco_port_admin_shutdown"])


if __name__ == "__main__":
    main()
