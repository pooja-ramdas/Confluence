"""
cisco_parser.py — Parses Cisco Telemetry CSV data and ground-truth events,
normalizing into the shared Confluence MetricSample schema.
"""

import csv
import io
import json
import gzip
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Generator, Optional, Tuple

FIELD_MAPPING = {
    # Cisco CSV column -> (Confluence metric_name, unit, metric_category)
    "bytes-received": ("network.rx_bytes_total", "bytes", "NETWORK"),
    "bytes-sent": ("network.tx_bytes_total", "bytes", "NETWORK"),
    "input-data-rate": ("network.rx_bytes_per_s", "bytes/s", "NETWORK"),
    "output-data-rate": ("network.tx_bytes_per_s", "bytes/s", "NETWORK"),
    "input-packet-rate": ("network.rx_packets_per_s", "packets/s", "NETWORK"),
    "output-packet-rate": ("network.tx_packets_per_s", "packets/s", "NETWORK"),
    "input-drops": ("network.rx_dropped_total", "packets", "NETWORK"),
    "output-drops": ("network.tx_dropped_total", "packets", "NETWORK"),
    "input-errors": ("network.rx_errors_total", "packets", "NETWORK"),
    "output-errors": ("network.tx_errors_total", "packets", "NETWORK"),
    "carrier-transitions": ("network.carrier_transitions_total", "count", "NETWORK"),
    "crc-errors": ("network.crc_errors_total", "count", "NETWORK"),
    "total-cpu-one-minute": ("system.cpu.utilization_pct", "percent", "SYSTEM"),
    "total-cpu-five-minute": ("system.cpu.avg5_pct", "percent", "SYSTEM"),
    "free-physical-memory": ("system.memory.available_bytes", "bytes", "SYSTEM"),
    "active-routes-count": ("routing.active_routes", "count", "NETWORK"),
    "global__established-neighbors-count-total": ("bgp.established_neighbors", "count", "NETWORK"),
}

class CiscoGroundTruthEvent:
    def __init__(self, node: str, host: Optional[str], start_epoch: int, end_epoch: int, event: str, event_type: str):
        self.node = node
        self.host = host
        self.start_epoch = start_epoch
        self.end_epoch = end_epoch
        self.event = event
        self.event_type = event_type

    def contains_timestamp(self, ts_epoch: float, node_name: Optional[str] = None) -> bool:
        if node_name and self.node != node_name:
            return False
        return self.start_epoch <= ts_epoch <= self.end_epoch

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node": self.node,
            "host": self.host,
            "start_epoch": self.start_epoch,
            "end_epoch": self.end_epoch,
            "event": self.event,
            "type": self.event_type,
            "duration_seconds": self.end_epoch - self.start_epoch,
        }

def parse_ground_truth_file(path: Path) -> List[CiscoGroundTruthEvent]:
    events = []
    with open(path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            events.append(CiscoGroundTruthEvent(
                node=row["Node"].strip(),
                host=row["Host"].strip() if row.get("Host") and row["Host"] != "None" else None,
                start_epoch=int(row["Start"].strip()),
                end_epoch=int(row["End"].strip()),
                event=row["Event"].strip(),
                event_type=row.get("Type", "single").strip(),
            ))
    return events

def parse_cisco_row(
    row: Dict[str, str],
    session_id: str,
    ground_truth: Optional[List[CiscoGroundTruthEvent]] = None
) -> List[Dict[str, Any]]:
    """
    Converts one Cisco CSV row into zero or more normalized MetricSample dicts.
    """
    samples = []
    # Cisco time column is typically epoch seconds or microseconds
    raw_time = row.get("time")
    if not raw_time:
        return samples

    try:
        ts_val = float(raw_time)
        # Cisco exports use nanosecond epoch timestamps; older files may use
        # microseconds, milliseconds, or seconds.
        if ts_val > 1e17:
            epoch_sec = ts_val / 1e9
        elif ts_val > 1e14:
            epoch_sec = ts_val / 1e6
        elif ts_val > 1e11:
            epoch_sec = ts_val / 1e3
        else:
            epoch_sec = ts_val
    except ValueError:
        return samples

    dt_utc = datetime.fromtimestamp(epoch_sec, tz=timezone.utc)
    iso_ts = dt_utc.isoformat()

    producer = row.get("Producer", "").strip() or row.get("node-name", "").strip() or "cisco-device"
    iface = row.get("interface-name", "").strip() or row.get("interface", "").strip()

    # Check if this row coincides with an anomaly ground-truth event
    is_anomaly = False
    anomaly_event_name = None
    if ground_truth:
        for gte in ground_truth:
            if gte.contains_timestamp(epoch_sec, producer):
                is_anomaly = True
                anomaly_event_name = gte.event
                break

    for cisco_col, (metric_name, unit, category) in FIELD_MAPPING.items():
        val_str = row.get(cisco_col)
        if val_str is None or val_str == "" or val_str == "NA" or val_str == "null":
            continue

        try:
            val_float = float(val_str)
        except ValueError:
            continue

        labels = {
            "producer": producer,
            "encoding_path": row.get("EncodingPath", ""),
        }
        if iface:
            labels["interface"] = iface
        if is_anomaly:
            labels["ground_truth_anomaly"] = True
            labels["anomaly_event"] = anomaly_event_name

        sample = {
            "schema_version": "2.0.0",
            "session_id": session_id,
            "timestamp_utc": iso_ts,
            "metric_name": metric_name,
            "value": val_float,
            "unit": unit,
            "source_scope": "CISCO_REPLAY",
            "metric_category": category,
            "environment": "cisco_telemetry",
            "host_id": producer,
            "labels": labels,
        }
        samples.append(sample)

    return samples

def stream_cisco_csv(
    csv_file_path: Path,
    session_id: str = "cisco-replay-session",
    ground_truth_path: Optional[Path] = None,
    max_rows: Optional[int] = None
) -> Generator[Dict[str, Any], None, None]:
    ground_truth = parse_ground_truth_file(ground_truth_path) if ground_truth_path and ground_truth_path.exists() else None

    # Open plain, gz, or zip
    if str(csv_file_path).endswith(".gz"):
        f = gzip.open(csv_file_path, "rt", encoding="utf-8", errors="ignore")
    elif str(csv_file_path).endswith(".zip"):
        z = zipfile.ZipFile(csv_file_path)
        first_file = z.namelist()[0]
        f = io.TextIOWrapper(z.open(first_file), encoding="utf-8", errors="ignore")
    else:
        f = open(csv_file_path, "r", encoding="utf-8", errors="ignore")

    try:
        reader = csv.DictReader(f)
        count = 0
        for row in reader:
            samples = parse_cisco_row(row, session_id, ground_truth)
            for s in samples:
                yield s
            count += 1
            if max_rows and count >= max_rows:
                break
    finally:
        f.close()
