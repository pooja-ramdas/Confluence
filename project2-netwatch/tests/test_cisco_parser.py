import pytest
from pathlib import Path
from datasets.cisco_parser import (
    parse_cisco_row,
    parse_ground_truth_file,
    CiscoGroundTruthEvent,
    FIELD_MAPPING
)

def test_cisco_row_field_mapping():
    row = {
        "time": "1498754420",
        "Producer": "leaf1",
        "interface-name": "Hu0/0/0/1",
        "bytes-received": "12345678",
        "bytes-sent": "87654321",
        "input-data-rate": "500000",
        "output-data-rate": "600000",
        "input-drops": "12",
        "output-drops": "0",
        "input-errors": "3",
        "output-errors": "0",
        "carrier-transitions": "1",
        "crc-errors": "0",
        "total-cpu-one-minute": "14.5",
        "free-physical-memory": "8589934592",
    }
    samples = parse_cisco_row(row, session_id="test-session")
    assert len(samples) > 5

    metric_names = {s["metric_name"] for s in samples}
    assert "network.rx_bytes_total" in metric_names
    assert "network.tx_bytes_total" in metric_names
    assert "network.rx_bytes_per_s" in metric_names
    assert "system.cpu.utilization_pct" in metric_names
    assert "system.memory.available_bytes" in metric_names

    sample_rx = next(s for s in samples if s["metric_name"] == "network.rx_bytes_total")
    assert sample_rx["value"] == 12345678.0
    assert sample_rx["source_scope"] == "CISCO_REPLAY"
    assert sample_rx["host_id"] == "leaf1"
    assert sample_rx["labels"]["interface"] == "Hu0/0/0/1"

def test_ground_truth_parsing(tmp_path):
    gt_content = """Node,Host,Start,End,Event,Type
leaf1,None,1498754414,1498754597,clearBGP,single
spine4,None,1498754654,1498754843,clearBGP,single
"""
    gt_file = tmp_path / "ground_truth.txt"
    gt_file.write_text(gt_content, encoding="utf-8")

    events = parse_ground_truth_file(gt_file)
    assert len(events) == 2
    assert events[0].node == "leaf1"
    assert events[0].start_epoch == 1498754414
    assert events[0].end_epoch == 1498754597
    assert events[0].event == "clearBGP"

    # Test timestamp coincidence
    assert events[0].contains_timestamp(1498754420, "leaf1") is True
    assert events[0].contains_timestamp(1498754420, "spine4") is False
    assert events[0].contains_timestamp(1498754000, "leaf1") is False

def test_cisco_row_with_ground_truth_flag():
    gte = CiscoGroundTruthEvent("leaf1", None, 1000, 2000, "clearBGP", "single")
    row = {
        "time": "1500",
        "Producer": "leaf1",
        "bytes-received": "5000",
    }
    samples = parse_cisco_row(row, session_id="test-session", ground_truth=[gte])
    assert len(samples) == 1
    assert samples[0]["labels"]["ground_truth_anomaly"] is True
    assert samples[0]["labels"]["anomaly_event"] == "clearBGP"

def test_cisco_nanosecond_epoch_timestamp():
    samples = parse_cisco_row({
        "time": "1503019768316000000", "Producer": "leaf5", "bytes-received": "42",
    }, session_id="nanosecond-session")
    assert len(samples) == 1
    assert samples[0]["timestamp_utc"] == "2017-08-18T01:29:28.316000+00:00"
