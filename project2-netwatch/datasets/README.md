# Cisco Streaming Telemetry Dataset Integration

## Overview
This module integrates the official open-source Cisco Streaming Telemetry dataset (`https://github.com/cisco-ie/telemetry`) into the Confluence NetWatch platform for historical anomaly detection, multivariate training, and telemetry replay.

- **License**: [Community Data License Agreement - Permissive 1.0 (CDLA-Permissive-1.0)](https://cdla.io/permissive-1-0/)
- **Upstream Repository**: https://github.com/cisco-ie/telemetry
- **Citation**: Putina et al., *Telemetry-based stream-learning of BGP anomalies*, ACM SIGCOMM BigDama'18.

## Scenarios
1. **Scenario 0 (Baseline)**: Clean baseline telemetry without injected faults. Used to train multivariate normal behavior models (Isolation Forest / Rolling baseline).
2. **Scenario 2 (BGP Clear)**: 11 documented BGP clearing events across spine and leaf switches (e.g. leaf1, spine4, leaf8, spine2).
3. **Scenario 4 (Port Flaps)**: Transceiver unplug/reinsert, administrative shutdown, and loss of light transitions.

## Data Schema & Normalization
Telemetry samples are normalized directly into the Confluence `MetricSample` schema (`schema_version: 2.0.0`):
- `time` $\to$ `timestamp_utc` (ISO 8601 UTC)
- `Producer` / `node-name` $\to$ `host_id`
- `interface-name` $\to$ `labels["interface"]`
- `source_scope` $\to$ `"CISCO_REPLAY"`
- Key metrics mapped:
  - `bytes-received`, `bytes-sent` $\to$ `network.rx_bytes_total`, `network.tx_bytes_total`
  - `input-data-rate`, `output-data-rate` $\to$ `network.rx_bytes_per_s`, `network.tx_bytes_per_s`
  - `input-drops`, `output-drops` $\to$ `network.rx_dropped_total`, `network.tx_dropped_total`
  - `carrier-transitions`, `crc-errors` $\to$ `network.carrier_transitions_total`, `network.crc_errors_total`
  - `total-cpu-one-minute`, `total-cpu-five-minute` $\to$ `system.cpu.utilization_pct`, `system.cpu.avg5_pct`
  - `free-physical-memory` $\to$ `system.memory.available_bytes`

## Replay System
The replay engine (`project2-netwatch/replay_engine.py`) streams parsed telemetry at user-defined playback speeds (`--speed 1.0`, `--speed 10.0`), with pause/resume support, session tagging, and real-time backend API ingestion.
