"""
threshold.py — Configurable static and rule-based threshold detector.
Flags critical threshold breaches across system, process, and network telemetry.
"""

from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
import uuid

DEFAULT_THRESHOLDS = {
    # metric_name -> (operator, threshold_value, severity, explanation_template)
    "system.cpu.utilization_pct": (">", 90.0, "HIGH", "System CPU utilization exceeded {threshold}% (observed {val:.1f}%)"),
    "process.cpu.utilization_pct": (">", 85.0, "HIGH", "Process CPU utilization exceeded {threshold}% (observed {val:.1f}%)"),
    "network.rx_errors_total": (">", 0.0, "MEDIUM", "Network interface observed packet receive errors (observed {val})"),
    "network.tx_errors_total": (">", 0.0, "MEDIUM", "Network interface observed packet transmit errors (observed {val})"),
    "network.rx_dropped_total": (">", 10.0, "MEDIUM", "Network interface dropped incoming packets (observed {val})"),
    "network.carrier_transitions_total": (">", 0.0, "HIGH", "Network interface link flap / carrier transition detected"),
    "process.fd_count": (">", 1000.0, "MEDIUM", "High file descriptor usage detected (observed {val})"),
}

class ThresholdDetector:
    def __init__(self, custom_thresholds: Optional[Dict[str, tuple]] = None, cooldown_seconds: float = 30.0):
        self.thresholds = dict(DEFAULT_THRESHOLDS)
        if custom_thresholds:
            self.thresholds.update(custom_thresholds)
        self.cooldown_seconds = cooldown_seconds
        self.last_alert_time: Dict[str, float] = {}  # key -> last epoch

    def evaluate(self, sample: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        metric_name = sample.get("metric_name")
        if not metric_name or metric_name not in self.thresholds:
            return None

        val = sample.get("value")
        if val is None:
            return None

        op, threshold, severity, msg_tmpl = self.thresholds[metric_name]
        is_breach = False
        if op == ">" and val > threshold:
            is_breach = True
        elif op == ">=" and val >= threshold:
            is_breach = True
        elif op == "<" and val < threshold:
            is_breach = True
        elif op == "<=" and val <= threshold:
            is_breach = True
        elif op == "==" and val == threshold:
            is_breach = True

        if not is_breach:
            return None

        # Cooldown check per metric & host/interface
        scope_key = f"{metric_name}:{sample.get('host_id', '')}:{sample.get('labels', {}).get('interface', '')}"
        ts_utc = sample.get("timestamp_utc", datetime.now(timezone.utc).isoformat())
        try:
            now_epoch = datetime.fromisoformat(ts_utc.replace("Z", "+00:00")).timestamp()
        except Exception:
            now_epoch = datetime.now(timezone.utc).timestamp()

        if scope_key in self.last_alert_time:
            if (now_epoch - self.last_alert_time[scope_key]) < self.cooldown_seconds:
                return None  # Suppress duplicate

        self.last_alert_time[scope_key] = now_epoch

        score = min(1.0, max(0.5, (val / threshold * 0.5) if threshold > 0 else 0.8))
        explanation = msg_tmpl.format(threshold=threshold, val=val)

        return {
            "schema_version": "2.0.0",
            "anomaly_id": str(uuid.uuid4()),
            "session_id": sample.get("session_id", "unknown-session"),
            "timestamp_utc": ts_utc,
            "anomaly_type": "THRESHOLD_BREACH",
            "metric_name": metric_name,
            "source_scope": sample.get("source_scope", "LIVE"),
            "observed_value": float(val),
            "expected_value": float(threshold),
            "detection_method": "THRESHOLD",
            "severity": severity,
            "score": round(score, 3),
            "description": explanation,
            "supporting_sample_ids": [sample.get("sample_id", "")],
            "host_id": sample.get("host_id", "localhost"),
            "environment": sample.get("environment", "linux_wsl2"),
            "labels": sample.get("labels", {}),
        }
