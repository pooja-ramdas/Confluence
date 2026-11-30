"""
statistical.py — Rolling window statistical anomaly detector.
Implements robust Median / Median Absolute Deviation (MAD) and modified Z-score detection.
Handles warm-up windows, missing values, and counter resets.
"""

from typing import Dict, Any, Optional, List
from collections import deque
from datetime import datetime, timezone
import uuid
import math

class RollingStatsDetector:
    def __init__(
        self,
        window_size: int = 30,
        warmup_samples: int = 10,
        z_threshold: float = 3.0,
        mad_threshold: float = 3.5,
        cooldown_seconds: float = 20.0
    ):
        self.window_size = window_size
        self.warmup_samples = warmup_samples
        self.z_threshold = z_threshold
        self.mad_threshold = mad_threshold
        self.cooldown_seconds = cooldown_seconds

        # Map: metric_key -> deque of floats
        self.windows: Dict[str, deque] = {}
        self.last_alert_time: Dict[str, float] = {}
        self.last_values: Dict[str, float] = {}

    def _get_key(self, sample: Dict[str, Any]) -> str:
        metric = sample.get("metric_name", "")
        host = sample.get("host_id", "")
        iface = sample.get("labels", {}).get("interface", "")
        return f"{metric}:{host}:{iface}"

    def evaluate(self, sample: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        metric_name = sample.get("metric_name")
        val = sample.get("value")
        if not metric_name or val is None or math.isnan(val):
            return None

        # Exclude static/string metrics or cumulative counter totals from direct rolling stats
        # (Rates should be evaluated, not raw monotonically increasing counters)
        if metric_name.endswith("_total") and not any(term in metric_name for term in ("errors", "dropped")):
            return None

        key = self._get_key(sample)
        if key not in self.windows:
            self.windows[key] = deque(maxlen=self.window_size)

        win = self.windows[key]

        # Check for counter reset if applicable
        if key in self.last_values:
            prev_val = self.last_values[key]
            if "total" in metric_name and val < prev_val:
                # Counter reset occurred, reset window
                win.clear()
        self.last_values[key] = val

        # If still in warm-up period, add to window and return None
        if len(win) < self.warmup_samples:
            win.append(val)
            return None

        # Compute Median & MAD (Median Absolute Deviation)
        sorted_win = sorted(win)
        n = len(sorted_win)
        med = sorted_win[n // 2] if n % 2 != 0 else (sorted_win[n // 2 - 1] + sorted_win[n // 2]) / 2.0

        abs_devs = sorted([abs(x - med) for x in win])
        mad = abs_devs[n // 2] if n % 2 != 0 else (abs_devs[n // 2 - 1] + abs_devs[n // 2]) / 2.0

        # Modified z-score: M_i = 0.6745 * (x - med) / MAD
        is_anomaly = False
        method = "MAD"
        score = 0.0

        if mad > 1e-6:
            mod_z = 0.6745 * abs(val - med) / mad
            if mod_z >= self.mad_threshold:
                is_anomaly = True
                score = min(1.0, mod_z / (self.mad_threshold * 2.0))
        else:
            # Fallback to standard mean & std
            mean = sum(win) / n
            variance = sum((x - mean) ** 2 for x in win) / n
            std = math.sqrt(variance)
            if std > 1e-6:
                z = abs(val - mean) / std
                if z >= self.z_threshold:
                    is_anomaly = True
                    method = "ZSCORE"
                    score = min(1.0, z / (self.z_threshold * 2.0))
            elif abs(val - med) > 1e-4:
                # Perfectly constant window suddenly changed
                is_anomaly = True
                method = "STEP_CHANGE"
                score = 0.85

        # Append current value to window for future samples
        win.append(val)

        if not is_anomaly:
            return None

        # Deduplication / cooldown
        ts_utc = sample.get("timestamp_utc", datetime.now(timezone.utc).isoformat())
        try:
            now_epoch = datetime.fromisoformat(ts_utc.replace("Z", "+00:00")).timestamp()
        except Exception:
            now_epoch = datetime.now(timezone.utc).timestamp()

        if key in self.last_alert_time:
            if (now_epoch - self.last_alert_time[key]) < self.cooldown_seconds:
                return None

        self.last_alert_time[key] = now_epoch

        severity = "CRITICAL" if score >= 0.85 else ("HIGH" if score >= 0.7 else "MEDIUM")
        desc = (
            f"Statistical anomaly in {metric_name} via {method}: "
            f"observed={val:.2f}, baseline median={med:.2f}, score={score:.2f}"
        )

        return {
            "schema_version": "2.0.0",
            "anomaly_id": str(uuid.uuid4()),
            "session_id": sample.get("session_id", "unknown-session"),
            "timestamp_utc": ts_utc,
            "anomaly_type": "STATISTICAL_OUTLIER",
            "metric_name": metric_name,
            "source_scope": sample.get("source_scope", "LIVE"),
            "observed_value": float(val),
            "expected_value": float(med),
            "detection_method": method,
            "severity": severity,
            "score": round(score, 3),
            "description": desc,
            "supporting_sample_ids": [sample.get("sample_id", "")],
            "host_id": sample.get("host_id", "localhost"),
            "environment": sample.get("environment", "linux_wsl2"),
            "labels": sample.get("labels", {}),
        }
