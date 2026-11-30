"""
engine.py — Unified Anomaly Detection Engine for NetWatch.
Orchestrates static threshold rules, rolling window statistical detection,
and multivariate isolation forest models.
"""

import logging
from typing import List, Dict, Any, Optional
from collections import defaultdict
from datetime import datetime, timezone

from .threshold import ThresholdDetector
from .statistical import RollingStatsDetector
from .isolation_forest import MultivariateDetector

logger = logging.getLogger("confluence.anomaly_engine")

class AnomalyEngine:
    def __init__(
        self,
        enable_threshold: bool = True,
        enable_statistical: bool = True,
        enable_multivariate: bool = True,
        threshold_cooldown: float = 30.0,
        stats_window: int = 30
    ):
        self.enable_threshold = enable_threshold
        self.enable_statistical = enable_statistical
        self.enable_multivariate = enable_multivariate

        self.threshold_detector = ThresholdDetector(cooldown_seconds=threshold_cooldown) if enable_threshold else None
        self.stats_detector = RollingStatsDetector(window_size=stats_window) if enable_statistical else None

        # Multivariate models keyed by scope
        self.multivariate_models: Dict[str, MultivariateDetector] = {}
        if enable_multivariate:
            self.multivariate_models["cisco_network"] = MultivariateDetector("cisco_network")
            self.multivariate_models["linux_process"] = MultivariateDetector("linux_process")
            self.multivariate_models["linux_system"] = MultivariateDetector("linux_system")

        # Rolling feature buffer for multivariate aggregation: (scope, host_id, ts) -> dict
        self._feature_buffer = defaultdict(dict)
        self._sample_id_buffer = defaultdict(list)

    def process_sample(self, sample: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Processes a single MetricSample dictionary and returns zero or more AnomalyEvent dictionaries.
        """
        anomalies = []

        # 1. Threshold Detection
        if self.threshold_detector:
            res = self.threshold_detector.evaluate(sample)
            if res:
                anomalies.append(res)

        # 2. Rolling Statistical Detection
        if self.stats_detector:
            res = self.stats_detector.evaluate(sample)
            if res:
                anomalies.append(res)

        # 3. Multivariate Aggregation
        if self.enable_multivariate:
            source_scope = sample.get("source_scope", "LIVE")
            scope_model = "cisco_network" if "CISCO" in source_scope else (
                "linux_process" if sample.get("metric_category") == "PROCESS" else "linux_system"
            )

            model = self.multivariate_models.get(scope_model)
            if model and model.is_trained:
                m_name = sample.get("metric_name")
                val = sample.get("value")
                ts = sample.get("timestamp_utc", "")
                host = sample.get("host_id", "default")
                agg_key = f"{scope_model}:{host}:{ts}"

                if m_name in model.features and val is not None:
                    self._feature_buffer[agg_key][m_name] = float(val)
                    self._sample_id_buffer[agg_key].append(sample.get("sample_id", ""))

                    # If we collected enough features for this timestamp, evaluate vector
                    if len(self._feature_buffer[agg_key]) >= len(model.features) - 1:
                        vec_anomaly = model.evaluate_vector(
                            feature_dict=self._feature_buffer[agg_key],
                            session_id=sample.get("session_id", "session"),
                            host_id=host,
                            timestamp_utc=ts,
                            supporting_sample_ids=self._sample_id_buffer[agg_key]
                        )
                        if vec_anomaly:
                            anomalies.append(vec_anomaly)
                        # Clean up buffer for this timestamp
                        del self._feature_buffer[agg_key]
                        del self._sample_id_buffer[agg_key]

        return anomalies

    def process_batch(self, samples: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        batch_anomalies = []
        for s in samples:
            res = self.process_sample(s)
            if res:
                batch_anomalies.extend(res)
        return batch_anomalies
