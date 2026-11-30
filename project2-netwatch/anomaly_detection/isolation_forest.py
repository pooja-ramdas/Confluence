"""
isolation_forest.py — Multivariate Anomaly Detection using Isolation Forest.
Maintains separate isolated models and feature schemas for distinct telemetry sources.
Persists model metadata, feature scales, training provenance, and evaluation metrics.
"""

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger("confluence.isoforest")

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "models"

# Defined feature schemas for incompatible scopes
FEATURE_SCHEMAS = {
    "cisco_network": [
        "network.rx_bytes_per_s",
        "network.tx_bytes_per_s",
        "network.rx_dropped_total",
        "network.rx_errors_total",
        "network.carrier_transitions_total",
        "system.cpu.utilization_pct",
    ],
    "linux_process": [
        "process.cpu.utilization_pct",
        "process.memory.rss_bytes",
        "process.threads",
        "process.fd_count",
    ],
    "linux_system": [
        "system.cpu.utilization_pct",
        "system.load.avg1",
        "system.memory.used_bytes",
        "network.rx_bytes_per_s",
        "network.tx_bytes_per_s",
    ],
}

class MultivariateDetector:
    def __init__(
        self,
        model_name: str = "cisco_network",
        contamination: float = 0.05,
        n_estimators: int = 100,
        model_dir: Optional[Path] = None,
    ):
        self.model_name = model_name
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.model_dir = model_dir or DEFAULT_MODEL_DIR
        self.model_dir.mkdir(parents=True, exist_ok=True)

        self.features: List[str] = FEATURE_SCHEMAS.get(model_name, FEATURE_SCHEMAS["cisco_network"])
        self.model: Optional[IsolationForest] = None
        self.baseline_means: Dict[str, float] = {}
        self.baseline_stds: Dict[str, float] = {}
        self.is_trained: bool = False
        self.version: str = "1.0.0"

    def fit(self, training_samples: List[Dict[str, float]], provenance_meta: Optional[Dict[str, Any]] = None):
        """
        Trains IsolationForest on a list of feature vectors.
        Each sample is a dict mapping feature_name -> float value.
        """
        if not training_samples:
            raise ValueError("Training samples list is empty")

        matrix = []
        for sample in training_samples:
            row = [sample.get(f, 0.0) for f in self.features]
            matrix.append(row)

        X = np.array(matrix, dtype=np.float64)

        # Compute baseline feature means & stds
        for i, f in enumerate(self.features):
            self.baseline_means[f] = float(np.mean(X[:, i]))
            std_val = float(np.std(X[:, i]))
            self.baseline_stds[f] = std_val if std_val > 1e-6 else 1.0

        # Standardize features for robust distance calculations
        X_scaled = (X - np.array([self.baseline_means[f] for f in self.features])) / np.array([self.baseline_stds[f] for f in self.features])

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=42
        )
        self.model.fit(X_scaled)
        self.is_trained = True

        # Save metadata and provenance
        self.save_model_metadata(provenance_meta or {})

    def evaluate_vector(
        self,
        feature_dict: Dict[str, float],
        session_id: str,
        host_id: str,
        timestamp_utc: str,
        supporting_sample_ids: Optional[List[str]] = None
    ) -> Optional[Dict[str, Any]]:
        if not self.is_trained or not self.model:
            return None

        # Build feature vector
        vector = np.array([feature_dict.get(f, self.baseline_means.get(f, 0.0)) for f in self.features], dtype=np.float64)
        scaled_vector = (vector - np.array([self.baseline_means[f] for f in self.features])) / np.array([self.baseline_stds[f] for f in self.features])

        scaled_2d = scaled_vector.reshape(1, -1)
        pred = self.model.predict(scaled_2d)[0]  # -1 = anomaly, 1 = normal
        decision = self.model.decision_function(scaled_2d)[0]  # negative for anomaly

        # Check if anomalous via predict or negative decision score or extreme feature deviation
        is_anomaly = (pred == -1) or (decision < 0)
        max_dev = max(abs(vector[i] - self.baseline_means[f]) / self.baseline_stds[f] for i, f in enumerate(self.features))
        if max_dev > 4.0:
            is_anomaly = True

        if not is_anomaly:
            return None

        # Normalize score into [0.5, 1.0]
        norm_score = min(1.0, max(0.5, 0.5 - decision if decision < 0 else min(1.0, 0.5 + max_dev / 20.0)))

        # Find most deviant features
        deviations = {}
        for i, f in enumerate(self.features):
            dev = abs(vector[i] - self.baseline_means[f]) / self.baseline_stds[f]
            if dev > 1.5:
                deviations[f] = {
                    "observed": round(float(vector[i]), 2),
                    "baseline_mean": round(self.baseline_means[f], 2),
                    "z_deviation": round(float(dev), 2)
                }

        severity = "CRITICAL" if norm_score >= 0.85 else ("HIGH" if norm_score >= 0.7 else "MEDIUM")
        explanation = (
            f"Multivariate Isolation Forest anomaly detected in scope '{self.model_name}'. "
            f"Anomalous features: {list(deviations.keys())}. Normalized score: {norm_score:.2f}."
        )

        return {
            "schema_version": "2.0.0",
            "anomaly_id": str(uuid.uuid4()),
            "session_id": session_id,
            "timestamp_utc": timestamp_utc,
            "anomaly_type": "MULTIVARIATE_ISOLATION_FOREST",
            "metric_name": f"multivariate.{self.model_name}",
            "source_scope": "CISCO_REPLAY" if "cisco" in self.model_name else "LIVE",
            "observed_value": round(float(norm_score), 3),
            "expected_value": 0.5,
            "detection_method": "ISOLATION_FOREST",
            "severity": severity,
            "score": round(norm_score, 3),
            "description": explanation,
            "supporting_sample_ids": supporting_sample_ids or [],
            "host_id": host_id,
            "environment": "cisco_telemetry" if "cisco" in self.model_name else "linux_wsl2",
            "labels": {
                "deviant_features": deviations,
                "model_version": self.version
            }
        }

    def save_model_metadata(self, provenance: Dict[str, Any]):
        meta = {
            "model_name": self.model_name,
            "version": self.version,
            "features": self.features,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "baseline_means": self.baseline_means,
            "baseline_stds": self.baseline_stds,
            "trained_at_utc": datetime.now(timezone.utc).isoformat(),
            "provenance": provenance
        }
        meta_file = self.model_dir / f"{self.model_name}_meta.json"
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)

    def load_model_metadata(self) -> bool:
        meta_file = self.model_dir / f"{self.model_name}_meta.json"
        if not meta_file.exists():
            return False
        with open(meta_file, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.features = meta.get("features", self.features)
        self.baseline_means = meta.get("baseline_means", {})
        self.baseline_stds = meta.get("baseline_stds", {})
        self.version = meta.get("version", "1.0.0")
        return True
