"""
evaluator.py — Evaluates Anomaly Detection performance against documented ground truth.
Computes True Positives (TP), False Positives (FP), False Negatives (FN), True Negatives (TN),
Precision, Recall, F1 Score, False Positive Rate (FPR), and Mean Detection Latency.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path

try:
    from datasets.cisco_parser import CiscoGroundTruthEvent, parse_ground_truth_file
except ImportError:
    from ..datasets.cisco_parser import CiscoGroundTruthEvent, parse_ground_truth_file

class AnomalyEvaluator:
    def __init__(self, ground_truth_events: List[CiscoGroundTruthEvent]):
        self.ground_truth = ground_truth_events

    @classmethod
    def from_ground_truth_file(cls, file_path: Path) -> "AnomalyEvaluator":
        events = parse_ground_truth_file(file_path)
        return cls(events)

    def evaluate_detections(
        self,
        detected_anomalies: List[Dict[str, Any]],
        total_time_windows: int,
        tolerance_seconds: float = 30.0
    ) -> Dict[str, Any]:
        """
        Evaluates detected anomaly events against ground truth timeline.
        """
        if not self.ground_truth:
            return {
                "error": "Ground truth event list is empty or insufficient.",
                "total_events": 0,
                "precision": 0.0,
                "recall": 0.0,
                "f1_score": 0.0,
            }

        # Track which ground truth events were caught
        caught_events = {i: [] for i in range(len(self.ground_truth))}
        tp = 0
        fp = 0
        latencies = []

        for anomaly in detected_anomalies:
            ts_utc = anomaly.get("timestamp_utc", "")
            try:
                dt = datetime.fromisoformat(ts_utc.replace("Z", "+00:00"))
                ts_epoch = dt.timestamp()
            except Exception:
                continue

            host = anomaly.get("host_id")
            matched = False

            for idx, gte in enumerate(self.ground_truth):
                # Check within ground truth start - tolerance to end + tolerance
                if (gte.start_epoch - tolerance_seconds) <= ts_epoch <= (gte.end_epoch + tolerance_seconds):
                    if not gte.node or not host or gte.node in host or host in gte.node:
                        matched = True
                        caught_events[idx].append(ts_epoch)
                        latency = max(0.0, ts_epoch - gte.start_epoch)
                        latencies.append(latency)
                        break

            if matched:
                tp += 1
            else:
                fp += 1

        fn = sum(1 for idx, matches in caught_events.items() if len(matches) == 0)
        tn = max(0, total_time_windows - (tp + fp + fn))

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = (len(self.ground_truth) - fn) / len(self.ground_truth) if self.ground_truth else 0.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        mean_latency = sum(latencies) / len(latencies) if latencies else 0.0

        return {
            "total_ground_truth_scenarios": len(self.ground_truth),
            "ground_truth_caught": len(self.ground_truth) - fn,
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "true_negatives": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "mean_detection_latency_seconds": round(mean_latency, 2),
            "label_provenance": "Cisco Innovation Edge testbed fault injection",
        }
