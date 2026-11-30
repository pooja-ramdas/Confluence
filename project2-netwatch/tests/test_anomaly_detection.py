import pytest
from anomaly_detection.threshold import ThresholdDetector
from anomaly_detection.statistical import RollingStatsDetector
from anomaly_detection.isolation_forest import MultivariateDetector
from anomaly_detection.engine import AnomalyEngine
from anomaly_detection.evaluator import AnomalyEvaluator, CiscoGroundTruthEvent

def test_threshold_detector_breach_and_cooldown():
    detector = ThresholdDetector(cooldown_seconds=10.0)

    # Normal sample
    sample_normal = {
        "metric_name": "system.cpu.utilization_pct",
        "value": 45.0,
        "timestamp_utc": "2026-11-30T22:00:00Z",
        "host_id": "host-1",
        "session_id": "sess-1"
    }
    assert detector.evaluate(sample_normal) is None

    # Breach sample (>90%)
    sample_breach = {
        "metric_name": "system.cpu.utilization_pct",
        "value": 95.5,
        "timestamp_utc": "2026-11-30T22:00:01Z",
        "host_id": "host-1",
        "session_id": "sess-1"
    }
    anom = detector.evaluate(sample_breach)
    assert anom is not None
    assert anom["anomaly_type"] == "THRESHOLD_BREACH"
    assert anom["severity"] == "HIGH"
    assert anom["observed_value"] == 95.5
    assert anom["expected_value"] == 90.0

    # Duplicate within cooldown should be suppressed
    sample_dup = {
        "metric_name": "system.cpu.utilization_pct",
        "value": 96.0,
        "timestamp_utc": "2026-11-30T22:00:02Z",
        "host_id": "host-1",
        "session_id": "sess-1"
    }
    assert detector.evaluate(sample_dup) is None

def test_statistical_detector_mad_and_warmup():
    detector = RollingStatsDetector(window_size=15, warmup_samples=5, mad_threshold=3.0)

    # Warmup samples (constant 20.0)
    for i in range(5):
        sample = {
            "metric_name": "network.rx_bytes_per_s",
            "value": 20.0 + (i % 2),
            "timestamp_utc": f"2026-11-30T22:00:0{i}Z",
            "host_id": "host-1",
            "session_id": "sess-1"
        }
        assert detector.evaluate(sample) is None  # in warm-up

    # Normal post-warmup sample
    sample_ok = {
        "metric_name": "network.rx_bytes_per_s",
        "value": 21.0,
        "timestamp_utc": "2026-11-30T22:00:06Z",
        "host_id": "host-1",
        "session_id": "sess-1"
    }
    assert detector.evaluate(sample_ok) is None

    # Massive spike
    sample_spike = {
        "metric_name": "network.rx_bytes_per_s",
        "value": 50000.0,
        "timestamp_utc": "2026-11-30T22:00:07Z",
        "host_id": "host-1",
        "session_id": "sess-1"
    }
    anom = detector.evaluate(sample_spike)
    assert anom is not None
    assert anom["anomaly_type"] == "STATISTICAL_OUTLIER"
    assert anom["detection_method"] in ("MAD", "ZSCORE", "STEP_CHANGE")

def test_multivariate_isolation_forest(tmp_path):
    detector = MultivariateDetector("linux_process", model_dir=tmp_path)
    
    # Generate baseline normal training vectors
    training_data = []
    for i in range(50):
        training_data.append({
            "process.cpu.utilization_pct": 10.0 + (i % 5),
            "process.memory.rss_bytes": 50000000.0 + (i % 10) * 100000.0,
            "process.threads": 4.0 + (i % 2),
            "process.fd_count": 25.0 + (i % 5)
        })

    detector.fit(training_data, provenance_meta={"dataset": "test_baseline"})
    assert detector.is_trained is True

    # Normal vector should not trigger anomaly
    norm_res = detector.evaluate_vector(
        feature_dict={
            "process.cpu.utilization_pct": 12.0,
            "process.memory.rss_bytes": 50000000.0,
            "process.threads": 4.0,
            "process.fd_count": 25.0
        },
        session_id="test-sess",
        host_id="test-host",
        timestamp_utc="2026-11-30T22:00:00Z"
    )
    assert norm_res is None

    # Outlier vector (huge CPU, memory, and FDs)
    outlier_res = detector.evaluate_vector(
        feature_dict={
            "process.cpu.utilization_pct": 98.0,
            "process.memory.rss_bytes": 900000000.0,
            "process.threads": 500.0,
            "process.fd_count": 10000.0
        },
        session_id="test-sess",
        host_id="test-host",
        timestamp_utc="2026-11-30T22:00:01Z"
    )
    assert outlier_res is not None
    assert outlier_res["anomaly_type"] == "MULTIVARIATE_ISOLATION_FOREST"
    assert outlier_res["score"] >= 0.5

def test_anomaly_evaluator_metrics():
    gt = [
        CiscoGroundTruthEvent("leaf1", None, 100, 200, "clearBGP", "single"),
        CiscoGroundTruthEvent("spine2", None, 300, 400, "clearBGP", "single"),
    ]
    evaluator = AnomalyEvaluator(gt)

    # Detections: 1 true positive on leaf1 at 150, 1 false positive on spine1 at 800
    detected = [
        {
            "anomaly_id": "a1",
            "timestamp_utc": "1970-01-01T00:02:30Z",  # epoch 150
            "host_id": "leaf1",
        },
        {
            "anomaly_id": "a2",
            "timestamp_utc": "1970-01-01T00:13:20Z",  # epoch 800
            "host_id": "spine1",
        }
    ]

    metrics = evaluator.evaluate_detections(detected, total_time_windows=20, tolerance_seconds=10.0)
    assert metrics["total_ground_truth_scenarios"] == 2
    assert metrics["ground_truth_caught"] == 1
    assert metrics["true_positives"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["false_negatives"] == 1
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
