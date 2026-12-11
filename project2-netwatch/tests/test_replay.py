import pytest
import time
from replay_engine import ReplayController

def test_replay_controller_lifecycle():
    ctrl = ReplayController(session_id="rep-1", speed_multiplier=100.0, batch_size=2)
    assert ctrl.is_paused is False
    assert ctrl.is_stopped is False
    assert ctrl.speed_multiplier == 100.0

    ctrl.pause()
    assert ctrl.is_paused is True

    ctrl.resume()
    assert ctrl.is_paused is False

    ctrl.set_speed(50.0)
    assert ctrl.speed_multiplier == 50.0

    ctrl.stop()
    assert ctrl.is_stopped is True

def test_replay_samples_stream():
    def dummy_generator():
        for i in range(5):
            yield {
                "timestamp_utc": f"2026-11-30T22:00:0{i}Z",
                "metric_name": "network.rx_bytes_total",
                "value": float(i * 100)
            }

    ctrl = ReplayController(session_id="rep-stream-test", speed_multiplier=5000.0, batch_size=2)
    streamed = ctrl.replay_samples(dummy_generator())
    assert streamed == 5
    assert ctrl.samples_streamed == 5

def test_replay_fails_when_backend_rejects_a_batch(monkeypatch):
    controller = ReplayController(session_id="failed-upload", batch_size=1)
    monkeypatch.setattr(controller, "_send_batch", lambda batch: False)

    def samples():
        yield {"timestamp_utc": "2026-01-01T00:00:00+00:00"}

    with pytest.raises(RuntimeError, match="not accepted"):
        controller.replay_samples(samples())
