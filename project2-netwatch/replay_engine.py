"""
replay_engine.py — Historical Telemetry Replay Engine.
Supports configurable speed playback, pause/resume state management,
session tagging, and direct batch ingestion into FastAPI.
"""

import time
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator, List, Dict, Any, Optional
import urllib.request
import urllib.error

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from datasets.cisco_parser import stream_cisco_csv, CiscoGroundTruthEvent, parse_ground_truth_file

logger = logging.getLogger("confluence.replay")
TRANSIENT_HTTP_STATUSES = {429, 500, 502, 503, 504}

class ReplayController:
    def __init__(
        self,
        session_id: str = "cisco-replay-session",
        speed_multiplier: float = 1.0,
        backend_url: Optional[str] = None,
        auth_token: Optional[str] = None,
        batch_size: int = 50
    ):
        self.session_id = session_id
        self.speed_multiplier = max(0.01, speed_multiplier)
        self.backend_url = backend_url
        self.auth_token = auth_token
        self.batch_size = batch_size

        self.is_paused = False
        self.is_stopped = False
        self.samples_streamed = 0
        self.batches_sent = 0

    def pause(self):
        self.is_paused = True
        logger.info(f"Replay session {self.session_id} paused")

    def resume(self):
        self.is_paused = False
        logger.info(f"Replay session {self.session_id} resumed")

    def stop(self):
        self.is_stopped = True
        logger.info(f"Replay session {self.session_id} stopped")

    def set_speed(self, speed: float):
        self.speed_multiplier = max(0.01, speed)
        logger.info(f"Replay speed updated to {self.speed_multiplier}x")

    def _send_batch(self, batch: List[Dict[str, Any]]) -> bool:
        if not self.backend_url or not batch:
            return True

        req = urllib.request.Request(
            self.backend_url,
            data=json.dumps(batch).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.auth_token or ''}"
            },
            method="POST"
        )
        for attempt in range(5):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    if resp.status in (200, 201, 202):
                        self.batches_sent += 1
                        return True
                    if resp.status not in TRANSIENT_HTTP_STATUSES:
                        break
            except urllib.error.HTTPError as exc:
                if exc.code not in TRANSIENT_HTTP_STATUSES:
                    logger.error("Replay batch rejected by backend (HTTP %s)", exc.code)
                    return False
                logger.warning("Transient replay HTTP %s for %s", exc.code, self.session_id)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                logger.warning("Transient replay transport error for %s: %s", self.session_id, exc)
            if attempt < 4:
                time.sleep(min(2 ** attempt, 8))
        return False

    def replay_samples(self, samples_generator: Generator[Dict[str, Any], None, None]) -> int:
        batch = []
        last_ts = None

        for sample in samples_generator:
            if self.is_stopped:
                break

            while self.is_paused:
                time.sleep(0.1)
                if self.is_stopped:
                    break

            sample["session_id"] = self.session_id
            sample["source_scope"] = "CISCO_REPLAY"

            cur_ts = sample.get("timestamp_utc")
            if last_ts and cur_ts and self.speed_multiplier < 1000.0:
                try:
                    dt1 = datetime.fromisoformat(last_ts)
                    dt2 = datetime.fromisoformat(cur_ts)
                    delta_s = (dt2 - dt1).total_seconds()
                    if 0 < delta_s < 60:
                        sleep_s = delta_s / self.speed_multiplier
                        time.sleep(min(sleep_s, 2.0))
                except Exception:
                    pass
            last_ts = cur_ts

            batch.append(sample)
            self.samples_streamed += 1

            if len(batch) >= self.batch_size:
                if not self._send_batch(batch):
                    raise RuntimeError("Cisco replay batch was not accepted by the backend")
                batch = []

        if batch:
            if not self._send_batch(batch):
                raise RuntimeError("Cisco replay batch was not accepted by the backend")

        logger.info(f"Replay completed: {self.samples_streamed} samples in {self.batches_sent} batches")
        return self.samples_streamed
