"""
cisco_downloader.py — Reproducible downloader for the official Cisco Telemetry Dataset.
Source: https://github.com/cisco-ie/telemetry
License: Community Data License Agreement - Permissive 1.0 (CDLA-Permissive-1.0)
"""

import os
import sys
import hashlib
import json
import urllib.request
import zipfile
import gzip
from pathlib import Path

CISCO_REPO_RAW = "https://raw.githubusercontent.com/cisco-ie/telemetry/master"
REPO_COMMIT_SHA = "476974db933f789d311029da9fef4c09dbe914eb"  # latest master HEAD

DATASET_FILES = {
    "bgpclear_ground_truth": {
        "url": f"{CISCO_REPO_RAW}/2/bgpclear_ground_truth.txt",
        "filename": "bgpclear_ground_truth.txt",
        "description": "Ground truth event timeline for BGP Clear anomaly scenario",
    },
    "baseline_header": {
        "url": f"{CISCO_REPO_RAW}/0/baseline_header.txt",
        "filename": "baseline_header.txt",
        "description": "Official column definitions for Cisco telemetry CSV files",
    },
    "portflap_casedata": {
        "url": f"{CISCO_REPO_RAW}/4/portflap_casedata.txt",
        "filename": "portflap_casedata.txt",
        "description": "Ground truth event timeline for Port Flap anomaly scenario",
    },
}

def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def download_cisco_telemetry(dest_dir: Path, include_data_archive: bool = False) -> dict:
    dest_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "source_repository": "https://github.com/cisco-ie/telemetry",
        "license": "Community Data License Agreement - Permissive 1.0 (CDLA-Permissive-1.0)",
        "citation": "Putina et al., Telemetry-based stream-learning of BGP anomalies, ACM SIGCOMM BigDama 2018",
        "downloaded_files": {},
    }

    for key, info in DATASET_FILES.items():
        out_path = dest_dir / info["filename"]
        print(f"Downloading {info['filename']} from {info['url']}...")
        urllib.request.urlretrieve(info["url"], str(out_path))
        sha256 = compute_sha256(out_path)
        manifest["downloaded_files"][key] = {
            "path": str(out_path),
            "size_bytes": out_path.stat().st_size,
            "sha256": sha256,
            "description": info["description"]
        }

    return manifest

if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "raw"
    m = download_cisco_telemetry(target)
    print("Download completed successfully:")
    print(json.dumps(m, indent=2))
