#!/usr/bin/env python3
"""
Diagnostic CLI utility to upload local JSONL trace files to the Confluence backend API.
"""

import sys
import os
import argparse
import json
from pathlib import Path
import httpx

def upload_trace(trace_file: str, api_url: str, token: str, batch_size: int = 500):
    path = Path(trace_file)
    if not path.exists():
        print(f"Error: Trace file '{trace_file}' does not exist.")
        sys.exit(1)

    print(f"[Uploader] Reading {trace_file}...")
    batch = []
    total_uploaded = 0

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}"
    }

    endpoint = f"{api_url.rstrip('/')}/api/v1/traces/ingest"

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                batch.append(ev)
            except Exception as e:
                print(f"[Uploader] Warning: skipped invalid line ({e})")
                continue

            if len(batch) >= batch_size:
                resp = httpx.post(endpoint, headers=headers, json=batch, timeout=30.0)
                resp.raise_for_status()
                total_uploaded += len(batch)
                print(f"[Uploader] Uploaded {total_uploaded} events...")
                batch = []

    if batch:
        resp = httpx.post(endpoint, headers=headers, json=batch, timeout=30.0)
        resp.raise_for_status()
        total_uploaded += len(batch)

    print(f"[Uploader] Successfully uploaded {total_uploaded} trace events to {endpoint}")

def main():
    parser = argparse.ArgumentParser(description="Upload JSONL traces to Confluence API")
    parser.add_argument("trace_file", help="Path to .jsonl trace file")
    parser.add_argument("--url", default="http://localhost:8000", help="Base API URL (default: http://localhost:8000)")
    parser.add_argument("--batch-size", type=int, default=500, help="Batch size for POST requests")

    args = parser.parse_args()
    token = os.getenv("API_AUTH_TOKEN", "")
    if not token:
        parser.error("Set API_AUTH_TOKEN in the environment; credentials are not accepted as command-line arguments")
    upload_trace(args.trace_file, args.url, token, args.batch_size)

if __name__ == "__main__":
    main()
