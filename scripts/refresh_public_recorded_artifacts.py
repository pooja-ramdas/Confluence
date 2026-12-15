#!/usr/bin/env python3
"""Refresh static copies of explicitly public, completed demo records and reports.

Run before publishing changed historical investigations:
  python scripts/refresh_public_recorded_artifacts.py --api-base https://confluence-api-qyvc.onrender.com

The exporter uses anonymous read-only API routes and rejects non-public session IDs.
It never invokes RCA, anomaly analysis, scanners, or an LLM.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "dashboard" / "frontend" / "public" / "recorded-data"
MAX_ARTIFACT_BYTES = 20 * 1024 * 1024
PUBLIC_ID = re.compile(r"^public-(?:demo|cisco)-[a-zA-Z0-9_-]+$")
SECRET_MARKERS = (re.compile(r"AIza[0-9A-Za-z_-]{30,}"), re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"), re.compile(r"sk-[A-Za-z0-9]{24,}"))


class ExportError(RuntimeError):
    pass


def read_api(base: str, route: str, binary: bool = False) -> bytes:
    request = urllib.request.Request(base + route, headers={"Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            if response.status != 200:
                raise ExportError(f"{route}: unexpected HTTP {response.status}")
            body = response.read(MAX_ARTIFACT_BYTES + 1)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ExportError(f"{route}: public API read failed ({type(exc).__name__})") from exc
    if len(body) > MAX_ARTIFACT_BYTES:
        raise ExportError(f"{route}: response exceeds public artifact limit")
    if any(pattern.search(body.decode("utf-8", "ignore")) for pattern in SECRET_MARKERS):
        raise ExportError(f"{route}: credential-like value found; refusing public export")
    if not binary:
        try:
            json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExportError(f"{route}: invalid JSON response") from exc
    return body


def persist(data: bytes, extension: str) -> str:
    digest = hashlib.sha256(data).hexdigest()
    relative = f"data/{digest}.{extension}"
    target = OUTPUT / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        temporary = target.with_suffix(target.suffix + ".tmp")
        temporary.write_bytes(data)
        temporary.replace(target)
    return "/recorded-data/" + relative


def save_json(base: str, manifest: dict[str, Any], api_route: str) -> Any:
    data = read_api(base, api_route)
    manifest["resources"][api_route] = persist(data, "json")
    return json.loads(data)


def save_list(manifest: dict[str, Any], route: str, items: list[Any]) -> None:
    body = json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    manifest["resources"][route] = persist(body, "json")


def prune_unreferenced(manifest: dict[str, Any]) -> None:
    referenced = {Path(path).name for group in ("resources", "reports") for path in manifest[group].values()}
    for path in (OUTPUT / "data").iterdir():
        if re.fullmatch(r"[0-9a-f]{64}\.(?:json|html|pdf)", path.name) and path.name not in referenced:
            path.unlink()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-base", required=True, help="Public FastAPI origin; no credentials are sent")
    args = parser.parse_args()
    base = args.api_base.rstrip("/")
    if not base.startswith("https://"):
        parser.error("--api-base must use HTTPS")
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "api_origin": base,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source": "Anonymous public Confluence API; completed recorded sessions only",
        "resources": {},
        "reports": {},
        "counts": {"calltrace": 0, "netwatch": 0},
    }

    trace_route = "/api/v1/traces/sessions?limit=200"
    traces = json.loads(read_api(base, trace_route))
    if not isinstance(traces, list):
        raise ExportError("trace session list is not an array")
    traces = [item for item in traces if item.get("environment", "").startswith("PUBLIC DEMO /") and item.get("status") == "COMPLETED"]
    save_list(manifest, trace_route, traces)
    for session in traces:
        sid = session.get("session_id", "")
        if not PUBLIC_ID.fullmatch(sid):
            raise ExportError("trace session has a non-public or invalid ID")
        for suffix in ("events?limit=10000", "call-tree", "memory-stats"):
            route = f"/api/v1/traces/sessions/{sid}/{suffix}"
            save_json(base, manifest, route)
        report_route = f"/api/v1/reports/{sid}"
        save_json(base, manifest, report_route)
        for fmt in ("html", "pdf"):
            route = f"/api/v1/reports/{sid}/{fmt}"
            body = read_api(base, route, binary=True)
            if fmt == "html" and not body.lstrip().lower().startswith((b"<!doctype html", b"<html")):
                raise ExportError(f"{route}: response is not a complete HTML document")
            if fmt == "pdf" and (not body.startswith(b"%PDF-") or b"%%EOF" not in body[-2048:]):
                raise ExportError(f"{route}: response is not a complete PDF")
            asset = persist(body, fmt)
            manifest["reports"][route] = asset
        manifest["counts"]["calltrace"] += 1

    for scope in ("LIVE", "CISCO_REPLAY", "DEMO"):
        route = f"/api/v2/sessions?limit=200&source_scope={scope}"
        sessions = json.loads(read_api(base, route))
        if not isinstance(sessions, list):
            raise ExportError(f"{scope} session list is not an array")
        completed = []
        for session in sessions:
            sid = session.get("session_id", "")
            if (not PUBLIC_ID.fullmatch(sid) or session.get("status") != "COMPLETED" or
                    session.get("source_scope") != scope or session.get("config", {}).get("public_demo") is not True):
                continue
            completed.append(session)
        save_list(manifest, route, completed)
        for session in completed:
            sid = session["session_id"]
            for suffix in ("timeseries?limit=5000&downsample_step=2", "snapshot"):
                save_json(base, manifest, f"/api/v2/sessions/{sid}/{suffix}")
            save_json(base, manifest, f"/api/v2/anomalies?limit=500&session_id={sid}")
            save_json(base, manifest, f"/api/v2/sessions/{sid}/investigation")
            for fmt in ("html", "pdf"):
                report_route = f"/api/v2/reports/{sid}/{fmt}"
                body = read_api(base, report_route, binary=True)
                if fmt == "html" and not body.lstrip().lower().startswith((b"<!doctype html", b"<html")):
                    raise ExportError(f"{report_route}: response is not a complete HTML document")
                if fmt == "pdf" and (not body.startswith(b"%PDF-") or b"%%EOF" not in body[-2048:]):
                    raise ExportError(f"{report_route}: response is not a complete PDF")
                manifest["reports"][report_route] = persist(body, fmt)
            manifest["counts"]["netwatch"] += 1

    if manifest["counts"]["calltrace"] < 8 or manifest["counts"]["netwatch"] < 12:
        raise ExportError(f"incomplete public session export: {manifest['counts']}")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    temp_manifest = OUTPUT / "manifest.json.tmp"
    temp_manifest.write_bytes(encoded)
    temp_manifest.replace(OUTPUT / "manifest.json")
    prune_unreferenced(manifest)
    print(json.dumps({**manifest["counts"], "resources": len(manifest["resources"]), "reports": len(manifest["reports"]), "manifest_bytes": len(encoded)}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ExportError as exc:
        print(f"public recording export aborted: {exc}", file=sys.stderr)
        raise SystemExit(1)
