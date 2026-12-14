"""Idempotently refresh stored public demo analyses using the configured backend GenAI.

Requires an operator token. It never uploads new telemetry and processes only sessions
already marked public by the API. A delay is applied between generations to respect quotas.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request


API = (os.environ.get("CONFLUENCE_API_URL") or "https://confluence-api-qyvc.onrender.com").rstrip("/")
TOKEN = os.environ.get("ADMIN_AUTH_TOKEN", "")
MODEL = os.environ.get("LLM_MODEL") or os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
DELAY = max(4.0, float(os.environ.get("GENAI_BATCH_DELAY_SECONDS", "5")))


def request(path, method="GET"):
    req = urllib.request.Request(
        API + path,
        headers={"Authorization": "Bearer " + TOKEN, "Accept": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=90) as response:
        return json.loads(response.read())


def current_model_matches(investigation):
    return investigation and investigation.get("analysis_mode") == "gemini" and investigation.get("model_name") == MODEL


def regenerate(path, kind, counts):
    try:
        result = request(path, method="POST" if kind == "calltrace" else "GET")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            # Public mixed-module session listings can contain sessions without a trace report.
            counts["skipped"] += 1
            return True
        counts["failed"] += 1
        if exc.code == 429:
            counts["quota_limited"] = True
        else:
            counts["stopped_on_error"] = True
        return False
    if result.get("analysis_mode") == "gemini" and result.get("model_name") == MODEL:
        counts[kind] += 1
    else:
        counts["failed"] += 1
        # The API intentionally returns deterministic output on provider failure.
        # Stop here rather than making more requests after one failed GenAI attempt.
        counts["stopped_on_fallback"] = True
        return False
    time.sleep(DELAY)
    return True


def main():
    if not TOKEN:
        raise SystemExit("Set ADMIN_AUTH_TOKEN in the server-side shell; no token is read from arguments or printed.")
    parsed = urllib.parse.urlparse(API)
    if parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1"):
        raise SystemExit("Refusing to send admin credentials over non-HTTPS transport.")

    traces = request("/api/v1/traces/sessions?limit=500")
    netwatch = request("/api/v2/sessions?limit=500")
    regenerated = {"calltrace": 0, "netwatch": 0, "skipped": 0, "failed": 0, "quota_limited": False,
                   "stopped_on_error": False, "stopped_on_fallback": False}

    for item in traces:
        sid = urllib.parse.quote(item["session_id"], safe="")
        latest = request("/api/v1/reports/" + sid).get("rca_investigation")
        if current_model_matches(latest):
            regenerated["skipped"] += 1
            continue
        if not regenerate("/api/v1/rca/analyze?session_id=" + sid, "calltrace", regenerated):
            break

    for item in ([] if regenerated["quota_limited"] or regenerated["stopped_on_error"] or regenerated["stopped_on_fallback"] else netwatch):
        sid = urllib.parse.quote(item["session_id"], safe="")
        try:
            latest = request("/api/v2/sessions/" + sid + "/investigation")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            latest = None
        if current_model_matches(latest):
            regenerated["skipped"] += 1
            continue
        if not regenerate("/api/v2/rca/network/" + sid, "netwatch", regenerated):
            break

    print(json.dumps(regenerated, sort_keys=True))


if __name__ == "__main__":
    main()
