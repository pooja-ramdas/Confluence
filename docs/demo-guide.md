# Demonstration guide

Start locally with `powershell -ExecutionPolicy Bypass -File scripts/start.ps1`; open `http://localhost:8080`. `scripts/status.ps1` reports service and database health. Existing stored samples and reports are actual historical run records; the site identifies their source and timestamps.

## 1. Runtime diagnostics — CallTrace-C

Open CallTrace-C, choose a recorded fault session, inspect the nested call tree and event log, then retrieve its HTML/PDF report. For a fresh Linux trace, compile an application against the public header or run the packaged `consumer_linked` example, then upload its JSONL through the authenticated trace-ingestion endpoint. Authenticated RCA tries Gemini first, then configured Groq/Qwen on provider failure; if neither returns valid output, the persisted result is labeled `rule_based_offline`.

## 2. Network observability — NetWatch AI

Select Demo for recorded Task 2 samples and use the bounded replay slider/play control. Samples are scripted demonstration values from the controlled Task 2 harness, not sensor measurements. Cisco Replay is a separate historical data scope. For live host metrics, build `netwatch` on Linux and run it with `--system`, `--interface`, `--disk`, or `--pid`; live collection does not run on native Windows.

## 3. Security — SecureOps Agent

Open SecureOps to see public aggregate severity counts. Add the operator-only `ADMIN_AUTH_TOKEN` on Connection to inspect protected findings, tool history, proposals, and audit output. The recorded fixture scan and validated approved patch are documented in `SECUREOPS-DEMO.md`; its real review-only PR is [#1](https://github.com/pooja-ramdas/Confluence/pull/1). Do not apply proposals without reviewing the evidence and approval policy.

## Integrated view

The Overview and Reports pages combine stored trace sessions, telemetry, findings, and report endpoints. Every displayed record is read from the API; demo/replay records remain labeled. The website cannot attach to a visitor's process. A collector on an authorized Linux host must explicitly send telemetry to the backend.
