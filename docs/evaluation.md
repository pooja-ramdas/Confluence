# Evaluation record

Results below are measured in the recorded Task 1–3 test and CI runs; they are not current production measurements.

## Native and application results

- CallTrace-C CTest: 8/8 passed under Linux with AddressSanitizer and UndefinedBehaviorSanitizer in CI. Linked and `dlopen` third-party examples are also CTest cases.
- Backend Python regression: 63 passed in the Task 3 completion run; selected Task 1/2 regressions: 20 passed in the Windows handover. Windows Python 3.8.2 `TestClient` hangs; Linux Python 3.11 CI is the authoritative API test environment.
- Cisco Scenario 2 evaluation: recorded run detected 11/11 labeled BGP-clear events; measured precision 1.0, recall 1.0, F1 1.0. This is a historical dataset result, not a live guarantee.
- SecureOps isolated fixture: 25 findings across four scanners in 14 tool calls; five deterministic investigations because no LLM key was configured. An approved CWE-134 patch passed targeted GCC validation and changed-file rescan, reducing baseline findings 4→2. The separate CWE-120 fixture remained.
- Task 4 browser: rendered `/`, `/calltrace`, `/netwatch`, `/secureops`, and `/reports` against the restored local API. Trace report HTML returned HTTP 200. Local Windows-native fallback health/readiness and database persistence passed after restart.
- Frontend: TypeScript typecheck, ESLint, 3 Vitest tests, production Vite build, and npm audit (0 advisories) passed in the Task 4 run. The Plotly chunk remains about 1.2 MB before gzip (406 KB gzip); Three.js chunk is about 473 KB before gzip (119 KB gzip).
- Task 5 current head CI: Confluence CI and SecureOps security pipeline passed on `aa660092a55a499ad145bab2cb914c7d43e2353a`; native release build/CTest passed 8/8, and the release job compiled and ran linked and `dlopen` consumers from the packaged tarball. Downloaded `v1.0.0-rc.2` matched its published SHA-256; its public header, shared/static libraries, `ct_diag`, `netwatch`, docs, metadata, examples, and MIT license were present.
- Local Windows fallback after Task 5 auth changes: all eight SPA paths returned HTTP 200, `/health` healthy, `/ready` SQLite connected, 17 trace sessions and 33 NetWatch sessions returned, HTML trace report returned HTTP 200, collector token received 401 for SecureOps findings and separate operator token received 200. AI provider accurately reports `offline`.

## Limits

- Deployment has not been performed; no public production latency, throughput, or AI response measurement exists.
- The README's historical CallTrace `<0.05 µs` and NetWatch `768 KB / 0% CPU` claims are retained from prior project measurements and have not been independently remeasured in this finalization run.
- No authenticated LLM key is present. Current RCA uses deterministic analysis and reports its mode.
- Native `/proc` collection is Linux-only. The Windows fallback serves the dashboard and persisted historical data but does not collect Windows machine telemetry.
- No current live-agent remediation rate is claimed. Only the recorded isolated demo above was validated.
