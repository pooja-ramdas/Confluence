# Security model and review

## Authorization

- Anonymous API access is limited to health/readiness, aggregate SecureOps counts, and read-only recorded views.
- Telemetry ingestion and replay initiation use `API_AUTH_TOKEN`.
- SecureOps findings/evidence, agent runs, proposals, decisions, application, and audit reports require a distinct `ADMIN_AUTH_TOKEN`. The API fails closed if missing or equal to the ingestion token; comparison uses `hmac.compare_digest`.
- The UI keeps the operator token in JavaScript memory only. Never put tokens, LLM keys, or GitHub credentials into `VITE_*` variables.
- Docker/Render secrets are supplied at runtime. `.env` is ignored; use separate, high-entropy secrets.

## Agent boundaries

The SecureOps loop has bounded transitions, calls, retries, and scanner timeouts. Its tools constrain paths to the authorized repository; scanner output, issue text, and repository files are treated as untrusted. High-risk remediation requires approval, validation, and rescan; the agent cannot merge or deploy. GitHub Actions run security scanning with read-only repository permissions except the tag-only release workflow's `contents: write` permission.

## Data and public demo

Public demonstration values are historical and marked as DEMO/replay. The Task 2 fixture executes a bounded workload but uses its explicitly scripted sample series. Do not ingest private source, host identifiers, or secrets into a public demo backend. Cisco replay is historical; it is never labeled as live.

## Exceptions and unresolved limits

- `project3-devsecops/policies/container_exceptions.json` contains expiring, exact package/CVE exceptions for unfixed base-image HIGH findings; entries remain visible in scan reports and expire 2027-02-01.
- The Render backend and Vercel public frontend are deployed; Render stores the Gemini key as a private service secret. Production Gemini API execution and persisted GenAI investigations still require a successful authenticated smoke run before they can be claimed. No paid service was authorized or purchased.
- Gemini and Groq calls run only from the backend during authenticated analysis or bounded SecureOps runs. Sanitized evidence is treated as untrusted data, secrets and email addresses are redacted, output is JSON-validated, and only verified evidence references are retained. Gemini is primary, Groq/Qwen is secondary, and the deterministic analyzer remains the final fallback when credentials, quota, or service availability are absent. Never put provider credentials in `VITE_*` variables. Production Groq credentials and model access must be verified before claiming Groq execution.
- Run Semgrep, Gitleaks, Trivy, dependency audits, and the security gate through the pinned `security.yml` workflow. Its results attach to each CI/release run; do not treat absent scanner results as clean.
