# Deployment

## Status

No public deployment is active yet. The repository is linked to Vercel and the `confluence-prod` Turso database exists. Render's Confluence API service has not been provisioned; only the previously approved free tiers are authorized.

The Linux x86-64 glibc native package is available as the [v1.0.0-rc.2 prerelease](https://github.com/pooja-ramdas/Confluence/releases/tag/v1.0.0-rc.2). It is a prerelease while cloud deployment and final end-to-end acceptance remain incomplete.

The local Windows-native deployment is verified at `http://localhost:8080`, with FastAPI at `http://localhost:8000`. It reuses `confluence.db`; `scripts/start.ps1` selects Docker Compose when its Linux engine is available and otherwise starts the native fallback.

## Production layout

- **Vercel frontend:** Root `vercel.json` builds only the React/Vite static frontend from `dashboard/frontend`. Its SPA fallback serves client routes. Do not deploy FastAPI as a Vercel function: its ML, PDF, database and scanner dependencies exceed the function bundle limit and long-running work needs a container.
- **Render API:** Deploy `render.yaml` as a Free Docker web service. It exposes `/health`, `/ready`, `/api/docs` and the versioned API on the Render HTTPS origin. Configure `DATABASE_URL=libsql://...`, `TURSO_AUTH_TOKEN`, and separate generated `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` as Render environment secrets. Set `CONFLUENCE_CORS_ORIGINS` to the exact Vercel production origin. Do not put credentials in `VITE_*` values or source control.
- **Frontend API configuration:** Set Vercel's production build variable `VITE_API_BASE_URL` to the Render API origin (for example, `https://confluence-api.onrender.com`, using the actual assigned hostname). If missing, the UI reports a configuration error instead of interpreting the SPA HTML as an API response.
- **Long-running work:** Vercel functions are request-bounded and do not host persistent native collectors or reliable long-running scanner/remediation jobs. `render.yaml` remains the container deployment for those operations; Render Free sleeps and its filesystem is ephemeral, so it also requires Turso and its documented free-tier limits.
- **Storage/cost:** Render Free local files are ephemeral, the web service sleeps after 15 idle minutes, and Render says Free instances are not for production. Render Free Postgres expires after 30 days, so it is not used. The authorized no-cost design uses Turso Free for persistent SQLite-compatible data; current listed limits are 5 GB storage and 10 million row writes per month. Exceeding free limits must not enable paid overages. These free limits and service constraints are documented by [Render](https://render.com/docs/free) and [Turso](https://turso.tech/pricing).
- **AI:** Gemini (`gemini-3.8-flash`) is primary. The shared adapter supports Groq-hosted Qwen (`qwen/qwen3.8-27b`) as a secondary provider and the deterministic engine as final fallback. The Groq model ID is currently listed in Groq's [supported models](https://console.groq.com/docs/models) and supports JSON output; actual account access must be verified with an authenticated model-list request. Production currently has 2/8 CallTrace records attributed to Gemini, 0/12 NetWatch records attributed to Gemini, and no verified production SecureOps GenAI result. Render logs recorded Gemini HTTP 429 and timeout failures; stored results remain correctly labeled deterministic. Groq credentials are not present in the local `.env` and production Groq execution is not yet verified. `/health/ai-provider` reports configuration only, not connectivity. Keep both keys exclusively in Render secrets; do not enable billing.
- **Native collectors:** Build and run on the monitored Linux/WSL host, not in Vercel. The published API receives only the samples the authorized collector sends.

## Deploy

1. In Render, create/update the service from `render.yaml`. Use the existing Turso `libsql://` database URL and a database-scoped read/write token; keep both private. Configure `LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.8-flash`, `LLM_FALLBACK_PROVIDER=groq`, `GROQ_MODEL=qwen/qwen3.8-27b`, plus private `GEMINI_API_KEY` and `GROQ_API_KEY` secrets. Use free API quotas only; do not configure billing. Verify model access through the provider's authenticated model-list endpoint before regeneration.
2. After Render assigns the service host, set its exact Vercel origin in `CONFLUENCE_CORS_ORIGINS`. Confirm the Render service is healthy at `/health` and `/ready`.
3. In Vercel, import the repository at root `.`, set Production `VITE_API_BASE_URL` to the assigned Render origin, and deploy the static frontend.
4. Verify the public Vercel page, frontend-to-API requests, `/api/docs` on Render, report downloads, and Turso writes/reads after a backend restart. Keep native collection and long-running privileged execution on an authorized Linux host or worker.

## GenAI

The shared adapter attempts the configured primary provider, then the configured secondary provider when credentials exist. HTTP 429 responses honor `Retry-After` or provider reset headers and open a bounded cooldown so the next operation bypasses a quota-limited provider. Timeouts, transient server/auth/configuration errors, malformed JSON, and schema-invalid output also fail over. If neither provider returns validated output, the existing deterministic module analysis is persisted with `rule_based_offline` attribution. No LLM calls occur during ordinary public page loads; public reports reuse stored investigations.

To refresh public historical investigations after provider access is verified, run `python scripts/regenerate_public_genai.py` in a trusted operator environment with `CONFLUENCE_API_URL` and `ADMIN_AUTH_TOKEN` set server-side. The script processes only public-listed sessions, skips already-current model outputs, waits between requests, and stops on fallback/quota errors. It never sends credentials to the frontend or commits them.

Cisco replay is disabled unless `CISCO_BGP_CLEAR_CSV` and/or `CISCO_PORT_FLAP_CSV` points to a licensed dataset file available to the API container. Without those files, the API returns 503 rather than creating an empty replay session.

## Local Docker

Use `powershell -ExecutionPolicy Bypass -File scripts/start.ps1` or set separate `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` then run `docker compose up --build -d`. Compose persists its local SQLite database in the `confluence-data` volume. Do not run `docker compose down -v` unless you intend to delete it. For a cloud free-tier deploy, use the external libSQL database; production mode refuses local SQLite on an ephemeral host.
