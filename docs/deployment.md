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
- **AI:** Render is configured with `LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.8-flash`, and a private `GEMINI_API_KEY` service secret. No key is stored in Git or Vercel. A limited production backfill verified 2 CallTrace responses from Gemini, but NetWatch requests returned provider HTTP errors and persisted deterministic `rule_based_offline` results; SecureOps has not had a live provider response verified. `/health/ai-provider` confirms configuration only (`connectivity_checked=false`), not model connectivity. Do not label fallback results as Gemini output. The backend records the provider HTTP status for subsequent diagnosis.
- **Native collectors:** Build and run on the monitored Linux/WSL host, not in Vercel. The published API receives only the samples the authorized collector sends.

## Deploy

1. In Render, create/update the service from `render.yaml`. Use the existing Turso `libsql://` database URL and a database-scoped read/write token; keep both private. Add the Gemini API key from Google AI Studio to the private `GEMINI_API_KEY` setting; do not enable billing. Check the free-tier model availability and quotas for the account before running historical batches.
2. After Render assigns the service host, set its exact Vercel origin in `CONFLUENCE_CORS_ORIGINS`. Confirm the Render service is healthy at `/health` and `/ready`.
3. In Vercel, import the repository at root `.`, set Production `VITE_API_BASE_URL` to the assigned Render origin, and deploy the static frontend.
4. Verify the public Vercel page, frontend-to-API requests, `/api/docs` on Render, report downloads, and Turso writes/reads after a backend restart. Keep native collection and long-running privileged execution on an authorized Linux host or worker.

To refresh public historical investigations after changing the backend model, run `python scripts/regenerate_public_genai.py` in a trusted operator environment with `CONFLUENCE_API_URL` and `ADMIN_AUTH_TOKEN` set server-side. The script uses only public-listed sessions, skips already-current Gemini results, waits between requests, and stops on a Gemini 429 quota response. It never sends credentials to the frontend or commits them.

Cisco replay is disabled unless `CISCO_BGP_CLEAR_CSV` and/or `CISCO_PORT_FLAP_CSV` points to a licensed dataset file available to the API container. Without those files, the API returns 503 rather than creating an empty replay session.

## Local Docker

Use `powershell -ExecutionPolicy Bypass -File scripts/start.ps1` or set separate `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` then run `docker compose up --build -d`. Compose persists its local SQLite database in the `confluence-data` volume. Do not run `docker compose down -v` unless you intend to delete it. For a cloud free-tier deploy, use the external libSQL database; production mode refuses local SQLite on an ephemeral host.
