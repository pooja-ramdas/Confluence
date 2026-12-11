# Deployment

## Status

No public deployment is active yet. Vercel CLI authentication is restored, but this repository is not linked to a Vercel project. The Turso database still needs to be created and its access token stored in Vercel; only free tiers are authorized.

The Linux x86-64 glibc native package is available as the [v1.0.0-rc.2 prerelease](https://github.com/pooja-ramdas/Confluence/releases/tag/v1.0.0-rc.2). It is a prerelease while cloud deployment and final end-to-end acceptance remain incomplete.

The local Windows-native deployment is verified at `http://localhost:8080`, with FastAPI at `http://localhost:8000`. It reuses `confluence.db`; `scripts/start.ps1` selects Docker Compose when its Linux engine is available and otherwise starts the native fallback.

## Production layout

- **Vercel multi-service project:** Root `vercel.json` defines `frontend` (Vite at `dashboard/frontend`) and `confluence_api` (FastAPI at `shared.api.app:app`). The frontend calls the API at same-origin `/api/*`; FastAPI docs/schema live at `/api/docs` and `/api/openapi.json` to avoid the UI's `/docs` route. Health and readiness are routed at `/health`, `/health/*`, and `/ready`. Vercel build uses no external API origin.
- **Backend persistence and credentials:** Production requires `APP_ENV=production`, persistent `DATABASE_URL=libsql://...`, `TURSO_AUTH_TOKEN`, and distinct `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` in Vercel's encrypted environment settings. Keep provider keys out of `VITE_*` values and source control. The API must not be deployed with default local SQLite on ephemeral function storage.
- **Long-running work:** Vercel functions are request-bounded and do not host persistent native collectors or reliable long-running scanner/remediation jobs. `render.yaml` remains the container deployment for those operations; Render Free sleeps and its filesystem is ephemeral, so it also requires Turso and its documented free-tier limits.
- **Storage/cost:** Render Free local files are ephemeral, the web service sleeps after 15 idle minutes, and Render says Free instances are not for production. Render Free Postgres expires after 30 days, so it is not used. The authorized no-cost design uses Turso Free for persistent SQLite-compatible data; current listed limits are 5 GB storage and 10 million row writes per month. Exceeding free limits must not enable paid overages. These free limits and service constraints are documented by [Render](https://render.com/docs/free) and [Turso](https://turso.tech/pricing).
- **AI:** The blueprint starts in `LLM_PROVIDER=offline`; RCA remains labeled deterministic/rule-based. Configure a provider and secret key only after account owner supplies one. No real LLM credentials are available in this environment.
- **Native collectors:** Build and run on the monitored Linux/WSL host, not in Vercel. The published API receives only the samples the authorized collector sends.

## Deploy

1. Create the approved free Turso database; keep its `libsql://` URL and database token private.
2. In Vercel, import this repository with root at `.`, and set `APP_ENV=production`, `DATABASE_URL`, `TURSO_AUTH_TOKEN`, and distinct random `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` for Production.
3. Deploy the root `vercel.json` as a Services project. The Vite build defaults to same-origin `/api` calls; do not set `VITE_API_BASE_URL` for this layout.
4. Verify `/health`, `/ready`, `/api/docs`, actual API reads, report downloads, and database persistence after a function cold start. Keep native collection and long-running SecureOps execution on the Linux host or a persistent worker.

## Local Docker

Use `powershell -ExecutionPolicy Bypass -File scripts/start.ps1` or set separate `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` then run `docker compose up --build -d`. Compose persists its local SQLite database in the `confluence-data` volume. Do not run `docker compose down -v` unless you intend to delete it. For a cloud free-tier deploy, use the external libSQL database; production mode refuses local SQLite on an ephemeral host.
