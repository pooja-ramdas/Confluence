# Deployment

## Status

No public deployment is active yet. The Vercel CLI has no authenticated user session or linked project; Render CLI/account access is unavailable. The repository can be deployed without changing application code once those account actions are completed.

The Linux x86-64 glibc native package is available as the [v1.0.0-rc.2 prerelease](https://github.com/pooja-ramdas/Confluence/releases/tag/v1.0.0-rc.2). It is a prerelease while cloud deployment and final end-to-end acceptance remain incomplete.

The local Windows-native deployment is verified at `http://localhost:8080`, with FastAPI at `http://localhost:8000`. It reuses `confluence.db`; `scripts/start.ps1` selects Docker Compose when its Linux engine is available and otherwise starts the native fallback.

## Production layout

- **Frontend:** Vercel static Vite build from `dashboard/frontend`; `vercel.json` enables React Router deep links. Set Vercel build environment variable `VITE_API_BASE_URL` to the deployed API's HTTPS origin.
- **Backend:** Render Docker Web Service built from `shared/Dockerfile`; `render.yaml` attaches `/data` and points SQLite at `/data/confluence.db`. It listens on Render's `PORT`, checks `/ready`, and uses separate generated ingestion and admin tokens. Set `CONFLUENCE_CORS_ORIGINS` to the exact Vercel production origin.
- **Storage/cost:** Render Free web services have no persistent disks; Free Postgres expires after 30 days. This blueprint therefore uses a paid 1 CPU / 2 GB web service plus 1 GB persistent disk. Applying it can incur charges and requires explicit budget approval. No infrastructure was created or purchased.
- **AI:** The blueprint starts in `LLM_PROVIDER=offline`; RCA remains labeled deterministic/rule-based. Configure a provider and secret key only after account owner supplies one. No real LLM credentials are available in this environment.
- **Native collectors:** Build and run on the monitored Linux/WSL host, not in Vercel. The published API receives only the samples the authorized collector sends.

## Deploy

1. Authenticate the Vercel CLI or connect the GitHub repository in Vercel. Set project root to `dashboard/frontend` and `VITE_API_BASE_URL` to the eventual Render HTTPS origin.
2. Authenticate Render and review the paid plan and disk in `render.yaml`. Do not apply without budget approval.
3. During Render Blueprint setup, provide `CONFLUENCE_CORS_ORIGINS` equal to the exact Vercel origin. Keep generated `API_AUTH_TOKEN` for collectors and `ADMIN_AUTH_TOKEN` for operators separate.
4. Verify Render `/health`, `/ready`, frontend API reads, report downloads, and a backend restart before distributing the URL.

## Local Docker

Use `powershell -ExecutionPolicy Bypass -File scripts/start.ps1` or set separate `API_AUTH_TOKEN` and `ADMIN_AUTH_TOKEN` then run `docker compose up --build -d`. Compose persists its database in the `confluence-data` volume. Do not run `docker compose down -v` unless you intend to delete it.
