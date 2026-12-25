# Email Intelligence Engine

100% free, local, pure-Python email intelligence dashboard for finding and verifying
business emails from a domain. Data stays in your local MongoDB; only crawling/OSINT,
SMTP verification probes, and (optionally) Google Gemini API calls go out to the internet.

## Live Showcase & Repository

- **GitHub repository:** https://github.com/zunni786/email-intelligence-engine
- **Live showcase (Vercel):** https://email-intelligence-engine-omega.vercel.app

The Vercel deployment is a static project showcase (landing page, real dashboard screenshots, API reference and setup guide). The scanner itself is local-first: it needs local MongoDB, Playwright Chromium, outbound SMTP port 25 and long-running background jobs, so run the engine on your own machine (or a container/VPS worker with `MONGO_URI` pointing at MongoDB Atlas).

## Free Remote Access via Tailscale (tailnet-only)

The engine stays local, but you can open the full dashboard from your phone or laptop anywhere for free through [Tailscale](https://tailscale.com/) (private VPN, free Personal plan). Only devices signed in to your own tailnet can reach it — it is **not** exposed to the public internet.

- **Dashboard URL (with Tailscale connected):** http://email-engine.tail639e77.ts.net/
- **How it works on this PC:** Tailscale runs as a Windows service and `tailscale serve --bg --http=80 8000` proxies your tailnet to `http://127.0.0.1:8000`. The FastAPI server itself still binds to loopback only.
- **On your phone or another laptop:** install the Tailscale app, sign in with the same Tailscale account used on this PC, turn the VPN switch ON, then open the URL above in any browser.
- **Auto-start:** the Windows scheduled task `EII Email Intelligence Engine` runs `scripts/start_engine.ps1` at logon and every 5 minutes. It starts the server only when `http://127.0.0.1:8000/api/health` is not answering, and writes logs to `%TEMP%\eii_logs\engine.*.log`.
- **Keep it reachable:** the PC must stay powered on and awake (set sleep to Never while plugged in), with the MongoDB and Tailscale services running.
- **Turn remote access off:** `tailscale serve --http=80 off` and `Disable-ScheduledTask -TaskName "EII Email Intelligence Engine"`.

## Features

- **6-stage pipeline per domain**: deep crawl + PDFs -> OSINT (Wayback, crt.sh, subdomains, GitHub, dorking) -> Gemini AI analysis -> email permutation -> live SMTP verification -> MongoDB save.
- **Live dashboard**: submit a single domain or upload a bulk list (`.txt` / `.csv`, up to 100 domains), watch stage-by-stage progress, logs, and job history.
- **Quick scan mode**: small crawl budget (6 pages, 1 PDF) and GitHub-only OSINT, for a much faster first pass. The bulk modal also has a quick option.
- **Job controls**: cancel a queued/running job, retry only the failed domains in a new bulk job, and auto-resume tracking the active job after a page reload.
- **Domain results**: filter by tabs (All, Verified 80+, Jobs/HR, Decision Makers), search, threshold filter, and CSV export.
- **Delete Domain**: remove a domain summary plus all its saved emails from MongoDB (with confirmation).
- **Gemini test**: one click in the top bar sends a minimal live request to verify your key/model/latency.
- Works offline for the UI (embedded CSS, no CDN) and falls back to rule-based extraction if Gemini is not configured.

## Requirements

- Windows 10/11, Python 3.10+
- Local MongoDB running at `mongodb://localhost:27017` (Community Server)
- Internet access for scraping, SMTP port 25 probes, and optional Gemini calls
- Optional: free Google Gemini API key from Google AI Studio

## Quick Start (Windows)

1. Start MongoDB locally (Windows service or `mongod`).
2. Double-click **`start.bat`**. It creates `.venv` if needed, installs `requirements.txt`, verifies Playwright Chromium, creates `.env` from `.env.example`, then launches `run.py`.
3. Open **http://127.0.0.1:8000** in your browser. API docs: http://127.0.0.1:8000/docs
4. Put your free Gemini key in `.env` as `GEMINI_API_KEY=...` (keep it secret; `.env` is not meant to be committed). Without a key, AI falls back to rule-based extraction and the Gemini pill shows "not configured".

### Manual Start (PowerShell)

```powershell
cd path\to\email_intelligence_engine
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe run.py
```

## Configuration (`.env`)

Copy `.env.example` to `.env` and adjust as needed:

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8000` | Local dashboard address |
| `MONGO_URI` / `MONGO_DB_NAME` | `mongodb://localhost:27017` / `email_extractor_db` | Local MongoDB target |
| `GEMINI_API_KEY` | empty | Free Google Gemini key; blank = rule-based fallback |
| `GEMINI_MODEL` / `GEMINI_FALLBACK_MODEL` | `gemini-3.5-flash-lite` / `gemini-3.5-flash` | AI models tried in order |
| `CRAWL_MAX_PAGES` / `CRAWL_MAX_PDFS` | `25` / `5` | Full-scan crawl budget |
| `QUICK_SCAN_MAX_PAGES` / `QUICK_SCAN_MAX_PDFS` | `6` / `1` | Quick-scan crawl budget |
| `BULK_MAX_DOMAINS` | `100` | Maximum domains per bulk job |
| `SMTP_TIMEOUT_SECONDS`, `OSINT_TIMEOUT_SECONDS`, `CRAWL_PAGE_TIMEOUT_MS` | `10`, `30`, `15000` | Per-step network timeouts |

## Dashboard Usage

- **Single scan**: enter a domain (e.g. `example.com`), optionally tick **Quick scan**, click **Start Scan**. Cached domains return instantly unless you use **Fresh Re-Scan**.
- **Bulk upload**: click **Bulk Upload**, paste domains or load a `.txt`/`.csv` file, optionally tick **Quick scan** / **Force re-scan**, then submit.
- **Job panel**: shows live percentage, the active pipeline stage (Crawl, OSINT, Gemini, Permute, Verify, Save), failed domains, and buttons **Cancel Job** / **Retry Failed** when applicable. The active job resumes in the UI after a reload.
- **Recent jobs**: the Job History card lists the latest 8 jobs; click one to view its status/logs (an active job is re-attached to live polling).
- **Top bar**: health pills for MongoDB and Gemini, plus **Test Gemini** for a live latency check.
- **Results**: switch tabs, search/filter, export CSV, **Fresh Re-Scan**, or **Delete Domain** (permanent removal from MongoDB).

## API Overview

- `GET /api/health` - service/MongoDB/Gemini status
- `POST /api/scan/single` - JSON `{domain, force_rescan?, quick?}`; returns cached result or queues a job
- `POST /api/scan/bulk` - JSON `{domains, force_rescan?, quick?}` or multipart/urlencoded form with `domains` text and/or file upload
- `GET /api/jobs?limit=` - newest jobs first, without log bodies
- `GET /api/jobs/{job_id}` - job status, progress, stage, logs, failed domains
- `POST /api/jobs/{job_id}/cancel` - cancel queued/running job (409 if already finished)
- `POST /api/jobs/{job_id}/retry-failed` - new bulk job for the failed domains (quick flag inherited)
- `GET /api/domains`, `GET /api/domains/{domain}` - cached domains and detail tabs
- `DELETE /api/domains/{domain}` - delete domain summary and emails
- `GET /api/export/{domain}/{all|verified80|jobs-hr}` and `GET /api/export/job/{job_id}/{all|verified80|jobs-hr}` - CSV exports
- `POST /api/gemini/test` - minimal live Gemini check (never exposes the key)

## Tests

```powershell
.\.venv\Scripts\python.exe test_web.py
.\.venv\Scripts\python.exe test_pipeline.py --offline
.\.venv\Scripts\python.exe test_verifier.py --offline
.\.venv\Scripts\python.exe test_discovery.py --offline
node --check static\app.js
```

Tests use temporary MongoDB databases (`email_extractor_test_*`) and drop them afterwards. The live pipeline test (without `--offline`) exercises real crawling, OSINT, SMTP, and Gemini.

## Troubleshooting

- **MongoDB connection errors / health pill red**: make sure the MongoDB service is started and `MONGO_URI` is correct.
- **Gemini failed / not configured**: check `GEMINI_API_KEY` in `.env`, restart the server, click **Test Gemini**. If Google retires a model, update `GEMINI_MODEL` / `GEMINI_FALLBACK_MODEL` in `.env`.
- **Crawling returns few pages**: run `.\.venv\Scripts\python.exe -m playwright install chromium` once.
- **Port 8000 busy**: change `APP_PORT` in `.env`.
- **Bulk limit exceeded**: split lists to at most `BULK_MAX_DOMAINS` (default 100) per job.
