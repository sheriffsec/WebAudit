# VibeAudit progress

## Status

- MVP is implemented under `vibeaudit/` with `backend/`, `frontend/`, `scripts/`, a pinned `package.json`/lockfile, README, and local SQLite storage.
- Git origin is configured as `https://github.com/sheriffsec/WebAudit.git`. Work is local; no remote push has been made.
- The user's Gemini `.env` was moved into this folder without displaying its contents. `.gitignore` excludes it. Its key has not been copied into source, logs, reports, or this file.
- Scope contains the local fake NGINX/metrics demo plus the user's explicitly authorized `https://connectxeo.com`, configured as owned and Level 2 only. No live scan was run.
- Fixed the disabled Gemini option: the loader accepts `GEMINI_API_KEY` (including whitespace around the name), and the local `.env` now has a Gemini model configured. The API key value was not read into chat or logs.
- NGINX Stable `1.30.8` and Portable OpenSSH `10.6p2` are the dated upstream comparison baselines checked on 2026-12-05. Older banners are informational only. The report warns that this does not prove a vulnerability and vendors may backport fixes.
- When enabled, Gemini uses Google Search grounding to look for cited CVEs/advisories for older detected versions. It sends normalized product/version data only, accepts citations only from approved vendor/CVE domains, gives high-level impact only, and labels results as leads to verify. Google Search grounding may incur API charges.
- The backend test suite passes: 64 passed. The frontend production build passes.
- Fixed the browser's blank screen: removed the React plugin inline preamble that violated the strict CSP and enabled Vite's automatic JSX transform. Vite production build passes.
- The latest browser screenshot showed that the frontend refreshed while an older FastAPI process remained active. Added an API contract check so the launcher identifies that stale backend and tells the user to restart it.
- Removed the thick top accent from the sign-in card and changed finding severity accents to full-card border colors.
- Fixed restarts with port 3000 already in use: the launcher identifies and reuses the local VibeAudit demo/API/frontend, and refuses unrelated services without stopping them.
- `npm install` completed in the user's environment and `npm run build` passed (Vite 7.3.0). The first API setup attempt failed when pip could not resolve a Python 3.14 `pydantic-core` wheel. The launcher now creates a virtualenv with system packages visible; its imports were verified, so the next `npm run dev` skips pip.
- No server was left running by this work.

## Simple summary

Built a small login-first security checker with a local demo account, local SQLite auth/history, a permission checkbox, sequential Nmap/site-check/FFUF/Nikto workflow, a readable report, and optional Gemini explanations plus cited version research. It checks NGINX and OpenSSH version banners against a dated upstream baseline and does not call a banner proof of vulnerability.

How to try it: from `vibeaudit/`, run `npm install`, then `npm run dev`; open `http://127.0.0.1:5173` and choose the demo account. The project registry is unreachable in this workspace, so the user will need npm access for the first install. The local demo target is `http://127.0.0.1:3000`.

Next: stop the currently running `npm run dev` with Ctrl+C, then run it again so FastAPI reloads the new scope and Gemini settings. Sign in, select `https://connectxeo.com`, confirm permission, type `connectxeo.com`, and start only when ready. This work did not launch a live scan.

## Waiting for Husnain

- **Live scan:** The user authorized `https://connectxeo.com` for Level 2. The user should start the scan from their browser when ready; this agent did not scan the public site.

## Log

### MVP implementation

- Reused the cloned React interface structure and placed it under `frontend/`; retained the Python scanner and FastAPI API under `backend/`.
- Added SQLite-backed demo signup/login, a demo user, explicit allow-list enforcement, permission confirmation, background progress, stop handling, report download, and history.
- The Level 2 sequence runs Nmap first, skips Subfinder on localhost, then executes built-in checks, FFUF, and Nikto one at a time.
- Added NGINX/OpenSSH version comparison with an official source URL and check date, plus optional Gemini Google Search grounded vulnerability research with approved citations and vendor-backport cautions.
- Added a one-command launcher that prepares the Python environment, starts the fake local site/API/Vite, reports startup errors, and stops the process groups together. SQLite is initialized by the API; it has no separate server process.
- Fixed Python 3.14 dependency setup: the launcher now lets its virtualenv see already-installed system packages and only runs pip when imports are missing. Verified the virtualenv imports and `npm run build` succeeds.
- Removed duplicate parent-folder project files. The top-level deliverable is `vibeaudit/`; platform-protected workspace metadata directories may remain at the parent level.
- Updated `README.md`, `PLAN.md`, this progress log, and the npm scripts. No `AGENTS.md` is included in the deliverable.
- Full verification: `PYTHONPATH=backend/src python3 -m compileall -q backend/src backend/tests` passed; `PYTHONPATH=backend/src python3 -m pytest -q backend/tests` passed (60 tests). The frontend production build was attempted and is awaiting npm dependencies.
