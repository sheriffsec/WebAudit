# VibeAudit

VibeAudit is a local website security checkup. The browser interface is React, the API and scanner are Python/FastAPI, and SQLite stores local accounts and reports. Everything listens on your own computer.

## Start the app

Requirements: Node.js 20.19+ and Python 3.11+.

Open a terminal in the `vibeaudit` folder and run:

```sh
npm install
npm run dev
```

Open **http://127.0.0.1:5173**. The first start prepares a Python virtual environment and installs the pinned backend packages. The launcher then starts the local demo site, FastAPI, and the React development server. The backend creates and initializes the SQLite database automatically in `backend/data/`; SQLite does not need a separate server process. Press **Ctrl+C** to stop all services.

The launcher stops the other services if one fails to start or exits unexpectedly. If a port is already in use, close the other local app using that port and run `npm run dev` again.

## Demo account

- Email: `demo@vibeaudit.local`
- Password: `VibeAuditDemo!2026`

You can also sign up for a local account. Passwords are stored as hashes. Accounts and scan history remain in the local SQLite database.

## Try a demo scan

The only configured target is **Local Nginx + metrics demo** at `http://127.0.0.1:3000`. It is a small local Python fixture, not an actual Nginx server. It demonstrates a fake old-version banner, weak security headers, a fake `.env`, a fake JavaScript key, and a public Prometheus-style `/metrics` page. All demo values are fake.

The moderate scan runs checks one at a time:

1. Nmap checks the top 1,000 TCP ports with light version detection and polite timing.
2. Subfinder is recorded as skipped because the configured target is localhost.
3. Built-in checks inspect security headers, cookies, public files, JavaScript patterns, and `/metrics`.
4. FFUF checks a short list of common paths at a low request rate.
5. Nikto checks common web-server misconfiguration and version hints.
6. Gemini explains masked findings when an API key is configured. Otherwise, the report uses local fallback text.
7. If enabled, Gemini uses Google Search to look for cited public security advisories and CVEs for older detected NGINX/OpenSSH versions. The report shows source links and describes only high-level impact, never exploit steps.

The estimate is **3–5 minutes**. Actual time depends on tool availability, the local machine, and Gemini. Version checks compare banners with dated upstream baselines in `backend/config/software_versions.yaml` (OpenSSH Portable 10.6p2 and NGINX Stable 1.30.8, checked 2026-12-05). The report labels these as upstream comparisons, not proof of a vulnerability. Linux vendors can backport fixes; check the exact package build against its vendor advisory. The Gemini CVE lookup is optional and may incur Google Search API charges.

## Optional Gemini setup

Copy `.env.example` to `.env` and set `AI_PROVIDER`, `AI_MODEL`, and `AI_API_KEY`. Never commit `.env` or paste the key into source files. VibeAudit sends Gemini only masked finding data and normalized software/version labels, not raw pages or complete tool output. The key is not shown in the app, reports, or logs. If Gemini is unavailable, local fallback explanations are used.

Gemini explanations use Google's `generateContent` API. The optional vulnerability lookup uses Gemini's Google Search grounding and displays only citation links returned by the API from trusted project, CVE, or vendor security domains.

## Safety limits

- The server binds to loopback only.
- Scans are restricted to targets in `backend/config/scope.yaml`; the included development scope is localhost only.
- The scan form asks for permission confirmation, and the API checks the allow-list independently.
- Do not add a public target to the development scope. Use this demo until a reviewed authorized-scope workflow is implemented.
- Nmap, FFUF, and Nikto run sequentially with time limits and output caps. You can stop a running scan in the app.
- Discovered names are informational and are never added to scan scope.
- The app does not test business logic, social engineering, denial of service, third-party services, or the source repository.
- A clean report does not prove that a site is safe.

## Run tests and build

```sh
npm test
npm run build
```

## Folder guide

```text
vibeaudit/
├── backend/       FastAPI app, scanner, Python checks, configuration, and tests
├── frontend/      React app, styles, HTML entry point, and Vite config
├── scripts/       One-command local launcher and test runner
├── package.json   npm install / npm run dev / npm test / npm run build
└── README.md
```

Generated SQLite data, the Python virtual environment, Node packages, and secrets are ignored by Git. No agent instruction file or API key belongs in the repository.
