# VibeAudit plan

Work phases in order. Check a task only after its implementation and required tests are complete. Human steps and blocked downloads go in `PROGRESS.md` under “Waiting for Husnain.”

## MVP steering from Husnain (current priority)

The user asked for a small, usable first delivery before expanding the original phase plan. Keep the React frontend, Python/FastAPI backend, and SQLite database together in `vibeaudit/`. Run `npm install` / `npm run dev` from that folder. Keep `.env`, `.venv`, generated databases, and `AGENTS.md` out of Git. Scan only exact targets in `scope.yaml`; a public target must be individually approved, marked `allow_public`, and require typed domain confirmation. Do not push to a remote.

- [x] Place the runnable app in `vibeaudit/` with separate `backend/` and `frontend/` folders.
- [x] Add local sign-up, login, logout, and a seeded demo account backed by SQLite.
- [x] Add a target form and permission confirmation; scans require an exact allow-listed target, and public targets require the per-target allow flag plus typed domain confirmation.
- [x] Add the user's specifically authorized HTTPS site as an owned Level 2 target; keep other public hosts blocked unless individually enabled in scope.
- [x] Run the selected moderate tools sequentially, starting with Nmap; skip Subfinder for localhost.
- [x] Show ports/services, NGINX and OpenSSH version comparisons, discovered paths, security headers, and Nikto results.
- [x] Add Gemini explanations for masked evidence and optional cited CVE research using Google Search grounding. Treat results as leads, not proof of vulnerability.
- [x] Document `npm install` and `npm run dev`; SQLite initializes automatically with the API.
- [x] Add focused tests and usage documentation. Do not push to a remote.
- [x] Verify `npm install` and frontend build; reuse installed system packages in the virtualenv when available.

## Phase 1: Core and first scan
- [x] Inspect the existing workspace and preserve useful project work.
- [x] Initialize a clean local Git repository under `vibeaudit/` and configure the requested origin; do not push.
- [x] Create the pinned Python project configuration in `pyproject.toml`.
- [x] Create `.venv` with Python 3.11+.
- [x] Add `.gitignore` entries for `data/`, `.env`, and `.venv`.
- [x] Add `.env.example` with AI_PROVIDER, AI_MODEL, AI_API_KEY, and REPORT_LANGUAGE.
- [x] Create the initial README.
- [x] Implement the Finding model with all requested fields.
- [x] Implement the ScanRun model.
- [x] Implement the ToolStatus model.
- [x] Add `config/scope.yaml` with the local NGINX/metrics demo and an exact, explicitly authorized owned HTTPS target.
- [x] Implement strict scope loading and validation in `scope.py`.
- [x] Implement target, level, owned-target, and deep-scan safety gates and typed confirmations.
- [x] Implement `runner.py`, including timeouts, output limits, cancellation, and process-group handling.
- [x] Implement secret masking and tests in `masking.py`.
- [x] Implement JSONL scan audit logging and tests in `audit_log.py`.
- [x] Implement SQLite storage and tests in `storage.py`.
- [x] Add `config/settings.yaml` with tool levels, timeouts, rate limits, and finding ease values.
- [x] Implement Level 1 security-header checks, including HTTPS-only HSTS and frame-protection logic.
- [x] Implement cookie Secure, HttpOnly, and SameSite checks.
- [x] Implement baseline-aware `/.env` and `/.git/HEAD` checks without saving `.env` contents.
- [x] Implement same-host JavaScript discovery and bounded secret detection with masked evidence and temporary-file cleanup.
- [x] Implement Server and X-Powered-By technology/version disclosure checks.
- [x] Add the tool base interface in `tools/base.py`.
- [x] Implement a least-aggressive WhatWeb JSON wrapper.
- [x] Add WhatWeb parser fixture tests.
- [x] Add the provided ATT&CK mappings and CWE values to configuration and findings.
- [x] Implement CLI commands: doctor, scope list, scan, and report.
- [x] Implement a self-contained HTML report v0 with Jinja2.
- [x] Add `tests/fixtures/weak_server.py` with fake .env and JavaScript values and missing headers.
- [x] Add Phase 1 tests, including safety-gate, end-to-end scan/report, and secret-log checks.
- [ ] Complete the Phase 1 acceptance checks using only a loopback target.

## Phase 2: Kali tools, Levels 1 and 2
- [ ] Implement the testssl.sh/testssl HTTPS-only wrapper, parser, fixture, timeout, and raw-output handling.
- [ ] Implement the redacting gitleaks wrapper for temporary downloaded JavaScript, parser, fixture, and raw-output handling.
- [ ] Implement passive-only subfinder for owned public domains, with informational results and safe scope handling.
- [ ] Implement the Level 2 nmap top-1000, light-version, polite-timing wrapper and port mapping.
- [ ] Implement nuclei with safe-template exclusions, low rate, no template auto-update, parser, fixture, and output handling.
- [ ] Implement time-limited, least-intrusive nikto wrapper, parser, fixture, and output handling.
- [ ] Detect an available passive ZAP baseline mode; implement supported wrapper/parser/fixture or record why unavailable.
- [ ] Implement external-script-without-SRI detection.
- [ ] Implement random-path verbose-error and stack-trace detection.
- [ ] Normalize and deduplicate findings across tools while retaining contributing tool names.
- [ ] Add honest per-category coverage in `config/coverage.yaml` (A06/A09 uncovered and A01 partial).
- [ ] Update doctor to show tool availability and runnable levels with skip reasons.
- [ ] Add Phase 2 wrapper, fixture, safety, coverage, and deduplication tests.
- [ ] Complete the Level 2 acceptance check and report unavailable tools honestly.
- [ ] Run configured tools sequentially, starting the Level 2 sequence with Nmap before the remaining checks.

## Phase 3: Mapping, score, priority
- [ ] Implement `scripts/build_owasp_map.py` to retrieve the ten official OWASP 2025 pages, save source pages, parse CWE lists, and record URLs/date.
- [ ] Run the OWASP CWE-count sanity check and document any discrepancy without forcing counts.
- [ ] If a required download is blocked, leave mapping empty and record the human step in `PROGRESS.md`.
- [ ] Implement CWE-to-OWASP mapping from the generated map only.
- [ ] Implement table-driven ATT&CK mapping from `attack_map.yaml`.
- [ ] Implement the requested score, grade, deduplication, and rough-guide note.
- [ ] Implement “Fix these 3 first” using severity and configured ease.
- [ ] Implement per-category Found / Checked, nothing found / Not tested statuses from actual tool coverage.
- [ ] Add mapping, scoring, prioritization, and skipped-tool status tests.
- [ ] Add Cyber Kill Chain stages only where an authoritative, verified mapping supports the finding; otherwise leave it unmapped.
- [ ] Do not call a detected software version outdated or vulnerable unless verified release or vulnerability data supports that claim.

## Phase 4: AI explainer
- [ ] Add lazy provider adapters for Anthropic, OpenAI, and Gemini using `AI_PROVIDER`, `AI_MODEL`, and `AI_API_KEY` from `.env`.
- [ ] Add a fake AI provider for tests.
- [ ] Add SQLite AI response caching by finding type, masked evidence hash, and language.
- [ ] Add finding-type batching, 40-finding run limit, timeouts, and retry/backoff behavior.
- [ ] Implement the exact user-provided system prompt, input fields, Pydantic output schema, and output masking.
- [ ] Add English fallback text and fix prompts for every produced finding type.
- [ ] Add the 2–3 sentence report summary using AI or fallback text.
- [ ] Add `--dry-run-ai` output that shows the exact masked request without calling an API.
- [ ] Support `en`, `ur`, and `roman-ur` AI languages with English-only fallbacks.
- [ ] Test success, invalid/broken provider fallback, retries, caching, masking, and logs without any API key value.

## Phase 5: Website
- [ ] Implement the local FastAPI/Jinja2 website and `run.sh` on 127.0.0.1:8000.
- [ ] Build the new-scan page with scope selection, owned-target flow, level explanations, AI availability, confirmations, and start action.
- [ ] Port useful scan, progress, result, history, remediation, and learn page flows from the supplied frontend into the fixed Jinja/vanilla-JavaScript stack.
- [ ] Let owners submit an authorized URL, but scan only after it is listed in scope and required typed confirmations pass.
- [ ] Build scan progress with tool statuses, elapsed time, masked log, polling, and Stop.
- [ ] Build the web report page using the full report content.
- [ ] Build run history and two-run comparison.
- [ ] Build settings with tool status, AI key-present status only, language, and safe scope management.
- [ ] Add background single-scan worker and two-second status polling.
- [ ] Add calm responsive light/dark styling, accessible labels/icons, and no external assets.
- [ ] Enforce loopback binding, Host validation, CSRF plus matching Origin on every POST, no CORS, and strict response headers.
- [ ] Add TestClient tests for website functionality and every website security rule.
- [ ] Complete the browser scan, progress, stop, report, and comparison acceptance checks.

## Phase 6: Level 3
- [ ] Add a safe ZAP active-scan wrapper gated by lab/allow_deep and typed confirmations.
- [ ] Add a low-rate all-ports nmap wrapper gated by level and scope.
- [ ] Add low-speed ffuf with a built-in list of about 100 paths and SPA baseline calibration.
- [ ] Add GET-only access-control checks for two in-memory test-account sessions and supplied account-A URLs.
- [ ] Keep sessions in memory only and mask them in logs/output.
- [ ] Show Level 3 only for `allow_deep: true` targets, with warning and second typed confirmation.
- [ ] Add Level 3 safety and behavior tests, including refusal when deep scanning is not allowed.
- [ ] Complete Level 3 acceptance only on the authorized loopback lab.

## Phase 7: Vibe-coding checks
- [ ] Detect same-site Supabase project URLs and keys; flag service_role severity and explain RLS.
- [ ] Detect Firebase configuration and explain checking security rules.
- [ ] Detect frontend secret variables using VITE_, NEXT_PUBLIC_, and REACT_APP_ prefixes.
- [ ] Detect reachable same-host source maps.
- [ ] Detect debug and development-server signs.
- [ ] Detect same-host public API documentation at /docs, /swagger, and /graphql.
- [ ] Add fixture tests for every detector and keep all third-party hosts unrequested.

## Phase 8: Polish
- [ ] Add a Learn page with three simple sentences for each OWASP 2025 category.
- [ ] Add a short guide to common vibe-coding security mistakes.
- [ ] Complete README installation, run, and use instructions.
- [ ] Add `docs/LIMITS.md` with honest scan limits.
- [ ] Add a sample report in `docs/`.
- [ ] Add `vibeaudit selftest` to start weak_server and check the safety gate.
- [ ] Add VibeAudit's own website as a lab scope target and perform a Level 2 self-audit.
- [ ] Fix self-audit findings without violating safety rules.
- [ ] Remove dead code and run all tests.
- [ ] Update PLAN.md and PROGRESS.md with final status and waiting items.
- [ ] Confirm all whole-project done criteria that can be completed without a human step.
