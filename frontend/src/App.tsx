import { FormEvent, useEffect, useMemo, useState } from "react";

type User = { id: string; email: string; is_demo?: boolean };
type Target = { name: string; url: string; type: "lab" | "owned"; max_level: number };
type Tool = { name: string; status: string; reason?: string | null };
type Severity = "critical" | "high" | "medium" | "low" | "info";
type Finding = { id: string; title: string; severity: Severity; url: string; evidence_masked: string; tools: string[]; finding_type: string };
type Explanation = { headline: string; what_is_wrong: string; why_it_matters: string; fix_steps: string[]; fix_prompt: string; minutes_to_fix: number; is_urgent: boolean; check_it_worked: string; source: string };
type SoftwareVersion = { kind: string; product: string; detected_version: string; latest_version: string; release_track: string; checked_on: string; source_url: string; version_status: string; older_than_upstream?: boolean; port?: number; protocol?: string };
type VersionResearch = { kind: string; product: string; detected_version: string; status: string; summary: string; sources: Array<{ title: string; url: string }> };
type Run = { id: string; target_name: string; target_url: string; level: number; status: string; tools: Tool[]; findings: Finding[]; observations: Array<Record<string, unknown>>; ai_explanations: Record<string, Explanation>; summary?: string; started_at: string };

async function getJson<T>(url: string): Promise<T> {
  const response = await fetch(url, { credentials: "same-origin" });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || "The local app could not complete that request.");
  return body as T;
}

async function postJson<T>(url: string, body: unknown, csrf: string): Promise<T> {
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify(body),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.detail || "The local app could not complete that request.");
  return payload as T;
}

function App() {
  const [csrf, setCsrf] = useState("");
  const [user, setUser] = useState<User | null>(null);
  const [authMode, setAuthMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedUrl, setSelectedUrl] = useState("");
  const [permission, setPermission] = useState(false);
  const [aiConfigured, setAiConfigured] = useState(false);
  const [useAi, setUseAi] = useState(true);
  const [page, setPage] = useState<"scan" | "history" | "report">("scan");
  const [runId, setRunId] = useState("");
  const [run, setRun] = useState<Run | null>(null);
  const [history, setHistory] = useState<Run[]>([]);
  const [busy, setBusy] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const selectedTarget = useMemo(() => targets.find((target) => target.url.replace(/\/$/, "") === selectedUrl.replace(/\/$/, "")), [targets, selectedUrl]);

  useEffect(() => {
    getJson<{ csrf_token: string }>("/api/auth/csrf").then((data) => setCsrf(data.csrf_token)).catch((reason) => setError(reason.message));
    getJson<{ user: User | null }>("/api/auth/me").then((data) => { if (data.user) setUser(data.user); }).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!user) return;
    setUseAi(true);
    Promise.all([getJson<{ targets: Target[] }>("/api/scope"), getJson<{ ai_configured: boolean }>("/api/settings")])
      .then(([scope, settings]) => {
        setTargets(scope.targets);
        setSelectedUrl((current) => current || scope.targets[0]?.url || "");
        setAiConfigured(settings.ai_configured);
      })
      .catch((reason) => setError(reason.message));
    refreshHistory();
  }, [user]);

  useEffect(() => {
    if (!runId || !user) return;
    let alive = true;
    const poll = async () => {
      try {
        const data = await getJson<{ run: Run }>(`/api/scans/${encodeURIComponent(runId)}`);
        if (!alive) return;
        setRun(data.run);
        if (["completed", "failed", "stopped"].includes(data.run.status)) {
          setPage("report");
          setRunId("");
          setStopping(false);
          setBusy(false);
          refreshHistory();
        }
      } catch (reason) {
        if (alive) setError(reason instanceof Error ? reason.message : "Could not load scan progress.");
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 2000);
    return () => { alive = false; window.clearInterval(timer); };
  }, [runId, user]);

  async function refreshHistory() {
    try {
      const data = await getJson<{ runs: Run[] }>("/api/scans");
      setHistory(data.runs);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load scan history.");
    }
  }

  async function submitAuth(event: FormEvent) {
    event.preventDefault();
    setError(""); setBusy(true);
    try {
      const result = await postJson<{ user: User }>(`/api/auth/${authMode}`, { email, password }, csrf);
      setUser(result.user);
      setPassword("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Sign in failed.");
    } finally { setBusy(false); }
  }

  async function startScan(event: FormEvent) {
    event.preventDefault();
    setError(""); setNotice("");
    if (!permission) { setError("Confirm that you own this site or have written permission to test it."); return; }
    if (!selectedTarget) { setError("This URL is not in the local allow-list. Add an authorized target to backend/config/scope.yaml first."); return; }
    setBusy(true);
    try {
      const result = await postJson<{ run_id: string }>("/api/scans", {
        url: selectedUrl,
        has_permission: permission,
        use_ai: useAi,
        research_versions: false,
      }, csrf);
      setStopping(false);
      setRunId(result.run_id);
      setRun(null);
      setPage("report");
      setNotice("Scan started. Tools run one at a time; this usually takes about 3–5 minutes.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The scan could not start.");
    } finally { setBusy(false); }
  }

  async function stopScan() {
    if (!runId || stopping) return;
    setStopping(true);
    try {
      await postJson(`/api/scans/${encodeURIComponent(runId)}/stop`, {}, csrf);
      setNotice("Stop requested. The active tool will exit safely.");
    } catch (reason) {
      setStopping(false);
      setError(reason instanceof Error ? reason.message : "Could not stop the scan.");
    }
  }

  async function logout() {
    try { await postJson("/api/auth/logout", {}, csrf); } finally {
      setUser(null); setRun(null); setPage("scan"); setRunId("");
    }
  }

  if (!user) return (
    <main className="auth-shell">
      <section className="auth-card">
        <Brand />
        <h1>{authMode === "login" ? "Welcome back" : "Create your account"}</h1>
        <p className="muted">A simple report for a website you own or have permission to test.</p>
        <form onSubmit={submitAuth} className="form-stack">
          <label>Email<input type="email" autoComplete="email" required maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} /></label>
          <label>Password<input type="password" autoComplete={authMode === "login" ? "current-password" : "new-password"} required minLength={authMode === "signup" ? 12 : 1} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} /></label>
          {authMode === "signup" && <p className="hint">Use at least 12 characters.</p>}
          {error && <p className="alert error" role="alert">{error}</p>}
          <button className="button primary" disabled={busy || !csrf}>{busy ? "Please wait…" : authMode === "login" ? "Sign in" : "Create account"}</button>
        </form>
        <div className="demo-box"><strong>Demo account</strong><span>Email: demo@vibeaudit.local</span><span>Password: VibeAuditDemo!2026</span><button className="text-button" onClick={() => { setEmail("demo@vibeaudit.local"); setPassword("VibeAuditDemo!2026"); setAuthMode("login"); }}>Use demo account</button></div>
        <p className="switch-auth">{authMode === "login" ? "New here?" : "Already have an account?"} <button className="text-button" onClick={() => { setError(""); setAuthMode(authMode === "login" ? "signup" : "login"); }}>{authMode === "login" ? "Sign up" : "Sign in"}</button></p>
      </section>
    </main>
  );

  const highCount = run?.findings.filter((finding) => ["high", "critical"].includes(finding.severity)).length || 0;
  const mediumCount = run?.findings.filter((finding) => finding.severity === "medium").length || 0;
  const lowCount = run?.findings.filter((finding) => ["low", "info"].includes(finding.severity)).length || 0;

  return <div className="app-shell">
    <a className="skip-link" href="#main-content">Skip to main content</a>
    <header className="topbar"><Brand /><div className="account"><span>{user.email}</span><button className="text-button" onClick={logout}>Sign out</button></div></header>
    <main className="workspace" id="main-content" tabIndex={-1}>
      <div className="page-heading"><div><h1>{page === "history" ? "Scan history" : page === "report" ? "Scan report" : "Check your website"}</h1></div><div className="page-actions"><button className={page === "scan" ? "tab active" : "tab"} onClick={() => { setPage("scan"); setRun(null); setNotice(""); }}>New scan</button><button className={page === "history" ? "tab active" : "tab"} onClick={() => { setPage("history"); setRun(null); refreshHistory(); }}>History</button></div></div>
      {error && <p className="alert error" role="alert">{error}<button onClick={() => setError("")}>Dismiss</button></p>}
      {notice && <p className="alert notice" role="status">{notice}</p>}

      {page === "scan" && <section className="card scan-card">
        <div className="section-title"><div><h2>Start a moderate scan</h2><p className="muted">Tools run one by one: Nmap, site checks, hidden paths, then Nikto.</p></div><span className="time-pill">About 3–5 min</span></div>
        <form onSubmit={startScan} className="form-stack">
          <label>Website URL<input type="url" required placeholder="http://127.0.0.1:3000" value={selectedUrl} onChange={(event) => setSelectedUrl(event.target.value)} /></label>
          <p className="hint">Only exact URLs in the local allow-list can be scanned. HTTP and HTTPS are supported. Confirm that you have permission before each scan.</p>
          <label className="check-row"><input type="checkbox" checked={permission} onChange={(event) => setPermission(event.target.checked)} /><span>I own this site or have written permission to test it.</span></label>
          <label className="check-row"><input type="checkbox" checked={useAi} disabled={!aiConfigured} onChange={(event) => setUseAi(event.target.checked)} /><span>Generate finding explanations with Gemini AI {aiConfigured ? "(selected by default)" : "(selected by default; not configured, so built-in explanations will be used)"}</span></label>
          <div className="tool-list"><strong>What this scan checks</strong><span>Nmap: common open ports and service/version hints; an open port alone is informational.</span><span>Built-in checks: security headers, cookies, public files, browser-code secrets and metrics.</span><span>FFUF: a short, rate-limited list of common paths.</span><span>Nikto: common server configuration and disclosure issues.</span><span>Subfinder: public subdomains for authorized domains; discovered names are not scanned.</span><span>Gemini AI: explains findings only; scan evidence and severity come from the checks.</span></div>
          <button className="button primary" disabled={busy || !csrf}>{busy ? "Starting…" : "Start scan"}</button>
        </form>
      </section>}

      {page === "report" && <>
        {runId && <ScanProgress run={run} targetUrl={selectedUrl} stopping={stopping} onStop={stopScan} />}
        {run && !runId && <Report run={run} counts={{ highCount, mediumCount, lowCount }} onNew={() => { setRun(null); setPage("scan"); }} />}
      </>}

      {page === "history" && <section className="card history-card">
        <div className="report-section-heading">
          <div><h2>Recent scans</h2><p className="muted">Select a scan to reopen its report.</p></div>
          <span className="count-inline">{history.length} saved</span>
        </div>
        {history.length === 0
          ? <div className="history-empty"><p>No saved scans yet.</p><button className="button primary" onClick={() => setPage("scan")}>Start a scan</button></div>
          : <div className="history-list">{history.map((item) => <button className="history-row" key={item.id} onClick={async () => {
            try {
              const response = await getJson<{ run: Run }>(`/api/scans/${encodeURIComponent(item.id)}`);
              setRun(response.run);
              setRunId("");
              setPage("report");
            } catch (reason) {
              setError(reason instanceof Error ? reason.message : "Could not open report.");
            }
          }}>
            <span className="history-main">
              <strong>{item.target_url}</strong>
              <span className="history-meta"><time dateTime={item.started_at}>{new Date(item.started_at).toLocaleString()}</time><span>Level {item.level}</span></span>
            </span>
            <span className="history-side">
              <span className={`status-chip ${item.status}`}>{item.status}</span>
              <span className="history-findings">{item.findings?.length || 0} findings</span>
            </span>
          </button>)}</div>}
      </section>}
      <footer className="footer-note">A clean report does not prove a site is safe. Scan only websites you own or have permission to test.</footer>
    </main>
  </div>;
}

const SCAN_STAGES = [
  { name: "nmap", label: "Nmap", detail: "Checking common ports and identifying services." },
  { name: "subfinder", label: "Subfinder", detail: "Looking for public subdomains within the authorized domain." },
  { name: "python-checks", label: "Built-in website checks", detail: "Checking security headers, cookie settings, public files, same-site scripts, metrics and server disclosures." },
  { name: "ffuf", label: "Path checks", detail: "Checking a short, rate-limited list of common paths." },
  { name: "nikto", label: "Nikto", detail: "Checking common server configuration and disclosure issues." },
  { name: "gemini", label: "Explanations", detail: "Preparing plain-language explanations for recorded findings." },
];

function ScanProgress({ run, targetUrl, stopping, onStop }: { run: Run | null; targetUrl: string; stopping: boolean; onStop: () => void }) {
  const tools = run?.tools?.length
    ? run.tools
    : SCAN_STAGES.map(({ name }) => ({ name, status: "waiting" }));
  const activeIndex = tools.findIndex((tool) => tool.status === "running");
  const activeTool = activeIndex >= 0 ? tools[activeIndex] : null;
  const activeStage = activeTool && SCAN_STAGES.find((stage) => stage.name === activeTool.name);
  const finishedCount = tools.filter((tool) => ["done", "skipped", "failed"].includes(tool.status)).length;
  const stageLabel = activeTool
    ? `Stage ${activeIndex + 1} of ${tools.length}`
    : run?.status === "queued"
      ? "Preparing scan"
      : `${finishedCount} of ${tools.length} stages finished`;
  const activityTitle = activeTool
    ? activeTool.name === "nmap"
      ? "Nmap is scanning ports and services"
      : activeTool.name === "python-checks"
        ? "VibeAudit's built-in checks are active"
      : `${activeStage?.label || activeTool.name} is active`
    : run?.status === "queued"
      ? "Preparing your scan"
      : "Waiting for the next stage";
  const activityDetail = activeTool
    ? activeStage?.detail || "The current scan stage is running."
    : "The scan will move through each configured stage in order.";

  return (
    <section className="card scan-progress-card" aria-label="Live scan progress">
      <div className="scan-progress-heading">
        <div>
          <h2>{run?.target_url || targetUrl}</h2>
        </div>
        <div className="scan-progress-controls">
          <span className={`status-chip ${run?.status || "queued"}`}>{run?.status || "queued"}</span>
          <button className="button secondary stop-scan-button" disabled={stopping} onClick={onStop}>{stopping ? "Stopping…" : "Stop scan"}</button>
        </div>
      </div>

      <div className={`scan-activity ${activeTool?.name === "nmap" ? "nmap-active" : ""}`} role="status" aria-live="polite">
        <div className="scan-radar" aria-hidden="true"><span /></div>
        <div className="scan-activity-copy">
          <div className="scan-activity-meta"><span className="live-indicator">Live activity</span><span>{stageLabel}</span></div>
          <h3>{activityTitle}</h3>
          <p>{activityDetail}</p>
        </div>
      </div>

      <div className="scan-progress-caption">
        <strong>Scan stages</strong>
        <span>Status refreshes every 2 seconds. Nmap results appear when its stage finishes.</span>
      </div>
      <div className="scan-stage-meter" aria-hidden="true">
        {tools.map((tool) => <span className={`stage-meter-segment ${tool.status}`} key={tool.name} />)}
      </div>
      <ol className="scan-stage-list">
        {tools.map((tool, index) => {
          const stage = SCAN_STAGES.find((item) => item.name === tool.name);
          const marker = tool.status === "done" ? "" : tool.status === "failed" ? "!" : String(index + 1);
          const label = tool.status === "done" ? "Complete" : tool.status === "skipped" ? "Skipped" : tool.status === "failed" ? "Failed" : tool.status === "running" ? "Running" : "Waiting";
          return (
            <li className={`scan-stage ${tool.status}`} key={tool.name}>
              <span className="stage-marker" aria-hidden="true">{marker}</span>
              <span className="stage-copy"><strong>{stage?.label || tool.name}</strong>{tool.reason && <small>{tool.reason}</small>}</span>
              <span className="stage-state">{label}</span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

function Brand() { return <div className="brand"><span className="brand-mark" aria-hidden="true">V</span><span>VibeAudit</span></div>; }

function Report({ run, counts, onNew }: { run: Run; counts: { highCount: number; mediumCount: number; lowCount: number }; onNew: () => void }) {
  const findings = run.findings || [];
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const severityOptions: Severity[] = ["critical", "high", "medium", "low", "info"];
  const severityCounts = Object.fromEntries(
    severityOptions.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length]),
  ) as Record<Severity, number>;
  const filterOptions = [
    { value: "all" as const, label: "All", count: findings.length },
    ...severityOptions
      .filter((severity) => severityCounts[severity] > 0)
      .map((severity) => ({ value: severity, label: severity, count: severityCounts[severity] })),
  ];
  const severityRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const sortedFindings = [...findings].sort((left, right) => severityRank[left.severity] - severityRank[right.severity]);
  const visibleFindings = severityFilter === "all"
    ? sortedFindings
    : sortedFindings.filter((finding) => finding.severity === severityFilter);
  const summaryText = findings.length === 0
    ? run.summary || "No findings were recorded by the checks that ran."
    : counts.highCount > 0
      ? `${findings.length} findings recorded. ${counts.highCount} rated high or critical; review those first.`
      : `${findings.length} findings recorded; none rated high or critical. Review the informational items and verify the evidence.`;
  const geminiExplanationCount = Object.values(run.ai_explanations || {}).filter((explanation) => explanation.source === "Gemini").length;
  const aiNoteText = geminiExplanationCount > 0
    ? <><strong>Gemini AI generated</strong> explanations for {geminiExplanationCount} of {findings.length} findings; VibeAudit checks determine evidence and severity.</>
    : findings.length > 0
      ? <><strong>Gemini AI</strong> did not generate explanations; built-in guidance is shown.</>
      : <><strong>Gemini AI</strong> did not generate explanations. Scan results come from VibeAudit checks.</>;
  const services = run.observations?.filter((item) => item.kind === "service") || [];
  const softwareVersions = (run.observations?.filter((item) => item.kind === "software_version") || []) as unknown as SoftwareVersion[];
  const olderVersionGroups = new Map<string, { item: SoftwareVersion; ports: Set<string> }>();
  for (const item of softwareVersions) {
    if (item.older_than_upstream !== true) continue;
    const key = `${item.product}|${item.detected_version}|${item.latest_version}`;
    const group = olderVersionGroups.get(key) || { item, ports: new Set<string>() };
    if (item.port !== undefined && item.protocol) group.ports.add(`${item.port}/${item.protocol}`);
    olderVersionGroups.set(key, group);
  }
  const olderVersions = [...olderVersionGroups.values()];
  const versionResearch = (run.observations?.filter((item) => item.kind === "version_research") || []) as unknown as VersionResearch[];
  const paths = run.observations?.filter((item) => item.kind === "path") || [];
  const subdomains = run.observations?.filter((item) => item.kind === "subdomain") || [];
  const attentionTools = run.tools.filter((tool) => tool.status === "failed" || (tool.name === "gemini" && tool.status === "skipped"));
  return <>
    <section className="card report-overview">
      <div className="report-overview-heading">
        <div><h2>{run.target_name}</h2><p className="report-target">{run.target_url}</p></div>
        <div className="report-head-actions">
          <div className="report-state"><span>Level {run.level}</span><span className={`status-chip ${run.status}`}>{run.status}</span></div>
          <div className="report-actions"><button className="button primary" onClick={onNew}>Scan another target</button><a className="button secondary" href={`/api/scans/${encodeURIComponent(run.id)}/download.txt`}>Download TXT</a></div>
        </div>
      </div>
      <div className="report-overview-main">
        <div>
          <p className="report-summary">{summaryText}</p>
          <p className="report-ai-note">{aiNoteText}</p>
        </div>
        <div className="count-grid"><div className="count high"><strong>{counts.highCount}</strong><span>High / critical</span></div><div className="count medium"><strong>{counts.mediumCount}</strong><span>Medium</span></div><div className="count low"><strong>{counts.lowCount}</strong><span>Low / info</span></div></div>
      </div>
      {olderVersions.length > 0 && <section className="version-notice" aria-labelledby="version-notice-title">
        <h3 id="version-notice-title">Older than upstream reference</h3>
        <ul className="version-notice-list">{olderVersions.map(({ item, ports }) => <li key={`${item.product}-${item.detected_version}-${item.latest_version}`}>
          <div className="version-notice-copy">
            <strong>{item.product} {item.detected_version}</strong>
            <small>Upstream reference: {item.latest_version} ({item.release_track}, checked {item.checked_on}){ports.size > 0 ? ` · ports ${[...ports].join(", ")}` : ""}</small>
          </div>
          <a href={item.source_url} target="_blank" rel="noreferrer">Release notes</a>
        </li>)}</ul>
        <p>Informational only; vendor support and distribution backports may differ. This is not proof of a vulnerability.</p>
      </section>}
      {attentionTools.length > 0 && <div className="report-attention" aria-label="Scan notes">
        {attentionTools.map((tool) => <div className="report-attention-row" key={tool.name} role="status">
          <span className={`status-chip ${toolStatusTone(tool)}`}>{toolStatusLabel(tool)}</span>
          <div><strong>{toolDisplayName(tool.name)}</strong><p>{toolSummary(tool)}</p></div>
        </div>)}
      </div>}
    </section>

    <section className="card report-findings">
      <div className="report-section-heading"><div><h2>Findings</h2><p className="muted">Check the evidence before applying a fix.</p></div><span className="count-inline">{visibleFindings.length} shown / {findings.length} total</span></div>
      {findings.length === 0
        ? <p className="success-note">No findings were recorded by the checks that ran.</p>
        : <>
          <div className="finding-filters" role="group" aria-label="Filter findings by severity">
            {filterOptions.map((option) => <button
              className={`finding-filter ${severityFilter === option.value ? "active" : ""}`}
              key={option.value}
              type="button"
              aria-pressed={severityFilter === option.value}
              onClick={() => setSeverityFilter(option.value)}
            >{option.label}<span className="finding-filter-count">{option.count}</span></button>)}
          </div>
          <div className="finding-list">{visibleFindings.map((finding) => <FindingCard key={finding.id} finding={finding} explanation={run.ai_explanations?.[finding.id]} />)}</div>
        </>}
    </section>

    <details className="card report-more">
      <summary><span><strong>Technical details</strong><small>Tool results, versions, paths and scope notes</small></span><span className="report-more-control">Expand</span></summary>
      <div className="report-more-content">
        <section className="report-subsection">
          <h3>Tool results</h3>
          <div className="tool-results">
            {run.tools.map((tool) => <article className="tool-result" key={tool.name}>
              <div className="tool-result-heading"><strong>{toolDisplayName(tool.name)}</strong><span className={`status-chip ${toolStatusTone(tool)}`}>{toolStatusLabel(tool)}</span></div>
              <p>{toolDetails(tool)}</p>
            </article>)}
          </div>
        </section>
        {services.length > 0 && <section className="report-subsection"><h3>Open ports and services</h3><p className="muted">Version strings come from Nmap. “Not checked” means support status was not verified.</p><div className="table-wrap"><table><thead><tr><th>Port</th><th>Service</th><th>Detected version</th><th>Version check</th></tr></thead><tbody>{services.map((service, index) => <tr key={`${String(service.port)}-${index}`}><td>{String(service.port)}/{String(service.protocol)}</td><td>{String(service.product || service.service || "Unknown")}</td><td>{String(service.version || "Not identified")}</td><td>{String(service.version_status || "Not checked")}</td></tr>)}</tbody></table></div></section>}
        {softwareVersions.length > 0 && <section className="report-subsection"><h3>Software version checks</h3>{softwareVersions.map((item, index) => <p key={`${item.product}-${item.detected_version}-${index}`}><strong>{item.product} {item.detected_version}</strong> — {item.version_status} <a href={item.source_url} target="_blank" rel="noreferrer">Official release information</a></p>)}<p className="hint">A version comparison does not prove a vulnerability. Linux distributions may backport fixes; check the exact installed package with its vendor.</p></section>}
        {versionResearch.length > 0 && <section className="report-subsection"><h3>Known vulnerability research</h3><p className="muted">Research leads are not proof that this site is vulnerable. Check the exact vendor package advisory.</p>{versionResearch.map((item, index) => <article className="research-result" key={`${item.product}-${item.detected_version}-${index}`}><h4>{item.product} {item.detected_version}</h4><p>{item.summary}</p>{item.sources?.length > 0 && <ul className="simple-list">{item.sources.map((source) => <li key={source.url}><a href={source.url} target="_blank" rel="noreferrer">{source.title}</a></li>)}</ul>}</article>)}</section>}
        {paths.length > 0 && <section className="report-subsection"><h3>Paths that responded</h3><p className="muted">A response alone does not prove a path is sensitive or vulnerable.</p><ul className="simple-list">{paths.map((item, index) => <li key={`${String(item.path)}-${index}`}><code>{String(item.path)}</code><span>HTTP {String(item.status)}</span></li>)}</ul></section>}
        {subdomains.length > 0 && <section className="report-subsection"><h3>Subdomains</h3><p className="muted">Informational only; discovered names were not added to scan scope.</p><ul className="simple-list">{subdomains.map((item, index) => <li key={`${String(item.hostname)}-${index}`}><code>{String(item.hostname)}</code><span>Not scanned</span></li>)}</ul></section>}
        <section className="report-subsection"><h3>What was not checked</h3><p className="muted">Business logic, login bypass, source code, social engineering, denial of service and third-party services are outside this scan. Version comparisons and Gemini research do not confirm whether a vendor package is vulnerable.</p></section>
      </div>
    </details>
  </>;
}

function toolDisplayName(name: string) {
  const labels: Record<string, string> = {
    "python-checks": "Built-in website checks",
    "ffuf": "Common path checks",
    "gemini": "Gemini explanations",
  };
  return labels[name] || name.charAt(0).toUpperCase() + name.slice(1);
}

function toolStatusLabel(tool: Tool) {
  if (tool.name === "subfinder" && tool.status === "failed" && /time limit|timed out/i.test(tool.reason || "")) return "Timed out";
  return tool.status === "done" ? "Complete" : tool.status.charAt(0).toUpperCase() + tool.status.slice(1);
}

function toolStatusTone(tool: Tool) {
  return tool.name === "subfinder" && tool.status === "failed" && /time limit|timed out/i.test(tool.reason || "")
    ? "timed-out"
    : tool.status;
}

function toolSummary(tool: Tool) {
  const reason = tool.reason || "";
  if (tool.name === "subfinder" && toolStatusLabel(tool) === "Timed out") {
    return "Subfinder exceeded its configured time limit. Subdomain discovery is incomplete; the other scan checks ran independently.";
  }
  if (tool.name === "gemini" && tool.status === "skipped" && /not configured/i.test(reason)) {
    const setup = "Set AI_PROVIDER=gemini, AI_MODEL and AI_API_KEY in the project .env file, then restart VibeAudit.";
    return /set .* in \.env/i.test(reason) ? `${reason} Restart VibeAudit after updating .env.` : `${reason} ${setup} Built-in explanations are already available.`;
  }
  if (tool.name === "gemini" && tool.status === "skipped" && /disabled/i.test(reason)) {
    return "Gemini was turned off for this scan. Built-in explanations are included.";
  }
  return reason || "No additional details are available for this stage.";
}

function toolDetails(tool: Tool) {
  if (tool.name === "python-checks") {
    const description = "Runs inside VibeAudit; checks headers, cookies, public files, browser JavaScript and metrics.";
    return tool.reason ? `${tool.reason} ${description}` : description;
  }
  return toolSummary(tool);
}

function FindingCard({ finding, explanation }: { finding: Finding; explanation?: Explanation }) {
  const isVersionComparison = finding.finding_type === "tech_version_disclosure" && finding.evidence_masked.startsWith("Detected ");
  const title = isVersionComparison ? finding.title : explanation?.headline || finding.title;
  const whatWasFound = isVersionComparison
    ? finding.evidence_masked
    : explanation?.what_is_wrong || finding.title;
  const whyItMatters = isVersionComparison
    ? "Upstream comparison only; vendor support and distribution backports were not checked."
    : explanation?.why_it_matters || "Review the evidence and confirm whether this affects your site.";
  return <article className="finding-card">
    <div className="finding-heading"><div><span className={`severity ${finding.severity}`}>{finding.severity}</span><h3>{title}</h3></div><span className="source-label">{explanation?.source || finding.tools.join(", ")}</span></div>
    <details className="finding-more">
      <summary>Details and suggested fixes</summary>
      <div className="finding-more-content">
        {!isVersionComparison && <p><strong>What we found:</strong> {whatWasFound}</p>}
        <p><strong>Why it matters:</strong> {whyItMatters}</p>
        <p><strong>Evidence:</strong> {finding.evidence_masked || "No extra evidence was saved."}</p>
        <p>Location: <code>{finding.url}</code> · Check: {finding.tools.join(", ")}</p>
        {explanation && <><h4>How to fix it</h4><ol>{explanation.fix_steps.map((step, index) => <li key={index}>{step}</li>)}</ol><div className="prompt-box"><div className="section-title"><strong>Copy this fix prompt</strong><button className="text-button" onClick={() => void navigator.clipboard?.writeText(explanation.fix_prompt)}>Copy</button></div><p>{explanation.fix_prompt}</p></div><p className="hint">About {explanation.minutes_to_fix} minutes · Check: {explanation.check_it_worked}</p></>}
      </div>
    </details>
  </article>;
}

export default App;
