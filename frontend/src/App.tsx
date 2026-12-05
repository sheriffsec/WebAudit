import { FormEvent, useEffect, useMemo, useState } from "react";

type User = { id: string; email: string; is_demo?: boolean };
type Target = { name: string; url: string; type: "lab" | "owned"; max_level: number };
type Tool = { name: string; status: string; reason?: string | null };
type Finding = { id: string; title: string; severity: string; url: string; evidence_masked: string; tools: string[]; finding_type: string };
type Explanation = { headline: string; what_is_wrong: string; why_it_matters: string; fix_steps: string[]; fix_prompt: string; minutes_to_fix: number; is_urgent: boolean; check_it_worked: string; source: string };
type SoftwareVersion = { kind: string; product: string; detected_version: string; latest_version: string; release_track: string; checked_on: string; source_url: string; version_status: string };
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
  const [typedDomain, setTypedDomain] = useState("");
  const [aiConfigured, setAiConfigured] = useState(false);
  const [useAi, setUseAi] = useState(true);
  const [researchVersions, setResearchVersions] = useState(true);
  const [page, setPage] = useState<"scan" | "history" | "report">("scan");
  const [runId, setRunId] = useState("");
  const [run, setRun] = useState<Run | null>(null);
  const [history, setHistory] = useState<Run[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const selectedTarget = useMemo(() => targets.find((target) => target.url.replace(/\/$/, "") === selectedUrl.replace(/\/$/, "")), [targets, selectedUrl]);

  useEffect(() => {
    getJson<{ csrf_token: string }>("/api/auth/csrf").then((data) => setCsrf(data.csrf_token)).catch((reason) => setError(reason.message));
    getJson<{ user: User | null }>("/api/auth/me").then((data) => { if (data.user) setUser(data.user); }).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!user) return;
    Promise.all([getJson<{ targets: Target[] }>("/api/scope"), getJson<{ ai_configured: boolean }>("/api/settings")])
      .then(([scope, settings]) => {
        setTargets(scope.targets);
        setSelectedUrl((current) => current || scope.targets[0]?.url || "");
        setAiConfigured(settings.ai_configured);
        setUseAi(settings.ai_configured);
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
        typed_domain_confirmation: typedDomain,
        use_ai: useAi,
        research_versions: researchVersions,
      }, csrf);
      setRunId(result.run_id);
      setRun(null);
      setPage("report");
      setNotice("Scan started. Tools run one at a time; this usually takes about 3–5 minutes.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The scan could not start.");
    } finally { setBusy(false); }
  }

  async function stopScan() {
    if (!runId) return;
    try {
      await postJson(`/api/scans/${encodeURIComponent(runId)}/stop`, {}, csrf);
      setNotice("Stopping the active tool safely…");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not stop the scan."); }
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
    <header className="topbar"><Brand /><div className="account"><span>{user.email}</span><button className="text-button" onClick={logout}>Sign out</button></div></header>
    <main className="workspace">
      <div className="page-heading"><div><h1>{page === "history" ? "Scan history" : page === "report" ? "Scan report" : "Check your website"}</h1></div><div className="page-actions"><button className={page === "scan" ? "tab active" : "tab"} onClick={() => { setPage("scan"); setRun(null); setNotice(""); }}>New scan</button><button className={page === "history" ? "tab active" : "tab"} onClick={() => { setPage("history"); setRun(null); refreshHistory(); }}>History</button></div></div>
      {error && <p className="alert error" role="alert">{error}<button onClick={() => setError("")}>Dismiss</button></p>}
      {notice && <p className="alert notice" role="status">{notice}</p>}

      {page === "scan" && <section className="card scan-card">
        <div className="section-title"><div><h2>Start a moderate scan</h2><p className="muted">Tools run one by one: Nmap, site checks, hidden paths, then Nikto.</p></div><span className="time-pill">About 3–5 min</span></div>
        <form onSubmit={startScan} className="form-stack">
          <label>Website URL<input type="url" required placeholder="http://127.0.0.1:3000" value={selectedUrl} onChange={(event) => setSelectedUrl(event.target.value)} /></label>
          <p className="hint">Only URLs listed in the local allow-list can be scanned. Development mode accepts localhost and 127.0.0.1 only.</p>
          {selectedTarget?.type === "owned" && <label>Type the domain to confirm permission<input value={typedDomain} onChange={(event) => setTypedDomain(event.target.value)} /></label>}
          <label className="check-row"><input type="checkbox" checked={permission} onChange={(event) => setPermission(event.target.checked)} /><span>I own this site or have written permission to test it.</span></label>
          <label className="check-row"><input type="checkbox" checked={useAi} disabled={!aiConfigured} onChange={(event) => setUseAi(event.target.checked)} /><span>Explain findings with Gemini {aiConfigured ? "" : "(not configured; built-in explanations will be used)"}</span></label>
          <label className="check-row"><input type="checkbox" checked={researchVersions} disabled={!aiConfigured || !useAi} onChange={(event) => setResearchVersions(event.target.checked)} /><span>Search public security sources for CVEs linked to older versions (Google Search may incur API charges)</span></label>
          <div className="tool-list"><strong>Checks in this scan</strong><span>Nmap: open ports and service/version hints</span><span>Security headers, cookies, public files and browser-code secrets</span><span>FFUF: small, rate-limited list of common paths</span><span>Nikto: basic server and disclosure checks</span><span>Subfinder: skipped for localhost; it only applies to authorized public domains</span></div>
          <button className="button primary" disabled={busy || !csrf}>{busy ? "Starting…" : "Start scan"}</button>
        </form>
      </section>}

      {page === "report" && <>
        {runId && <section className="card"><div className="section-title"><div><h2>{run?.target_url || selectedUrl}</h2></div><span className="status-chip running">{run?.status || "queued"}</span></div><p className="muted">Tools run in order, one at a time. You can stop the scan at any point.</p><div className="tool-statuses">{(run?.tools || ["nmap", "subfinder", "python-checks", "ffuf", "nikto", "gemini"].map((name) => ({ name, status: "waiting" }))).map((tool) => <div className="tool-status" key={tool.name}><span>{tool.name}</span><span className={`status-chip ${tool.status}`}>{tool.status}</span>{tool.reason && <small>{tool.reason}</small>}</div>)}</div><button className="button secondary" onClick={stopScan}>Stop scan</button></section>}
        {run && !runId && <Report run={run} counts={{ highCount, mediumCount, lowCount }} onNew={() => { setRun(null); setPage("scan"); }} />}
      </>}

      {page === "history" && <section className="card"><h2>Previous scans</h2>{history.length === 0 ? <p className="muted">No scans yet. Start one to create your first report.</p> : <div className="history-list">{history.map((item) => <button className="history-row" key={item.id} onClick={async () => { try { const response = await getJson<{ run: Run }>(`/api/scans/${encodeURIComponent(item.id)}`); setRun(response.run); setRunId(""); setPage("report"); } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not open report."); } }}><span><strong>{item.target_url}</strong><small>{new Date(item.started_at).toLocaleString()}</small></span><span className={`status-chip ${item.status}`}>{item.status}</span><span>{item.findings?.length || 0} findings</span></button>)}</div>}</section>}
      <footer className="footer-note">A clean report does not prove a site is safe. Scan only websites you own or have permission to test.</footer>
    </main>
  </div>;
}

function Brand() { return <div className="brand"><span className="brand-mark" aria-hidden="true">V</span><span>VibeAudit</span></div>; }

function Report({ run, counts, onNew }: { run: Run; counts: { highCount: number; mediumCount: number; lowCount: number }; onNew: () => void }) {
  const findings = run.findings || [];
  const services = run.observations?.filter((item) => item.kind === "service") || [];
  const softwareVersions = (run.observations?.filter((item) => item.kind === "software_version") || []) as unknown as SoftwareVersion[];
  const versionResearch = (run.observations?.filter((item) => item.kind === "version_research") || []) as unknown as VersionResearch[];
  const paths = run.observations?.filter((item) => item.kind === "path") || [];
  const subdomains = run.observations?.filter((item) => item.kind === "subdomain") || [];
  return <>
    <section className="card"><div className="section-title"><div><h2>{run.target_name} · Level {run.level}</h2><p className="muted">{run.target_url}</p></div><span className={`status-chip ${run.status}`}>{run.status}</span></div><p>{run.summary || "Review the findings and tool results below."}</p><div className="count-grid"><div className="count high"><strong>{counts.highCount}</strong><span>High / critical</span></div><div className="count medium"><strong>{counts.mediumCount}</strong><span>Medium</span></div><div className="count low"><strong>{counts.lowCount}</strong><span>Low / info</span></div></div><div className="report-actions"><button className="button primary" onClick={onNew}>Scan another target</button><a className="button secondary" href={`/api/scans/${encodeURIComponent(run.id)}/download`}>Download HTML</a></div></section>
    <section className="card"><h2>Tool results</h2><div className="tool-statuses">{run.tools.map((tool) => <div className="tool-status" key={tool.name}><span>{tool.name}</span><span className={`status-chip ${tool.status}`}>{tool.status}</span>{tool.reason && <small>{tool.reason}</small>}</div>)}</div></section>
    {services.length > 0 && <section className="card"><h2>Open ports and services</h2><p className="muted">Version strings come from Nmap. “Not checked” means we did not verify whether a version is currently supported.</p><div className="table-wrap"><table><thead><tr><th>Port</th><th>Service</th><th>Detected version</th><th>Version check</th></tr></thead><tbody>{services.map((service, index) => <tr key={`${String(service.port)}-${index}`}><td>{String(service.port)}/{String(service.protocol)}</td><td>{String(service.product || service.service || "Unknown")}</td><td>{String(service.version || "Not identified")}</td><td>{String(service.version_status || "Not checked")}</td></tr>)}</tbody></table></div></section>}
    {softwareVersions.length > 0 && <section className="card"><h2>Software version checks</h2>{softwareVersions.map((item, index) => <p key={`${item.product}-${item.detected_version}-${index}`}><strong>{item.product} {item.detected_version}</strong> — {item.version_status} <a href={item.source_url} target="_blank" rel="noreferrer">Official release information</a></p>)}<p className="hint">A version comparison does not prove a vulnerability. Linux distributions may backport fixes; check the exact installed package with its vendor.</p></section>}
    {versionResearch.length > 0 && <section className="card"><h2>Known vulnerability research</h2><p className="muted">Gemini searched public security sources for version matches. These are research leads, not proof that this site is vulnerable. Operating-system vendors may backport fixes.</p>{versionResearch.map((item, index) => <article className="finding-card" key={`${item.product}-${item.detected_version}-${index}`}><h3>{item.product} {item.detected_version}</h3><p>{item.summary}</p>{item.sources?.length > 0 && <ul className="simple-list">{item.sources.map((source) => <li key={source.url}><a href={source.url} target="_blank" rel="noreferrer">{source.title}</a></li>)}</ul>}</article>)}</section>}
    {paths.length > 0 && <section className="card"><h2>Paths that responded</h2><p className="muted">A response alone does not prove a path is sensitive or vulnerable. Review these routes.</p><ul className="simple-list">{paths.map((item, index) => <li key={`${String(item.path)}-${index}`}><code>{String(item.path)}</code><span>HTTP {String(item.status)}</span></li>)}</ul></section>}
    {subdomains.length > 0 && <section className="card"><h2>Subdomains (information only)</h2><ul className="simple-list">{subdomains.map((item, index) => <li key={`${String(item.hostname)}-${index}`}><code>{String(item.hostname)}</code><span>Not added to scan scope</span></li>)}</ul></section>}
    <section className="card"><div className="section-title"><div><h2>Findings</h2><p className="muted">Gemini explains masked tool evidence. Check the evidence before applying a fix.</p></div><span className="count-inline">{findings.length} total</span></div>{findings.length === 0 ? <p className="success-note">No findings were recorded by the checks that ran.</p> : <div className="finding-list">{findings.map((finding) => <FindingCard key={finding.id} finding={finding} explanation={run.ai_explanations?.[finding.id]} />)}</div>}</section>
    <section className="card note-card"><strong>What was not checked</strong><p>Subfinder is skipped for localhost. Upstream version comparisons and Gemini CVE research do not confirm whether a vendor package is vulnerable; check its exact package advisory. Business logic, login bypass, source code, social engineering, denial of service, and third-party services are outside this scan.</p></section>
  </>;
}

function FindingCard({ finding, explanation }: { finding: Finding; explanation?: Explanation }) {
  const title = explanation?.headline || finding.title;
  return <article className="finding-card"><div className="finding-heading"><div><span className={`severity ${finding.severity}`}>{finding.severity}</span><h3>{title}</h3></div><span className="source-label">{explanation?.source || finding.tools.join(", ")}</span></div><p><strong>What we found:</strong> {explanation?.what_is_wrong || finding.title}</p><p><strong>Why it matters:</strong> {explanation?.why_it_matters || "Review the evidence and confirm whether this affects your site."}</p><details><summary>Evidence and technical details</summary><p>{finding.evidence_masked || "No extra evidence was saved."}</p><p>Path: <code>{finding.url}</code> · Tool: {finding.tools.join(", ")}</p></details>{explanation && <><h4>How to fix it</h4><ol>{explanation.fix_steps.map((step, index) => <li key={index}>{step}</li>)}</ol><div className="prompt-box"><div className="section-title"><strong>Copy this fix prompt</strong><button className="text-button" onClick={() => void navigator.clipboard?.writeText(explanation.fix_prompt)}>Copy</button></div><p>{explanation.fix_prompt}</p></div><p className="hint">About {explanation.minutes_to_fix} minutes · Check: {explanation.check_it_worked}</p></>}</article>;
}

export default App;
