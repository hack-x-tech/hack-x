import React, { useState } from "react";
import {
  Activity, ArrowUpRight, Bell, ChevronRight, CircleHelp, Command,
  Fingerprint, Globe2, LayoutDashboard, LockKeyhole, Network,
  Radar, ScanSearch, Settings2, Shield, ShieldCheck,
  Copy, Check, Lock, Menu, X
} from "lucide-react";

const API = import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000";

const modules = [
  { name: "X-Recon", desc: "Ownership-verified TLS & security-header hygiene", icon: Radar, tag: "AVAILABLE", color: "violet" },
  { name: "X-Scan", desc: "Defensive vulnerability assessment", icon: ScanSearch, tag: "PLANNED", color: "blue" },
  { name: "X-Network", desc: "Network visibility and monitoring", icon: Network, tag: "PLANNED", color: "cyan" },
  { name: "X-Threat", desc: "Threat intelligence and indicators", icon: Shield, tag: "PLANNED", color: "amber" },
  { name: "X-Forensics", desc: "Evidence and security-log analysis", icon: Fingerprint, tag: "PLANNED", color: "pink" },
  { name: "X-Privacy", desc: "Privacy guidance and session controls", icon: LockKeyhole, tag: "PLANNED", color: "green" },
];

async function postJSON(path, body) {
  const response = await fetch(`${API}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const msg = data?.errors ? Object.values(data.errors).flat().join(" ") : (data?.message || "Request failed.");
    throw new Error(msg);
  }
  return data;
}

function CopyField({ value }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1800); }
    catch { /* clipboard unavailable; value is still visible and selectable */ }
  }
  return (
    <div className="record-field">
      <code>{value}</code>
      <button type="button" className="copy-btn" onClick={copy} aria-label="Copy to clipboard">
        {copied ? <Check size={14} /> : <Copy size={14} />}
      </button>
    </div>
  );
}

function StatusPill({ status }) {
  const label = { pass: "PASS", warn: "WARN", fail: "FAIL", error: "ERROR" }[status] || status.toUpperCase();
  return <span className={`status-pill status-${status}`}>{label}</span>;
}

function ReconModule() {
  const [domain, setDomain] = useState("");
  const [stage, setStage] = useState("idle"); // idle | pending | verified
  const [verification, setVerification] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [checkMsg, setCheckMsg] = useState("");
  const [tlsResult, setTlsResult] = useState(null);
  const [tlsBusy, setTlsBusy] = useState(false);

  function reset() {
    setStage("idle"); setVerification(null); setError(""); setCheckMsg(""); setTlsResult(null);
  }

  async function startVerification(e) {
    e.preventDefault();
    setError(""); setCheckMsg(""); setTlsResult(null);
    if (!domain.trim()) return;
    setBusy(true);
    try {
      const data = await postJSON("/api/verification/start", { domain: domain.trim() });
      setVerification(data);
      setStage(data.verified ? "verified" : "pending");
    } catch (err) {
      setError(err.message || "Could not reach the HACK-X backend. Is it running?");
    } finally { setBusy(false); }
  }

  async function checkVerification() {
    setError(""); setCheckMsg(""); setBusy(true);
    try {
      const data = await postJSON("/api/verification/check", { domain: domain.trim() });
      if (data.verified) { setStage("verified"); setCheckMsg(""); }
      else setCheckMsg("That TXT record isn't visible yet. DNS changes can take a few minutes to propagate — try again shortly.");
    } catch (err) {
      setError(err.message || "Verification check failed.");
    } finally { setBusy(false); }
  }

  async function runTlsHygiene() {
    setError(""); setTlsBusy(true); setTlsResult(null);
    try {
      const data = await postJSON("/api/assess/tls-hygiene", { domain: domain.trim() });
      setTlsResult(data);
    } catch (err) {
      setError(err.message || "Assessment failed.");
    } finally { setTlsBusy(false); }
  }

  return (
    <section className="recon-card">
      <div className="recon-heading">
        <div className="module-icon"><Radar size={20} /></div>
        <div><b>X-Recon</b><small>Ownership-verified TLS & security-header hygiene</small></div>
        <span className="available-pill">AVAILABLE</span>
      </div>

      <div className="step-rail">
        <span className={`step ${stage !== "idle" ? "done" : "current"}`}>1. Verify ownership</span>
        <span className={`step ${stage === "verified" ? (tlsResult ? "done" : "current") : ""}`}>2. Run assessment</span>
      </div>

      {stage === "idle" && (
        <form onSubmit={startVerification}>
          <label htmlFor="domain">TARGET DOMAIN</label>
          <div className="input-wrap">
            <Globe2 size={18} />
            <input id="domain" value={domain} onChange={e => setDomain(e.target.value)} placeholder="example.com" required autoComplete="off" spellCheck="false" />
            <button type="submit" disabled={busy}>{busy ? "Working..." : "Start verification"} <ArrowUpRight size={16} /></button>
          </div>
          <p className="result-note"><Lock size={11} style={{ verticalAlign: "-2px", marginRight: 5 }} />Every assessment requires proving control of the domain first, via a DNS record only its owner can publish.</p>
        </form>
      )}

      {stage === "pending" && verification && (
        <div className="verify-box">
          <p className="result-note">Add this DNS TXT record to <b>{domain.trim()}</b>, then confirm below. DNS changes can take a few minutes to appear.</p>
          <div className="record-grid">
            <div><small>RECORD TYPE</small><CopyField value="TXT" /></div>
            <div><small>HOST / NAME</small><CopyField value={verification.record_name} /></div>
            <div className="record-grid-full"><small>VALUE</small><CopyField value={verification.record_value} /></div>
          </div>
          <div className="verify-actions">
            <button type="button" className="primary-btn" onClick={checkVerification} disabled={busy}>
              {busy ? "Checking..." : "I've added it — verify now"}
            </button>
            <button type="button" className="ghost-btn" onClick={reset}>Change domain</button>
          </div>
          {checkMsg && <div className="hint-box">{checkMsg}</div>}
        </div>
      )}

      {stage === "verified" && (
        <div className="verify-box">
          <div className="verified-banner"><ShieldCheck size={16} /> Ownership verified for <b>{domain.trim()}</b></div>
          <div className="verify-actions">
            <button type="button" className="primary-btn" onClick={runTlsHygiene} disabled={tlsBusy}>
              {tlsBusy ? "Assessing..." : "Run TLS & header hygiene check"} <ArrowUpRight size={16} />
            </button>
            <button type="button" className="ghost-btn" onClick={reset}>Assess a different domain</button>
          </div>
        </div>
      )}

      {error && <div className="error-box">{error}</div>}

      {tlsResult && (
        <div className="result-box">
          <div className="result-title"><ShieldCheck size={17} /> Assessment complete <StatusPill status={tlsResult.status} /><span>{new Date(tlsResult.created_at).toLocaleString()}</span></div>

          {tlsResult.result?.error ? (
            <p className="result-note">{tlsResult.result.error}</p>
          ) : (
            <>
              <div className="check-row">
                <StatusPill status={tlsResult.result.certificate.status} />
                <div><b>Certificate</b><small>{tlsResult.result.certificate.reason}</small></div>
              </div>
              <div className="check-row">
                <StatusPill status={tlsResult.result.redirect.status} />
                <div><b>HTTP → HTTPS redirect</b><small>{tlsResult.result.redirect.reason}</small></div>
              </div>
              <div className="check-row">
                <StatusPill status={tlsResult.result.headers.score >= 80 ? "pass" : tlsResult.result.headers.score >= 50 ? "warn" : "fail"} />
                <div><b>Security headers — {tlsResult.result.headers.score}/100</b></div>
              </div>
              <div className="header-checks">
                {Object.values(tlsResult.result.headers.checks).map((c, i) => (
                  <div className="header-check" key={i}>
                    <StatusPill status={c.status} /><span>{c.label}</span><small>{c.reason}</small>
                  </div>
                ))}
              </div>
            </>
          )}
          <p className="result-note">Passive, read-only checks only — the same information any browser reads on a normal page load. This is not a penetration test.</p>
        </div>
      )}
    </section>
  );
}

export default function App() {
  const [active, setActive] = useState("Overview");
  const [mobileOpen, setMobileOpen] = useState(false);

  const nav = [
    ["Overview", LayoutDashboard], ["Operations", Activity], ["Tools", Command],
    ["Intelligence", Radar], ["Reports", ScanSearch]
  ];

  return (
    <div className="shell">
      <aside className={`sidebar ${mobileOpen ? "open" : ""}`}>
        <div className="brand">
          <div className="brand-mark">X</div>
          <div><div className="brand-name">HACK<span>-X</span></div><div className="brand-sub">CYBER INTELLIGENCE</div></div>
          <button className="mobile-close" onClick={() => setMobileOpen(false)}><X size={18} /></button>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <nav>{nav.map(([label, Icon]) => <button key={label} className={`nav-item ${active === label ? "selected" : ""}`} onClick={() => { setActive(label); setMobileOpen(false); }}><Icon size={17} /><span>{label}</span></button>)}</nav>
        <div className="sidebar-bottom">
          <div className="plan-card"><div className="plan-icon"></div><div><b>HACK-X Core</b><small>PHP / Laravel backend</small></div><span className="online-dot" /></div>
          <button className="nav-item"><Settings2 size={17} /><span>Settings</span></button>
          <button className="nav-item"><CircleHelp size={17} /><span>Help & documentation</span></button>
          <div className="profile"><div className="avatar">HX</div><div><b>HackerX</b><small>AETHOENEIX</small></div><ChevronRight size={15} /></div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <button className="menu-toggle" onClick={() => setMobileOpen(true)}><Menu /></button>
          <div className="breadcrumb">Workspace <ChevronRight size={14} /> <b>{active}</b></div>
          <div className="top-actions"><span className="system-status"><i /> CORE ONLINE</span><button className="icon-button"><Bell size={17} /></button><div className="mini-avatar">HX</div></div>
        </header>

        <div className="content">
          <section className="welcome">
            <div><div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS PLATFORM</div><h1>{active === "Overview" ? <>See the bigger<br /><em>security picture.</em></> : active + "."}</h1><p>Your unified workspace for security intelligence, assessment and insight.</p></div>
            <div className="welcome-orb"><div className="orb-ring ring-one" /><div className="orb-ring ring-two" /><div className="orb-core"><ShieldCheck size={32} /></div><span className="orb-point p1" /><span className="orb-point p2" /><span className="orb-point p3" /></div>
          </section>

          <section className="stats">
            <div className="stat-card"><div className="stat-top"><span>ACTIVE OPERATIONS</span><Activity size={16} /></div><strong>00</strong><small>No active jobs</small></div>
            <div className="stat-card"><div className="stat-top"><span>DOMAINS VERIFIED</span><Globe2 size={16} /></div><strong>—</strong><small>This session</small></div>
            <div className="stat-card"><div className="stat-top"><span>SECURITY FINDINGS</span><Shield size={16} /></div><strong>—</strong><small>Awaiting assessments</small></div>
            <div className="stat-card"><div className="stat-top"><span>CORE STATUS</span><Lock size={16} /></div><strong className="status-word">Ready</strong><small><i className="green-dot" /> API-connected foundation</small></div>
          </section>

          <section className="section-head"><div><div className="eyebrow">START HERE</div><h2>Domain assessment</h2><p>Prove control of a domain, then run a passive TLS and security-header hygiene check against it.</p></div><span className="section-count">MODULE 01 / 06</span></section>

          <ReconModule />

          <section className="section-head modules-head"><div><div className="eyebrow">HACK-X ECOSYSTEM</div><h2>Security modules</h2><p>A modular toolkit designed to grow with your security operations.</p></div></section>
          <section className="module-grid">{modules.map(({ name, desc, icon: Icon, tag, color }) => <article className="module-card" key={name}><div className={`module-icon ${color}`}><Icon size={19} /></div><div className="module-card-title"><b>{name}</b><span className={tag === "AVAILABLE" ? "tag-live" : "tag-planned"}>{tag}</span></div><p>{desc}</p><div className="module-footer"><span>{tag === "AVAILABLE" ? "Open module" : "In development"}</span><ChevronRight size={15} /></div></article>)}</section>
          <footer><span>HACK-X <b>BY HACKERX (AETHOENEIX)</b></span><span>CYBERSECURITY, REIMAGINED.</span></footer>
        </div>
      </main>
    </div>
  );
}
