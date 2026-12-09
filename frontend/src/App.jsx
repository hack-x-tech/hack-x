import React, { useEffect, useState } from "react";
import { Activity, ArrowUpRight, Check, ChevronDown, Copy, Fingerprint, Globe2, Lock, LockKeyhole, Menu, Network, Radar, ScanSearch, Shield, ShieldCheck, X } from "lucide-react";

const API = (import.meta.env.VITE_API_BASE || "https://hackx-backend-qaak.onrender.com").replace(/\/+$/, "");

const modules = [
  { id: "recon", code: "01", name: "X-RECON", title: "Know your perimeter.", desc: "Map your authorised digital footprint. Verify domain ownership, inspect DNS posture and review exposed security signals.", icon: Radar, state: "AVAILABLE" },
  { id: "web", code: "02", name: "X-WEB", title: "Test the surface.", desc: "A focused workspace for application and API security assessments.", icon: ScanSearch, state: "IN DEVELOPMENT" },
  { id: "network", code: "03", name: "X-NETWORK", title: "See the connections.", desc: "Understand network exposure, service visibility and infrastructure configuration.", icon: Network, state: "IN DEVELOPMENT" },
  { id: "threat", code: "04", name: "X-THREAT", title: "Connect the signals.", desc: "Explore indicators, threat context and security intelligence.", icon: Shield, state: "IN DEVELOPMENT" },
  { id: "forensics", code: "05", name: "X-FORENSICS", title: "Follow the evidence.", desc: "Organise security events, evidence and investigation notes.", icon: Fingerprint, state: "IN DEVELOPMENT" },
  { id: "privacy", code: "06", name: "X-PRIVACY", title: "Take back control.", desc: "Understand privacy exposure and strengthen your connection hygiene.", icon: LockKeyhole, state: "IN DEVELOPMENT" },
];

async function requestJSON(path, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(`${API}${path}`, {
      ...options,
      signal: controller.signal,
      headers: { Accept: "application/json", ...(options.headers || {}) },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const message = data?.errors ? Object.values(data.errors).flat().join(" ") : (data?.message || `Request failed (${response.status}).`);
      throw new Error(message);
    }
    return data;
  } catch (err) {
    if (err.name === "AbortError") throw new Error("The HACK-X API took too long to respond. Please try again.");
    if (err instanceof TypeError) throw new Error("Could not connect to the HACK-X API. Check your connection or try again shortly.");
    throw err;
  } finally {
    clearTimeout(timeout);
  }
}

async function postJSON(path, body) {
  return requestJSON(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function CopyField({ value }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1600); } catch {}
  }
  return <div className="record-field"><code>{value}</code><button type="button" onClick={copy} aria-label="Copy value">{copied ? <Check size={14}/> : <Copy size={14}/>}</button></div>;
}

function Status({ value }) {
  const key = String(value || "unknown").toLowerCase();
  return <span className={`status status-${key}`}>{key.toUpperCase()}</span>;
}

function ReconWorkspace() {
  const [domain, setDomain] = useState("");
  const [stage, setStage] = useState("idle");
  const [verification, setVerification] = useState(null);
  const [busy, setBusy] = useState(false);
  const [tlsBusy, setTlsBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [result, setResult] = useState(null);

  function reset() { setStage("idle"); setVerification(null); setError(""); setMessage(""); setResult(null); }
  async function start(e) {
    e.preventDefault(); setError(""); setMessage(""); setResult(null); setBusy(true);
    try {
      const data = await postJSON("/api/verification/start", { domain: domain.trim() });
      setVerification(data); setStage(data.verified ? "verified" : "pending");
    } catch (err) { setError(err.message || "Unable to reach the HACK-X core."); }
    finally { setBusy(false); }
  }
  async function verify() {
    setBusy(true); setError(""); setMessage("");
    try {
      const data = await postJSON("/api/verification/check", { domain: domain.trim() });
      if (data.verified) setStage("verified");
      else setMessage("The TXT record is not visible yet. DNS propagation may take a few minutes.");
    } catch (err) { setError(err.message || "Verification failed."); }
    finally { setBusy(false); }
  }
  async function assess() {
    setTlsBusy(true); setError(""); setResult(null);
    try { setResult(await postJSON("/api/assess/tls-hygiene", { domain: domain.trim() })); }
    catch (err) { setError(err.message || "Assessment failed."); }
    finally { setTlsBusy(false); }
  }

  return <div className="recon-workspace">
    <div className="workspace-topline"><div><span className="live-indicator"/> MODULE 01 <span className="topline-divider">/</span> X-RECON</div><span className="workspace-mode">PASSIVE ASSESSMENT</span></div>
    <div className="workspace-intro"><div><div className="eyebrow">DOMAIN INTELLIGENCE</div><h3>Start with a target.</h3><p>Enter a domain you own or are authorised to assess. HACK-X verifies control before running its passive checks.</p></div><div className="workspace-icon"><Radar size={28}/></div></div>
    <div className="progress-line"><span className={stage !== "idle" ? "complete" : "active"}>01 <b>OWNERSHIP</b></span><i/><span className={stage === "verified" ? "active" : ""}>02 <b>ASSESSMENT</b></span><i/><span className={result ? "complete" : ""}>03 <b>RESULTS</b></span></div>
    {stage === "idle" && <form onSubmit={start} className="target-form"><label htmlFor="target-domain">TARGET DOMAIN</label><div className="target-input"><Globe2 size={18}/><input id="target-domain" value={domain} onChange={e=>setDomain(e.target.value)} placeholder="your-domain.com" required autoComplete="off" spellCheck="false"/><button type="submit" disabled={busy}>{busy ? "PREPARING…" : "VERIFY DOMAIN"} <ArrowUpRight size={16}/></button></div><p className="micro-note"><Lock size={12}/> Ownership verification is required before assessment. Only publishable DNS proof is accepted.</p></form>}
    {stage === "pending" && verification && <div className="verification-panel"><p>Add this DNS TXT record to <b>{domain.trim()}</b>, then return to verify ownership.</p><div className="record-grid"><div><label>TYPE</label><CopyField value="TXT"/></div><div><label>HOST / NAME</label><CopyField value={verification.record_name}/></div><div className="full"><label>RECORD VALUE</label><CopyField value={verification.record_value}/></div></div><div className="form-actions"><button className="solid-button" onClick={verify} disabled={busy}>{busy ? "CHECKING…" : "VERIFY OWNERSHIP"} <ArrowUpRight size={15}/></button><button className="quiet-button" onClick={reset}>Change target</button></div></div>}
    {stage === "verified" && <div className="verified-panel"><div className="verified-title"><ShieldCheck size={18}/> CONTROL CONFIRMED <span>{domain.trim()}</span></div><p>Your domain is verified. You can now run the passive TLS and security-header assessment.</p><div className="form-actions"><button className="solid-button" onClick={assess} disabled={tlsBusy}>{tlsBusy ? "ASSESSING…" : "RUN TLS ASSESSMENT"} <ArrowUpRight size={15}/></button><button className="quiet-button" onClick={reset}>New target</button></div></div>}
    {error && <div className="feedback error" role="alert">{error}</div>}{message && <div className="feedback" role="status">{message}</div>}
    {result && <div className="assessment-results"><div className="result-heading"><div><div className="eyebrow">ASSESSMENT REPORT</div><h4>Security posture</h4></div><Status value={result.status}/></div>
      {result.result?.error ? <p>{result.result.error}</p> : <><div className="result-checks"><div><Status value={result.result.certificate.status}/><b>Certificate</b><small>{result.result.certificate.reason}</small></div><div><Status value={result.result.redirect.status}/><b>HTTPS redirect</b><small>{result.result.redirect.reason}</small></div><div><Status value={result.result.headers.score >= 80 ? "pass" : result.result.headers.score >= 50 ? "warn" : "fail"}/><b>Security headers · {result.result.headers.score}/100</b></div></div><div className="header-results">{Object.values(result.result.headers.checks).map((item,i)=><div key={i}><Status value={item.status}/><b>{item.label}</b><small>{item.reason}</small></div>)}</div></>}
      <p className="micro-note">Passive, read-only checks only. This is not a penetration test.</p></div>}
  </div>;
}

export default function App() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [active, setActive] = useState("home");
  const [coreStatus, setCoreStatus] = useState("checking");
  useEffect(() => {
    let mounted = true;
    requestJSON("/api/health")
      .then(() => mounted && setCoreStatus("online"))
      .catch(() => mounted && setCoreStatus("offline"));
    return () => { mounted = false; };
  }, []);
  const go = id => { setActive(id); setMenuOpen(false); document.getElementById(id)?.scrollIntoView({behavior:"smooth", block:"start"}); };
  const coreLabel = coreStatus === "online" ? "CORE STATUS: ONLINE" : coreStatus === "offline" ? "CORE STATUS: OFFLINE" : "CORE STATUS: CONNECTING";
  return <div className="site-shell">
    <header className="site-header"><a className="wordmark" href="#home" onClick={e=>{e.preventDefault();go("home")}}><span className="wordmark-symbol">X</span><span>HACK<span className="wordmark-dash">-</span>X<small>BY HACKERX</small></span></a>
      <nav className={menuOpen ? "nav-open" : ""}><button onClick={()=>go("home")}>OVERVIEW</button><button onClick={()=>go("modules")}>CAPABILITIES</button><button onClick={()=>go("recon")}>X-RECON</button><button onClick={()=>go("principles")}>OUR APPROACH</button></nav>
      <div className="header-right"><span className={`core-state core-${coreStatus}`}><i/> {coreLabel}</span><button className="header-cta" onClick={()=>go("recon")}>OPEN WORKSPACE <ArrowUpRight size={15}/></button><button className="mobile-menu" onClick={()=>setMenuOpen(!menuOpen)} aria-label="Toggle navigation">{menuOpen ? <X/> : <Menu/>}</button></div>
    </header>
    <main id="home">
      <section className="hero">
        <div className="hero-copy"><div className="eyebrow"><span className="eyebrow-rule"/> AN INTEGRATED CYBERSECURITY PLATFORM <span className="eyebrow-index">EST. 2026</span></div>
          <h1>See beyond.<br/><em>Stay ahead.</em></h1><p className="hero-lede">A different perspective on cybersecurity. Explore your digital footprint, understand exposure and take control of your security posture — all in one place.</p>
          <div className="hero-actions"><button className="hero-primary" onClick={()=>go("recon")}>ENTER HACK-X <ArrowUpRight size={17}/></button><button className="hero-secondary" onClick={()=>go("modules")}>EXPLORE CAPABILITIES <ChevronDown size={15}/></button></div>
          <div className="hero-footnote"><span className="live-indicator"/> BUILT FOR CLARITY. DESIGNED FOR CONTROL.</div>
        </div>
        <div className="hero-art" aria-hidden="true"><div className="orbit orbit-a"/><div className="orbit orbit-b"/><div className="orbit orbit-c"/><div className="orbit-axis axis-a"/><div className="orbit-axis axis-b"/><div className="art-cross cross-a">+</div><div className="art-cross cross-b">+</div><div className="art-core"><div className="core-x">X</div><span>HACK-X / CORE</span></div><div className="art-coordinate coord-a">06° 27' N<br/>03° 23' E</div><div className="art-coordinate coord-b">SIGNAL / 001</div><div className="art-node node-a"/><div className="art-node node-b"/><div className="art-node node-c"/></div>
        <div className="hero-index"><span>01</span><i/> PLATFORM INTRODUCTION</div>
      </section>
      <section className="manifesto" id="principles"><div className="manifesto-label">THE HACK-X APPROACH <span> / 001</span></div><div><h2>Security should feel<br/><em>within reach.</em></h2><p>Powerful tools. Clear decisions. Meaningful insight. HACK-X brings security research, assessment and protection into one considered environment — with you in control of every action.</p></div><div className="manifesto-aside"><span>01 — DISCOVER</span><span>02 — UNDERSTAND</span><span>03 — ACT WITH INTENT</span></div></section>
      <section className="capabilities" id="modules"><div className="section-kicker"><span>THE ECOSYSTEM</span><span>06 MODULES / ONE PLATFORM</span></div><div className="section-title-row"><h2>One platform.<br/><em>Multiple perspectives.</em></h2><p>Purpose-built workspaces for different parts of the security journey. Start with reconnaissance and expand as the platform grows.</p></div>
        <div className="capability-list">{modules.map(({id,code,name,title,desc,icon:Icon,state})=><article className="capability" key={id} onClick={()=>id==="recon"&&go("recon")}><div className="cap-number">{code}</div><div className="cap-icon"><Icon size={21}/></div><div className="cap-copy"><div className="cap-name">{name}</div><h3>{title}</h3><p>{desc}</p></div><div className="cap-state"><i className={state==="AVAILABLE"?"state-live":""}/>{state}</div><button className="cap-arrow" onClick={e=>{e.stopPropagation();id==="recon"?go("recon"):null}} aria-label={id==="recon"?"Open X-Recon":"Module coming soon"}><ArrowUpRight size={19}/></button></article>)}</div>
      </section>
      <section className="recon-section" id="recon"><div className="recon-heading-block"><div className="section-kicker"><span>MODULE 01 / AVAILABLE NOW</span><span>AUTHORISATION FIRST</span></div><h2>Begin with<br/><em>what you own.</em></h2><p>X-Recon starts with domain ownership verification, then performs passive TLS and security-header checks. No intrusive testing.</p></div><ReconWorkspace/></section>
      <section className="closing"><div className="closing-mark">X</div><div><div className="eyebrow">HACK-X / BY HACKERX (AETHOENEIX)</div><h2>Think clearly.<br/><em>Secure confidently.</em></h2></div><button onClick={()=>go("recon")}>START EXPLORING <ArrowUpRight size={17}/></button></section>
    </main>
    <footer className="site-footer"><a className="footer-brand" href="#home" onClick={e=>{e.preventDefault();go("home")}}>HACK<span>-X</span></a><span>CYBERSECURITY, REIMAGINED.</span><span>© 2026 HACK-X</span></footer>
  </div>;
}
