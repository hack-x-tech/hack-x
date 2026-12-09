import React, { useEffect, useState } from "react";
import { ArrowUpRight, ChevronDown, Copy, Check, Database, Fingerprint, Globe2, Lock, LockKeyhole, Menu, Network, Radar, ScanSearch, Shield, X } from "lucide-react";

const API = "";

const modules = [
  { id: "recon", code: "01", name: "X-RECON", title: "Know your perimeter.", desc: "Inspect public TLS posture, security headers and exposed security signals with read-only checks.", icon: Radar, state: "AVAILABLE" },
  { id: "sql", code: "02", name: "X-SQL", title: "Inspect query handling.", desc: "Bounded, non-destructive SQL-injection indicator checks for HTTPS query parameters.", icon: Database, state: "AVAILABLE" },
  { id: "web", code: "03", name: "X-WEB", title: "Test the surface.", desc: "A focused workspace for application and API security assessments.", icon: ScanSearch, state: "AVAILABLE" },
  { id: "network", code: "04", name: "X-NETWORK", title: "See the connections.", desc: "Understand network exposure, service visibility and infrastructure configuration.", icon: Network, state: "IN DEVELOPMENT" },
  { id: "threat", code: "05", name: "X-THREAT", title: "Connect the signals.", desc: "Explore indicators, threat context and security intelligence.", icon: Shield, state: "IN DEVELOPMENT" },
  { id: "forensics", code: "06", name: "X-FORENSICS", title: "Follow the evidence.", desc: "Organise security events, evidence and investigation notes.", icon: Fingerprint, state: "IN DEVELOPMENT" },
  { id: "privacy", code: "07", name: "X-PRIVACY", title: "Take back control.", desc: "Understand privacy exposure and strengthen your connection hygiene.", icon: LockKeyhole, state: "IN DEVELOPMENT" },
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [authorised, setAuthorised] = useState(false);

  async function assess(e) {
    e.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      setResult(await postJSON("/api/assess/tls-hygiene", { domain: domain.trim(), authorization_confirmed: true }));
    } catch (err) {
      setError(err.message || "Assessment failed.");
    } finally {
      setBusy(false);
    }
  }

  return <div className="recon-workspace">
    <div className="workspace-topline"><div><span className="live-indicator"/> MODULE 01 <span className="topline-divider">/</span> X-RECON</div><span className="workspace-mode">PUBLIC ACCESS · PASSIVE</span></div>
    <div className="workspace-intro"><div><div className="eyebrow">DOMAIN INTELLIGENCE</div><h3>Understand your exposure.</h3><p>Run a read-only TLS and security-header assessment. No account, sign-in, DNS proof, or identity verification is required.</p></div><div className="workspace-icon"><Radar size={28}/></div></div>
    <form onSubmit={assess} className="target-form">
      <label htmlFor="target-domain">TARGET DOMAIN</label>
      <div className="target-input"><Globe2 size={18}/><input id="target-domain" value={domain} onChange={e=>{setDomain(e.target.value);setResult(null);setError("");}} placeholder="example.com" required autoComplete="off" spellCheck="false"/><button type="submit" disabled={busy || !authorised}>{busy ? "ASSESSING…" : "RUN PASSIVE CHECK"} <ArrowUpRight size={16}/></button></div>
      <label className="authorisation-check"><input type="checkbox" checked={authorised} onChange={e=>setAuthorised(e.target.checked)} required/><span><b>PERMISSION CONFIRMATION</b><small>I own this domain or have permission from its owner to request these read-only public security checks.</small></span></label>
    </form>
    {error && <div className="feedback error" role="alert">{error}</div>}
    {result && <div className="assessment-results"><div className="result-heading"><div><div className="eyebrow">PASSIVE REPORT / {result.domain}</div><h4>Security posture</h4><small className="report-context">A configuration-health summary. FAIL means a check did not meet its expected security baseline; it does not mean the site was compromised.</small></div><Status value={result.status}/></div>
      {result.result?.error ? <p>{result.result.error}</p> : <><div className="result-checks"><div><Status value={result.result.certificate.status}/><b>Certificate</b><small>{result.result.certificate.reason}</small></div><div><Status value={result.result.redirect.status}/><b>HTTPS redirect</b><small>{result.result.redirect.reason}</small></div><div><Status value={result.result.headers.score >= 80 ? "pass" : result.result.headers.score >= 50 ? "warn" : "fail"}/><b>Security headers · {result.result.headers.score}/100</b></div></div><div className="header-results">{Object.values(result.result.headers.checks).map((item,i)=><div key={i}><Status value={item.status}/><b>{item.label}</b><small>{item.reason}</small></div>)}</div></>}
      <div className="report-legend"><span><i className="legend-pass"/> PASS — check succeeded</span><span><i className="legend-warn"/> WARN — review recommended</span><span><i className="legend-fail"/> FAIL — security baseline failed</span></div><p className="micro-note"><Lock size={12}/> Passive, read-only checks only. Requests are rate-limited and private/internal network addresses are blocked.</p></div>}
  </div>;
}


function SqlProbeWorkspace() {
  const [url, setUrl] = useState("");
  const [authorised, setAuthorised] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function scan(e) {
    e.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      setResult(await postJSON("/api/assess/sql-injection-safe", {
        url: url.trim(), authorization_confirmed: true,
      }));
    } catch (err) {
      setError(err.message || "SQL assessment failed.");
    } finally {
      setBusy(false);
    }
  }

  return <div className="recon-workspace">
    <div className="workspace-topline"><div><span className="live-indicator"/> MODULE 02 <span className="topline-divider">/</span> X-SQL</div><span className="workspace-mode">PUBLIC ACCESS · BOUNDED</span></div>
    <div className="workspace-intro"><div><div className="eyebrow">QUERY PARAMETER ASSESSMENT</div><h3>Check how input is handled.</h3><p>One baseline request and up to five single-quote variants against existing HTTPS query parameters. No data extraction, writes, authentication attempts or redirects.</p></div><div className="workspace-icon"><Database size={28}/></div></div>
    <form onSubmit={scan} className="target-form">
      <label htmlFor="sql-target-url">HTTPS URL WITH QUERY PARAMETERS</label>
      <div className="target-input"><Globe2 size={18}/><input id="sql-target-url" type="url" value={url} onChange={e=>{setUrl(e.target.value);setResult(null);setError("");}} placeholder="https://example.com/products?id=12" required autoComplete="off" spellCheck="false"/><button type="submit" disabled={busy || !authorised}>{busy ? "TESTING…" : "RUN SAFE SQL CHECK"} <ArrowUpRight size={16}/></button></div>
      <label className="authorisation-check"><input type="checkbox" checked={authorised} onChange={e=>setAuthorised(e.target.checked)} required/><span><b>PERMISSION CONFIRMATION</b><small>I am authorized to assess this application and its query parameters.</small></span></label>
    </form>
    {error && <div className="feedback error" role="alert">{error}</div>}
    {result && <div className="assessment-results"><div className="result-heading"><div><div className="eyebrow">SQL REPORT / {result.result?.target}</div><h4>Query handling indicators</h4><small className="report-context">Signals are indicators only, not proof of exploitability.</small></div><Status value={result.status}/></div>
      <div className="result-checks"><div><b>Parameters tested</b><small>{result.result?.summary?.parameters_tested ?? 0}</small></div><div><b>Database error signals</b><small>{result.result?.summary?.database_error_signals ?? 0}</small></div><div><b>Requests sent</b><small>{result.result?.request_policy?.requests ?? 0}</small></div></div>
      <div className="header-results">{(result.result?.findings || []).map((item,i)=><div key={i}><Status value={item.status}/><b>{item.parameter}</b><small>{item.signal} · HTTP {item.baseline_http_status} → {item.probe_http_status}</small>{item.database_error_signatures?.length > 0 && <small>{item.database_error_signatures.join(", ")}</small>}</div>)}</div>
      <p className="micro-note"><Lock size={12}/> Read-only GET probes only. No schema enumeration or extraction. Verify any signal manually in an authorized staging environment.</p>
    </div>}
  </div>;
}


function WebBaselineWorkspace() {
  const [domain, setDomain] = useState("");
  const [authorised, setAuthorised] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function scan(e) {
    e.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      setResult(await postJSON("/api/assess/web-baseline", {
        domain: domain.trim(), authorization_confirmed: true,
      }));
    } catch (err) {
      setError(err.message || "Web assessment failed.");
    } finally {
      setBusy(false);
    }
  }

  return <div className="recon-workspace">
    <div className="workspace-topline"><div><span className="live-indicator"/> MODULE 03 <span className="topline-divider">/</span> X-WEB</div><span className="workspace-mode">PUBLIC ACCESS · LOW IMPACT</span></div>
    <div className="workspace-intro"><div><div className="eyebrow">WEB APPLICATION BASELINE</div><h3>Review the public surface.</h3><p>Checks CORS behavior, advertised HTTP methods, cookie attributes, security headers and common public metadata files using HEAD and OPTIONS requests.</p></div><div className="workspace-icon"><ScanSearch size={28}/></div></div>
    <form onSubmit={scan} className="target-form">
      <label htmlFor="web-target-domain">TARGET DOMAIN</label>
      <div className="target-input"><Globe2 size={18}/><input id="web-target-domain" value={domain} onChange={e=>{setDomain(e.target.value);setResult(null);setError("");}} placeholder="example.com" required autoComplete="off" spellCheck="false"/><button type="submit" disabled={busy || !authorised}>{busy ? "ASSESSING…" : "RUN WEB BASELINE"} <ArrowUpRight size={16}/></button></div>
      <label className="authorisation-check"><input type="checkbox" checked={authorised} onChange={e=>setAuthorised(e.target.checked)} required/><span><b>PERMISSION CONFIRMATION</b><small>I am authorized to assess this domain with low-impact public configuration checks.</small></span></label>
    </form>
    {error && <div className="feedback error" role="alert">{error}</div>}
    {result && <div className="assessment-results"><div className="result-heading"><div><div className="eyebrow">WEB REPORT / {result.domain}</div><h4>Application baseline</h4><small className="report-context">Configuration signals only; this scan does not establish that a site is compromised.</small></div><Status value={result.status}/></div>
      <div className="header-results">{Object.entries(result.result?.checks || {}).flatMap(([group, value]) => Object.entries(value).map(([key,item]) => <div key={group+"-"+key}><Status value={item.status}/><b>{item.label || key.replaceAll("_"," ")}</b><small>{item.reason}</small></div>))}</div>
      <p className="micro-note"><Lock size={12}/> HEAD and OPTIONS only. Redirects are not followed; private and internal IP ranges are blocked.</p>
    </div>}
  </div>;
}

export default function App() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [active, setActive] = useState("home");
  const [coreStatus, setCoreStatus] = useState("checking");
  useEffect(() => {
    const nodes = document.querySelectorAll(".reveal");
    if (!("IntersectionObserver" in window)) { nodes.forEach(node => node.classList.add("is-visible")); return; }
    const observer = new IntersectionObserver(entries => entries.forEach(entry => {
      if (entry.isIntersecting) { entry.target.classList.add("is-visible"); observer.unobserve(entry.target); }
    }), { threshold: 0.12 });
    nodes.forEach(node => observer.observe(node));
    return () => observer.disconnect();
  }, []);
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
      <nav className={menuOpen ? "nav-open" : ""}><button onClick={()=>go("home")}>OVERVIEW</button><button onClick={()=>go("modules")}>CAPABILITIES</button><button onClick={()=>go("recon")}>X-RECON</button><button onClick={()=>go("sql")}>X-SQL</button><button onClick={()=>go("web")}>X-WEB</button><button onClick={()=>go("sql")}>X-SQL</button><button onClick={()=>go("principles")}>OUR APPROACH</button></nav>
      <div className="header-right"><span className={`core-state core-${coreStatus}`}><i/> {coreLabel}</span><button className="header-cta" onClick={()=>go("recon")}>OPEN X-RECON <ArrowUpRight size={15}/></button><button className="mobile-menu" onClick={()=>setMenuOpen(!menuOpen)} aria-label="Toggle navigation">{menuOpen ? <X/> : <Menu/>}</button></div>
    </header>
    <main id="home">
      <section className="hero">
        <div className="hero-copy hero-enter"><div className="eyebrow"><span className="eyebrow-rule"/> AN INTEGRATED CYBERSECURITY PLATFORM <span className="eyebrow-index">EST. 2026</span></div>
          <h1>See beyond.<br/><em>Stay ahead.</em></h1><p className="hero-lede">A high-contrast security workspace for people who want to see the full picture. Discover exposure, investigate signals and make deliberate moves — with every action under your control.</p>
          <div className="hero-actions"><button className="hero-primary" onClick={()=>go("recon")}>ENTER HACK-X <ArrowUpRight size={17}/></button><button className="hero-secondary" onClick={()=>go("modules")}>EXPLORE CAPABILITIES <ChevronDown size={15}/></button></div>
          <div className="hero-footnote"><span className="live-indicator"/> BUILT FOR CLARITY. ENGINEERED FOR CONTROL.</div>
        </div>
        <div className="hero-art hero-enter-art" aria-hidden="true"><div className="orbit orbit-a"/><div className="orbit orbit-b"/><div className="orbit orbit-c"/><div className="orbit-axis axis-a"/><div className="orbit-axis axis-b"/><div className="art-cross cross-a">+</div><div className="art-cross cross-b">+</div><div className="art-core"><div className="core-x">X</div><span>HACK-X / CORE</span></div><div className="art-coordinate coord-a">06° 27' N<br/>03° 23' E</div><div className="art-coordinate coord-b">SIGNAL / 001</div><div className="art-node node-a"/><div className="art-node node-b"/><div className="art-node node-c"/></div>
        <div className="hero-index"><span>01</span><i/> PLATFORM INTRODUCTION</div>
      </section>
      <section className="manifesto reveal" id="principles"><div className="manifesto-label">THE HACK-X APPROACH <span> / 001</span></div><div><h2>Security should feel<br/><em>within reach.</em></h2><p>Powerful tools. Clear decisions. Meaningful insight. HACK-X brings security research, assessment and protection into one considered environment — with you in control of every action.</p></div><div className="manifesto-aside"><span>01 — DISCOVER</span><span>02 — UNDERSTAND</span><span>03 — ACT WITH INTENT</span></div></section>
      <section className="capabilities reveal" id="modules"><div className="section-kicker"><span>THE ECOSYSTEM</span><span>07 MODULES / ONE PLATFORM</span></div><div className="section-title-row"><h2>One platform.<br/><em>Multiple perspectives.</em></h2><p>Purpose-built workspaces for different parts of the security journey. Start with reconnaissance and expand as the platform grows.</p></div>
        <div className="capability-list">{modules.map(({id,code,name,title,desc,icon:Icon,state})=><article className="capability" key={id} onClick={()=>(id==="recon"||id==="sql"||id==="web")&&go(id)}><div className="cap-number">{code}</div><div className="cap-icon"><Icon size={21}/></div><div className="cap-copy"><div className="cap-name">{name}</div><h3>{title}</h3><p>{desc}</p></div><div className="cap-state"><i className={state==="AVAILABLE"?"state-live":""}/>{state}</div><button className="cap-arrow" onClick={e=>{e.stopPropagation();(id==="recon"||id==="sql"||id==="web")?go(id):null}} aria-label={id==="recon"?"Open X-Recon":id==="sql"?"Open X-SQL":id==="web"?"Open X-WEB":"Module coming soon"}><ArrowUpRight size={19}/></button></article>)}</div>
      </section>
      <section className="recon-section reveal" id="recon"><div className="recon-heading-block"><div className="section-kicker"><span>MODULE 01 / AVAILABLE NOW</span><span>AUTHORISATION FIRST</span></div><h2>Begin with<br/><em>what you own.</em></h2><p>X-Recon is open to everyone and begins with rate-limited, read-only TLS and security-header checks. No account or ownership verification is required.</p></div><ReconWorkspace/></section>
      <section className="recon-section reveal" id="sql"><div className="recon-heading-block"><div className="section-kicker"><span>MODULE 02 / AVAILABLE NOW</span><span>BOUNDED ACTIVE CHECKS</span></div><h2>Test inputs.<br/><em>Protect data.</em></h2><p>X-SQL checks existing HTTPS query parameters for common database error disclosures using low-impact, non-destructive requests.</p></div><SqlProbeWorkspace/></section>
      <section className="recon-section reveal" id="web"><div className="recon-heading-block"><div className="section-kicker"><span>MODULE 03 / AVAILABLE NOW</span><span>READ-ONLY CONFIGURATION</span></div><h2>Map the surface.<br/><em>Reduce exposure.</em></h2><p>X-WEB inspects public web configuration and common security controls without sending state-changing requests.</p></div><WebBaselineWorkspace/></section>
      <section className="closing reveal"><div className="closing-mark">X</div><div><div className="eyebrow">HACK-X / BY HACKERX (AETHOENEIX)</div><h2>Think clearly.<br/><em>Secure confidently.</em></h2></div><button onClick={()=>go("recon")}>START EXPLORING <ArrowUpRight size={17}/></button></section>
    </main>
    <footer className="site-footer"><a className="footer-brand" href="#home" onClick={e=>{e.preventDefault();go("home")}}>HACK<span>-X</span></a><span>CYBERSECURITY, REIMAGINED.</span><span>© 2026 HACK-X</span></footer>
  </div>;
}
