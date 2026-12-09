import React, { useEffect, useState } from "react";
import { Activity, ArrowUpRight, BadgeCheck, Building2, Check, ChevronDown, Copy, Fingerprint, Globe2, Landmark, Lock, LockKeyhole, LogIn, LogOut, Menu, Network, Radar, ScanSearch, Shield, ShieldCheck, UserPlus, Users, X } from "lucide-react";

const API = "";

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
      headers: { Accept: "application/json", ...(localStorage.getItem("hackx_token") ? { Authorization: `Bearer ${localStorage.getItem("hackx_token")}` } : {}), ...(options.headers || {}) },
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

function ReconWorkspace({ user }) {
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [checkBusy, setCheckBusy] = useState(false);
  const [activeBusy, setActiveBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [verification, setVerification] = useState(null);
  const [activeResult, setActiveResult] = useState(null);
  const [authorised, setAuthorised] = useState(false);
  const [activeAuthorised, setActiveAuthorised] = useState(false);

  function changeDomain(value) {
    setDomain(value);
    setVerification(null);
    setActiveResult(null);
    setResult(null);
    setError("");
  }

  async function assess(e) {
    e.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      setResult(await postJSON("/api/assess/tls-hygiene", { domain: domain.trim() }));
    } catch (err) {
      setError(err.message || "Assessment failed.");
    } finally {
      setBusy(false);
    }
  }

  async function startVerification() {
    setVerifyBusy(true); setError(""); setVerification(null); setActiveResult(null);
    try {
      setVerification(await postJSON("/api/verification/start", { domain: domain.trim() }));
    } catch (err) {
      setError(err.message || "Could not start domain verification.");
    } finally {
      setVerifyBusy(false);
    }
  }

  async function checkVerification() {
    setCheckBusy(true); setError("");
    try {
      const data = await postJSON("/api/verification/check", { domain: domain.trim() });
      setVerification(current => ({ ...(current || {}), ...data }));
      if (!data.verified) setError("The DNS TXT record has not been detected yet. Allow DNS time to propagate, then check again.");
    } catch (err) {
      setError(err.message || "Could not verify domain ownership.");
    } finally {
      setCheckBusy(false);
    }
  }

  async function runActiveAssessment() {
    setActiveBusy(true); setError(""); setActiveResult(null);
    try {
      setActiveResult(await postJSON("/api/assess/active-web-baseline", {
        domain: domain.trim(),
        profile: "safe_active_web_baseline",
        authorization_confirmed: true,
      }));
    } catch (err) {
      setError(err.message || "Active assessment failed.");
    } finally {
      setActiveBusy(false);
    }
  }

  if (!user) return <div className="recon-workspace access-gate"><div className="workspace-topline"><div><span className="live-indicator"/> MODULE 01 <span className="topline-divider">/</span> X-RECON</div><span className="workspace-mode">ACCOUNT REQUIRED</span></div><div className="workspace-intro"><div><div className="eyebrow">PERSONAL SECURITY WORKSPACE</div><h3>Sign in to get started.</h3><p>X-Recon is available to registered individual accounts. Create a free account to access the current assessment tools.</p><button className="account-submit gate-button" onClick={()=>document.getElementById("account")?.scrollIntoView({behavior:"smooth"})}>CREATE FREE ACCOUNT <ArrowUpRight size={15}/></button></div><div className="workspace-icon"><Lock size={25}/></div></div></div>;
  if (user.access_status !== "active" || user.account_type !== "individual") return <div className="recon-workspace access-gate"><div className="workspace-topline"><div><span className="live-indicator"/> MODULE 01 <span className="topline-divider">/</span> X-RECON</div><span className="workspace-mode">ACCESS RESTRICTED</span></div><div className="workspace-intro"><div><div className="eyebrow">ACCOUNT ELIGIBILITY</div><h3>Access is not active yet.</h3><p>Active assessment is currently enabled for active individual accounts only. Other account types remain restricted until their verification and approval workflows are ready.</p></div><div className="workspace-icon"><Lock size={25}/></div></div></div>;

  return <div className="recon-workspace">
    <div className="workspace-topline"><div><span className="live-indicator"/> MODULE 01 <span className="topline-divider">/</span> X-RECON</div><span className="workspace-mode">PASSIVE + ACTIVE BASELINE</span></div>
    <div className="workspace-intro"><div><div className="eyebrow">DOMAIN INTELLIGENCE</div><h3>Assess what you own.</h3><p>Run passive TLS checks, prove domain control, then launch a low-impact active web configuration assessment. Each active run requires a fresh authorisation confirmation.</p></div><div className="workspace-icon"><Radar size={28}/></div></div>

    <form onSubmit={assess} className="target-form">
      <label htmlFor="target-domain">TARGET DOMAIN</label>
      <div className="target-input"><Globe2 size={18}/><input id="target-domain" value={domain} onChange={e=>changeDomain(e.target.value)} placeholder="example.com" required autoComplete="off" spellCheck="false"/><button type="submit" disabled={busy || !authorised}>{busy ? "ASSESSING…" : "PASSIVE CHECK"} <ArrowUpRight size={16}/></button></div>
      <label className="authorisation-check"><input type="checkbox" checked={authorised} onChange={e=>setAuthorised(e.target.checked)} required/><span><b>AUTHORISATION REQUIRED</b><small>I own this domain or have explicit permission from its owner. The passive check is read-only.</small></span></label>
    </form>

    <div className="active-test-panel">
      <div className="eyebrow">ACTIVE TESTING / PHASE 01</div>
      <h4>Verify ownership before testing.</h4>
      <p>HACK-X will ask you to publish a unique DNS TXT record. This proves control of the domain and links it to your account.</p>
      <button type="button" className="account-submit" onClick={startVerification} disabled={verifyBusy || !domain.trim()}>{verifyBusy ? "PREPARING…" : "GENERATE DNS VERIFICATION RECORD"} <ArrowUpRight size={15}/></button>
      {verification?.record_name && <div className="verification-record">
        <div><small>RECORD TYPE</small><b>TXT</b></div>
        <div><small>HOST / NAME</small><CopyField value={verification.record_name}/></div>
        <div><small>VALUE</small><CopyField value={verification.record_value}/></div>
        <p>Add this record in your domain's DNS manager. After it has propagated, check ownership below.</p>
      </div>}
      {verification?.verified && <div className="account-notice"><Check size={16}/><span><b>Domain verified.</b><small>This domain is linked to your account and eligible for the active baseline profile.</small></span></div>}
      {verification?.record_name && !verification.verified && <button type="button" className="account-submit verify-check-button" onClick={checkVerification} disabled={checkBusy}>{checkBusy ? "CHECKING DNS…" : "CHECK DNS VERIFICATION"} <ArrowUpRight size={15}/></button>}
      <label className="authorisation-check active-authorisation"><input type="checkbox" checked={activeAuthorised} onChange={e=>setActiveAuthorised(e.target.checked)}/><span><b>ACTIVE TEST AUTHORISATION</b><small>I own this domain or have explicit permission to perform active security checks. I approve the low-impact HEAD and OPTIONS requests described in this profile.</small></span></label>
      <button type="button" className="account-submit active-run-button" onClick={runActiveAssessment} disabled={activeBusy || !verification?.verified || !activeAuthorised}>{activeBusy ? "RUNNING ACTIVE CHECKS…" : "RUN ACTIVE WEB BASELINE"} <ArrowUpRight size={15}/></button>
      <p className="micro-note"><Lock size={12}/> This profile does not exploit vulnerabilities, submit credentials, change data, brute-force accounts, or perform denial-of-service testing.</p>
    </div>

    {error && <div className="feedback error" role="alert">{error}</div>}
    {result && <div className="assessment-results"><div className="result-heading"><div><div className="eyebrow">PASSIVE REPORT / {result.domain}</div><h4>Security posture</h4><small className="report-context">A configuration-health summary. FAIL means a check did not meet its expected security baseline; it does not mean the site was compromised.</small></div><Status value={result.status}/></div>
      {result.result?.error ? <p>{result.result.error}</p> : <><div className="result-checks"><div><Status value={result.result.certificate.status}/><b>Certificate</b><small>{result.result.certificate.reason}</small></div><div><Status value={result.result.redirect.status}/><b>HTTPS redirect</b><small>{result.result.redirect.reason}</small></div><div><Status value={result.result.headers.score >= 80 ? "pass" : result.result.headers.score >= 50 ? "warn" : "fail"}/><b>Security headers · {result.result.headers.score}/100</b></div></div><div className="header-results">{Object.values(result.result.headers.checks).map((item,i)=><div key={i}><Status value={item.status}/><b>{item.label}</b><small>{item.reason}</small></div>)}</div></>}
      <div className="report-legend"><span><i className="legend-pass"/> PASS — check succeeded</span><span><i className="legend-warn"/> WARN — review recommended</span><span><i className="legend-fail"/> FAIL — security baseline failed</span></div><p className="micro-note"><Lock size={12}/> Passive, read-only checks only.</p></div>}

    {activeResult && <div className="assessment-results active-report">
      <div className="result-heading"><div><div className="eyebrow">ACTIVE REPORT / {activeResult.domain}</div><h4>Web configuration findings</h4><small className="report-context">Profile: safe active web baseline · HEAD and OPTIONS only · no exploitation.</small></div><Status value={activeResult.status}/></div>
      <div className="result-checks"><div><b>{activeResult.result.summary.checks_count}</b><small>Checks evaluated</small></div><div><b>{activeResult.result.summary.findings_count}</b><small>Items requiring review</small></div><div><b>{activeResult.result.http.head_status}</b><small>Root HEAD response</small></div></div>
      <div className="header-results">{Object.entries(activeResult.result.checks || {}).flatMap(([group, value]) => value.status ? [[group, value]] : Object.entries(value).map(([key, item]) => [key, item])).map(([key, item])=><div key={key}><Status value={item.status}/><b>{item.label || key.replaceAll("_", " ")}</b><small>{item.reason}</small></div>)}</div>
      <div className="header-results">{Object.entries(activeResult.result.public_files || {}).map(([path, item])=><div key={path}><Status value={item.present ? "pass" : "info"}/><b>{path}</b><small>HTTP status: {item.status_code}</small></div>)}</div>
      <p className="micro-note"><Lock size={12}/> These are configuration observations, not proof of exploitability. Validate findings manually before remediation.</p>
    </div>}
  </div>;
}

function AccountWorkspace({ user, onAuth, onLogout }) {
  const [mode, setMode] = useState("register");
  const [accountType, setAccountType] = useState("individual");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [passwordConfirmation, setPasswordConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function submit(e) {
    e.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      const path = mode === "register" ? "/api/auth/register" : "/api/auth/login";
      const payload = mode === "register"
        ? { name, email, password, password_confirmation: passwordConfirmation, account_type: accountType }
        : { email, password };
      const data = await postJSON(path, payload);
      if (data.token) localStorage.setItem("hackx_token", data.token);
      if (data.user) onAuth(data.user);
      setNotice(data.message || "Account request received.");
      setPassword(""); setPasswordConfirmation("");
    } catch (err) { setError(err.message || "Authentication failed."); }
    finally { setBusy(false); }
  }

  if (user) {
    const pending = user.access_status !== "active";
    const accountLabel = user.account_type === "government" ? "GOVERNMENT" : user.account_type.toUpperCase();
    return <div className="account-panel">
      <div className="account-panel-top"><div><div className="eyebrow">YOUR HACK-X IDENTITY</div><h3>Welcome, {user.name.split(" ")[0]}.</h3><p>Your account is connected to the HACK-X workspace.</p></div><span className="account-symbol"><BadgeCheck size={25}/></span></div>
      <div className="account-profile"><div><small>ACCOUNT TYPE</small><b>{accountLabel}</b></div><div><small>ACCESS STATUS</small><b className={pending ? "pending-text" : "active-text"}>{pending ? "VERIFICATION PENDING" : "ACTIVE · FREE"}</b></div><div><small>EMAIL</small><b>{user.email}</b></div></div>
      {pending && <div className="account-notice"><Landmark size={17}/><span><b>Government access is not enabled.</b><small>Your application is pending. Government ID verification and manual approval must be completed before government-specific access is granted. The ID verification provider is not integrated yet; do not email or upload identity documents through this prototype.</small></span></div>}
      {user.account_type === "individual" && <div className="account-notice"><ShieldCheck size={17}/><span><b>Individual access · Free</b><small>Your personal workspace is ready. You can verify a domain you control and run the first low-impact active web assessment in X-Recon.</small></span></div>}
      <button className="account-logout" onClick={onLogout}><LogOut size={14}/> SIGN OUT</button>
    </div>;
  }

  return <div className="account-panel">
    <div className="account-panel-top"><div><div className="eyebrow">HACK-X / ACCESS</div><h3>{mode === "register" ? "Create your identity." : "Welcome back."}</h3><p>{mode === "register" ? "Start with a free individual account. No payment details required." : "Sign in to continue to your workspace."}</p></div><span className="account-symbol">{mode === "register" ? <UserPlus size={25}/> : <LogIn size={25}/>}</span></div>
    <div className="auth-switch"><button className={mode === "register" ? "selected" : ""} onClick={()=>{setMode("register");setError("");setNotice("");}}>CREATE ACCOUNT</button><button className={mode === "login" ? "selected" : ""} onClick={()=>{setMode("login");setError("");setNotice("");}}>SIGN IN</button></div>
    <form className="account-form" onSubmit={submit}>
      {mode === "register" && <>
        <label>FULL NAME<input value={name} onChange={e=>setName(e.target.value)} placeholder="Your name" autoComplete="name" required maxLength={120}/></label>
        <div className="account-type-label">CHOOSE YOUR ACCOUNT</div>
        <div className="account-types">
          <button type="button" className={accountType==="individual"?"chosen":""} onClick={()=>setAccountType("individual")}><Users size={17}/><b>Individual</b><small>Free · Open registration</small></button>
          <button type="button" className="restricted" onClick={()=>{setAccountType("organization");setError("Organization registration is restricted for now.");}}><Building2 size={17}/><b>Organization</b><small>Restricted · Coming later</small></button>
          <button type="button" className={accountType==="government"?"chosen":""} onClick={()=>setAccountType("government")}><Landmark size={17}/><b>Government</b><small>ID verification required</small></button>
        </div>
        {accountType === "government" && <div className="account-notice"><Lock size={15}/><span><b>Government applications require verification.</b><small>You'll receive a pending account only. Government ID verification and manual approval are not yet integrated, so privileged access will remain locked.</small></span></div>}
      </>}
      <label>EMAIL ADDRESS<input type="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" required/></label>
      <label>PASSWORD<input type="password" value={password} onChange={e=>setPassword(e.target.value)} placeholder={mode==="register"?"At least 12 characters":"Your password"} autoComplete={mode==="register"?"new-password":"current-password"} required minLength={mode==="register"?12:1}/></label>
      {mode === "register" && <label>CONFIRM PASSWORD<input type="password" value={passwordConfirmation} onChange={e=>setPasswordConfirmation(e.target.value)} placeholder="Repeat your password" autoComplete="new-password" required minLength={12}/></label>}
      <button className="account-submit" type="submit" disabled={busy || (mode==="register" && accountType==="organization")}>{busy ? "PLEASE WAIT…" : mode==="register" ? "CREATE FREE ACCOUNT" : "SIGN IN"} <ArrowUpRight size={15}/></button>
    </form>
    {error && <div className="feedback error" role="alert">{error}</div>}
    {notice && <div className="feedback" role="status">{notice}</div>}
    <p className="account-legal"><Lock size={12}/> By continuing, you agree to use HACK-X only for lawful activity and systems you own or are explicitly authorised to assess.</p>
  </div>;
}

export default function App() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [active, setActive] = useState("home");
  const [coreStatus, setCoreStatus] = useState("checking");
  const [user, setUser] = useState(null);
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
    if (!localStorage.getItem("hackx_token")) return;
    let mounted = true;
    requestJSON("/api/auth/me").then(data => { if (mounted) setUser(data.user); }).catch(() => { localStorage.removeItem("hackx_token"); });
    return () => { mounted = false; };
  }, []);
  useEffect(() => {
    let mounted = true;
    requestJSON("/api/health")
      .then(() => mounted && setCoreStatus("online"))
      .catch(() => mounted && setCoreStatus("offline"));
    return () => { mounted = false; };
  }, []);
  const go = id => { setActive(id); setMenuOpen(false); document.getElementById(id)?.scrollIntoView({behavior:"smooth", block:"start"}); };
  const signOut = async () => { try { await postJSON("/api/auth/logout", {}); } catch {} localStorage.removeItem("hackx_token"); setUser(null); };
  const coreLabel = coreStatus === "online" ? "CORE STATUS: ONLINE" : coreStatus === "offline" ? "CORE STATUS: OFFLINE" : "CORE STATUS: CONNECTING";
  return <div className="site-shell">
    <header className="site-header"><a className="wordmark" href="#home" onClick={e=>{e.preventDefault();go("home")}}><span className="wordmark-symbol">X</span><span>HACK<span className="wordmark-dash">-</span>X<small>BY HACKERX</small></span></a>
      <nav className={menuOpen ? "nav-open" : ""}><button onClick={()=>go("home")}>OVERVIEW</button><button onClick={()=>go("modules")}>CAPABILITIES</button><button onClick={()=>go("recon")}>X-RECON</button><button onClick={()=>go("principles")}>OUR APPROACH</button></nav>
      <div className="header-right"><span className={`core-state core-${coreStatus}`}><i/> {coreLabel}</span><button className="header-cta" onClick={()=>go("account")}>{user ? "MY ACCOUNT" : "SIGN IN / JOIN"} <ArrowUpRight size={15}/></button><button className="mobile-menu" onClick={()=>setMenuOpen(!menuOpen)} aria-label="Toggle navigation">{menuOpen ? <X/> : <Menu/>}</button></div>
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
      <section className="account-section reveal" id="account"><div className="account-heading"><div className="section-kicker"><span>YOUR ACCESS / 002</span><span>INDIVIDUAL ACCESS IS FREE</span></div><h2>Make it<br/><em>personal.</em></h2><p>One identity for your security workspace. Choose the access tier that fits your role.</p><div className="account-access-list"><span><Users size={14}/> INDIVIDUAL / OPEN & FREE</span><span><Building2 size={14}/> ORGANIZATION / RESTRICTED</span><span><Landmark size={14}/> GOVERNMENT / ID CHECK</span></div></div><AccountWorkspace user={user} onAuth={setUser} onLogout={signOut}/></section><section className="capabilities reveal" id="modules"><div className="section-kicker"><span>THE ECOSYSTEM</span><span>06 MODULES / ONE PLATFORM</span></div><div className="section-title-row"><h2>One platform.<br/><em>Multiple perspectives.</em></h2><p>Purpose-built workspaces for different parts of the security journey. Start with reconnaissance and expand as the platform grows.</p></div>
        <div className="capability-list">{modules.map(({id,code,name,title,desc,icon:Icon,state})=><article className="capability" key={id} onClick={()=>id==="recon"&&go("recon")}><div className="cap-number">{code}</div><div className="cap-icon"><Icon size={21}/></div><div className="cap-copy"><div className="cap-name">{name}</div><h3>{title}</h3><p>{desc}</p></div><div className="cap-state"><i className={state==="AVAILABLE"?"state-live":""}/>{state}</div><button className="cap-arrow" onClick={e=>{e.stopPropagation();id==="recon"?go("recon"):null}} aria-label={id==="recon"?"Open X-Recon":"Module coming soon"}><ArrowUpRight size={19}/></button></article>)}</div>
      </section>
      <section className="recon-section reveal" id="recon"><div className="recon-heading-block"><div className="section-kicker"><span>MODULE 01 / AVAILABLE NOW</span><span>AUTHORISATION FIRST</span></div><h2>Begin with<br/><em>what you own.</em></h2><p>X-Recon performs passive TLS checks and now includes a low-impact active web baseline for DNS-verified domains. Further vulnerability testing will require strict scope, documented permission and confirmation before each run.</p></div><ReconWorkspace user={user}/></section>
      <section className="closing reveal"><div className="closing-mark">X</div><div><div className="eyebrow">HACK-X / BY HACKERX (AETHOENEIX)</div><h2>Think clearly.<br/><em>Secure confidently.</em></h2></div><button onClick={()=>go("recon")}>START EXPLORING <ArrowUpRight size={17}/></button></section>
    </main>
    <footer className="site-footer"><a className="footer-brand" href="#home" onClick={e=>{e.preventDefault();go("home")}}>HACK<span>-X</span></a><span>CYBERSECURITY, REIMAGINED.</span><span>© 2026 HACK-X</span></footer>
  </div>;
}
