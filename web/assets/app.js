// pinready website. App files are scanned in a Web Worker (Pyodide); the page
// sends only result summaries and domain names to the pinready API.
const cfg = window.PINREADY_CONFIG;
const API = cfg.apiBase.replace(/\/+$/, "");
const APP_EXT = [".apk", ".aab", ".xapk", ".apks", ".ipa", ".xml"];
const MAX_FILE = 400 * 1024 * 1024;
const MAX_APP_DOMAINS = 10;

const $ = (s) => document.querySelector(s);
const form = $("#check-form"), input = $("#target"), fileInput = $("#file");
const statusEl = $("#status"), resultEl = $("#result"), goBtn = $("#go");
let chosenFile = null;
let lastReport = null;

// ------------------------------------------------------------------ utils
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const setStatus = (t) => { statusEl.textContent = t || ""; };
const ext = (name) => (name.toLowerCase().match(/\.[a-z0-9]+$/) || [""])[0];

async function api(path, body) {
  const res = await fetch(API + path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) {
    const detail = data && data.detail;
    const msg = typeof detail === "string" ? detail
      : res.status === 422 ? "That input isn't valid." : `request failed (${res.status})`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  if (data === null || typeof data !== "object") {
    // Not our API answering (e.g. the server's placeholder page during a deploy).
    throw new Error("the website checker is down for a moment. Please try again in a few minutes");
  }
  return data;
}

// Link every date in a sentence to its source. Sources are matched to dates in
// order, so two sources that share a date ("January 15, 2027") each get a link.
function linkDates(text, refs) {
  const plain = String(text ?? "");
  const hits = [];
  const from = {};
  for (const r of refs || []) {
    const at = plain.indexOf(r.label, from[r.label] ?? 0);
    if (at < 0) continue;
    from[r.label] = at + r.label.length;
    hits.push({ at, r });
  }
  hits.sort((a, b) => a.at - b.at);
  let html = "", pos = 0;
  for (const { at, r } of hits) {
    if (at < pos) continue;
    html += esc(plain.slice(pos, at));
    html += r.url
      ? `<a href="${esc(r.url)}" rel="noopener" target="_blank">${esc(r.label)}</a>`
      : `<span title="Official source pending">${esc(r.label)}</span>`;
    pos = at + r.label.length;
  }
  return html + esc(plain.slice(pos));
}

// ----------------------------------------------------------------- worker
let worker = null, seq = 0;
const waiting = new Map();
function call(msg, transfer) {
  if (!worker) {
    worker = new Worker(new URL("worker.js", import.meta.url), { type: "module" });
    worker.onmessage = (ev) => {
      const p = waiting.get(ev.data.id);
      if (!p) return;
      waiting.delete(ev.data.id);
      ev.data.ok ? p.resolve(ev.data.value) : p.reject(new Error(ev.data.error));
    };
  }
  const id = ++seq;
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve, reject });
    worker.postMessage({ ...msg, id }, transfer || []);
  });
}
const engineCfg = () => ({ pyodideUrl: cfg.pyodideUrl, engineZip: new URL(cfg.engineZip, location.href).href });

// ------------------------------------------------------------------ input
function chooseFile(f) {
  if (!f) return;
  if (!APP_EXT.includes(ext(f.name))) {
    setStatus("That file type isn't supported. Use an .apk, .aab, .ipa or network_security_config.xml.");
    return;
  }
  if (f.size > MAX_FILE) { setStatus("That file is too large to check in the browser."); return; }
  chosenFile = f;
  input.value = f.name;
  input.dataset.file = "1";
  setStatus("");
  form.requestSubmit();
}
input.addEventListener("input", () => { if (input.dataset.file) { chosenFile = null; delete input.dataset.file; } });
$("#pick").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => chooseFile(fileInput.files[0]));
for (const t of [form, document.body]) {
  t.addEventListener("dragover", (e) => { e.preventDefault(); form.classList.add("dragging"); });
  t.addEventListener("dragleave", (e) => { if (e.target === form || e.target === document.body) form.classList.remove("dragging"); });
  t.addEventListener("drop", (e) => {
    e.preventDefault(); form.classList.remove("dragging");
    if (e.dataTransfer.files.length) chooseFile(e.dataTransfer.files[0]);
  });
}
// Warm the checker up when the user shows intent to use a file.
$("#pick").addEventListener("pointerenter", () => call({ type: "boot", cfg: engineCfg() }).catch(() => {}), { once: true });

// github.com/owner/repo or gitlab.com/group/project: source code, not a website.
const REPO_URL = /^(https?:\/\/)?(www\.)?(github|gitlab)\.com\/[^\/\s]+\/[^\/\s]+/i;

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const value = input.value.trim();
  if (!chosenFile && !value) { setStatus("Paste a website address or choose your app file."); return; }
  goBtn.disabled = true;
  resultEl.hidden = true;
  try {
    if (chosenFile) await checkApp(chosenFile);
    else if (REPO_URL.test(value)) {
      setStatus("That's a code repository. To check its source, use the pinready command-line tool: pinready " + value
        + "  (this page checks websites and app files).");
    } else await checkDomain(value);
  } catch (err) {
    setStatus(err.status === 429 ? "Too many checks from your network. Please try again later."
      : `Sorry, that didn't work: ${err.message}`);
  } finally {
    goBtn.disabled = false;
  }
});

// ----------------------------------------------------------------- checks
async function checkDomain(value) {
  setStatus("Checking the certificate chain…");
  const out = await api("/check/domain", { domain: value });
  setStatus("");
  if (!out.report) throw new Error("the website checker gave an unexpected answer. Please try again in a few minutes");
  render(out.report, [out.chain, out.alt_chain].filter((c) => c && c.ok));
  refreshCounter();

}

async function checkApp(file) {
  setStatus("Loading the checker in your browser (the first time takes a few seconds)…");
  await call({ type: "boot", cfg: engineCfg() });
  setStatus(`Checking ${file.name} in your browser…`);
  const buffer = await file.arrayBuffer();
  const info = await call({ type: "start", buffer, name: file.name }, [buffer]);
  const chains = [];
  const domains = (info.domains || []).slice(0, MAX_APP_DOMAINS);
  if (domains.length) {
    setStatus(`Checking ${domains.length} server${domains.length > 1 ? "s" : ""} your app connects to…`);
    const results = await Promise.allSettled(domains.map((d) => api("/check/domain", { domain: d, via: "app" })));
    for (const r of results) if (r.status === "fulfilled" && r.value.chain) chains.push(r.value.chain);
  }
  const report = await call({ type: "finish", sid: info.id, chains });
  if (domains.length && !chains.length) report.notes.push("We couldn't check your app's servers live this time.");
  setStatus("");
  render(report);
  submitSummary(report);
}

const APP_TYPES = { apk: "apk", aab: "aab", ipa: "ipa", xml: "xml" };
function submitSummary(r) {
  const optedIn = $("#optin").checked;
  const inputType = APP_TYPES[r.input_type];
  if (!inputType || r.verdict === "error") return;
  api("/results", {
    source: "web",
    input_type: inputType,
    target: optedIn ? (r.app_id || null) : null,
    app_version: optedIn ? (r.app_version || null) : null,
    verdict: r.verdict,
    critical_count: r.critical_count,
    high_count: r.high_count,
    ca_names: (r.ca_names || []).slice(0, 20),
    opted_in: optedIn,
  }).then(refreshCounter).catch(() => {});
}

// ----------------------------------------------------------------- render
const VERDICT = {
  fail: { tone: "fail", badge: "Will break" },
  warn: { tone: "warn", badge: "At risk" },
  pass: { tone: "pass", badge: "Ready" },
  error: { tone: "error", badge: "Couldn't check" },
};
const CTA = {
  wait: "Want us to look at your app's pins before Cloudflare swaps the certificate? Send us your question.",
  fail: "Need help fixing this before it breaks? Free 15-minute check of your fix plan.",
  warn: "Not sure what to do next? Send us your question.",
  error: "Not sure what went wrong? Send us your question.",
};
const SEVERITY = { critical: "Critical", high: "High", info: "Info" };
const P256 = "secp256r1";

function render(r, chains = []) {
  lastReport = r;
  const v = r.icon === "⏳" ? { tone: "wait", badge: "⏳ Fixes itself" } : VERDICT[r.verdict] || VERDICT.warn;
  const label = r.app_id ? `${r.target}, ${r.app_id}${r.app_version ? " " + r.app_version : ""}` : r.target;
  resultEl.className = `result tone-${v.tone}`;
  resultEl.innerHTML = `
    <div class="verdict">
      <p class="verdict-meta"><span class="badge">${esc(v.badge)}</span><span class="target">${esc(label)}</span>
        <button type="button" class="quiet share" id="share">Share</button></p>
      <h2>${linkDates(r.headline, r.headline_refs)}</h2>
      ${r.fix ? `<p class="fix"><strong>Fix:</strong> ${linkDates(r.fix, r.headline_refs)}</p>` : ""}
      ${r.also ? `<p class="also">⚠️ ${esc(r.also)} <button type="button" class="link" id="check-app">Check your app →</button></p>` : ""}
    </div>
    ${chains.length ? `<div class="chains">${chains.map(chainHtml).join("")}</div>` : ""}
    <details class="tech"><summary>Technical details</summary>${details(r, chains.length > 0)}</details>
    <div class="help">${cta(v.tone, r)}</div>`;
  resultEl.hidden = false;
  $("#share").addEventListener("click", () => shareCard(r));
  const checkApp = $("#check-app");
  if (checkApp) checkApp.addEventListener("click", () => {
    input.value = "";
    form.scrollIntoView({ behavior: "smooth", block: "center" });
    fileInput.click();
  });
  wireContact(r);
  resultEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// One row per server: its certificate, then each CA above it. P-256 CA keys are marked.
function chainHtml(lc) {
  const certs = [];
  if (lc.leaf) certs.push({ name: lc.leaf.subject_cn || lc.host, title: "This website's own certificate" });
  for (const c of lc.cas || []) {
    if (c.in_verified_path === false) continue;
    const p256 = c.curve === P256;
    certs.push({ name: c.subject_cn || "Unnamed CA", p256,
      title: p256 ? "Certificate authority with a P-256 key" : "Certificate authority" });
  }
  return `<div class="chain"><p class="host">${esc(lc.host)}</p><ol class="links">${certs.map((c) =>
    `<li class="${c.p256 ? "p256" : ""}"><span class="cert" title="${esc(c.title)}">${esc(c.name)}</span></li>`).join("")}</ol></div>`;
}

function details(r, chainsShown) {
  const parts = [];
  for (const f of r.findings) {
    const cas = (f.cas || []).map((c) => `<div class="kv">CA: ${esc(c.name || "?")}${c.owner ? ", " + esc(c.owner) : ""}${
      c.status && c.status !== "active" ? " (" + esc(c.status) + ")" : ""}. SPKI sha256 <code>${esc(c.spki_sha256_b64 || "")}</code></div>`).join("");
    const srcs = (f.refs || []).filter((x) => x.url).map((x) => `<a href="${esc(x.url)}" rel="noopener" target="_blank">${esc(x.what)}</a>`);
    parts.push(`<div class="finding ${esc(f.severity)}">
      <span class="sev">${esc(SEVERITY[f.severity] || f.severity)}</span>
      <h3>${linkDates(f.title, f.refs)}</h3>
      <p>${linkDates(f.detail, f.refs)}</p>
      ${f.severity !== "info" ? `<p><strong>Fix:</strong> ${esc(f.fix)}</p>` : ""}
      ${cas}
      ${f.location ? `<div class="kv">Where: <code>${esc(f.location)}</code></div>` : ""}
      ${f.pins && f.pins.length ? `<div class="kv">Pins: ${f.pins.map((p) => `<code>${esc(p)}</code>`).join(" ")}</div>` : ""}
      ${srcs.length ? `<div class="kv">Sources: ${srcs.join(", ")}</div>` : ""}
    </div>`);
  }
  if (!chainsShown && r.live_checks && r.live_checks.length) {
    parts.push(`<p><strong>Servers checked live</strong></p><ul class="small">${r.live_checks.map((l) =>
      `<li>${esc(l.host)}: ${l.ok ? esc(l.chain) + (l.p256_ca_in_chain.length ? ". P-256 CA: " + esc(l.p256_ca_in_chain.join(", ")) : "") : "could not connect"}</li>`).join("")}</ul>`);
  }
  for (const n of r.notes || []) parts.push(`<p class="small">${esc(n)}</p>`);
  for (const e of r.errors || []) parts.push(`<p class="small">Problem: ${esc(e)}</p>`);
  const limits = [...new Set(r.limits || [])];
  if (limits.length) parts.push(`<p class="small"><strong>Limits:</strong> ${limits.map(esc).join(" ")}</p>`);
  parts.push(`<p class="small">CA data from CCADB, index built ${esc((r.index.generated_at || "").slice(0, 10))}. ${esc(r.tool)}</p>`);
  return parts.join("") || "<p>No details.</p>";
}

function cta(tone, r) {
  const subject = encodeURIComponent(`pinready: ${r.target}`);
  return `<p>${tone === "pass" ? `All good. Got other apps or websites? Questions: <a href="mailto:help@ngdev.org?subject=${subject}">help@ngdev.org</a>`
      : `${esc(CTA[tone])} <a href="mailto:help@ngdev.org?subject=${subject}">help@ngdev.org</a>`}</p>
    <form id="contact" novalidate>
      <label class="sr-only" for="c-email">Your email</label>
      <input id="c-email" type="email" name="email" required maxlength="254" placeholder="Your email" autocomplete="email">
      <label class="sr-only" for="c-question">Your question</label>
      <textarea id="c-question" name="question" required maxlength="5000" placeholder="Your question"></textarea>
      <label class="sr-only" for="c-target">App or website (optional)</label>
      <input id="c-target" type="text" name="target" maxlength="253" placeholder="App or website (optional)" value="${esc(r.app_id || (r.input_type === "domain" ? r.target : ""))}">
      <div class="row">
        <label class="inline"><input type="checkbox" name="attach" checked> Attach my result</label>
        <button type="submit">Send</button>
        <span class="small" id="contact-status" role="status"></span>
      </div>
    </form>`;
}

function wireContact(r) {
  const f = $("#contact"), st = $("#contact-status");
  const field = (name) => f.elements.namedItem(name);
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = field("email").value.trim(), question = field("question").value.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { st.textContent = "Please enter a valid email."; return; }
    if (!question) { st.textContent = "Please write your question."; return; }
    f.querySelector("button").disabled = true;
    try {
      await api("/contact", {
        email, question, target: field("target").value.trim() || null,
        attached_result: field("attach").checked ? summaryForContact(r) : null,
      });
      f.innerHTML = "<p>Thanks! We'll reply by email, usually within one business day.</p>";
    } catch (err) {
      st.textContent = err.status === 429 ? "Too many messages. Please email help@ngdev.org." : "Couldn't send. Please email help@ngdev.org.";
      f.querySelector("button").disabled = false;
    }
  });
}

function summaryForContact(r) {
  return {
    input_type: r.input_type, target: r.target, app_id: r.app_id, app_version: r.app_version,
    verdict: r.verdict, headline: r.headline, critical_count: r.critical_count, high_count: r.high_count,
    findings: r.findings.slice(0, 20).map((f) => ({ severity: f.severity, code: f.code, title: f.title,
      location: f.location, domains: f.domains, cas: (f.cas || []).map((c) => c.name).slice(0, 5) })),
    index_generated_at: r.index.generated_at, tool: r.tool,
  };
}

// ------------------------------------------------------------ share card
async function shareCard() {
  const font = '"Schibsted Grotesk", system-ui, sans-serif';
  try { await document.fonts.load(`700 72px ${font}`); } catch { /* system font is fine */ }
  const c = document.createElement("canvas");
  c.width = 1200; c.height = 630;
  const g = c.getContext("2d");
  g.fillStyle = "#12182b"; g.fillRect(0, 0, 1200, 630);
  g.fillStyle = "#3fcf98"; g.fillRect(80, 150, 56, 8);
  g.fillStyle = "#ffffff";
  g.font = `750 76px ${font}`;
  g.fillText("Checked for the 2027", 80, 250);
  g.fillText("certificate changes", 80, 340);
  g.fillStyle = "#a3abc2";
  g.font = `500 34px ${font}`;
  g.fillText("pinready.ngdev.org", 80, 520);
  g.fillText("by NG Development", 80, 566);
  try {
    const logo = new Image();
    logo.src = "assets/logo-dark.svg";
    await logo.decode();
    g.drawImage(logo, 80, 60, 240, 240 * 289 / 1087);
  } catch {
    g.fillStyle = "#ffffff"; g.font = `800 40px ${font}`; g.fillText("pinready", 80, 100);
  }
  const blob = await new Promise((res) => c.toBlob(res, "image/png"));
  const file = new File([blob], "pinready-checked.png", { type: "image/png" });
  const text = "✅ Checked for the 2027 certificate changes · NG Development — https://pinready.ngdev.org";
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    try { await navigator.share({ files: [file], text }); return; } catch { /* cancelled */ }
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = file.name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

// --------------------------------------------------------------- counter
async function refreshCounter() {
  try {
    const s = await api("/stats");
    if (typeof s.total === "number" && s.total > 0) {
      $("#counter-n").textContent = s.total.toLocaleString("en-US");
      $("#counter").hidden = false;
    }
  } catch { /* the page works without it */ }
}
refreshCounter();

// --------------------------------------------------------------- timeline
// The dates come from the list in the page (each linked to its source); this adds the
// "today" marker and the countdown. Without JavaScript the list alone still reads fine.
function drawTimeline() {
  const track = $("#track"), items = [...document.querySelectorAll("#events li")];
  if (!track || !items.length) return;
  const DAY = 86400000;
  const utc = (iso) => Date.parse(iso + "T00:00:00Z");
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const deadline = utc("2027-03-15");
  const start = Math.min(utc("2026-12-01"), today - 14 * DAY);
  const end = Math.max(utc("2027-03-31"), today + 14 * DAY);
  const at = (t) => ((t - start) / (end - start)) * 100;
  const short = (t) => new Date(t).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });

  const dates = [...new Set(items.map((li) => li.dataset.date))].map(utc);
  for (const li of items) if (utc(li.dataset.date) < today) li.classList.add("past");
  const close = dates.some((t) => Math.abs(at(t) - at(today)) < 7);
  // Positions are set through element.style (allowed by the page's CSP), not style="" attributes.
  const el = (cls, left, label) => {
    const d = document.createElement("div");
    d.className = cls;
    d.style.left = `${left}%`;
    if (label !== undefined) {
      const sp = document.createElement("span");
      sp.textContent = label;
      d.append(sp, document.createElement("i"));
    }
    return d;
  };
  const rail = document.createElement("div");
  rail.className = "rail";
  const done = el("done", 0);
  done.style.width = `${at(today)}%`;
  track.replaceChildren(rail, done,
    ...dates.map((t) => el(`mark${t === deadline ? " key" : ""}${t < today ? " past" : ""}`, at(t), short(t))),
    el("mark today", at(today), close ? "\u00a0" : "Today"));

  const days = Math.ceil((deadline - today) / DAY);
  $("#countdown").textContent = days > 1 ? `${days} days until browsers reject P\u2011256 CA keys.`
    : days === 1 ? "1 day until browsers reject P\u2011256 CA keys."
    : days === 0 ? "Browsers start rejecting P\u2011256 CA keys today." : "";
}
drawTimeline();
