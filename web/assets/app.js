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
  render(out.report);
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
const TONE = { "❌": "red", "⚠️": "yellow", "✅": "green" };
const CTA = {
  red: "Need help fixing this before it breaks? Free 15-minute check of your fix plan.",
  yellow: "Not sure what to do next? Send us your question.",
  green: "All good! Got other apps or websites? Questions: help@ngdev.org",
};

function render(r) {
  lastReport = r;
  const tone = TONE[r.icon] || "yellow";
  const label = r.app_id ? `${r.target} · ${r.app_id}${r.app_version ? " " + r.app_version : ""}` : r.target;
  resultEl.className = `result tone-${tone}`;
  resultEl.innerHTML = `
    <div class="verdict">
      <p class="target">${esc(label)}</p>
      <h2>${esc(r.icon)} ${linkDates(r.headline, r.headline_refs)}</h2>
      ${r.fix ? `<p class="fix"><strong>Fix:</strong> ${linkDates(r.fix, r.headline_refs)}</p>` : ""}
    </div>
    <div class="actions">
      <button type="button" class="secondary" id="share">Share</button>
    </div>
    <details class="tech"><summary>Show technical details</summary>${details(r)}</details>
    <div class="cta">${cta(tone, r)}</div>`;
  resultEl.hidden = false;
  $("#share").addEventListener("click", () => shareCard(r));
  wireContact(r);
  resultEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function details(r) {
  const parts = [];
  for (const f of r.findings) {
    const cas = (f.cas || []).map((c) => `<div class="kv">CA: ${esc(c.name || "?")}${c.owner ? " — " + esc(c.owner) : ""}${
      c.status && c.status !== "active" ? " (" + esc(c.status) + ")" : ""} · SPKI sha256 <code>${esc(c.spki_sha256_b64 || "")}</code></div>`).join("");
    const srcs = (f.refs || []).filter((x) => x.url).map((x) => `<a href="${esc(x.url)}" rel="noopener" target="_blank">${esc(x.what)}</a>`);
    parts.push(`<div class="finding ${esc(f.severity)}">
      <h3><span class="sev">${esc(f.severity)}</span>${linkDates(f.title, f.refs)}</h3>
      <p>${linkDates(f.detail, f.refs)}</p>
      ${f.severity !== "info" ? `<p><strong>Fix:</strong> ${esc(f.fix)}</p>` : ""}
      ${cas}
      ${f.location ? `<div class="kv">Where: <code>${esc(f.location)}</code></div>` : ""}
      ${f.pins && f.pins.length ? `<div class="kv">Pins: ${f.pins.map((p) => `<code>${esc(p)}</code>`).join(" ")}</div>` : ""}
      ${srcs.length ? `<div class="kv">Sources: ${srcs.join(" · ")}</div>` : ""}
    </div>`);
  }
  if (r.live_checks && r.live_checks.length) {
    parts.push(`<p><strong>Servers checked live</strong></p><ul class="small">${r.live_checks.map((l) =>
      `<li>${esc(l.host)}: ${l.ok ? esc(l.chain) + (l.p256_ca_in_chain.length ? " — P-256 CA: " + esc(l.p256_ca_in_chain.join(", ")) : "") : "could not connect"}</li>`).join("")}</ul>`);
  }
  for (const n of r.notes || []) parts.push(`<p class="small">Note: ${esc(n)}</p>`);
  for (const e of r.errors || []) parts.push(`<p class="small">Problem: ${esc(e)}</p>`);
  const limits = [...new Set(r.limits || [])];
  if (limits.length) parts.push(`<p class="small"><strong>Limits:</strong> ${limits.map(esc).join(" ")}</p>`);
  parts.push(`<p class="small">CA data: CCADB, index built ${esc((r.index.generated_at || "").slice(0, 10))}. ${esc(r.tool)}</p>`);
  return parts.join("") || "<p>No details.</p>";
}

function cta(tone, r) {
  const subject = encodeURIComponent(`pinready: ${r.target}`);
  return `<p>${tone === "green" ? `All good! Got other apps or websites? Questions: <a href="mailto:help@ngdev.org?subject=${subject}">help@ngdev.org</a>`
      : `${esc(CTA[tone])} <a href="mailto:help@ngdev.org?subject=${subject}">help@ngdev.org</a>`}</p>
    <form id="contact" novalidate>
      <input type="email" name="email" required maxlength="254" placeholder="Your email *" autocomplete="email">
      <textarea name="question" required maxlength="5000" placeholder="Your question *"></textarea>
      <input type="text" name="target" maxlength="253" placeholder="App or website (optional)" value="${esc(r.app_id || (r.input_type === "domain" ? r.target : ""))}">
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
  const c = document.createElement("canvas");
  c.width = 1200; c.height = 630;
  const g = c.getContext("2d");
  g.fillStyle = "#12324a"; g.fillRect(0, 0, 1200, 630);
  g.fillStyle = "#3fb37f"; g.fillRect(0, 590, 1200, 40);
  g.fillStyle = "#fff";
  g.font = "bold 64px system-ui, -apple-system, Segoe UI, sans-serif";
  g.fillText("✅ Checked for the 2027", 80, 250);
  g.fillText("certificate changes", 80, 330);
  g.font = "36px system-ui, -apple-system, Segoe UI, sans-serif";
  g.fillStyle = "#cfe3f3";
  g.fillText("pinready · NG Development", 80, 450);
  g.fillText("ngdev.org/pinready", 80, 505);
  const blob = await new Promise((res) => c.toBlob(res, "image/png"));
  const file = new File([blob], "pinready-checked.png", { type: "image/png" });
  const text = "✅ Checked for the 2027 certificate changes · NG Development — https://ngdev.org/pinready";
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
