"use strict";
/* XTT Developer Portal — everything runs in your browser.
   No backend, no tracking. Keys/logs live in localStorage only. */

const $ = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ---------- toast ---------- */
let toastTimer = null;
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 2400);
}
async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    toast((label || "Copied") + " ✓");
    log("copy", label || "text copied");
  } catch (e) {
    toast("Copy failed — select and copy manually");
  }
}
$$("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const el = document.getElementById(btn.dataset.copy);
    if (el) copyText(el.textContent.trim(), "Copied");
  });
});

/* ---------- local log ---------- */
const LOG_KEY = "xttdev.logs.v1";
function loadLogs() {
  try { return JSON.parse(localStorage.getItem(LOG_KEY)) || []; } catch (e) { return []; }
}
function log(kind, msg) {
  const logs = loadLogs();
  logs.push({ t: new Date().toISOString(), kind, msg: String(msg) });
  while (logs.length > 300) logs.shift();
  try { localStorage.setItem(LOG_KEY, JSON.stringify(logs)); } catch (e) { /* storage full/blocked */ }
  renderLogs();
  const s = $("#statLogs"); if (s) s.textContent = logs.length;
}
function renderLogs() {
  const out = $("#consoleOut");
  if (!out) return;
  const logs = loadLogs();
  out.textContent = logs.length
    ? logs.map((l) => "[" + l.t.slice(11, 19) + "] " + l.kind + "  " + l.msg).join("\n")
    : "No log entries yet. Use a tool and it will show up here.";
  out.scrollTop = out.scrollHeight;
}

/* ---------- routing ---------- */
const ROUTES = ["overview", "keys", "projects", "downloads", "docs", "webhooks",
  "json", "base64", "uuid", "color", "regex", "dns", "http", "console"];
function route() {
  let name = (location.hash || "#overview").slice(1).toLowerCase();
  if (!ROUTES.includes(name)) name = "overview";
  $$("[data-panel]").forEach((p) => { p.hidden = p.dataset.panel !== name; });
  $$("#sideNav a").forEach((a) => a.classList.toggle("active", a.dataset.route === name));
  document.title = name === "overview" ? "XTT Developer Portal"
    : name[0].toUpperCase() + name.slice(1) + " · XTT Developer";
  closeSidebar();
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", route);

/* ---------- sidebar (mobile) ---------- */
const sidebar = $("#sidebar"), scrim = $("#scrim"), menuBtn = $("#menuBtn");
function closeSidebar() {
  sidebar.classList.remove("open");
  scrim.hidden = true;
  menuBtn.setAttribute("aria-expanded", "false");
}
menuBtn.addEventListener("click", () => {
  const open = sidebar.classList.toggle("open");
  scrim.hidden = !open;
  menuBtn.setAttribute("aria-expanded", String(open));
});
scrim.addEventListener("click", closeSidebar);

/* ---------- clock ---------- */
function tickClock() {
  const d = new Date();
  $("#clockPill").textContent =
    String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
}
tickClock(); setInterval(tickClock, 20000);

/* ---------- API key manager (localStorage, masked) ---------- */
const KEYS_KEY = "xttdev.keys.v1";
function loadKeys() {
  try { return JSON.parse(localStorage.getItem(KEYS_KEY)) || []; } catch (e) { return []; }
}
function saveKeys(keys) {
  try { localStorage.setItem(KEYS_KEY, JSON.stringify(keys)); } catch (e) { toast("Storage blocked by browser"); }
}
const mask = (k) => "••••" + String(k).slice(-4);
function renderKeys() {
  const keys = loadKeys();
  const list = $("#keyList");
  $("#keyEmpty").hidden = keys.length > 0;
  $("#statKeys").textContent = keys.length;
  list.innerHTML = "";
  keys.forEach((entry, i) => {
    const li = document.createElement("li");
    li.className = "key-item";
    li.innerHTML =
      '<div class="key-meta"><strong>' + esc(entry.label) + '</strong>' +
      '<small><span class="tag">' + esc(entry.provider) + '</span> ' +
      '<span class="key-masked">' + esc(mask(entry.key)) + "</span></small></div>" +
      '<button class="btn btn-small" data-act="copy" type="button">Copy</button>' +
      '<button class="btn btn-small" data-act="reveal" type="button">Reveal</button>' +
      '<button class="btn btn-small btn-danger" data-act="delete" type="button">Delete</button>';
    li.querySelector('[data-act="copy"]').addEventListener("click", () =>
      copyText(entry.key, entry.label + " key copied"));
    const revealBtn = li.querySelector('[data-act="reveal"]');
    revealBtn.addEventListener("click", () => {
      const span = li.querySelector(".key-masked");
      const showing = revealBtn.textContent === "Hide";
      span.textContent = showing ? mask(entry.key) : entry.key;
      revealBtn.textContent = showing ? "Reveal" : "Hide";
    });
    li.querySelector('[data-act="delete"]').addEventListener("click", () => {
      const next = loadKeys(); next.splice(i, 1); saveKeys(next); renderKeys();
      toast("Key deleted"); log("keys", "deleted key: " + entry.label);
    });
    list.appendChild(li);
  });
}
$("#keyForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const key = $("#keyValue").value.trim();
  if (!key) { toast("Paste a key first"); return; }
  const label = $("#keyLabel").value.trim() || $("#keyProvider").value + " key";
  const keys = loadKeys();
  keys.push({ label, provider: $("#keyProvider").value, key, added: new Date().toISOString() });
  saveKeys(keys);
  $("#keyValue").value = ""; $("#keyLabel").value = "";
  renderKeys();
  toast("Saved locally ✓");
  log("keys", "saved key: " + label + " (" + mask(key) + ")");
});

/* ---------- projects ---------- */
const PROJECTS = [
  { name: "XTT (Sunset)", url: "https://xtt.one/", desc: "Main site — XTTCHAT, direct57, XTTCREATE." },
  { name: "XTT Search + Pixie", url: "https://search.xtt.one/", desc: "Search with no sponsored results, plus Pixie chat." },
  { name: "XTT Docs", url: "https://docs.xtt.one/index/", desc: "Guides and articles." },
  { name: "XTT Download", url: "https://download.xtt.one/", desc: "Launcher, Paper Clash and app downloads." },
  { name: "XTTCHAT", url: "https://chat.xtt.one/", desc: "Chat, free forever." },
  { name: "XTTPLAY", url: "https://xtt.one/play/", desc: "Games — Paper Clash, Paper.io, Scheduled Scrolling." },
  { name: "XTT Developer", url: "https://developer.xtt.one/", desc: "This portal." },
];
function renderProjects() {
  const list = $("#projectList");
  list.innerHTML = "";
  PROJECTS.forEach((p, i) => {
    const li = document.createElement("li");
    li.className = "project-item";
    li.innerHTML =
      '<div class="project-meta"><strong>' + esc(p.name) + "</strong>" +
      "<small>" + esc(p.desc) + "</small>" +
      '<small><a href="' + esc(p.url) + '" target="_blank" rel="noopener">' + esc(p.url) + "</a></small></div>" +
      '<span class="status status-idle" id="projStatus' + i + '">not checked</span>' +
      '<button class="btn btn-small" type="button">Check</button>';
    li.querySelector("button").addEventListener("click", () => checkProject(i));
    list.appendChild(li);
  });
}
async function probe(url) {
  /* Try a readable CORS request first; fall back to an opaque no-cors
     request, which can only prove reachability. Honest either way. */
  const start = performance.now();
  try {
    const res = await fetch(url, { method: "GET", cache: "no-store" });
    return { ok: true, detail: "HTTP " + res.status, ms: Math.round(performance.now() - start) };
  } catch (e) { /* CORS or network — try opaque */ }
  try {
    await fetch(url, { method: "GET", mode: "no-cors", cache: "no-store" });
    return { ok: true, detail: "reachable (opaque — status hidden by CORS)", ms: Math.round(performance.now() - start) };
  } catch (e) {
    return { ok: false, detail: "unreachable from this browser", ms: Math.round(performance.now() - start) };
  }
}
async function checkProject(i) {
  const el = $("#projStatus" + i);
  el.className = "status status-wait"; el.textContent = "checking…";
  const r = await probe(PROJECTS[i].url);
  el.className = "status " + (r.ok ? "status-ok" : "status-bad");
  el.textContent = (r.ok ? "● " : "● ") + r.detail + " · " + r.ms + " ms";
  log("projects", PROJECTS[i].name + ": " + r.detail + " (" + r.ms + " ms)");
  return r;
}
$("#checkAllBtn").addEventListener("click", async () => {
  for (let i = 0; i < PROJECTS.length; i++) await checkProject(i);
  toast("Status check done");
});

/* ---------- install link generator ---------- */
function updateInstall() {
  const id = $("#installId").value.replace(/\D/g, "").slice(0, 5) || "00000";
  const name = ($("#installName").value.trim() || "APP").toUpperCase();
  const release = $("#installRelease").value;
  const literal = "https://download.xtt.one/install/?id=#" + id + "% [" + name + "]/release=" + release;
  const encoded = "https://download.xtt.one/install/?id=%23" + id + "%25%20%5B" +
    encodeURIComponent(name) + "%5D/release=" + release;
  $("#installLiteral").textContent = literal;
  $("#installEncoded").textContent = encoded;
  $("#installOpen").href = encoded;
}
$("#installPreset").addEventListener("change", (e) => {
  if (e.target.value === "custom") return;
  const [id, name, release] = e.target.value.split("|");
  $("#installId").value = id; $("#installName").value = name; $("#installRelease").value = release;
  updateInstall();
  log("downloads", "preset: " + name + " / " + release);
});
["installId", "installName", "installRelease"].forEach((id) =>
  document.getElementById(id).addEventListener("input", () => {
    $("#installPreset").value = "custom"; updateInstall();
  }));
updateInstall();

/* ---------- webhook tester ---------- */
$("#webhookForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#whResult");
  const url = $("#whUrl").value.trim();
  if (!/^https?:\/\//i.test(url)) { out.textContent = "Enter a full http(s) URL first."; return; }
  const method = $("#whMethod").value;
  const headers = {};
  const type = $("#whType").value.trim();
  if (type && method !== "GET") headers["Content-Type"] = type;
  const rawHeaders = $("#whHeaders").value.trim();
  if (rawHeaders) {
    try { Object.assign(headers, JSON.parse(rawHeaders)); }
    catch (err) { out.textContent = "Headers are not valid JSON: " + err.message; return; }
  }
  out.textContent = "Sending " + method + " " + url + " …";
  const start = performance.now();
  try {
    const res = await fetch(url, {
      method, headers,
      body: method === "GET" || method === "DELETE" ? undefined : $("#whBody").value,
    });
    const text = await res.text();
    out.textContent = method + " " + url + "\n→ HTTP " + res.status + " " + res.statusText +
      " · " + Math.round(performance.now() - start) + " ms\n\n" +
      (text.length > 4000 ? text.slice(0, 4000) + "\n…(truncated)" : text || "(empty response body)");
    log("webhook", method + " " + url + " → " + res.status);
  } catch (err) {
    out.textContent = "Request failed: " + err.message +
      "\n\nMost likely the target does not allow CORS from developer.xtt.one, " +
      "or it is unreachable. The request may still have arrived — check the receiving end.";
    log("webhook", method + " " + url + " → failed (" + err.message + ")");
  }
});

/* ---------- JSON ---------- */
function jsonRun(mode) {
  const out = $("#jsonOutput");
  try {
    const parsed = JSON.parse($("#jsonInput").value);
    if (mode === "format") out.textContent = JSON.stringify(parsed, null, 2);
    else if (mode === "minify") out.textContent = JSON.stringify(parsed);
    else out.textContent = "✓ Valid JSON (" + (Array.isArray(parsed) ? "array, " + parsed.length + " items"
      : typeof parsed === "object" && parsed !== null ? "object, " + Object.keys(parsed).length + " keys"
      : typeof parsed) + ").";
    log("json", mode + " ok");
  } catch (err) {
    out.textContent = "✗ Invalid JSON: " + err.message;
    log("json", mode + " failed");
  }
}
$("#jsonFormat").addEventListener("click", () => jsonRun("format"));
$("#jsonMinify").addEventListener("click", () => jsonRun("minify"));
$("#jsonValidate").addEventListener("click", () => jsonRun("validate"));

/* ---------- Base64 (UTF-8 safe) ---------- */
$("#b64Encode").addEventListener("click", () => {
  const bytes = new TextEncoder().encode($("#b64Input").value);
  let bin = ""; bytes.forEach((b) => { bin += String.fromCharCode(b); });
  $("#b64Output").textContent = btoa(bin);
  log("base64", "encoded " + bytes.length + " bytes");
});
$("#b64Decode").addEventListener("click", () => {
  try {
    const bin = atob($("#b64Input").value.trim());
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    $("#b64Output").textContent = new TextDecoder().decode(bytes);
    log("base64", "decoded ok");
  } catch (err) {
    $("#b64Output").textContent = "✗ Not valid Base64: " + err.message;
  }
});

/* ---------- UUID ---------- */
function makeUuid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" +
    h.slice(16, 20) + "-" + h.slice(20);
}
$("#uuidGen").addEventListener("click", () => {
  const n = Math.min(100, Math.max(1, parseInt($("#uuidCount").value, 10) || 1));
  const upper = $("#uuidUpper").value === "yes";
  const list = Array.from({ length: n }, () => upper ? makeUuid().toUpperCase() : makeUuid());
  $("#uuidOutput").textContent = list.join("\n");
  log("uuid", "generated " + n);
});

/* ---------- color ---------- */
function hexToRgb(hex) {
  const n = parseInt(hex.slice(1), 16);
  return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
}
function rgbToHex(r, g, b) {
  return "#" + [r, g, b].map((v) => Math.round(Math.min(255, Math.max(0, v)))
    .toString(16).padStart(2, "0")).join("");
}
function rgbToHsl(r, g, b) {
  r /= 255; g /= 255; b /= 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b), d = max - min;
  let h = 0;
  if (d) {
    if (max === r) h = ((g - b) / d) % 6;
    else if (max === g) h = (b - r) / d + 2;
    else h = (r - g) / d + 4;
    h = Math.round(h * 60); if (h < 0) h += 360;
  }
  const l = (max + min) / 2;
  const s = d ? d / (1 - Math.abs(2 * l - 1)) : 0;
  return { h, s: Math.round(s * 100), l: Math.round(l * 100) };
}
function luminance(r, g, b) {
  const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}
function renderColor() {
  const hex = $("#colorInput").value.toLowerCase();
  const { r, g, b } = hexToRgb(hex);
  const hsl = rgbToHsl(r, g, b);
  $("#colorSwatch").style.background = hex;
  const values = [
    ["HEX", hex], ["RGB", "rgb(" + r + ", " + g + ", " + b + ")"],
    ["HSL", "hsl(" + hsl.h + ", " + hsl.s + "%, " + hsl.l + "%)"],
  ];
  const box = $("#colorValues");
  box.innerHTML = "";
  values.forEach(([label, value]) => {
    const btn = document.createElement("button");
    btn.className = "btn btn-small"; btn.type = "button";
    btn.textContent = label + "  " + value + "  ⧉";
    btn.addEventListener("click", () => copyText(value, label + " copied"));
    box.appendChild(btn);
  });
  const row = $("#shadeRow");
  row.innerHTML = "";
  for (let i = 0; i < 9; i++) {
    const t = i / 8; /* 0 = black, .5 = color, 1 = white */
    const mix = (v) => t < 0.5 ? v * (t * 2) : v + (255 - v) * ((t - 0.5) * 2);
    const shade = rgbToHex(mix(r), mix(g), mix(b));
    const btn = document.createElement("button");
    btn.className = "shade"; btn.type = "button"; btn.style.background = shade;
    btn.title = shade; btn.setAttribute("aria-label", "Use " + shade);
    btn.addEventListener("click", () => { $("#colorInput").value = shade; renderColor(); });
    row.appendChild(btn);
  }
  const lum = luminance(r, g, b);
  const onWhite = (1.05 / (lum + 0.05)).toFixed(2);
  const onBlack = ((lum + 0.05) / 0.05).toFixed(2);
  $("#contrastNote").textContent = "Contrast — on white: " + onWhite + ":1 · on black: " + onBlack +
    ":1 (WCAG AA text needs 4.5:1).";
}
$("#colorInput").addEventListener("input", renderColor);
renderColor();

/* ---------- regex ---------- */
function runRegex() {
  const out = $("#regexOutput");
  const pattern = $("#regexPattern").value;
  const flags = $("#regexFlags").value.replace(/[^gimsuy]/g, "");
  const text = $("#regexText").value;
  if (!pattern) { out.textContent = "Type a pattern."; $("#regexCount").textContent = "0"; return; }
  let re;
  try { re = new RegExp(pattern, flags.includes("g") ? flags : flags + "g"); }
  catch (err) { out.textContent = "✗ Invalid regex: " + err.message; $("#regexCount").textContent = "0"; return; }
  const matches = Array.from(text.matchAll(re));
  $("#regexCount").textContent = matches.length;
  if (!matches.length) { out.textContent = "No matches."; return; }
  let html = "", last = 0;
  matches.forEach((m) => {
    html += esc(text.slice(last, m.index)) + "<mark>" + esc(m[0] || "(empty)") + "</mark>";
    last = m.index + Math.max(m[0].length, 0);
  });
  html += esc(text.slice(last));
  out.innerHTML = html + "\n\n" + matches.map((m, i) =>
    (i + 1) + ". “" + esc(m[0]) + "” at index " + m.index +
    (m.length > 1 ? " · groups: " + m.slice(1).map((g) => esc(g ?? "—")).join(", ") : "")
  ).join("\n");
}
["regexPattern", "regexFlags", "regexText"].forEach((id) =>
  document.getElementById(id).addEventListener("input", runRegex));
runRegex();

/* ---------- DNS over HTTPS ---------- */
$("#dnsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#dnsResult");
  const name = $("#dnsName").value.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const type = $("#dnsType").value;
  if (!name) { out.textContent = "Enter a hostname."; return; }
  out.textContent = "Looking up " + type + " " + name + " …";
  try {
    const res = await fetch("https://cloudflare-dns.com/dns-query?name=" +
      encodeURIComponent(name) + "&type=" + type,
      { headers: { Accept: "application/dns-json" } });
    const data = await res.json();
    const answers = data.Answer || [];
    out.textContent = answers.length
      ? answers.map((a) => a.name + "  " + type + "  TTL " + a.TTL + "  →  " + a.data).join("\n")
      : "No " + type + " records for " + name + " (status " + data.Status + ").";
    log("dns", type + " " + name + " → " + answers.length + " record(s)");
  } catch (err) {
    out.textContent = "Lookup failed: " + err.message;
    log("dns", type + " " + name + " → failed");
  }
});

/* ---------- HTTP checker ---------- */
$("#httpForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#httpResult");
  let url = $("#httpUrl").value.trim();
  if (!/^https?:\/\//i.test(url)) url = "https://" + url;
  out.textContent = "Checking " + url + " …";
  const r = await probe(url);
  out.textContent = url + "\n→ " + r.detail + " · " + r.ms + " ms" +
    (r.detail.includes("opaque")
      ? "\n\nThe site answered, but CORS hides its exact status code from browsers. Reachable is all anyone can honestly claim from here."
      : "");
  log("http", url + " → " + r.detail);
});

/* ---------- console ---------- */
const COMMANDS = {
  help: () => "Commands: help · clear · date · uuid · keys · projects · echo <text> · goto <section>",
  clear: () => { localStorage.removeItem(LOG_KEY); renderLogs(); $("#statLogs").textContent = "0"; return "Logs cleared."; },
  date: () => new Date().toString(),
  uuid: () => makeUuid(),
  keys: () => loadKeys().length + " key(s) saved locally (masked in API Keys).",
  projects: () => PROJECTS.map((p) => p.name + " — " + p.url).join("\n"),
};
$("#consoleForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const raw = $("#consoleInput").value.trim();
  $("#consoleInput").value = "";
  if (!raw) return;
  const [cmd, ...rest] = raw.split(/\s+/);
  let reply;
  if (cmd === "echo") reply = rest.join(" ");
  else if (cmd === "goto" && ROUTES.includes((rest[0] || "").toLowerCase())) {
    location.hash = rest[0].toLowerCase(); reply = "→ " + rest[0].toLowerCase();
  } else if (COMMANDS[cmd]) reply = COMMANDS[cmd]();
  else reply = "Unknown command: " + cmd + " (try help)";
  log("console", "> " + raw + "\n" + reply);
});
$("#logClear").addEventListener("click", () => { COMMANDS.clear(); toast("Logs cleared"); });
$("#logExport").addEventListener("click", () => {
  const text = loadLogs().map((l) => l.t + "  " + l.kind + "  " + l.msg).join("\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text || "(no logs)"], { type: "text/plain" }));
  a.download = "xtt-developer-logs.txt";
  a.click();
  URL.revokeObjectURL(a.href);
  log("console", "logs exported");
});

/* ---------- init ---------- */
renderKeys();
renderProjects();
renderLogs();
$("#statLogs").textContent = loadLogs().length;
route();
