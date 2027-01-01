"use strict";
/* XTT Accounts over PeerJS — same trick as Paper Clash multiplayer.
   Account information is stored for future sign-ins; currently the first visitor online claims the well-known peer id
   "xtt-accounts-registry-v1" and becomes the registry host; everyone else
   connects to it over a PeerJS data connection. Records are gossiped to
   connected clients and cached in each browser, so when a host tab closes
   the next visitor can take over seeded from its cache.

   Honest limits (also shown in the UI):
   - The registry only exists while some visitor's tab is open hosting it.
     Account records are stored and cached so they can sync for future sign-ins
     and sync up next time a registry is reachable.
   - Passwords are PBKDF2-hashed in your browser and the plain password is
     never sent. The registry host does see your salt + hash and profile,
     like any account server would — don't reuse an important password.
   - Whoever claims the registry id first hosts it; a malicious host could
     refuse or fake answers. Best-effort until a dedicated XTT account backend takes over. */

const XTT_REGISTRY_ID = "xtt-accounts-registry-v1";
const XTT_PEER_OPTIONS = { host: "0.peerjs.com", port: 443, path: "/", secure: true };
const XTT_CACHE_KEY = "xttaccounts.registryCache.v1";
const XTT_PENDING_KEY = "xttaccounts.pendingSync.v1";
/* The one official XTT email — its account is the Founder, automatically.
   Role is always derived from the email, never trusted from a record, so
   nobody can claim Founder by editing a record (only by registering with
   that exact email, which is the founder's mailbox). */
const XTT_FOUNDER_EMAIL = "helloitsmilan_@xtt.one";

/* ---------- pure record logic (unit-testable) ---------- */
const xttNormUser = (u) => String(u || "").trim().toLowerCase();
const xttNormEmail = (e) => String(e || "").trim().toLowerCase();
const xttIsFounderEmail = (e) => xttNormEmail(e) === XTT_FOUNDER_EMAIL;
const xttRoleForEmail = (e) => xttIsFounderEmail(e) ? "founder" : "member";
/* Sign-in identifier may be a username, "@username", or an email address,
   any case. Returns the record or null. */
function xttFindRecord(registry, identifier) {
  const id = String(identifier || "").trim().toLowerCase();
  if (!id) return null;
  const asUser = id.startsWith("@") && !id.slice(1).includes("@") ? id.slice(1) : id;
  if (registry[asUser]) return registry[asUser];
  if (id.includes("@"))
    return Object.values(registry).find(
      (a) => a && xttNormEmail(a.email) === id) || null;
  return null;
}
function xttValidUsername(u) { return /^[a-z0-9_.\-]{3,32}$/.test(u); }
/* XUID — the XTT Unique User Identifier, e.g. xauth-7K3QX9A2MZ4P.
   Generated once per account and stored in the record; its suffix never
   changes afterwards (profile edits, password changes and syncs all
   preserve it). Legacy XTT-… values are accepted on read and migrated to
   xauth-… with the same suffix. Records created before XUIDs existed get
   a deterministic one derived from username+created+salt, so every device
   derives the same XUID for the same legacy account and then stores it. */
function xttNormXuid(x) {
  const m = String(x || "").trim().match(/^(?:xauth|XTT)-([A-Za-z0-9]{8,24})$/i);
  return m ? "xauth-" + m[1].toUpperCase() : String(x || "").trim();
}
function xttValidXuid(x) { return /^(?:xauth|XTT)-[A-Za-z0-9]{8,24}$/i.test(String(x || "").trim()); }
function xttDeriveXuid(r, attempt) {
  const seed = [xttNormUser(r && r.username), (r && r.created) || "",
    (r && r.salt) || "", attempt || 0].join("|");
  /* cyrb53, two seeds -> 12 base36 chars */
  const hash = (s, seedN) => {
    let h1 = 0xdeadbeef ^ seedN, h2 = 0x41c6ce57 ^ seedN;
    for (let i = 0; i < s.length; i++) {
      const ch = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return 4294967296 * (2097151 & h2) + (h1 >>> 0);
  };
  const part = (n) => Math.floor(n).toString(36).toUpperCase().padStart(6, "0").slice(-6);
  return "xauth-" + part(hash(seed, 0)) + part(hash(seed, 57));
}
const xttXuidOf = (r) => xttValidXuid(r && r.xuid) ? xttNormXuid(r.xuid) : xttDeriveXuid(r || {});
/* Keep XUIDs unique across the registry: if another account already holds
   this one, derive the next variant for the newcomer. */
function xttUniqueXuid(registry, rec) {
  rec.xuid = xttXuidOf(rec); /* migrate legacy XTT-… before comparing */
  const taken = (x) => Object.values(registry).some(
    (a) => a && a.username !== rec.username && xttXuidOf(a) === x);
  let attempt = 0;
  while (taken(rec.xuid)) rec.xuid = xttDeriveXuid(rec, ++attempt);
  return rec.xuid;
}
function xttSanitizeRecord(r) {
  if (!r || typeof r !== "object") return null;
  const username = xttNormUser(r.username);
  if (!xttValidUsername(username) || !r.salt || !r.hash) return null;
  const s = (v, n) => String(v == null ? "" : v).slice(0, n);
  return {
    username,
    xuid: xttValidXuid(r.xuid) ? xttNormXuid(r.xuid)
      : xttDeriveXuid({ username, created: r.created, salt: r.salt }),
    display: s(r.display, 48) || username,
    email: xttNormEmail(s(r.email, 120)),
    role: xttRoleForEmail(r.email),
    bio: s(r.bio, 280),
    color: /^#[0-9a-fA-F]{6}$/.test(r.color || "") ? r.color : "#9b8cff",
    created: s(r.created, 40) || new Date().toISOString(),
    updatedAt: Number(r.updatedAt) || Date.now(),
    salt: s(r.salt, 64),
    hash: s(r.hash, 128),
    developer: r.developer && typeof r.developer === "object" ? {
      company: s(r.developer.company, 60),
      role: s(r.developer.role, 40),
      interest: s(r.developer.interest, 40),
    } : null,
  };
}
/* Merge incoming records into a registry map; newer updatedAt wins.
   Returns list of usernames that changed. */
function xttMergeRecords(registry, incoming) {
  const changed = [];
  for (const raw of incoming || []) {
    const rec = xttSanitizeRecord(raw);
    if (!rec) continue;
    const cur = registry[rec.username];
    if (!cur || rec.updatedAt > (cur.updatedAt || 0) ||
        (rec.hash === cur.hash && rec.role !== cur.role)) {
      if (cur) rec.xuid = xttXuidOf(cur); /* XUID never changes */
      else xttUniqueXuid(registry, rec);
      registry[rec.username] = rec;
      changed.push(rec.username);
    }
  }
  return changed;
}
/* Registry-side message handler. Pure: mutates `registry`, returns reply.
   Passwords never appear here — only PBKDF2 hashes computed client-side. */
function xttHandleRegistryMessage(registry, msg) {
  if (!msg || typeof msg !== "object") return { ok: false, error: "bad-request" };
  const found = xttFindRecord(registry, msg.identifier || msg.username);
  if (found) found.xuid = xttXuidOf(found); /* migrate legacy XTT-… in place */
  const username = found ? found.username : xttNormUser(msg.username);
  switch (msg.type) {
    case "ping":
      return { ok: true, type: "pong", accounts: Object.keys(registry).length };
    case "get-salt": {
      const rec = found;
      if (!rec) return { ok: false, error: "no-such-user" };
      return { ok: true, salt: rec.salt, username: rec.username, role: rec.role, xuid: xttXuidOf(rec) };
    }
    case "register": {
      const rec = xttSanitizeRecord(msg.record);
      if (!rec) return { ok: false, error: "invalid-record" };
      if (registry[rec.username]) return { ok: false, error: "username-taken" };
      if (rec.email && Object.values(registry).some(
        (a) => a.email && a.email.toLowerCase() === rec.email.toLowerCase()))
        return { ok: false, error: "email-taken" };
      xttUniqueXuid(registry, rec);
      rec.updatedAt = Date.now();
      registry[rec.username] = rec;
      return { ok: true, record: rec, broadcast: [rec] };
    }
    case "login": {
      const rec = found;
      if (!rec) return { ok: false, error: "no-such-user" };
      if (msg.hash !== rec.hash) return { ok: false, error: "wrong-password" };
      return { ok: true, record: rec };
    }
    case "update-profile": {
      const rec = found;
      if (!rec) return { ok: false, error: "no-such-user" };
      if (msg.proof !== rec.hash) return { ok: false, error: "wrong-password" };
      const next = xttSanitizeRecord({ ...rec, ...msg.patch, username,
        salt: rec.salt, hash: rec.hash, created: rec.created, updatedAt: Date.now() });
      if (!next) return { ok: false, error: "invalid-record" };
      next.xuid = xttXuidOf(rec); /* profile edits never change the XUID */
      registry[username] = next;
      return { ok: true, record: next, broadcast: [next] };
    }
    case "change-password": {
      const rec = found;
      if (!rec) return { ok: false, error: "no-such-user" };
      if (msg.proof !== rec.hash) return { ok: false, error: "wrong-password" };
      if (!msg.salt || !msg.hash) return { ok: false, error: "invalid-record" };
      rec.salt = String(msg.salt).slice(0, 64);
      rec.hash = String(msg.hash).slice(0, 128);
      rec.updatedAt = Date.now();
      return { ok: true, record: rec, broadcast: [rec] };
    }
    case "delete": {
      const rec = found;
      if (!rec) return { ok: false, error: "no-such-user" };
      if (msg.proof !== rec.hash) return { ok: false, error: "wrong-password" };
      delete registry[username];
      return { ok: true, broadcast: [], deleted: username };
    }
    case "sync-push": {
      /* A client/host handing over records it cached while offline.
         Only accept records for usernames we don't have, or strictly newer
         versions whose hash matches what we already hold (profile sync) —
         never let a push overwrite someone else's credentials. */
      const accepted = [];
      for (const raw of msg.records || []) {
        const rec = xttSanitizeRecord(raw);
        if (!rec) continue;
        const cur = registry[rec.username];
        if (!cur || (rec.hash === cur.hash &&
            (rec.updatedAt > (cur.updatedAt || 0) || rec.role !== cur.role))) {
          if (cur) rec.xuid = xttXuidOf(cur);
          else xttUniqueXuid(registry, rec);
          registry[rec.username] = rec;
          accepted.push(rec);
        }
      }
      return { ok: true, accepted: accepted.map((r) => r.username), broadcast: accepted };
    }
    case "sync-pull":
      return { ok: true, records: Object.values(registry).map(
        (r) => ({ ...r, xuid: xttXuidOf(r) })) };
    default:
      return { ok: false, error: "unknown-type" };
  }
}


/* ---------- cross-subdomain session cookie ----------
   localStorage is per-origin: an account created on accounts.xtt.one is
   invisible to developer.xtt.one until the PeerJS registry happens to sync
   it, which is exactly how sign-in used to fail with "account hasn't
   synced". The session cookie is the fix: Domain=.xtt.one makes it
   readable on every XTT subdomain, so Developer (and Accounts itself,
   after a localStorage clear) can restore the signed-in session with no
   registry sync at all.
   Value: base64url(JSON {v,username,xuid,display,email,color,created,
   iat,exp,proof}). proof is an integrity check over username+xuid+exp —
   it catches corruption/tampering of the payload, but with no server
   secret it is not server-verified authentication (same trust model as
   the local account record itself). No password/hash/salt in the cookie. */
const XTT_SESSION_COOKIE = "xtt_session";
const XTT_SESSION_MAX_AGE = 30 * 24 * 60 * 60; /* 30 days, seconds */
function xttSessionProof(username, xuid, exp) {
  const seed = "xtt-session-v1|" + xttNormUser(username) + "|" +
    xttNormXuid(xuid) + "|" + exp;
  const hash = (str, seedN) => {
    let h1 = 0xdeadbeef ^ seedN, h2 = 0x41c6ce57 ^ seedN;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, "0");
  };
  return hash(seed, 0) + hash(seed, 57);
}
const xttB64UrlEncode = (str) => {
  const b64 = typeof btoa !== "undefined"
    ? btoa(unescape(encodeURIComponent(str)))
    : Buffer.from(str, "utf8").toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const xttB64UrlDecode = (str) => {
  const b64 = String(str).replace(/-/g, "+").replace(/_/g, "/");
  return typeof atob !== "undefined"
    ? decodeURIComponent(escape(atob(b64)))
    : Buffer.from(b64, "base64").toString("utf8");
};
function xttMakeSessionCookieValue(record, nowMs) {
  if (!record || !record.username) return null;
  const now = Number.isFinite(nowMs) ? nowMs : Date.now();
  const payload = {
    v: 1,
    username: xttNormUser(record.username),
    xuid: xttXuidOf(record),
    display: String(record.display || record.username).slice(0, 48),
    email: xttNormEmail(record.email),
    color: /^#[0-9a-fA-F]{6}$/.test(record.color || "") ? record.color : "#9b8cff",
    created: String(record.created || new Date(now).toISOString()).slice(0, 40),
    iat: now,
    exp: now + XTT_SESSION_MAX_AGE * 1000,
  };
  payload.proof = xttSessionProof(payload.username, payload.xuid, payload.exp);
  return xttB64UrlEncode(JSON.stringify(payload));
}
function xttParseSessionCookieValue(value, nowMs) {
  try {
    const p = JSON.parse(xttB64UrlDecode(String(value || "").trim()));
    const now = Number.isFinite(nowMs) ? nowMs : Date.now();
    if (!p || p.v !== 1 || !xttValidUsername(xttNormUser(p.username))) return null;
    if (!xttValidXuid(p.xuid)) return null;
    if (!Number.isFinite(p.exp) || p.exp <= now) return null; /* expired */
    if (p.proof !== xttSessionProof(p.username, p.xuid, p.exp)) return null;
    return { ...p, username: xttNormUser(p.username), xuid: xttNormXuid(p.xuid),
      email: xttNormEmail(p.email), role: xttRoleForEmail(p.email) };
  } catch (e) { return null; }
}
function xttReadSessionCookie(cookieString, nowMs) {
  const jar = cookieString != null ? String(cookieString)
    : (typeof document !== "undefined" ? document.cookie : "");
  for (const part of jar.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === XTT_SESSION_COOKIE)
      return xttParseSessionCookieValue(decodeURIComponent(part.slice(eq + 1).trim()), nowMs);
  }
  return null;
}
/* Cookie attributes: Domain=.xtt.one on any xtt.one host (the whole
   point), Secure on HTTPS, SameSite=Lax, 30 days. On localhost / plain
   HTTP dev hosts Domain+Secure are omitted so the cookie still sticks. */
function xttSessionCookieAttrs(hostname, protocol) {
  const host = String(hostname || "").toLowerCase();
  let attrs = "; Path=/; Max-Age=" + XTT_SESSION_MAX_AGE + "; SameSite=Lax";
  if (host === "xtt.one" || host.endsWith(".xtt.one")) attrs += "; Domain=.xtt.one";
  if (protocol === "https:") attrs += "; Secure";
  return attrs;
}
function xttWriteSessionCookie(record) {
  if (typeof document === "undefined") return null;
  const value = xttMakeSessionCookieValue(record);
  if (!value) return null;
  document.cookie = XTT_SESSION_COOKIE + "=" + encodeURIComponent(value) +
    xttSessionCookieAttrs(location.hostname, location.protocol);
  return value;
}
function xttClearSessionCookie() {
  if (typeof document === "undefined") return;
  const host = String(location.hostname || "").toLowerCase();
  let base = XTT_SESSION_COOKIE + "=; Path=/; Max-Age=0; SameSite=Lax";
  if (location.protocol === "https:") base += "; Secure";
  document.cookie = base;
  if (host === "xtt.one" || host.endsWith(".xtt.one"))
    document.cookie = base + "; Domain=.xtt.one";
}

/* ---------- browser transport ---------- */
class XttAccountsPeer {
  /* opts: { onStatus(status, detail), seedRecords() -> [record...] } */
  constructor(opts) {
    this.opts = opts || {};
    this.mode = "offline"; // host | client | offline
    this.peer = null;
    this.conn = null;      // client -> registry
    this.clients = new Set();
    this.registry = this.loadCache();
    this.pending = new Map();
    this.seq = 0;
    this.destroyed = false;
    this.starting = null;   /* in-flight start() promise, de-dupes elections */
    this.retryTimer = null; /* scheduled re-election after going offline */
    this.retryDelayMs = 8000;
  }
  loadCache() {
    try {
      const raw = JSON.parse(localStorage.getItem(XTT_CACHE_KEY)) || {};
      const clean = {};
      xttMergeRecords(clean, Object.values(raw));
      return clean;
    } catch (e) { return {}; }
  }
  saveCache() {
    try { localStorage.setItem(XTT_CACHE_KEY, JSON.stringify(this.registry)); } catch (e) {}
  }
  status(mode, detail) {
    this.mode = mode;
    if (this.opts.onStatus) this.opts.onStatus(mode, detail || "");
  }
  seed() {
    if (this.opts.seedRecords) xttMergeRecords(this.registry, this.opts.seedRecords());
    this.saveCache();
  }
  /* Tear down the current Peer/connection without giving up entirely:
     pending requests reject as registry-offline so callers can tell
     "couldn't check" apart from a registry answer. */
  teardown() {
    for (const p of this.pending.values()) p.reject(new Error("registry-offline"));
    this.pending.clear();
    this.clients.clear();
    this.conn = null;
    if (this.peer) { try { this.peer.destroy(); } catch (e) {} this.peer = null; }
  }
  /* Re-run host election later. A registry that is offline now (host tab
     closed, network blip, PeerJS hiccup) must not stay offline forever —
     the next attempt may claim the id and become the host. */
  scheduleRetry(delayMs) {
    if (this.destroyed || this.retryTimer) return;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      if (!this.destroyed && !this.online) this.start().catch(() => {});
    }, delayMs == null ? this.retryDelayMs : delayMs);
  }
  goOffline(detail, retryDelayMs) {
    this.teardown();
    this.status("offline", detail || "registry unreachable");
    this.scheduleRetry(retryDelayMs);
  }
  /* Manual retry (e.g. on a sign-in attempt): cancel any scheduled retry
     and re-run election now. Resolves with the resulting mode. */
  retryNow(timeoutMs) {
    if (this.online) return Promise.resolve(this.mode);
    if (this.retryTimer) { clearTimeout(this.retryTimer); this.retryTimer = null; }
    if (this.starting) return this.starting;
    this.teardown();
    return this.start(timeoutMs);
  }
  /* Election: try to claim the registry id. If taken, become a client.
     Resolves with the resulting mode; never rejects. Concurrent calls
     share one election; failures schedule an automatic retry. */
  start(timeoutMs) {
    if (this.online) return Promise.resolve(this.mode);
    if (this.starting) return this.starting;
    const timeout = timeoutMs || 7000;
    this.starting = new Promise((resolve) => {
      if (typeof Peer === "undefined") {
        this.status("offline", "PeerJS unavailable");
        this.scheduleRetry();
        return resolve("offline");
      }
      this.seed();
      let settled = false;
      const done = (mode) => { if (!settled) { settled = true; resolve(mode); } };
      const timer = setTimeout(() => {
        /* Election timed out: kill the half-open peer so it can't claim
           the id later as a zombie host nobody is tracking. */
        try { hostPeer.destroy(); } catch (e) {}
        this.goOffline("registry unreachable");
        done("offline");
      }, timeout);
      let hostPeer;
      try { hostPeer = new Peer(XTT_REGISTRY_ID, XTT_PEER_OPTIONS); }
      catch (e) { clearTimeout(timer); this.goOffline("PeerJS error"); return done("offline"); }
      hostPeer.on("open", () => {
        if (settled) { try { hostPeer.destroy(); } catch (e) {} return; }
        clearTimeout(timer);
        this.peer = hostPeer;
        this.status("host", Object.keys(this.registry).length + " accounts");
        hostPeer.on("connection", (conn) => this.acceptClient(conn));
        hostPeer.on("disconnected", () => { try { hostPeer.reconnect(); } catch (e) {} });
        done("host");
      });
      hostPeer.on("error", (err) => {
        if (settled) return;
        if (err && err.type === "unavailable-id") {
          /* Someone else is hosting — join as a client. Clear the election
             timer first: it used to keep running and fire mid-join,
             tearing down the fresh client connection as "offline". */
          clearTimeout(timer);
          try { hostPeer.destroy(); } catch (e) {}
          this.joinAsClient(timeout).then((mode) => done(mode));
        } else {
          clearTimeout(timer);
          try { hostPeer.destroy(); } catch (e) {}
          this.goOffline("registry unreachable");
          done("offline");
        }
      });
    }).then((mode) => { this.starting = null; return mode; });
    return this.starting;
  }
  joinAsClient(timeoutMs) {
    return new Promise((resolve) => {
      let settled = false;
      const done = (mode) => { if (!settled) { settled = true; resolve(mode); } };
      const fail = (peer) => {
        if (settled) return;
        clearTimeout(timer);
        if (peer) { try { peer.destroy(); } catch (e) {} }
        this.goOffline("registry unreachable");
        done("offline");
      };
      const timer = setTimeout(() => fail(peer), timeoutMs || 7000);
      let peer;
      try { peer = new Peer(undefined, XTT_PEER_OPTIONS); }
      catch (e) { clearTimeout(timer); this.goOffline("PeerJS error"); return done("offline"); }
      peer.on("open", () => {
        if (settled) { try { peer.destroy(); } catch (e) {} return; }
        const conn = peer.connect(XTT_REGISTRY_ID, { reliable: true });
        conn.on("open", async () => {
          if (settled) return;
          clearTimeout(timer);
          this.peer = peer;
          this.conn = conn;
          this.status("client", "connected to registry");
          /* Online as soon as the connection is open. Sync push/pull runs
             in the background — awaiting it here let slow hosts (or the
             election timer) flip a healthy client back to offline and
             stall sign-in for 8s+ per request. */
          done("client");
          conn.on("data", (data) => this.onClientData(data));
          conn.on("close", () => {
            /* Host tab closed: re-run election — this tab may become
               the new host, seeded from its cache. */
            if (!this.destroyed && this.conn === conn)
              this.goOffline("registry host left — re-electing", 1500);
          });
          conn.on("error", () => {
            if (!this.destroyed && this.conn === conn)
              this.goOffline("registry connection lost — re-electing", 1500);
          });
          /* Hand over anything we cached/created while offline, then pull. */
          const mine = Object.values(this.registry);
          if (mine.length) await this.request({ type: "sync-push", records: mine }).catch(() => null);
          const pulled = await this.request({ type: "sync-pull" }).catch(() => null);
          if (pulled && pulled.records) { xttMergeRecords(this.registry, pulled.records); this.saveCache();
            if (this.opts.onRecords) this.opts.onRecords({ type: "records-updated", records: pulled.records }); }
        });
        conn.on("error", () => {
          if (!settled) fail(peer);
          else if (!this.destroyed && this.conn === conn)
            this.goOffline("registry connection lost — re-electing", 1500);
        });
      });
      peer.on("error", () => {
        if (!settled) fail(peer);
        else if (!this.destroyed && this.peer === peer && this.mode === "client")
          this.goOffline("registry connection lost — re-electing", 1500);
      });
    });
  }
  acceptClient(conn) {
    conn.on("open", () => {
      this.clients.add(conn);
      this.status("host", Object.keys(this.registry).length + " accounts · " + this.clients.size + " connected");
    });
    conn.on("data", (msg) => {
      const reply = xttHandleRegistryMessage(this.registry, msg);
      this.saveCache();
      const { broadcast, deleted, ...wire } = reply;
      conn.send({ ...wire, reqId: msg && msg.reqId });
      if ((broadcast && broadcast.length) || deleted) {
        for (const other of this.clients) {
          if (other !== conn && other.open)
            other.send({ type: "records-updated", records: broadcast || [], deleted: deleted || null });
        }
      }
    });
    conn.on("close", () => this.clients.delete(conn));
    conn.on("error", () => this.clients.delete(conn));
  }
  onClientData(data) {
    if (!data) return;
    if (data.type === "records-updated") {
      xttMergeRecords(this.registry, data.records || []);
      if (data.deleted) delete this.registry[data.deleted];
      this.saveCache();
      if (this.opts.onRecords) this.opts.onRecords(data);
      return;
    }
    if (data.reqId && this.pending.has(data.reqId)) {
      const { resolve } = this.pending.get(data.reqId);
      this.pending.delete(data.reqId);
      resolve(data);
    }
  }
  /* Send a request to the registry (or handle locally when hosting). */
  request(msg, timeoutMs) {
    if (this.mode === "host") {
      const reply = xttHandleRegistryMessage(this.registry, msg);
      this.saveCache();
      if (reply.broadcast && reply.broadcast.length) {
        for (const c of this.clients)
          if (c.open) c.send({ type: "records-updated", records: reply.broadcast, deleted: reply.deleted || null });
      }
      return Promise.resolve(reply);
    }
    if (this.mode !== "client" || !this.conn || !this.conn.open)
      return Promise.reject(new Error("registry-offline"));
    const reqId = "r" + (++this.seq) + "-" + Date.now();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error("registry-timeout"));
      }, timeoutMs || 8000);
      this.pending.set(reqId, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.conn.send({ ...msg, reqId });
    });
  }
  get online() { return this.mode === "host" || this.mode === "client"; }
  destroy() {
    this.destroyed = true;
    if (this.retryTimer) { clearTimeout(this.retryTimer); this.retryTimer = null; }
    this.teardown();
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { XTT_REGISTRY_ID, XTT_FOUNDER_EMAIL, xttNormUser, xttNormEmail,
    xttIsFounderEmail, xttRoleForEmail, xttFindRecord, xttValidUsername,
    xttNormXuid, xttValidXuid, xttDeriveXuid, xttXuidOf, xttUniqueXuid,
    xttSanitizeRecord, xttMergeRecords, xttHandleRegistryMessage, XttAccountsPeer,
    XTT_SESSION_COOKIE, XTT_SESSION_MAX_AGE, xttSessionProof,
    xttMakeSessionCookieValue, xttParseSessionCookieValue, xttReadSessionCookie,
    xttSessionCookieAttrs, xttWriteSessionCookie, xttClearSessionCookie };
}
