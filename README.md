# XTT Developer Portal — developer.xtt.one

The developer portal for XTT. A registered XTT developer account is
required to use the dashboard. Static site, free forever.

## Developer accounts (PeerJS registry, shared with XTT Accounts)

Developer accounts reuse the XTT Accounts registry
(`xtt-accounts-registry-v1`, same PeerJS host-election as Paper Clash
multiplayer; see `assets/js/xtt-accounts-peer.js`, identical in both repos).
Register/login go to the registry host when online — developer fields
(company/role/interest) ride along in the stored record, syncing for future sign-ins until a dedicated XTT account backend takes over. XTT stores developer account information for future sign-ins; the offline/private promise belongs to XTTCHAT, not XTT Accounts. The registry exists only while a host tab
is open; plain passwords are never sent (PBKDF2 hash only).

- Accounts live in `localStorage` (`xttdev.accounts.v1`); session in
  `xttdev.session.v1`. Per-developer data is namespaced per username
  (`xttdev.projects.<user>`, `xttdev.keys.<user>`, tickets, bangs,
  settings, logs).
- Passwords are salted and hashed with PBKDF2-HMAC-SHA-256, 120,000
  iterations (WebCrypto). Plain passwords are never stored or sent.
- Registration collects username, email, display name, company/app name,
  developer type and main interest. The dashboard is locked until login.
- Settings can export/import the account file (`.xttdeveloper.json`) to
  move browsers. API keys are deliberately NOT included in exports.
- WebCrypto requires HTTPS or localhost.

## What's inside (hash routes, e.g. `developer.xtt.one/#api`)

Portal: Overview, Developer Profile (edit, change password), My Projects
(full CRUD), Analytics (real local activity counts — no invented visitor
stats), XTT Status (live browser checks), Changelog, Support Tickets
(local, copy-to-send).

Build on XTT: API Documentation (XTT Search `keyword:` URLs, OpenSearch,
Pixie bring-your-own-key, bangs, public URLs), API Keys (provider links +
masked local key manager), XTTCHAT Embed generator, Docs Article Template
generator, Submit a Game (XTTPLAY community games), App Manifest
generator, public Link Builder, Search Bang Creator.

Tools: Webhook Tester, JSON Formatter, Base64, UUID, Color Picker,
Regex Tester, DNS Lookup (DoH), HTTP Checker, Console, Logs (separate panel), Settings
(clock format/timezone, accent, motion, export/import, delete account).

The top bar shows a real-time clock (HH:MM:SS, date, Europe/Bucharest
plus local time), updating every 250 ms.

Normal public developer features for everyone, plus one Founder
Exclusive section (below). No internal link systems are exposed.

Style: black + Classic XTT Grey `#191919`, plain transparent XTT logo
top-left, violet accent, shine headline. No profanity on the page.

## Files

- `index.html` — auth gate + whole portal (one page, hash routing)
- `assets/css/main.css` — styles (`?v=16` cache-bust)
- `assets/js/app.js` — all logic (`?v=16` cache-bust)
- `assets/js/founder-builder.js` — Website Builder generation (plan/HTML/ZIP)
- `assets/img/xtt-logo-transparent.png` — canonical transparent logo
- `404.html` — real 404; known section slugs bounce to the hash route
- `CNAME` — `developer.xtt.one`

## Hosting

Repo `ZLX-Studios/xttdeveloper`, GitHub Pages main/root, custom domain
`developer.xtt.one`. DNS: GoDaddy CNAME `developer` →
`zlx-studios.github.io` (no https://, no trailing slash/dot).

## Local test

```sh
cd xttdeveloper-repo
python3 -m http.server 8000
# open http://localhost:8000/ and register a developer account
```

## Update: developing-only + authorize sign-in
- No link to the main xtt.one website; portal focuses only on developing.
- Account warning banner removed.
- 39 sections: added JWT, URL tools, Markdown, Cron, Timestamp, Password, Hash, Diff, Meta Tags, Robots+Sitemap, Gradient/Shadow, QR, Lorem/Slug, Unit Converter.
- Sign-in links to `https://accounts.xtt.one/authorize/?id=#DEVELOPER%/[account]/account.select` (detected account preselected in the segment); authorize returns with a 30-minute proof the portal verifies (judged at arrival, local account checked before waiting on registry sync; expired / not-synced / invalid get distinct retry errors).
- Cache `?v=16`.

## Update: XUID
- Authorize sign-in returns to `developer.xtt.one/?xuid=<XUID>#authorize/…`; the portal accepts `?xuid=`, keeps the account's canonical XUID in the URL (a mismatched value is replaced, not trusted). XUID is **never shown in the UI** (sidebar/profile show display name, then username/email; toasts/logs scrubbed) — only in `?xuid=`. Sessions never expire by date/year.
- Developer registration generates a stable `xauth-…` XUID stored in the account record (same XUID as XTT Accounts for the same account). Existing legacy `XTT-…` XUIDs migrate to `xauth-…` with the same suffix on read/sync.

## Session cookie (cross-subdomain)

Developer reads the `xtt_session` cookie (`Domain=.xtt.one`, set by
accounts.xtt.one at sign-in, 30 days, SameSite=Lax, Secure) and logs in
from it with no registry sync — fixing "account hasn't synced" when
localStorage on this origin has never seen the account. A profile-only
stub account is materialized from the cookie; registry sync/import later
fills in credentials. Logout/delete clear the cookie.

## Founder Exclusive: Website Builder (powered by Pixel)

`#founder` (also `#websitebuilder`, `/founder`, `/websitebuilder`) is a
Founder Exclusive section. Non-founders see it locked (🔒 in the sidebar,
locked panel, no builder). Only the Founder account (founder role/email)
opens it.

Website Builder form: site name (optional), URL, purpose, what it does,
slugs (one per line), and optional pasted HTML for the home page — leave
the HTML empty and Pixel generates the code. Output: a site plan
(pages, files, GitHub Pages + DNS ship steps), per-file preview
(sandboxed iframe) + code view, single-file download, whole-site ZIP
download (store-method ZIP built in-browser, includes `index.html`,
`<slug>/index.html` per slug, `404.html`, `CNAME` when a host is given,
and `PLAN.md`), and projects saved per-account in this browser
(`xttdev.founderSites.<user>`). Generation is local
(`assets/js/founder-builder.js`, no DOM, Node-testable); nothing is
published automatically.

## Console commands

`#console` command line (↑/↓ history; `help` is generated from the
command table in `app.js`, `help <command>` explains one):
`help`, `whoami`, `services`, `open <service>`, `status`, `clock`,
`date`, `version`, `founder`, `pixie [question]` (Pixie CLI: inline chat for everyone
signed in, local brain + mature filter, `/help` `/open` `/clear`
`/time` `/exit`), `explore57 [query]`,
`joke`, `echo`, `goto <section>`, `logs`, `projects`, `keys`, `tickets`,
`uuid [count]`, `hash <text>`, `base64 encode|decode <text>`,
`color [#hex]`, `theme [name|#hex]`, `storage`, `export [logs|account]`,
`random [min max]`, `coin`, `dice [sides]`, `clear`.
Console output is its own organized terminal transcript — boxed
banner, `xttdev ›` / `you ›` / `pixie ›` prompt blocks, speaker
labels, optional timestamps (`/time` in Pixie CLI), spaced wrapped
output, no wall of text. Portal events go to the separate `#logs`
panel. `clear` / `/clear` reset to the banner only.
XUIDs never print; `storage` shows key sizes only, never values.
Cache `?v=16`.
