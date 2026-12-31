# XTT Developer Portal — developer.xtt.one

A very simple dashboard with a lot of possibilities. Static site, everything
runs in the visitor's browser: no backend, no account, no tracking.

## What's inside

Sidebar sections (hash routes, e.g. `developer.xtt.one/#keys`):

- **Overview** — counts, quick actions, how the portal works
- **API Keys** — get-a-key links for Pixie's bring-your-own-key providers
  (NVIDIA Build, Google Gemini, OpenAI, xAI Grok, Pollinations) plus a local
  key manager: keys are stored only in the browser's `localStorage`
  (`xttdev.keys.v1`), shown masked (`••••last4`), with copy / reveal / delete
- **Projects** — XTT sites with browser-side status checks (exact HTTP status
  when CORS allows it, honest "reachable (opaque)" when it doesn't)
- **Downloads / Install IDs** — generates literal install slugs for
  download.xtt.one (`?id=#57044% [LAUNCHER]/release=android`) plus an encoded
  share-safe URL; presets for Launcher / Windows Launcher / Paper Clash /
  Paper Clash LITE / XTT App / XTT Search, or custom ID + name + release
- **Docs** — links into docs.xtt.one articles
- **Webhook Tester** — method/headers/body, sent from the browser (CORS rules
  of the target apply, and the UI says so)
- **JSON Formatter** — format / minify / validate
- **Base64** — UTF-8 safe encode / decode
- **UUID Generator** — v4, bulk, uppercase option
- **Color Picker** — HEX/RGB/HSL, shades & tints, WCAG contrast vs black/white
- **Regex Tester** — live matches with highlighting and capture groups
- **DNS Lookup** — DNS-over-HTTPS via Cloudflare's public resolver
- **HTTP Checker** — reachability + timing, honest about CORS opacity
- **Console / Logs** — local action log (`xttdev.logs.v1`, exportable) and a
  tiny command line (`help`, `clear`, `date`, `uuid`, `keys`, `projects`,
  `echo`, `goto <section>`)

Style: black + Classic XTT Grey `#191919`, plain transparent XTT logo
top-left, violet accent, shine headline. No profanity on the page.

## Files

- `index.html` — the whole portal (one page, hash routing)
- `assets/css/main.css` — styles (`?v=1` cache-bust)
- `assets/js/app.js` — all logic (`?v=1` cache-bust)
- `assets/img/xtt-logo-transparent.png` — canonical transparent logo
- `404.html` — real 404; known section slugs (`/keys`, `/dns`, …) bounce to
  the matching hash route
- `CNAME` — `developer.xtt.one`

## DNS / hosting setup (Milán's steps)

Same pattern as docs / download / search:

1. Create a public GitHub repo (suggested name: `xttdeveloper`) and push
   these files to `main` (root).
2. Repo **Settings → Pages**: deploy from branch `main`, folder `/ (root)`.
3. Pages **Custom domain**: `developer.xtt.one` (the `CNAME` file in this
   repo already contains it).
4. In GoDaddy DNS for `xtt.one`, add:
   - **Type:** `CNAME`
   - **Name:** `developer`
   - **Value:** `zlx-studios.github.io`
   - TTL default. No `https://`, no trailing slash, no trailing dot.
5. Wait for DNS + GitHub's certificate, then open
   `https://developer.xtt.one/`. HTTP staying available is fine, same as
   xtt.one.

One custom domain per Pages repo, so this needs its own repo — it can't ride
along in `xtt-one`.

## Local test

```sh
cd xttdeveloper-repo
python3 -m http.server 8000
# open http://localhost:8000/
```

Note: status checks, DNS and webhooks call the network from the browser;
locally they behave the same as in production (CORS included).
