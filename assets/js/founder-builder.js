"use strict";
/* Founder Exclusive — Website Builder, powered by Pixel.
   Pure generation logic (no DOM): site plan + HTML files + ZIP.
   Loaded in the browser as window.XttFounderBuilder; also require()-able
   in Node for tests. The portal only exposes this to the Founder. */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.XttFounderBuilder = api;
})(typeof self !== "undefined" ? self : this, function () {
  const esc = s => String(s ?? "").replace(/[&<>"']/g,
    c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function slugify(s) {
    return String(s || "").toLowerCase().normalize("NFD")
      .replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "").slice(0, 60);
  }
  const titleize = s => String(s || "").replace(/[-_]+/g, " ")
    .replace(/\b\w/g, c => c.toUpperCase()).trim();

  /* Slugs input: one per line or comma separated. Accepts "/about",
     "about/", "About Us", "docs/getting-started". Dedupes, drops home
     duplicates and anything that would escape the site root. */
  function parseSlugs(input) {
    const out = [], seen = new Set();
    for (const raw of String(input || "").split(/[\n,]+/)) {
      const parts = raw.trim().replace(/^https?:\/\/[^/]+/i, "")
        .split("/").map(slugify).filter(Boolean);
      if (!parts.length) continue;
      const slug = parts.join("/");
      if (slug === "index" || slug === "home" || seen.has(slug)) continue;
      seen.add(slug); out.push(slug);
      if (out.length >= 40) break;
    }
    return out;
  }

  function normalizeUrl(input) {
    let u = String(input || "").trim();
    if (!u) return { url: "", host: "", valid: false };
    if (!/^https?:\/\//i.test(u)) u = "https://" + u;
    try {
      const parsed = new URL(u);
      return { url: parsed.origin + "/", host: parsed.hostname.toLowerCase(), valid: true };
    } catch (e) { return { url: u, host: "", valid: false }; }
  }

  function siteName(input, host) {
    const given = String(input || "").trim();
    if (given) return given.slice(0, 80);
    if (host) return titleize(host.replace(/^www\./, "").split(".")[0]) || "My XTT Site";
    return "My XTT Site";
  }

  function pageHtml(site, page, pages) {
    const nav = pages.map(p =>
      `      <a href="${p.href}"${p.slug === page.slug ? ' aria-current="page"' : ""}>${esc(p.title)}</a>`
    ).join("\n");
    const cards = pages.filter(p => p.slug !== page.slug).map(p =>
      `      <a class="card" href="${p.href}"><strong>${esc(p.title)}</strong><span>${esc(p.blurb)}</span></a>`
    ).join("\n");
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(page.title)} · ${esc(site.name)}</title>
<meta name="description" content="${esc(site.purpose || site.does || site.name)}">
<meta name="theme-color" content="#191919">
<style>
  *{box-sizing:border-box}
  body{margin:0;background:#000;color:#f5f5f5;
    font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
  header{position:sticky;top:0;background:#191919;border-bottom:1px solid #2a2a2a;
    display:flex;align-items:center;gap:18px;padding:12px 20px;flex-wrap:wrap}
  .brand{font-weight:800;letter-spacing:.04em;color:#fff;text-decoration:none}
  nav{display:flex;gap:14px;flex-wrap:wrap;margin-left:auto}
  nav a{color:#a8a8a8;text-decoration:none;font-size:.95rem}
  nav a:hover,nav a[aria-current]{color:#fff}
  main{max-width:880px;margin:0 auto;padding:56px 20px 24px}
  h1{font-size:2.6rem;line-height:1.1;margin:.1em 0 .35em;letter-spacing:-.02em}
  .shine{background:linear-gradient(100deg,#fff 30%,#9b8cff 50%,#fff 70%);
    background-size:220% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;
    animation:shine 4.5s ease-in-out infinite}
  @keyframes shine{0%{background-position:110% 0}55%,100%{background-position:-60% 0}}
  @media (prefers-reduced-motion:reduce){.shine{animation:none}}
  .lede{color:#a8a8a8;font-size:1.12rem;max-width:62ch}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:34px 0}
  .card{background:#101010;border:1px solid #2a2a2a;border-radius:14px;padding:18px;
    color:#f5f5f5;text-decoration:none;display:flex;flex-direction:column;gap:6px}
  .card:hover{border-color:#9b8cff}
  .card span{color:#a8a8a8;font-size:.92rem}
  footer{max-width:880px;margin:40px auto 0;padding:18px 20px 34px;
    border-top:1px solid #2a2a2a;color:#a8a8a8;font-size:.88rem}
</style>
</head>
<body>
<header>
  <a class="brand" href="/">${esc(site.name)}</a>
  <nav>
${nav}
  </nav>
</header>
<main>
  <h1 class="shine">${esc(page.heading)}</h1>
  <p class="lede">${esc(page.lede)}</p>
${page.body ? `  <p>${esc(page.body)}</p>\n` : ""}${cards ? `  <div class="cards">\n${cards}\n  </div>\n` : ""}</main>
<footer>${esc(site.name)} · free forever · built with the XTT Website Builder, powered by Pixel</footer>
</body>
</html>
`;
  }

  /* Build the whole site: plan text + files [{path, content}].
     input: {name, url, purpose, does, slugs, html} — html optional:
     pasted code becomes the home page exactly as given. */
  function buildSite(input) {
    input = input || {};
    const { url, host, valid } = normalizeUrl(input.url);
    const name = siteName(input.name, host);
    const purpose = String(input.purpose || "").trim().slice(0, 500);
    const does = String(input.does || "").trim().slice(0, 1000);
    const customHtml = String(input.html || "").trim();
    const slugs = parseSlugs(input.slugs);
    const site = { name, url, host, purpose, does };

    const pages = [{
      slug: "", title: "Home", href: "/", heading: name,
      lede: purpose || does || "Welcome.",
      body: purpose && does ? does : "",
      blurb: purpose || "Start here."
    }].concat(slugs.map(slug => {
      const title = titleize(slug.split("/").pop());
      return {
        slug, title, href: "/" + slug + "/",
        heading: title,
        lede: does ? `${title} — part of ${name}. ${does}` : `${title} — part of ${name}.`,
        body: purpose,
        blurb: `/${slug}/`
      };
    }));

    const files = pages.map((page, i) => ({
      path: page.slug ? page.slug + "/index.html" : "index.html",
      content: i === 0 && customHtml ? customHtml + "\n" : pageHtml(site, page, pages)
    }));
    if (host) files.push({ path: "CNAME", content: host + "\n" });
    files.push({
      path: "404.html",
      content: pageHtml(site,
        { slug: "404", title: "404", href: "/404.html", heading: "404",
          lede: "This page does not exist.", body: "", blurb: "" }, pages)
    });

    const isXttSub = /(^|\.)xtt\.one$/.test(host) && host !== "xtt.one";
    const plan = [
      `# ${name} — site plan`,
      "",
      `URL: ${url || "(not set yet)"}${valid ? "" : "  ⚠ check this URL"}`,
      `Purpose: ${purpose || "(not set)"}`,
      `What it does: ${does || "(not set)"}`,
      `Home page: ${customHtml ? "your pasted HTML, used exactly as given" : "generated by Pixel"}`,
      "",
      "## Pages",
      ...pages.map(p => `- ${p.href} — ${p.title}`),
      "",
      "## Files",
      ...files.map(f => `- ${f.path}`),
      "",
      "## Ship it",
      "1. Download the ZIP and unzip it.",
      "2. Put the files in a GitHub repo (main branch, root) and enable GitHub Pages.",
      host
        ? (isXttSub
          ? `3. In GoDaddy DNS add CNAME ${host.split(".")[0]} → zlx-studios.github.io (no https://, no trailing slash), then set the custom domain ${host} in Pages settings.`
          : `3. Point ${host} at GitHub Pages in DNS, then set it as the custom domain in Pages settings.`)
        : "3. Pick the URL, add a CNAME file with the hostname, and point DNS at GitHub Pages.",
      "4. Wait for the HTTPS certificate, then open the URL and click every slug.",
      "",
      "Generated by the Founder Exclusive Website Builder, powered by Pixel."
    ].join("\n");
    files.push({ path: "PLAN.md", content: plan + "\n" });

    return { name, url, host, urlValid: valid, purpose, does, slugs,
             customHtml: Boolean(customHtml), pages, files, plan };
  }

  /* ---- ZIP (store, no compression) ---- */
  const CRC_TABLE = (() => {
    const t = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c;
    }
    return t;
  })();
  function crc32(bytes) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++)
      c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  function zipFiles(files) {
    const enc = new TextEncoder();
    const chunks = [], central = [];
    let offset = 0;
    const now = new Date();
    const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) |
      Math.floor(now.getSeconds() / 2)) & 0xFFFF;
    const dosDate = (((Math.max(0, now.getFullYear() - 1980)) << 9) |
      ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
    for (const f of files) {
      const nameBytes = enc.encode(f.path);
      const data = typeof f.content === "string" ? enc.encode(f.content) : f.content;
      const crc = crc32(data);
      const local = new DataView(new ArrayBuffer(30));
      local.setUint32(0, 0x04034b50, true);
      local.setUint16(4, 20, true);            // version needed
      local.setUint16(6, 0x0800, true);        // UTF-8 filename flag
      local.setUint16(8, 0, true);             // store
      local.setUint16(10, dosTime, true);
      local.setUint16(12, dosDate, true);
      local.setUint32(14, crc, true);
      local.setUint32(18, data.length, true);
      local.setUint32(22, data.length, true);
      local.setUint16(26, nameBytes.length, true);
      chunks.push(new Uint8Array(local.buffer), nameBytes, data);

      const cen = new DataView(new ArrayBuffer(46));
      cen.setUint32(0, 0x02014b50, true);
      cen.setUint16(4, 20, true);              // version made by
      cen.setUint16(6, 20, true);
      cen.setUint16(8, 0x0800, true);
      cen.setUint16(10, 0, true);
      cen.setUint16(12, dosTime, true);
      cen.setUint16(14, dosDate, true);
      cen.setUint32(16, crc, true);
      cen.setUint32(20, data.length, true);
      cen.setUint32(24, data.length, true);
      cen.setUint16(28, nameBytes.length, true);
      cen.setUint32(42, offset, true);
      central.push(new Uint8Array(cen.buffer), nameBytes);
      offset += 30 + nameBytes.length + data.length;
    }
    const centralSize = central.reduce((n, c) => n + c.length, 0);
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true);
    end.setUint16(8, files.length, true);
    end.setUint16(10, files.length, true);
    end.setUint32(12, centralSize, true);
    end.setUint32(16, offset, true);
    const all = chunks.concat(central, [new Uint8Array(end.buffer)]);
    const total = all.reduce((n, c) => n + c.length, 0);
    const out = new Uint8Array(total);
    let pos = 0;
    for (const c of all) { out.set(c, pos); pos += c.length; }
    return out;
  }

  return { esc, slugify, parseSlugs, normalizeUrl, buildSite, zipFiles, crc32 };
});
