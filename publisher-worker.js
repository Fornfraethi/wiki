
// Fornfraethi Publisher Worker — Edition 4
// Required bindings/secrets:
//   D1 database binding: DB
//   Worker secrets: GITHUB_TOKEN, ADMIN_SETUP_TOKEN (initial admin bootstrap)
// Public origin: https://fornfraethi.github.io

const ALLOWED_ORIGIN = "https://fornfraethi.github.io";
const GH_OWNER = "Fornfraethi";
const MAIN_REPO = "wiki";
const CONTENT_REPO = "WikiPages-backend";
const BRANCH = "main";
const SESSION_DAYS = 30;
const MAX_BODY_BYTES = 18 * 1024 * 1024;

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (origin && origin !== ALLOWED_ORIGIN) return json({ success: false, error: "Origin not allowed." }, 403, origin);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(origin) });
    if (!env.DB || !env.GITHUB_TOKEN) return json({ success: false, error: "Worker is missing its DB binding or GITHUB_TOKEN secret." }, 500, origin);
    const url = new URL(request.url);
    try {
      if (request.method === "GET" && url.pathname === "/health") return json({ success: true, service: "fornfraethi-publisher", version: 4 }, 200, origin);
      if (request.method === "GET" && url.pathname === "/auth/me") {
        const user = await authenticate(request, env);
        if (!user) return json({ success: false, error: "Please sign in again." }, 401, origin);
        return json({ success: true, user: publicUser(user) }, 200, origin);
      }
      if (request.method !== "POST") return json({ success: false, error: "Method not allowed." }, 405, origin);
      if (Number(request.headers.get("Content-Length") || 0) > MAX_BODY_BYTES) return json({ success: false, error: "Request is too large." }, 413, origin);
      if (url.pathname === "/admin/bootstrap") return await bootstrapAdmin(request, env, origin);
      if (url.pathname === "/auth/salt") return await loginSalt(request, env, origin);
      if (url.pathname === "/auth/register") return await register(request, env, origin);
      if (url.pathname === "/auth/login") return await login(request, env, origin);
      if (url.pathname === "/auth/logout") return await logout(request, env, origin);
      if (url.pathname === "/publish") return await publish(request, env, origin);
      return json({ success: false, error: "Not found." }, 404, origin);
    } catch (error) {
      console.error("Publisher error:", error);
      return json({ success: false, error: error && error.publicMessage ? error.publicMessage : "The server could not complete that request." }, error && error.status || 500, origin);
    }
  }
};

function corsHeaders(origin) {
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Setup-Token",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
  if (origin === ALLOWED_ORIGIN) headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN;
  return headers;
}

function json(data, status = 200, origin = "") {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...corsHeaders(origin) } });
}

function fail(message, status = 400) {
  const e = new Error(message);
  e.status = status;
  e.publicMessage = message;
  throw e;
}

async function readJson(request) {
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) fail("Request is too large.", 413);
  try { return JSON.parse(text); } catch { fail("Invalid JSON request."); }
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function toB64(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function fromB64(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", typeof value === "string" ? new TextEncoder().encode(value) : value));
}

// Publishing passwords are stretched in the browser with PBKDF2-SHA-256.
// The Worker stores and compares the 32-byte derived verifier; it does not
// run PBKDF2, avoiding Cloudflare's per-operation iteration ceiling.

function validCredentialBytes(value, expectedLength) {
  if (typeof value !== "string" || value.length > 128) return false;
  try {
    const bytes = fromB64(value);
    return bytes.length === expectedLength && toB64(bytes) === value;
  } catch {
    return false;
  }
}

function equalText(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function publicUser(user) {
  return { id: user.id, username: user.username, role: user.role };
}

function newId() {
  return toB64(randomBytes(18)).replace(/[+/=]/g, "").slice(0, 24);
}

function bearer(request) {
  const value = request.headers.get("Authorization") || "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
}

async function createSession(env, user) {
  const token = toB64(randomBytes(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  const tokenHash = toB64(await sha256(token));
  const now = Math.floor(Date.now() / 1000);
  const expires = now + SESSION_DAYS * 86400;
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)").bind(tokenHash, user.id, now, expires).run();
  return { token, expiresAt: expires };
}

async function authenticate(request, env) {
  const token = bearer(request);
  if (!token || token.length > 200) return null;
  const tokenHash = toB64(await sha256(token));
  const now = Math.floor(Date.now() / 1000);
  return await env.DB.prepare("SELECT users.id, users.username, users.role FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ? LIMIT 1").bind(tokenHash, now).first();
}

async function rateLimit(request, env, action, limit = 10) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = toB64(await sha256(action + ":" + ip));
  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - (now % 900);
  const result = await env.DB.prepare("INSERT INTO auth_rate_limits (bucket, window_start, attempts) VALUES (?, ?, 1) ON CONFLICT(bucket) DO UPDATE SET attempts = CASE WHEN auth_rate_limits.window_start < excluded.window_start THEN 1 ELSE auth_rate_limits.attempts + 1 END, window_start = CASE WHEN auth_rate_limits.window_start < excluded.window_start THEN excluded.window_start ELSE auth_rate_limits.window_start END RETURNING attempts").bind(key, windowStart).first();
  if (result && result.attempts > limit) fail("Too many attempts. Please wait 15 minutes and try again.", 429);
}

function validUsername(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{3,24}$/.test(value);
}

async function issueAuthResponse(user, env, origin) {
  const session = await createSession(env, user);
  return json({ success: true, token: session.token, expiresAt: session.expiresAt, user: publicUser(user) }, 200, origin);
}

async function register(request, env, origin) {
  await rateLimit(request, env, "register", 6);
  const body = await readJson(request);
  if (!validUsername(body.username)) fail("Use a username with 3–24 letters, numbers, underscores or hyphens.");
  if (body.username.toLowerCase() === "fornfraethi") fail("That username is reserved for the site administrator.", 409);
  if (!validCredentialBytes(body.salt, 16) || !validCredentialBytes(body.verifier, 32)) fail("The browser could not prepare the password securely. Please try again.");
  const user = { id: newId(), username: body.username, role: "publisher" };
  try {
    await env.DB.prepare("INSERT INTO users (id, username, username_key, password_salt, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, 'publisher', ?)").bind(user.id, user.username, user.username.toLowerCase(), body.salt, body.verifier, Math.floor(Date.now() / 1000)).run();
  } catch (error) {
    if (String(error).toLowerCase().includes("unique")) fail("That username is already taken.", 409);
    throw error;
  }
  return issueAuthResponse(user, env, origin);
}

async function loginSalt(request, env, origin) {
  await rateLimit(request, env, "login-salt", 10);
  const body = await readJson(request);
  if (!validUsername(body.username)) fail("Enter a valid username.");
  const user = await env.DB.prepare("SELECT password_salt FROM users WHERE username_key = ? LIMIT 1").bind(body.username.toLowerCase()).first();
  return json({ success: true, salt: user ? user.password_salt : toB64(randomBytes(16)) }, 200, origin);
}

async function login(request, env, origin) {
  await rateLimit(request, env, "login", 10);
  const body = await readJson(request);
  if (!validUsername(body.username) || !validCredentialBytes(body.verifier, 32)) fail("Incorrect username or password.", 401);
  const user = await env.DB.prepare("SELECT id, username, role, password_hash FROM users WHERE username_key = ? LIMIT 1").bind(body.username.toLowerCase()).first();
  if (!user || !equalText(body.verifier, user.password_hash)) fail("Incorrect username or password.", 401);
  return issueAuthResponse(user, env, origin);
}

async function bootstrapAdmin(request, env, origin) {
  if (!env.ADMIN_SETUP_TOKEN) fail("ADMIN_SETUP_TOKEN is not configured on the Worker.", 503);
  await rateLimit(request, env, "admin-bootstrap", 5);
  const supplied = request.headers.get("X-Admin-Setup-Token") || "";
  if (!equalText(supplied, env.ADMIN_SETUP_TOKEN)) fail("The one-time administrator setup token is incorrect.", 403);
  const existing = await env.DB.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").first();
  if (existing) fail("The administrator account has already been created. Use normal sign-in.", 409);
  const body = await readJson(request);
  if (!validCredentialBytes(body.salt, 16) || !validCredentialBytes(body.verifier, 32)) fail("The browser could not prepare the administrator password securely. Please try again.");
  const user = { id: newId(), username: "Fornfraethi", role: "admin" };
  try {
    await env.DB.prepare("INSERT INTO users (id, username, username_key, password_salt, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, 'admin', ?)").bind(user.id, user.username, "fornfraethi", body.salt, body.verifier, Math.floor(Date.now() / 1000)).run();
  } catch (error) {
    fail("Could not create the administrator account. Check that the database is empty and try again.", 409);
  }
  return issueAuthResponse(user, env, origin);
}

async function logout(request, env, origin) {
  const token = bearer(request);
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(toB64(await sha256(token))).run();
  return json({ success: true }, 200, origin);
}

function slugify(value) {
  return String(value || "").normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 70);
}

function safeImageId(value) {
  return /^[A-Za-z0-9_-]{1,100}$/.test(value);
}

function utf8Base64(value) {
  return toB64(new TextEncoder().encode(value));
}

function parseDataUrl(value, allowed) {
  if (typeof value !== "string") fail("An uploaded asset is invalid.");
  const match = value.match(/^data:([a-zA-Z0-9.+-]+\/[a-zA-Z0-9.+-]+);base64,((?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)$/);
  if (!match || !match[2] || !allowed.includes(match[1])) fail("An uploaded asset has an unsupported file type.");
  const bytes = fromB64(match[2]);
  if (toB64(bytes) !== match[2]) fail("An uploaded asset contains invalid Base64 data.");
  return { mime: match[1], base64: match[2], bytes: bytes.length, data: bytes };
}

function startsWithBytes(bytes, signature) {
  return signature.every((value, index) => bytes[index] === value);
}

function startsWithText(bytes, offset, value) {
  return Array.from(value).every((character, index) => bytes[offset + index] === character.charCodeAt(0));
}

function validImageSignature(bytes, mime) {
  if (mime === "image/png") return startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (mime === "image/jpeg") return startsWithBytes(bytes, [0xff, 0xd8, 0xff]);
  if (mime === "image/webp") return startsWithText(bytes, 0, "RIFF") && startsWithText(bytes, 8, "WEBP");
  return false;
}

function validFontSignature(bytes, extension) {
  if (extension === "ttf") return startsWithBytes(bytes, [0x00, 0x01, 0x00, 0x00]) || startsWithText(bytes, 0, "true");
  if (extension === "otf") return startsWithText(bytes, 0, "OTTO");
  if (extension === "woff") return startsWithText(bytes, 0, "wOFF");
  if (extension === "woff2") return startsWithText(bytes, 0, "wOF2");
  return false;
}

async function githubRequest(method, repo, path, body, env) {
  const [filePath, query] = path.split("?", 2);
  const url = `https://api.github.com/repos/${GH_OWNER}/${repo}/contents/${filePath.split("/").map(encodeURIComponent).join("/")}${query ? "?" + query : ""}`;
  const headers = { "Accept": "application/vnd.github+json", "Authorization": `Bearer ${env.GITHUB_TOKEN}`, "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Fornfraethi-Publisher" };
  const response = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    console.error("GitHub API error", response.status, data && data.message);
    fail(`GitHub could not access a publishing file (HTTP ${response.status}). Check the token's Contents read/write permission and the repository branch.`, response.status === 404 ? 404 : 502);
  }
  return data;
}

async function gitBlobSha(contentBase64) {
  const bytes = fromB64(contentBase64);
  const prefix = new TextEncoder().encode(`blob ${bytes.length}\0`);
  const objectBytes = new Uint8Array(prefix.length + bytes.length);
  objectBytes.set(prefix, 0);
  objectBytes.set(bytes, prefix.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", objectBytes));
  return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function putRepoFile(repo, path, contentBase64, message, env) {
  let sha;
  try {
    const existing = await githubRequest("GET", repo, path + "?ref=" + BRANCH, null, env);
    sha = existing.sha;
    if (sha && sha === await gitBlobSha(contentBase64)) return;
  } catch (error) {
    if (!(error && error.status === 404)) throw error;
  }
  const body = { message, content: contentBase64, branch: BRANCH };
  if (sha) body.sha = sha;
  await githubRequest("PUT", repo, path, body, env);
}

function viewerHtml(slug) {
  const dataUrl = `https://raw.githubusercontent.com/${GH_OWNER}/${CONTENT_REPO}/${BRANCH}/${slug}/index.json`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Fornfraethi Wiki</title>
<script
data-goatcounter="https://goat4o4.goatcounter.com/count"
async
src="https://gc.zgo.at/count.js">
</script>
<style>@font-face{font-family:OSPixelSans;src:url("https://fornfraethi.github.io/wiki/OSPixelSans.ttf") format("truetype")} :root{--bg:#080f20;--panel:#101d35;--panel2:#172746;--border:#42618e;--text:#e2edff;--muted:#91a9cc;--accent:#82b8ff;--accent2:#b6d5ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:25px/1.7 "OSPixelSans",monospace}header{padding:18px;border-bottom:3px solid var(--border);background:#0c1730}h1{font-size:25px;color:var(--accent2);margin:0} .layout{display:grid;grid-template-columns:260px 1fr;min-height:calc(100vh - 75px)}aside{padding:16px;background:var(--panel);border-right:3px solid var(--border)}main{padding:22px;min-width:0}.panel{background:var(--panel);border:3px solid var(--border);border-radius:12px;padding:18px}button{font:inherit;background:var(--panel2);color:var(--text);border:2px solid var(--border);border-radius:8px;padding:7px 10px;cursor:pointer;width:100%;text-align:left;margin:3px 0}.active{border-color:var(--accent);background:#294873}#content{overflow-wrap:anywhere;white-space:pre-wrap}a{color:var(--accent)}figure{margin:18px 0}img{max-width:100%;max-height:750px;height:auto;width:auto;border:2px solid var(--border);border-radius:8px}figcaption{font-size:15px;color:var(--muted)}.muted{color:var(--muted);font-size:14px}@media(max-width:700px){.layout{grid-template-columns:1fr}aside{border-right:0;border-bottom:3px solid var(--border)}main{padding:12px}}</style></head>
<body><header>
<h1 id="wikiName">Fornfraethi Wiki</h1>
<div class="muted">Published with Fornfraethi</div>
<div class="muted">
<a href="https://github.com/Fornfraethi/wiki">Source Code</a> ·
<a href="https://github.com/Fornfraethi/wiki/blob/main/LICENSE">AGPL-3.0-only Licence</a> ·
<a href="https://github.com/Fornfraethi/wiki/blob/main/THIRD_PARTY_NOTICES.md">Third-Party Notices</a>
</div>
<div class="muted" style="margin-top:10px;line-height:1.7;">
  Copyright &copy; 2026 Fornfraethi contributors.<br>
  Fornfraethi software is licensed under AGPL-3.0-only.
  You may copy, modify and redistribute it under the terms of that licence.
  This software is provided without warranty.<br>
  Wiki content belongs to its respective publishers and is not automatically licensed under AGPL.
</div>
</header>
<div class="layout"><aside><input id="search" placeholder="Search pages" style="width:100%;padding:9px;margin-bottom:10px"><nav id="nav"></nav></aside><main><article class="panel"><h2 id="title">Loading…</h2><div id="content"></div></article></main></div>
<script>
const DATA_URL=${JSON.stringify(dataUrl)};let data=null;let current=null;
const themes={midnight:['#080f20','#101d35','#172746','#42618e','#e2edff','#91a9cc','#82b8ff','#b6d5ff'],parchment:['#f2e7ce','#e7d8b8','#d8c49b','#9c8055','#392b1b','#756044','#76502c','#4d351f'],forest:['#0b1c17','#142b22','#1e3b2e','#547b60','#e0f0df','#a1c0a3','#8bd39a','#c0edc4'],slate:['#15191f','#222a35','#303b49','#667789','#edf2f7','#aab8c7','#9cc8f5','#d2e6fb']};
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

// FIXED: These regexes need double backslashes because this JavaScript
// is nested inside the Worker's outer template literal.
function renderText(raw) {
  let s = esc(raw);
  s = s.replace(/\\[\\[(.+?)\\]\\]/g, (_, n) => '<a href="#" data-page="' + esc(n) + '">' + esc(n) + '</a>');
  s = s.replace(/\\*\\*(.+?)\\*\\*/g, '<strong>$1</strong>');
  s = s.replace(/\\{\\{image:([A-Za-z0-9_-]+)\\}\\}/g, (_, id) => {
    const im = data.images && data.images[id];
    return im ? '<figure><img loading="lazy" src="https://raw.githubusercontent.com/${GH_OWNER}/${CONTENT_REPO}/${BRANCH}/' + esc(im.path) + '" alt="' + esc(im.name || 'Image') + '"><figcaption>' + esc(im.name || '') + '</figcaption></figure>' : '';
  });
  return s.replace(/\\n/g, '<br>');
}

function show(name) {
  const p = data.pages.find(x => x.title === name);
  if (!p) return;
  current = name;
  document.getElementById('title').textContent = p.title;
  document.getElementById('content').innerHTML = renderText(p.content);
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('active', b.dataset.page === name));
}

function drawNav(filter = '') {
  const nav = document.getElementById('nav');
  nav.innerHTML = '';
  data.pages.filter(p => p.title.toLowerCase().includes(filter.toLowerCase())).forEach(p => {
    const b = document.createElement('button');
    b.textContent = p.title;
    b.dataset.page = p.title;
    b.className = p.title === current ? 'active' : '';
    b.onclick = () => show(p.title);
    nav.appendChild(b);
  });
}

document.getElementById('content').addEventListener('click', e => {
  const a = e.target.closest('[data-page]');
  if (a) {
    e.preventDefault();
    show(a.dataset.page);
  }
});

document.getElementById('search').addEventListener('input', e => drawNav(e.target.value));

fetch(DATA_URL, { cache: 'no-store' }).then(r => {
  if (!r.ok) throw new Error('Could not load wiki content (' + r.status + ').');
  return r.json();
}).then(d => {
  data = d;
  document.title = d.wikiName;
  document.getElementById('wikiName').textContent = d.wikiName;
  const a = d.appearance || {};
  const c = themes[a.theme] || themes.midnight;
  ['--bg','--panel','--panel2','--border','--text','--muted','--accent','--accent2'].forEach((k,i) => document.documentElement.style.setProperty(k,c[i]));
  document.body.style.fontSize = Math.max(14, Math.min(32, Number(a.fontSize) || 25)) + 'px';
  if (d.customFont && d.customFont.path) {
    const f = document.createElement('style');
    f.textContent = '@font-face{font-family:WikiCustom;src:url("https://raw.githubusercontent.com/${GH_OWNER}/${CONTENT_REPO}/${BRANCH}/' + d.customFont.path.replace(/[^A-Za-z0-9_./-]/g, '') + '")}';
    document.head.appendChild(f);
  }
  const allowedFonts = ['Arial','Georgia','Verdana','Trebuchet MS','Courier New'];
  document.body.style.fontFamily = (a.fontFamily === 'custom' && d.customFont ? 'WikiCustom' : (allowedFonts.includes(a.fontFamily) ? a.fontFamily : 'OSPixelSans')) + ',monospace';
  drawNav();
  if (d.pages.length) show(d.pages[0].title);
  else document.getElementById('title').textContent = 'No published pages';
}).catch(e => {
  document.getElementById('title').textContent = 'Wiki unavailable';
  document.getElementById('content').textContent = e.message;
});
</script></body></html>`;
}

async function publish(request, env, origin) {
  const user = await authenticate(request, env);
  if (!user) return json({ success: false, error: "Please sign in before publishing." }, 401, origin);
  await rateLimit(request, env, "publish:" + user.id, 10);
  const body = await readJson(request);
  if (typeof body.wikiName !== "string" || !body.wikiName.trim() || body.wikiName.length > 100) fail("Give this wiki a name (maximum 100 characters).");
  if (!Array.isArray(body.pages) || body.pages.length < 1 || body.pages.length > 500) fail("Select between 1 and 500 pages to publish.");
  for (const p of body.pages) if (!p || typeof p.title !== "string" || typeof p.content !== "string" || p.title.length > 200 || p.content.length > 500000) fail("A page is invalid or too large.");
  const slug = slugify(body.wikiName);
  if (!slug) fail("That wiki name cannot be used as a web address.");
  if (slug === "fornfraethi" && user.role !== "admin") fail("The Fornfraethi wiki is reserved for the administrator.", 403);
  if (slug !== "fornfraethi" && user.role === "admin") { /* Admin may own additional wikis too. */ }

  // Claim the slug once. A later publisher cannot take over an existing wiki.
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare("INSERT INTO wikis (slug, owner_id, wiki_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(slug) DO NOTHING").bind(slug, user.id, body.wikiName.trim(), now, now).run();
  const record = await env.DB.prepare("SELECT owner_id FROM wikis WHERE slug = ? LIMIT 1").bind(slug).first();
  if (!record || (record.owner_id !== user.id && user.role !== "admin")) fail("That wiki address is already owned by another publisher. Choose a different wiki name.", 403);
  await env.DB.prepare("UPDATE wikis SET wiki_name = ?, updated_at = ? WHERE slug = ?").bind(body.wikiName.trim(), now, slug).run();

  const imageMap = {};
  const imageEntries = Object.entries(body.images && typeof body.images === "object" ? body.images : {});
  if (imageEntries.length > 100) fail("A publish can include at most 100 images.");
  for (const [id, image] of imageEntries) {
    if (!safeImageId(id) || !image || typeof image.name !== "string") continue;
    const parsed = parseDataUrl(image.data, ["image/jpeg", "image/png", "image/webp"]);
    if (!validImageSignature(parsed.data, parsed.mime)) fail("An image file does not match its declared format.");
    if (parsed.bytes > 6 * 1024 * 1024) fail("An image is larger than 6 MB after compression.");
    const ext = parsed.mime === "image/png" ? "png" : parsed.mime === "image/webp" ? "webp" : "jpg";
    const path = `${slug}/images/${id}.${ext}`;
    await putRepoFile(CONTENT_REPO, path, parsed.base64, `Publish ${body.wikiName}: image ${id}`, env);
    imageMap[id] = { name: image.name.slice(0, 200), path, mime: parsed.mime };
  }

  let customFont = null;
  if (body.customFont && typeof body.customFont.name === "string") {
    const parsed = parseDataUrl(body.customFont.data, ["font/ttf", "font/otf", "font/woff", "font/woff2", "application/octet-stream"]);
    if (parsed.bytes > 3 * 1024 * 1024) fail("The custom font is larger than 3 MB.");
    const extMatch = body.customFont.name.toLowerCase().match(/\.(ttf|otf|woff2?)$/);
    if (!extMatch) fail("The custom font filename must end in .ttf, .otf, .woff or .woff2.");
    if (!validFontSignature(parsed.data, extMatch[1])) fail("The font file does not match its filename extension.");
    const path = `${slug}/fonts/custom.${extMatch[1]}`;
    await putRepoFile(CONTENT_REPO, path, parsed.base64, `Publish ${body.wikiName}: custom font`, env);
    customFont = { name: body.customFont.name.slice(0, 200), path };
  }

  const published = {
    format: "fornfraethi-public-wiki",
    version: 1,
    wikiName: body.wikiName.trim(),
    slug,
    publishedAt: new Date().toISOString(),
    pages: body.pages.map(p => ({ title: p.title, content: p.content })),
    images: imageMap,
    appearance: {
      theme: ["midnight", "parchment", "forest", "slate"].includes(body.appearance && body.appearance.theme) ? body.appearance.theme : "midnight",
      fontFamily: typeof (body.appearance && body.appearance.fontFamily) === "string" ? body.appearance.fontFamily.slice(0, 40) : "OSPixelSans",
      fontSize: Math.max(14, Math.min(32, Number(body.appearance && body.appearance.fontSize) || 25))
    },
    customFont
  };

  await putRepoFile(CONTENT_REPO, `${slug}/index.json`, utf8Base64(JSON.stringify(published, null, 2)), `Publish ${body.wikiName}: wiki content`, env);
  const entry = viewerHtml(slug);
  await putRepoFile(MAIN_REPO, `public/${slug}/index.html`, utf8Base64(entry), `Publish ${body.wikiName}: public entry page`, env);
  return json({ success: true, slug, pageCount: published.pages.length, publicUrl: `https://${GH_OWNER.toLowerCase()}.github.io/${MAIN_REPO}/public/${slug}/` }, 200, origin);
}
