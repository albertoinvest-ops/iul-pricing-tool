// ============================================================
// Providence Financial Advisors — Underwriting Desk
// Netlify Serverless Function — handles all auth, users, data
//
// REQUIRED ENVIRONMENT VARIABLES (Netlify dashboard → Site config → Env vars):
//   ANTHROPIC_API_KEY  — your Anthropic key
//   JWT_SECRET         — any random 32+ character string
//
// FIRST-TIME SETUP:
//   After deploying, visit https://your-site.netlify.app/setup
//   to create your first admin account.
// ============================================================

import { getStore } from "@netlify/blobs";

const CORS = {
  "Access-Control-Allow-Origin":  "*",
  "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...CORS }
  });
}

function store() {
  return getStore({ name: "uwdesk", consistency: "strong" });
}

// ── Crypto ───────────────────────────────────────────────────

async function hashPassword(password, salt) {
  const enc  = new TextEncoder();
  const key  = await crypto.subtle.importKey("raw", enc.encode(password), { name: "PBKDF2" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return btoa(String.fromCharCode(...new Uint8Array(bits)));
}

function randomToken() {
  return crypto.randomUUID().replace(/-/g,"") + crypto.randomUUID().replace(/-/g,"");
}

function checkPasswordStrength(password) {
  if (!password || password.length < 12)    return "Password must be at least 12 characters.";
  if (!/[A-Z]/.test(password))              return "Password must contain at least one uppercase letter.";
  if (!/[a-z]/.test(password))              return "Password must contain at least one lowercase letter.";
  if (!/[0-9]/.test(password))              return "Password must contain at least one number.";
  if (!/[!@#$%^&*()\-_=+\[\]{}|;:'",.<>?\/\\~`]/.test(password))
    return "Password must contain at least one special character (!@#$%^&* etc.).";
  return null;
}

// ── JWT ──────────────────────────────────────────────────────

async function signJwt(payload, secret) {
  const header = btoa(JSON.stringify({ alg: "HS256", typ: "JWT" })).replace(/=/g,"");
  const body   = btoa(JSON.stringify(payload)).replace(/=/g,"");
  const msg    = header + "." + body;
  const key    = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig    = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  const s64    = btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
  return msg + "." + s64;
}

async function verifyJwt(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const msg    = parts[0] + "." + parts[1];
    const sigRaw = Uint8Array.from(atob(parts[2].replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
    const key    = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const ok     = await crypto.subtle.verify("HMAC", key, sigRaw, new TextEncoder().encode(msg));
    if (!ok) return null;
    const p = JSON.parse(atob(parts[1]));
    if (p.exp && Date.now() / 1000 > p.exp) return null;
    return p;
  } catch { return null; }
}

// ── Auth middleware ───────────────────────────────────────────

async function requireAuth(request) {
  const token = (request.headers.get("Authorization") || "").replace("Bearer ", "").trim();
  if (!token) return null;
  const JWT_SECRET = process.env.JWT_SECRET;
  if (!JWT_SECRET) return null;
  const p = await verifyJwt(token, JWT_SECRET);
  if (!p) return null;
  const db = store();
  const session = await db.get("session:" + p.sid);
  if (!session) return null;
  return p;
}

async function requireAdmin(request) {
  const user = await requireAuth(request);
  return (user && user.role === "admin") ? user : null;
}

// ── Setup page HTML ───────────────────────────────────────────

const SETUP_HTML = `<!DOCTYPE html><html><head><meta charset=UTF-8><title>UW Desk Setup</title>
<style>*{box-sizing:border-box}body{font-family:sans-serif;max-width:420px;margin:60px auto;padding:24px;background:#f9f9f9}
h2{margin:0 0 6px}p{color:#555;font-size:14px;margin:0 0 24px}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 4px}
small{color:#888;font-size:12px;display:block;margin-top:3px}
input{width:100%;padding:10px;font-size:14px;border:1px solid #ccc;border-radius:6px}
button{margin-top:18px;width:100%;padding:12px;background:#1c3550;color:#fff;border:none;border-radius:6px;font-size:15px;cursor:pointer}
#msg{margin-top:14px;padding:10px;border-radius:6px;font-size:14px;display:none}
.ok{background:#d4edda;color:#155724}.err{background:#f8d7da;color:#721c24}</style></head>
<body>
<h2>Providence UW Desk — Setup</h2>
<p>Create the first admin account. This page disappears after setup.</p>
<form id=f>
  <label>Full name</label><input name=name placeholder="Your name" required>
  <label>Email</label><input name=email type=email placeholder="you@example.com" required>
  <label>Password
    <small>Min 12 chars · uppercase · lowercase · number · special character</small>
  </label>
  <input name=password type=password required>
  <button type=submit>Create admin account</button>
</form>
<div id=msg></div>
<script>
document.getElementById('f').onsubmit=async function(e){
  e.preventDefault();
  var d=Object.fromEntries(new FormData(e.target));
  var r=await fetch('/auth/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});
  var j=await r.json();
  var m=document.getElementById('msg');
  m.style.display='block';
  m.className=j.ok?'ok':'err';
  m.textContent=j.ok?'✓ Done! Go to your site URL and log in.':'Error: '+(j.error||'unknown');
};
</script></body></html>`;

// ── Main handler ──────────────────────────────────────────────

export default async (request, context) => {
  const url  = new URL(request.url);
  const path = url.pathname;
  const db   = store();
  const JWT_SECRET = process.env.JWT_SECRET || "";

  if (request.method === "OPTIONS") return new Response(null, { headers: CORS });

  // ── Emergency reset — wipes all users and sessions so /setup works again ──
  if (path === "/reset-setup" && request.method === "GET") {
    const keys = await db.list();
    await Promise.all(keys.blobs.map(k => db.delete(k.key)));
    return new Response("<p style='font-family:sans-serif;padding:40px'>✓ All data cleared. <a href='/setup'>Go to setup</a> to create your admin account.</p>", { headers: {"Content-Type":"text/html"} });
  }

  // ── First-time setup ────────────────────────────────────────
  if (path === "/setup" && request.method === "GET") {
    const existing = await db.list({ prefix: "user:" });
    if (existing.blobs.length > 0)
      return new Response("<p style='font-family:sans-serif;padding:40px'>Setup already complete.</p>", { headers: {"Content-Type":"text/html"} });
    return new Response(SETUP_HTML, { headers: {"Content-Type":"text/html"} });
  }

  if (path === "/auth/setup" && request.method === "POST") {
    const existing = await db.list({ prefix: "user:" });
    if (existing.blobs.length > 0) return jsonRes({ error: "Already set up" }, 403);
    const { name, email, password } = await request.json();
    const pwErr = checkPasswordStrength(password);
    if (!name || !email) return jsonRes({ error: "All fields required" }, 400);
    if (pwErr) return jsonRes({ error: pwErr }, 400);
    const salt = randomToken().slice(0, 16);
    const hash = await hashPassword(password, salt);
    await db.setJSON("user:" + email.toLowerCase(), { name, email: email.toLowerCase(), hash, salt, role: "admin", active: true, created: Date.now() });
    return jsonRes({ ok: true });
  }

  // ── Login ───────────────────────────────────────────────────
  if (path === "/auth/login" && request.method === "POST") {
    const { email, password } = await request.json();
    if (!email || !password) return jsonRes({ error: "Email and password required" }, 400);
    const user = await db.getJSON("user:" + email.toLowerCase());
    if (!user) return jsonRes({ error: "Invalid email or password" }, 401);
    if (!user.active) return jsonRes({ error: "Account disabled — contact your administrator" }, 403);
    const hash = await hashPassword(password, user.salt);
    if (hash !== user.hash) return jsonRes({ error: "Invalid email or password" }, 401);
    const sid = randomToken().slice(0, 32);
    const exp = Math.floor(Date.now() / 1000) + 8 * 3600;
    await db.set("session:" + sid, "1", { metadata: { exp } });
    const token = await signJwt({ email: user.email, name: user.name, role: user.role, sid, exp }, JWT_SECRET);
    return jsonRes({ ok: true, token, name: user.name, email: user.email, role: user.role });
  }

  // ── Logout ───────────────────────────────────────────────────
  if (path === "/auth/logout" && request.method === "POST") {
    const p = await requireAuth(request);
    if (p) await db.delete("session:" + p.sid);
    return jsonRes({ ok: true });
  }

  // ── Admin: list users ────────────────────────────────────────
  if (path === "/admin/users" && request.method === "GET") {
    if (!await requireAdmin(request)) return jsonRes({ error: "Forbidden" }, 403);
    const keys = await db.list({ prefix: "user:" });
    const users = await Promise.all(keys.blobs.map(async k => {
      const u = await db.getJSON(k.key);
      return { name: u.name, email: u.email, role: u.role, active: u.active };
    }));
    return jsonRes({ users });
  }

  // ── Admin: create user ───────────────────────────────────────
  if (path === "/admin/users" && request.method === "POST") {
    if (!await requireAdmin(request)) return jsonRes({ error: "Forbidden" }, 403);
    const { name, email, password, role } = await request.json();
    const pwErr = checkPasswordStrength(password);
    if (!name || !email) return jsonRes({ error: "All fields required" }, 400);
    if (pwErr) return jsonRes({ error: pwErr }, 400);
    if (await db.getJSON("user:" + email.toLowerCase())) return jsonRes({ error: "Email already in use" }, 409);
    const salt = randomToken().slice(0, 16);
    const hash = await hashPassword(password, salt);
    await db.setJSON("user:" + email.toLowerCase(), { name, email: email.toLowerCase(), hash, salt, role: role || "agent", active: true, created: Date.now() });
    return jsonRes({ ok: true });
  }

  // ── Admin: update user ───────────────────────────────────────
  if (path.startsWith("/admin/users/") && request.method === "PATCH") {
    if (!await requireAdmin(request)) return jsonRes({ error: "Forbidden" }, 403);
    const targetEmail = decodeURIComponent(path.replace("/admin/users/", ""));
    const user = await db.getJSON("user:" + targetEmail);
    if (!user) return jsonRes({ error: "User not found" }, 404);
    const updates = await request.json();
    if (updates.active !== undefined) user.active = updates.active;
    if (updates.password) {
      const pwErr = checkPasswordStrength(updates.password);
      if (pwErr) return jsonRes({ error: pwErr }, 400);
      user.salt = randomToken().slice(0, 16);
      user.hash = await hashPassword(updates.password, user.salt);
    }
    await db.setJSON("user:" + targetEmail, user);
    return jsonRes({ ok: true });
  }

  // ── Admin: delete user ───────────────────────────────────────
  if (path.startsWith("/admin/users/") && request.method === "DELETE") {
    if (!await requireAdmin(request)) return jsonRes({ error: "Forbidden" }, 403);
    await db.delete("user:" + decodeURIComponent(path.replace("/admin/users/", "")));
    return jsonRes({ ok: true });
  }

  // ── Carrier library ──────────────────────────────────────────
  if (path === "/api/carriers") {
    if (!await requireAuth(request)) return jsonRes({ error: "Not authenticated" }, 401);
    if (request.method === "GET") {
      const carriers = await db.getJSON("shared_carriers");
      return jsonRes({ carriers: carriers || [] });
    }
    if (request.method === "PUT") {
      const body = await request.json();
      await db.setJSON("shared_carriers", body.carriers || []);
      return jsonRes({ ok: true });
    }
  }

  // ── Policy CRM ───────────────────────────────────────────────
  if (path === "/api/policies") {
    if (!await requireAuth(request)) return jsonRes({ error: "Not authenticated" }, 401);
    if (request.method === "GET") {
      const policies = await db.getJSON("shared_policies");
      return jsonRes({ policies: policies || [] });
    }
    if (request.method === "PUT") {
      const body = await request.json();
      await db.setJSON("shared_policies", body.policies || []);
      return jsonRes({ ok: true });
    }
  }

  // ── Submission counts ────────────────────────────────────────
  if (path === "/api/submission-counts") {
    if (!await requireAuth(request)) return jsonRes({ error: "Not authenticated" }, 401);
    if (request.method === "GET") {
      const counts = await db.getJSON("submission_counts");
      return jsonRes({ counts: counts || {} });
    }
    if (request.method === "PUT") {
      const body = await request.json();
      await db.setJSON("submission_counts", body.counts || {});
      return jsonRes({ ok: true });
    }
  }

  // ── AI proxy ─────────────────────────────────────────────────
  if (path === "/api/evaluate" && request.method === "POST") {
    if (!await requireAuth(request)) return jsonRes({ error: "Not authenticated" }, 401);
    const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
    if (!ANTHROPIC_API_KEY) return jsonRes({ error: { message: "ANTHROPIC_API_KEY not configured in Netlify env vars" } }, 500);
    const body = await request.text();
    const up   = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01" },
      body
    });
    return new Response(await up.text(), { status: up.status, headers: { "Content-Type": "application/json", ...CORS } });
  }

  return new Response("Not found", { status: 404, headers: CORS });
};
