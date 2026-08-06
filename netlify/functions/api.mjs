import { getStore } from "@netlify/blobs";

const CORS = {
  "Access-Control-Allow-Origin":  "*",
  "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status, headers: { "Content-Type": "application/json", ...CORS }
  });
}

// ── Storage helpers (correct Netlify Blobs API) ───────────────
function db() {
  return getStore({ name: "uwdesk", consistency: "strong" });
}
async function dbGet(key) {
  try { const v = await db().get(key); return v ? JSON.parse(v) : null; }
  catch { return null; }
}
async function dbSet(key, value) {
  await db().set(key, JSON.stringify(value));
}
async function dbDel(key) {
  await db().delete(key);
}
async function dbList(prefix) {
  const r = await db().list({ prefix });
  return r.blobs || [];
}

// ── Password hashing (SHA-256, works in all Netlify runtimes) ──
async function hashPassword(password, salt) {
  const enc  = new TextEncoder();
  const data = enc.encode(salt + "::" + password);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2,"0")).join("");
}

function randomToken() {
  return crypto.randomUUID().replace(/-/g,"") + crypto.randomUUID().replace(/-/g,"");
}

function checkPassword(pw) {
  if (!pw || pw.length < 8)     return "Password must be at least 8 characters.";
  if (!/[A-Z]/.test(pw))        return "Must include an uppercase letter.";
  if (!/[a-z]/.test(pw))        return "Must include a lowercase letter.";
  if (!/[0-9]/.test(pw))        return "Must include a number.";
  return null;
}

// ── JWT ───────────────────────────────────────────────────────
async function signJwt(payload, secret) {
  const header = btoa(JSON.stringify({ alg:"HS256", typ:"JWT" })).replace(/=/g,"");
  const body   = btoa(JSON.stringify(payload)).replace(/=/g,"");
  const msg    = header + "." + body;
  const key    = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name:"HMAC", hash:"SHA-256" }, false, ["sign"]);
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
    const key    = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name:"HMAC", hash:"SHA-256" }, false, ["verify"]);
    const ok     = await crypto.subtle.verify("HMAC", key, sigRaw, new TextEncoder().encode(msg));
    if (!ok) return null;
    const p = JSON.parse(atob(parts[1]));
    if (p.exp && Date.now()/1000 > p.exp) return null;
    return p;
  } catch { return null; }
}

async function requireAuth(request) {
  const token = (request.headers.get("Authorization")||"").replace("Bearer ","").trim();
  if (!token) return null;
  const secret = process.env.JWT_SECRET;
  if (!secret) return null;
  const p = await verifyJwt(token, secret);
  if (!p) return null;
  const session = await dbGet("session:" + p.sid);
  if (!session) return null;
  return p;
}

async function requireAdmin(request) {
  const u = await requireAuth(request);
  return (u && u.role === "admin") ? u : null;
}

// ── Setup page ────────────────────────────────────────────────
const SETUP_HTML = `<!DOCTYPE html><html><head><meta charset=UTF-8><title>Setup</title>
<style>body{font-family:sans-serif;max-width:420px;margin:60px auto;padding:24px}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 4px}
input{width:100%;padding:10px;font-size:14px;border:1px solid #ccc;border-radius:6px;box-sizing:border-box}
button{margin-top:18px;width:100%;padding:12px;background:#1c3550;color:#fff;border:none;border-radius:6px;font-size:15px;cursor:pointer}
#msg{margin-top:14px;padding:10px;border-radius:6px;font-size:14px;display:none}
.ok{background:#d4edda;color:#155724}.err{background:#f8d7da;color:#721c24}</style></head>
<body><h2>Providence UW Desk — Setup</h2>
<p style="color:#555;font-size:14px">Create the admin account. Page disappears after first use.</p>
<form id=f>
  <label>Full name</label><input name=name placeholder="Your name" required>
  <label>Email</label><input name=email type=email placeholder="you@example.com" required>
  <label>Password (8+ chars, upper, lower, number)</label><input name=password type=password required>
  <button type=submit>Create admin account</button>
</form><div id=msg></div>
<script>
document.getElementById('f').onsubmit=async function(e){
  e.preventDefault();
  var btn=e.target.querySelector('button');btn.disabled=true;btn.textContent='Creating...';
  var d=Object.fromEntries(new FormData(e.target));
  var r=await fetch('/auth/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});
  var j=await r.json();
  var m=document.getElementById('msg');m.style.display='block';
  m.className=j.ok?'ok':'err';
  m.textContent=j.ok?'✓ Done! Go to your site to log in.':'Error: '+(j.error||'unknown');
  btn.disabled=false;btn.textContent='Create admin account';
};
</script></body></html>`;

// ── Main handler ──────────────────────────────────────────────
export default async (request, context) => {
  const url  = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") return new Response(null, { headers: CORS });

  // Reset (emergency wipe)
  if (path === "/reset-setup") {
    const all = await dbList("");
    await Promise.all(all.map(k => dbDel(k.key)));
    return new Response(`<p style='font-family:sans-serif;padding:40px'>✓ Cleared. <a href='/setup'>Go to setup</a></p>`, { headers:{"Content-Type":"text/html"} });
  }

  // Setup page
  if (path === "/setup" && request.method === "GET") {
    const existing = await dbList("user:");
    if (existing.length > 0)
      return new Response("<p style='font-family:sans-serif;padding:40px'>Setup already complete. <a href='/'>Go to app</a></p>", { headers:{"Content-Type":"text/html"} });
    return new Response(SETUP_HTML, { headers:{"Content-Type":"text/html"} });
  }

  if (path === "/auth/setup" && request.method === "POST") {
    const existing = await dbList("user:");
    if (existing.length > 0) return jsonRes({ error: "Already set up" }, 403);
    const body = await request.json();
    const { name, email, password } = body;
    const pwErr = checkPassword(password);
    if (!name || !email) return jsonRes({ error: "Name and email are required" }, 400);
    if (pwErr) return jsonRes({ error: pwErr }, 400);
    const salt = randomToken().slice(0, 16);
    const hash = await hashPassword(password, salt);
    await dbSet("user:" + email.toLowerCase(), { name, email: email.toLowerCase(), hash, salt, role:"admin", active:true, created:Date.now() });
    return jsonRes({ ok: true });
  }

  // Login
  if (path === "/auth/login" && request.method === "POST") {
    const { email, password } = await request.json();
    if (!email || !password) return jsonRes({ error: "Email and password required" }, 400);
    const user = await dbGet("user:" + email.toLowerCase());
    if (!user) return jsonRes({ error: "Invalid email or password" }, 401);
    if (!user.active) return jsonRes({ error: "Account disabled" }, 403);
    const hash = await hashPassword(password, user.salt);
    if (hash !== user.hash) return jsonRes({ error: "Invalid email or password" }, 401);
    const sid = randomToken().slice(0, 32);
    const exp = Math.floor(Date.now()/1000) + 8*3600;
    await dbSet("session:" + sid, { email: user.email, role: user.role });
    const token = await signJwt({ email:user.email, name:user.name, role:user.role, sid, exp }, process.env.JWT_SECRET||"fallback");
    return jsonRes({ ok:true, token, name:user.name, email:user.email, role:user.role });
  }

  // Logout
  if (path === "/auth/logout" && request.method === "POST") {
    const p = await requireAuth(request);
    if (p) await dbDel("session:" + p.sid);
    return jsonRes({ ok: true });
  }

  // Admin: list users
  if (path === "/admin/users" && request.method === "GET") {
    if (!await requireAdmin(request)) return jsonRes({ error:"Forbidden" }, 403);
    const keys = await dbList("user:");
    const users = await Promise.all(keys.map(async k => {
      const u = await dbGet(k.key);
      return u ? { name:u.name, email:u.email, role:u.role, active:u.active } : null;
    }));
    return jsonRes({ users: users.filter(Boolean) });
  }

  // Admin: create user
  if (path === "/admin/users" && request.method === "POST") {
    if (!await requireAdmin(request)) return jsonRes({ error:"Forbidden" }, 403);
    const { name, email, password, role } = await request.json();
    const pwErr = checkPassword(password);
    if (!name || !email) return jsonRes({ error:"Name and email required" }, 400);
    if (pwErr) return jsonRes({ error:pwErr }, 400);
    if (await dbGet("user:" + email.toLowerCase())) return jsonRes({ error:"Email already in use" }, 409);
    const salt = randomToken().slice(0, 16);
    const hash = await hashPassword(password, salt);
    await dbSet("user:" + email.toLowerCase(), { name, email:email.toLowerCase(), hash, salt, role:role||"agent", active:true, created:Date.now() });
    return jsonRes({ ok: true });
  }

  // Admin: update user
  if (path.startsWith("/admin/users/") && request.method === "PATCH") {
    if (!await requireAdmin(request)) return jsonRes({ error:"Forbidden" }, 403);
    const targetEmail = decodeURIComponent(path.replace("/admin/users/",""));
    const user = await dbGet("user:" + targetEmail);
    if (!user) return jsonRes({ error:"User not found" }, 404);
    const updates = await request.json();
    if (updates.active !== undefined) user.active = updates.active;
    if (updates.password) {
      const pwErr = checkPassword(updates.password);
      if (pwErr) return jsonRes({ error:pwErr }, 400);
      user.salt = randomToken().slice(0, 16);
      user.hash = await hashPassword(updates.password, user.salt);
    }
    await dbSet("user:" + targetEmail, user);
    return jsonRes({ ok: true });
  }

  // Admin: delete user
  if (path.startsWith("/admin/users/") && request.method === "DELETE") {
    if (!await requireAdmin(request)) return jsonRes({ error:"Forbidden" }, 403);
    await dbDel("user:" + decodeURIComponent(path.replace("/admin/users/","")));
    return jsonRes({ ok: true });
  }

  // Carriers
  if (path === "/api/carriers") {
    if (!await requireAuth(request)) return jsonRes({ error:"Not authenticated" }, 401);
    if (request.method === "GET") return jsonRes({ carriers: (await dbGet("shared_carriers")) || [] });
    if (request.method === "PUT") { const b = await request.json(); await dbSet("shared_carriers", b.carriers||[]); return jsonRes({ ok:true }); }
  }

  // Policies
  if (path === "/api/policies") {
    if (!await requireAuth(request)) return jsonRes({ error:"Not authenticated" }, 401);
    if (request.method === "GET") return jsonRes({ policies: (await dbGet("shared_policies")) || [] });
    if (request.method === "PUT") { const b = await request.json(); await dbSet("shared_policies", b.policies||[]); return jsonRes({ ok:true }); }
  }

  // Submission counts
  if (path === "/api/submission-counts") {
    if (!await requireAuth(request)) return jsonRes({ error:"Not authenticated" }, 401);
    if (request.method === "GET") return jsonRes({ counts: (await dbGet("submission_counts")) || {} });
    if (request.method === "PUT") { const b = await request.json(); await dbSet("submission_counts", b.counts||{}); return jsonRes({ ok:true }); }
  }

  // AI proxy
  if (path === "/api/evaluate" && request.method === "POST") {
    if (!await requireAuth(request)) return jsonRes({ error:"Not authenticated" }, 401);
    const key = process.env.ANTHROPIC_API_KEY;
    if (!key) return jsonRes({ error:{ message:"ANTHROPIC_API_KEY not set in Netlify env vars" }}, 500);
    const body = await request.text();
    const up   = await fetch("https://api.anthropic.com/v1/messages", {
      method:"POST",
      headers:{ "Content-Type":"application/json", "x-api-key":key, "anthropic-version":"2023-06-01" },
      body
    });
    return new Response(await up.text(), { status:up.status, headers:{ "Content-Type":"application/json", ...CORS }});
  }

  return new Response("Not found", { status:404, headers:CORS });
};
