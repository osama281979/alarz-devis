// AL ARZ Devis — Cloudflare Pages Functions API
// Cloud state (device-independent): quotations, clients, settings,
// learned barcodes and quotation counter live in D1, not on the device.
//
// Required Pages bindings / secrets (set in Cloudflare dashboard, never in code):
//   DB              D1 database binding (database: alarz-devis-db)
//   DEVIS_PASSWORD  secret — the page password, entered by the owner
//   SESSION_SECRET  secret — long random string used to sign session cookies
//                   (optional: if absent, the signing key is derived from
//                   DEVIS_PASSWORD, so changing the password logs everyone out)
//
// Routes:
//   GET  /api/health   public liveness + configuration check (no secrets)
//   POST /api/login    {password} -> sets signed HttpOnly session cookie
//   POST /api/logout   clears the session cookie
//   GET  /api/state    (auth) -> {state, version, updated_at}
//   PUT  /api/state    (auth) {state, base_version} -> {version, updated_at}
//                      409 {version, updated_at} if base_version is stale

const COOKIE_NAME = "alarz_session";
const SESSION_DAYS = 30;
const STATE_KEY = "store";
const MAX_STATE_BYTES = 2_000_000; // whole-store JSON cap (catalogue is in the page, not the store)
const MAX_LOGIN_FAILS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

const enc = new TextEncoder();

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

// Constant-time comparison of two byte arrays of equal length.
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function signingKey(env) {
  const material = env.SESSION_SECRET
    ? "alarz-session:" + env.SESSION_SECRET
    : "alarz-session:derived:" + (env.DEVIS_PASSWORD || "");
  return crypto.subtle.importKey(
    "raw",
    await sha256(material),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function makeSessionToken(env) {
  const exp = Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
  const payload = "v1." + exp;
  const sig = await crypto.subtle.sign("HMAC", await signingKey(env), enc.encode(payload));
  return payload + "." + b64url(sig);
}

async function verifySessionToken(env, token) {
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return false;
  const exp = Number(parts[1]);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const payload = parts[0] + "." + parts[1];
  const expected = b64url(
    await crypto.subtle.sign("HMAC", await signingKey(env), enc.encode(payload))
  );
  return timingSafeEqual(enc.encode(expected), enc.encode(parts[2]));
}

function sessionCookie(token) {
  return (
    COOKIE_NAME + "=" + token +
    "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + SESSION_DAYS * 24 * 60 * 60
  );
}

function clearedCookie() {
  return COOKIE_NAME + "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

async function isAuthed(request, env) {
  if (!env.DEVIS_PASSWORD) return false;
  return verifySessionToken(env, readCookie(request, COOKIE_NAME));
}

// --- D1 kv helpers -----------------------------------------------------------

async function kvGet(db, key) {
  const row = await db
    .prepare("SELECT value, updated_at FROM kv WHERE key = ?")
    .bind(key)
    .first();
  return row || null;
}

async function kvPut(db, key, value) {
  const now = new Date().toISOString();
  await db
    .prepare(
      "INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?) " +
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
    )
    .bind(key, value, now)
    .run();
  return now;
}

// --- Login throttling (per-IP, stored in D1) ---------------------------------

async function loginGate(db, request) {
  // Returns {blocked:boolean, recordFail:fn, clearFails:fn}
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = "login_fails:" + b64url(await sha256(ip));
  let fails = [];
  try {
    const row = await kvGet(db, key);
    if (row) fails = JSON.parse(row.value).filter((t) => Date.now() - t < LOGIN_WINDOW_MS);
  } catch (_) {
    fails = [];
  }
  return {
    blocked: fails.length >= MAX_LOGIN_FAILS,
    async recordFail() {
      fails.push(Date.now());
      try { await kvPut(db, key, JSON.stringify(fails)); } catch (_) {}
    },
    async clearFails() {
      try { await db.prepare("DELETE FROM kv WHERE key = ?").bind(key).run(); } catch (_) {}
    },
  };
}

// --- Handlers ----------------------------------------------------------------

async function handleHealth(env) {
  let dbOk = false;
  if (env.DB) {
    try {
      await env.DB.prepare("SELECT 1 AS ok").first();
      dbOk = true;
    } catch (_) {
      dbOk = false;
    }
  }
  return json({
    ok: true,
    db: dbOk,
    password_configured: Boolean(env.DEVIS_PASSWORD),
    session_secret_configured: Boolean(env.SESSION_SECRET),
  });
}

async function handleLogin(request, env) {
  if (!env.DEVIS_PASSWORD) return json({ error: "password_not_configured" }, 503);
  if (!env.DB) return json({ error: "db_not_configured" }, 503);

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return json({ error: "bad_json" }, 400);
  }
  const password = typeof body?.password === "string" ? body.password : "";

  const gate = await loginGate(env.DB, request);
  if (gate.blocked) return json({ error: "too_many_attempts" }, 429);

  const [givenHash, realHash] = await Promise.all([
    sha256(password),
    sha256(env.DEVIS_PASSWORD),
  ]);
  if (!timingSafeEqual(givenHash, realHash)) {
    await gate.recordFail();
    return json({ error: "wrong_password" }, 401);
  }

  await gate.clearFails();
  const token = await makeSessionToken(env);
  return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token) });
}

async function handleGetState(env) {
  const row = await kvGet(env.DB, STATE_KEY);
  if (!row) return json({ state: null, version: 0, updated_at: null });
  let parsed;
  try {
    parsed = JSON.parse(row.value);
  } catch (_) {
    return json({ error: "state_corrupt" }, 500);
  }
  return json({
    state: parsed.state ?? null,
    version: parsed.version ?? 0,
    updated_at: row.updated_at,
  });
}

async function handlePutState(request, env) {
  const raw = await request.text();
  if (raw.length > MAX_STATE_BYTES) return json({ error: "state_too_large" }, 413);

  let body;
  try {
    body = JSON.parse(raw);
  } catch (_) {
    return json({ error: "bad_json" }, 400);
  }
  if (!body || typeof body.state !== "object" || body.state === null || Array.isArray(body.state)) {
    return json({ error: "state_must_be_object" }, 400);
  }
  const baseVersion = Number.isInteger(body.base_version) ? body.base_version : null;

  const row = await kvGet(env.DB, STATE_KEY);
  let currentVersion = 0;
  let currentUpdatedAt = null;
  if (row) {
    currentUpdatedAt = row.updated_at;
    try {
      currentVersion = JSON.parse(row.value).version ?? 0;
    } catch (_) {
      currentVersion = 0;
    }
  }

  // Optimistic concurrency: a device saving over a newer cloud copy is told
  // to reload first instead of silently overwriting the other device's work.
  if (baseVersion !== null && baseVersion !== currentVersion) {
    return json(
      { error: "version_conflict", version: currentVersion, updated_at: currentUpdatedAt },
      409
    );
  }

  const version = currentVersion + 1;
  const updatedAt = await kvPut(
    env.DB,
    STATE_KEY,
    JSON.stringify({ state: body.state, version })
  );
  return json({ ok: true, version, updated_at: updatedAt });
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  try {
    if (path === "/api/health" && method === "GET") return handleHealth(env);

    if (path === "/api/login" && method === "POST") return handleLogin(request, env);

    if (path === "/api/logout" && method === "POST") {
      return json({ ok: true }, 200, { "Set-Cookie": clearedCookie() });
    }

    if (path === "/api/state" && (method === "GET" || method === "PUT")) {
      if (!env.DB) return json({ error: "db_not_configured" }, 503);
      if (!(await isAuthed(request, env))) return json({ error: "unauthorized" }, 401);
      return method === "GET" ? handleGetState(env) : handlePutState(request, env);
    }

    return json({ error: "not_found" }, 404);
  } catch (err) {
    return json({ error: "server_error", detail: String(err?.message || err) }, 500);
  }
}


// --- Sales rep orders API (/api/orders/*) ---
const REP_COOKIE = "alarz_rep_session";
const ORDERS_KEY = "orders-store";
async function repAuthed(request, env) {
  if (!env.REP_PASSWORD) return false;
  const material = "alarz-rep-session:" + env.REP_PASSWORD;
  const key = await crypto.subtle.importKey("raw", await sha256(material), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const token = readCookie(request, REP_COOKIE);
  if (!token) return false;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1" || Number(parts[1]) < Date.now()) return false;
  const expected = b64url(await crypto.subtle.sign("HMAC", key, enc.encode(parts[0]+"."+parts[1])));
  return timingSafeEqual(enc.encode(expected), enc.encode(parts[2]));
}
async function handleOrders(request, env, path, method) {
  if (path === "/api/orders/login" && method === "POST") {
    if (!env.REP_PASSWORD || !env.DB) return json({error:"not_configured"},503);
    let body; try { body = await request.json(); } catch(_) { return json({error:"bad_json"},400); }
    const gate = await loginGate(env.DB, request);
    if (gate.blocked) return json({error:"too_many_attempts"},429);
    const [a,b] = await Promise.all([sha256(String(body?.password||"")), sha256(env.REP_PASSWORD)]);
    if (!timingSafeEqual(a,b)) { await gate.recordFail(); return json({error:"wrong_password"},401); }
    await gate.clearFails();
    const exp = Date.now() + SESSION_DAYS*24*60*60*1000;
    const key = await crypto.subtle.importKey("raw", await sha256("alarz-rep-session:"+env.REP_PASSWORD), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
    const payload = "v1."+exp;
    const token = payload + "." + b64url(await crypto.subtle.sign("HMAC", key, enc.encode(payload)));
    return json({ok:true},200,{"Set-Cookie": REP_COOKIE+"="+token+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+SESSION_DAYS*24*60*60});
  }
  if (path === "/api/orders/logout" && method === "POST")
    return json({ok:true},200,{"Set-Cookie": REP_COOKIE+"=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"});
  if (path === "/api/orders/state" && (method === "GET" || method === "PUT")) {
    if (!env.DB) return json({error:"db_not_configured"},503);
    if (!(await repAuthed(request, env))) return json({error:"unauthorized"},401);
    if (method === "GET") {
      const row = await kvGet(env.DB, ORDERS_KEY);
      if (!row) return json({state:null,version:0,updated_at:null});
      const parsed = JSON.parse(row.value);
      return json({state:parsed.state??null, version:parsed.version??0, updated_at:row.updated_at});
    }
    const raw = await request.text();
    if (raw.length > MAX_STATE_BYTES) return json({error:"state_too_large"},413);
    let body; try { body = JSON.parse(raw); } catch(_) { return json({error:"bad_json"},400); }
    if (!body || typeof body.state !== "object" || body.state === null) return json({error:"state_must_be_object"},400);
    const row = await kvGet(env.DB, ORDERS_KEY);
    let cur = 0, curAt = null;
    if (row) { curAt = row.updated_at; try { cur = JSON.parse(row.value).version ?? 0; } catch(_){} }
    if (Number.isInteger(body.base_version) && body.base_version !== cur)
      return json({error:"version_conflict",version:cur,updated_at:curAt},409);
    const version = cur + 1;
    const updatedAt = await kvPut(env.DB, ORDERS_KEY, JSON.stringify({state:body.state,version}));
    return json({ok:true,version,updated_at:updatedAt});
  }
  return json({error:"not_found"},404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/orders/")) return handleOrders(request, env, url.pathname.replace(/\/+$/,""), request.method.toUpperCase());
    if (url.pathname.startsWith("/api/")) return handleApi(request, env);
    return env.ASSETS.fetch(request);
  },
};
