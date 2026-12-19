// Home girls tasks: static page + JSON document store in D1.
// Access (Cloudflare Zero Trust) sits in front of the hostname; the Worker also checks the Access JWT.
import HTML from "./index.html";
import I32 from "./icons/sun-32.png";
import I180 from "./icons/sun-180.png";
import I192 from "./icons/sun-192.png";
import I512 from "./icons/sun-512.png";
const ICONS = { "/icons/sun-32.png": I32, "/icons/sun-180.png": I180, "/icons/sun-192.png": I192, "/icons/sun-512.png": I512 };

const json = (v, s = 200) => new Response(JSON.stringify(v), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), c => c.charCodeAt(0));
let certCache = { iss: "", at: 0, keys: [] };

async function accessEmail(req, env) {
  const tok = req.headers.get("cf-access-jwt-assertion");
  if (!tok) return null;
  try {
    const [h, p, sig] = tok.split(".");
    const head = JSON.parse(new TextDecoder().decode(b64u(h)));
    const body = JSON.parse(new TextDecoder().decode(b64u(p)));
    if (body.iss !== env.ACCESS_ISS) return null;
    const aud = Array.isArray(body.aud) ? body.aud : [body.aud];
    if (!env.ACCESS_AUD || !aud.includes(env.ACCESS_AUD)) return null;
    if (!body.exp || body.exp * 1000 < Date.now()) return null;
    if (certCache.iss !== body.iss || Date.now() - certCache.at > 3600e3) {
      const r = await fetch(body.iss + "/cdn-cgi/access/certs");
      certCache = { iss: body.iss, at: Date.now(), keys: (await r.json()).keys || [] };
    }
    const jwk = certCache.keys.find(k => k.kid === head.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(sig), new TextEncoder().encode(h + "." + p));
    return ok ? (body.email || "user") : null;
  } catch { return null; }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const email = env.DEV_NO_AUTH === "1" ? "dev" : await accessEmail(req, env);
    if (!email) return new Response("Forbidden", { status: 403 });
    if (url.pathname.startsWith("/api/")) return api(req, url, env.DB);
    if (ICONS[url.pathname]) return new Response(ICONS[url.pathname], { headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" } });
    if (url.pathname === "/manifest.webmanifest") return new Response(JSON.stringify({
      name: "המשימות שלי", short_name: "משימות", start_url: "/", display: "standalone", dir: "rtl", lang: "he",
      background_color: "#e6f4ff", theme_color: "#7cc8f5",
      icons: [{ src: "/icons/sun-192.png", sizes: "192x192", type: "image/png" }, { src: "/icons/sun-512.png", sizes: "512x512", type: "image/png", purpose: "any maskable" }]
    }), { headers: { "content-type": "application/manifest+json" } });
    return new Response(HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
  }
};

const colOf = p => p.split("/").slice(0, -1).join("/");
const validPath = p => typeof p === "string" && /^[A-Za-z0-9_.~:@+-]+(\/[A-Za-z0-9_.~:@+-]+)*$/.test(p) && p.split("/").length % 2 === 0 && p.length < 500;
function merge(a, b) { for (const k in b) { const v = b[k]; if (v && typeof v === "object" && !Array.isArray(v) && a[k] && typeof a[k] === "object" && !Array.isArray(a[k])) merge(a[k], v); else a[k] = v; } return a; }
const ver = async db => (await db.prepare("SELECT v FROM meta WHERE k='ver'").first("v")) || 0;
const getDoc = async (db, p) => { const r = await db.prepare("SELECT data FROM docs WHERE path=?").bind(p).first(); return r ? JSON.parse(r.data) : null; };
const putStmt = (db, p, d) => db.prepare("INSERT INTO docs(path,col,data,updated) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data, updated=excluded.updated").bind(p, colOf(p), JSON.stringify(d), Date.now());

async function api(req, url, db) {
  if (url.pathname === "/api/v") return json({ v: await ver(db) });
  if (req.method !== "POST") return json({ error: "method" }, 405);
  let body; try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  if (url.pathname === "/api/q") {
    const out = [];
    for (const q of (body.q || []).slice(0, 64)) {
      if (q.path) { out.push(validPath(q.path) ? { data: await getDoc(db, q.path) } : { error: "path" }); continue; }
      const { results } = await db.prepare("SELECT path,data FROM docs WHERE col=?").bind(String(q.col || "")).all();
      out.push({ docs: results.map(r => ({ path: r.path, data: JSON.parse(r.data) })).filter(d => (q.where || []).every(([f, v]) => d.data[f] === v)) });
    }
    return json({ v: await ver(db), r: out });
  }
  if (url.pathname === "/api/w") {
    const stmts = [], res = [];
    try {
      for (const o of (body.ops || []).slice(0, 50)) {
        if (o.op === "add") { const p = String(o.col) + "/" + crypto.randomUUID().replace(/-/g, "").slice(0, 16); if (!validPath(p)) throw new Error("path"); stmts.push(putStmt(db, p, o.data || {})); res.push({ path: p }); continue; }
        if (!validPath(o.path)) throw new Error("path");
        if (o.op === "set") stmts.push(putStmt(db, o.path, o.data || {}));
        else if (o.op === "update") { const cur = await getDoc(db, o.path); if (!cur) throw new Error("missing"); stmts.push(putStmt(db, o.path, merge(cur, o.data || {}))); }
        else if (o.op === "delete") stmts.push(db.prepare("DELETE FROM docs WHERE path=?").bind(o.path));
        else throw new Error("op");
        res.push({ path: o.path });
      }
    } catch (e) { return json({ error: String(e.message || e) }, 400); }
    stmts.push(db.prepare("INSERT INTO meta(k,v) VALUES('ver',1) ON CONFLICT(k) DO UPDATE SET v=v+1"));
    await db.batch(stmts);
    return json({ v: await ver(db), r: res });
  }
  return json({ error: "not found" }, 404);
}

