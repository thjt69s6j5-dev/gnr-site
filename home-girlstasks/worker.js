// Home girls tasks: static page + JSON document store in a SQLite Durable Object.
// Access (Cloudflare Zero Trust) sits in front of the hostname; the Worker also checks the Access JWT.
import HTML from "./index.html";
import SEED from "./seed.json";
import { DurableObject } from "cloudflare:workers";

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
    if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(body.iss || "")) return null;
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
    if (url.pathname.startsWith("/api/")) {
      const stub = env.STORE.get(env.STORE.idFromName("main"));
      return stub.fetch(req);
    }
    if (url.pathname === "/manifest.webmanifest") return new Response(JSON.stringify({
      name: "המשימות שלי", short_name: "משימות", start_url: "/", display: "standalone", dir: "rtl", lang: "he",
      background_color: "#e6f4ff", theme_color: "#ff5d73"
    }), { headers: { "content-type": "application/manifest+json" } });
    return new Response(HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
  }
};

const colOf = p => p.split("/").slice(0, -1).join("/");
const validPath = p => typeof p === "string" && /^[A-Za-z0-9_.~:@+-]+(\/[A-Za-z0-9_.~:@+-]+)*$/.test(p) && p.split("/").length % 2 === 0 && p.length < 500;
function merge(a, b) { for (const k in b) { const v = b[k]; if (v && typeof v === "object" && !Array.isArray(v) && a[k] && typeof a[k] === "object" && !Array.isArray(a[k])) merge(a[k], v); else a[k] = v; } return a; }

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY, col TEXT NOT NULL, data TEXT NOT NULL, updated INTEGER NOT NULL)");
    this.sql.exec("CREATE INDEX IF NOT EXISTS docs_col ON docs(col)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER)");
    // One-time import of the starting data when the store is empty.
    if (!this.sql.exec("SELECT 1 FROM docs LIMIT 1").toArray().length) for (const o of (SEED && SEED.ops) || []) this.put(o.path, o.data);
  }
  ver() { return this.sql.exec("SELECT v FROM meta WHERE k='ver'").toArray()[0]?.v || 0; }
  bump() { this.sql.exec("INSERT INTO meta(k,v) VALUES('ver',1) ON CONFLICT(k) DO UPDATE SET v=v+1"); }
  get(path) { const r = this.sql.exec("SELECT data FROM docs WHERE path=?", path).toArray()[0]; return r ? JSON.parse(r.data) : null; }
  put(path, data) { this.sql.exec("INSERT INTO docs(path,col,data,updated) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data, updated=excluded.updated", path, colOf(path), JSON.stringify(data), Date.now()); }
  query(col, where) {
    return this.sql.exec("SELECT path,data FROM docs WHERE col=?", col).toArray()
      .map(r => ({ path: r.path, data: JSON.parse(r.data) }))
      .filter(d => (where || []).every(([f, v]) => d.data[f] === v));
  }
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/api/v") return json({ v: this.ver() });
    let body; try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
    if (url.pathname === "/api/q") {
      const out = (body.q || []).slice(0, 64).map(q => q.path ? (validPath(q.path) ? { data: this.get(q.path) } : { error: "path" })
        : { docs: this.query(String(q.col || ""), q.where) });
      return json({ v: this.ver(), r: out });
    }
    if (url.pathname === "/api/w") {
      const res = [];
      try {
        this.ctx.storage.transactionSync(() => {
          for (const o of (body.ops || []).slice(0, 50)) {
            if (o.op === "add") { const p = String(o.col) + "/" + crypto.randomUUID().replace(/-/g, "").slice(0, 16); if (!validPath(p)) throw new Error("path"); this.put(p, o.data || {}); res.push({ path: p }); continue; }
            if (!validPath(o.path)) throw new Error("path");
            if (o.op === "set") this.put(o.path, o.data || {});
            else if (o.op === "update") { const cur = this.get(o.path); if (!cur) throw new Error("missing"); this.put(o.path, merge(cur, o.data || {})); }
            else if (o.op === "delete") this.sql.exec("DELETE FROM docs WHERE path=?", o.path);
            else throw new Error("op");
            res.push({ path: o.path });
          }
          this.bump();
        });
      } catch (e) { return json({ error: String(e.message || e) }, 400); }
      return json({ v: this.ver(), r: res });
    }
    return json({ error: "not found" }, 404);
  }
}
