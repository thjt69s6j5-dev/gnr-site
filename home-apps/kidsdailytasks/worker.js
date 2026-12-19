// Kids daily tasks app. Reached only through the Home Apps hub (service binding, no public route):
// the hub has already checked the signed-in email and tells this Worker which family it belongs to.
import HTML from "./index.html";
import I32 from "./icons/sun-32.png";
import I180 from "./icons/sun-180.png";
import I192 from "./icons/sun-192.png";
import I512 from "./icons/sun-512.png";
const ICONS = { "/icons/sun-32.png": I32, "/icons/sun-180.png": I180, "/icons/sun-192.png": I192, "/icons/sun-512.png": I512 };

const json = (v, s = 200) => new Response(JSON.stringify(v), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!req.headers.get("x-hub-email")) return new Response("Forbidden", { status: 403 });
    if (url.pathname.startsWith("/api/")) {
      const family = req.headers.get("x-hub-family");
      if (!family) return json({ error: "no family" }, 400);
      return api(req, url, env.DB, family);
    }
    if (ICONS[url.pathname]) return new Response(ICONS[url.pathname], { headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" } });
    if (url.pathname === "/manifest.webmanifest") return new Response(JSON.stringify({
      name: "המשימות שלי", short_name: "משימות", start_url: "./", scope: "./", display: "standalone", dir: "rtl", lang: "he",
      background_color: "#e6f4ff", theme_color: "#7cc8f5",
      icons: [{ src: "icons/sun-192.png", sizes: "192x192", type: "image/png" }, { src: "icons/sun-512.png", sizes: "512x512", type: "image/png", purpose: "any maskable" }]
    }), { headers: { "content-type": "application/manifest+json" } });
    return new Response(HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
  }
};

const colOf = p => p.split("/").slice(0, -1).join("/");
const validPath = p => typeof p === "string" && /^[A-Za-z0-9_.~:@+-]+(\/[A-Za-z0-9_.~:@+-]+)*$/.test(p) && p.split("/").length % 2 === 0 && p.length < 500;
function merge(a, b) { for (const k in b) { const v = b[k]; if (v && typeof v === "object" && !Array.isArray(v) && a[k] && typeof a[k] === "object" && !Array.isArray(a[k])) merge(a[k], v); else a[k] = v; } return a; }

// Every query below is limited to the caller's family.
async function api(req, url, db, fam) {
  const ver = async () => (await db.prepare("SELECT v FROM fmeta WHERE family=?").bind(fam).first("v")) || 0;
  const getDoc = async p => { const r = await db.prepare("SELECT data FROM fdocs WHERE family=? AND path=?").bind(fam, p).first(); return r ? JSON.parse(r.data) : null; };
  const put = (p, d) => db.prepare("INSERT INTO fdocs(family,path,col,data,updated) VALUES(?,?,?,?,?) ON CONFLICT(family,path) DO UPDATE SET data=excluded.data, updated=excluded.updated").bind(fam, p, colOf(p), JSON.stringify(d), Date.now());
  if (url.pathname === "/api/v") return json({ v: await ver() });
  if (req.method !== "POST") return json({ error: "method" }, 405);
  let body; try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  if (url.pathname === "/api/q") {
    const out = [];
    for (const q of (body.q || []).slice(0, 64)) {
      if (q.path) { out.push(validPath(q.path) ? { data: await getDoc(q.path) } : { error: "path" }); continue; }
      const { results } = await db.prepare("SELECT path,data FROM fdocs WHERE family=? AND col=?").bind(fam, String(q.col || "")).all();
      out.push({ docs: results.map(r => ({ path: r.path, data: JSON.parse(r.data) })).filter(d => (q.where || []).every(([f, v]) => d.data[f] === v)) });
    }
    return json({ v: await ver(), r: out });
  }
  if (url.pathname === "/api/w") {
    const stmts = [], res = [];
    try {
      for (const o of (body.ops || []).slice(0, 50)) {
        if (o.op === "add") { const p = String(o.col) + "/" + crypto.randomUUID().replace(/-/g, "").slice(0, 16); if (!validPath(p)) throw new Error("path"); stmts.push(put(p, o.data || {})); res.push({ path: p }); continue; }
        if (!validPath(o.path)) throw new Error("path");
        if (o.op === "set") stmts.push(put(o.path, o.data || {}));
        else if (o.op === "update") { const cur = await getDoc(o.path); if (!cur) throw new Error("missing"); stmts.push(put(o.path, merge(cur, o.data || {}))); }
        else if (o.op === "delete") stmts.push(db.prepare("DELETE FROM fdocs WHERE family=? AND path=?").bind(fam, o.path));
        else throw new Error("op");
        res.push({ path: o.path });
      }
    } catch (e) { return json({ error: String(e.message || e) }, 400); }
    stmts.push(db.prepare("INSERT INTO fmeta(family,v) VALUES(?,1) ON CONFLICT(family) DO UPDATE SET v=v+1").bind(fam));
    await db.batch(stmts);
    return json({ v: await ver(), r: res });
  }
  return json({ error: "not found" }, 404);
}
