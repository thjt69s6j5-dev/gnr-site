// Kids daily tasks app. Reached only through the Home Apps hub (service binding, no public route):
// the hub has already checked that the signed-in email may use this app. Families live here, in the app's own database.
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
    const email = (req.headers.get("x-hub-email") || "").toLowerCase();
    if (!email) return new Response("Forbidden", { status: 403 });
    const sup = req.headers.get("x-hub-super") === "1";
    const db = env.DB;
    // Which family this request is for: the owner picks one (x-family); everyone else has the family their email belongs to.
    const famOf = async () => {
      if (sup) { const id = req.headers.get("x-family") || ""; return id ? await db.prepare("SELECT id,name FROM families WHERE id=?").bind(id).first() : null; }
      return await db.prepare("SELECT f.id,f.name FROM fmembers m JOIN families f ON f.id=m.family_id WHERE m.email=? AND f.disabled=0").bind(email).first();
    };
    if (url.pathname === "/me") {
      const out = { email, super: sup, family: await famOf() };
      if (sup) out.families = (await db.prepare("SELECT id,name FROM families WHERE disabled=0 ORDER BY name").all()).results;
      return json(out);
    }
    if (url.pathname.startsWith("/admin/")) return sup ? familiesAdmin(req, url, db) : json({ error: "forbidden" }, 403);
    if (url.pathname.startsWith("/api/")) {
      const fam = await famOf();
      if (!fam) return json({ error: "no family" }, 403);
      return api(req, url, db, fam.id);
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

// Every query below is limited to the caller's family.
async function api(req, url, db, fam) {
  const ver = async () => (await db.prepare("SELECT v FROM fmeta WHERE family=?").bind(fam).first("v")) || 0;
  const getDoc = async p => { const r = await db.prepare("SELECT data FROM fdocs WHERE family=? AND path=?").bind(fam, p).first(); return r ? JSON.parse(r.data) : null; };
  const put = (p, d) => db.prepare("INSERT INTO fdocs(family,path,col,data,updated) VALUES(?,?,?,?,?) ON CONFLICT(family,path) DO UPDATE SET data=excluded.data, updated=excluded.updated").bind(fam, p, colOf(p), JSON.stringify(d), Date.now());
  if (url.pathname === "/api/v") return json({ v: await ver() });
  if (req.method !== "POST" || !(req.headers.get("content-type") || "").includes("application/json")) return json({ error: "method" }, 405);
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
        else if (o.op === "update") {
          if (!await db.prepare("SELECT 1 FROM fdocs WHERE family=? AND path=?").bind(fam, o.path).first()) throw new Error("missing");
          // Merged inside the database in one statement, so two devices ticking at the same moment don't overwrite each other.
          stmts.push(db.prepare("UPDATE fdocs SET data=json_patch(data,?), updated=? WHERE family=? AND path=?").bind(JSON.stringify(o.data || {}), Date.now(), fam, o.path));
        }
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

// Owner-only: the families of this app and which emails belong to each.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
async function familiesAdmin(req, url, db) {
  if (url.pathname === "/admin/state") {
    const families = (await db.prepare("SELECT id,name,disabled,created FROM families ORDER BY name").all()).results;
    const members = (await db.prepare("SELECT email,family_id FROM fmembers ORDER BY email").all()).results;
    return json({ families, members });
  }
  if (req.method !== "POST" || !(req.headers.get("content-type") || "").includes("application/json")) return json({ error: "method" }, 405);
  const b = await req.json().catch(() => ({}));
  if (url.pathname === "/admin/family") {
    const name = String(b.name || "").trim().slice(0, 60);
    if (!name) return json({ error: "חסר שם משפחה" }, 400);
    if (b.id) { await db.prepare("UPDATE families SET name=?, disabled=? WHERE id=?").bind(name, b.disabled ? 1 : 0, String(b.id)).run(); return json({ ok: true }); }
    const id = "f" + crypto.randomUUID().replace(/-/g, "").slice(0, 10);
    await db.prepare("INSERT INTO families(id,name,disabled,created) VALUES(?,?,0,?)").bind(id, name, Date.now()).run();
    return json({ ok: true, id });
  }
  if (url.pathname === "/admin/family/delete") {
    const id = String(b.id || "");
    if (await db.prepare("SELECT 1 FROM fmembers WHERE family_id=?").bind(id).first()) return json({ error: "קודם צריך להוציא את המיילים מהמשפחה" }, 400);
    await db.batch([db.prepare("DELETE FROM families WHERE id=?").bind(id), db.prepare("DELETE FROM fdocs WHERE family=?").bind(id), db.prepare("DELETE FROM fmeta WHERE family=?").bind(id)]);
    return json({ ok: true });
  }
  if (url.pathname === "/admin/member") {
    const email = String(b.email || "").trim().toLowerCase();
    if (!EMAIL.test(email)) return json({ error: "המייל לא תקין" }, 400);
    if (!await db.prepare("SELECT 1 FROM families WHERE id=?").bind(String(b.family_id || "")).first()) return json({ error: "צריך לבחור משפחה" }, 400);
    await db.prepare("INSERT INTO fmembers(email,family_id) VALUES(?,?) ON CONFLICT(email) DO UPDATE SET family_id=excluded.family_id").bind(email, String(b.family_id)).run();
    return json({ ok: true });
  }
  if (url.pathname === "/admin/member/delete") {
    await db.prepare("DELETE FROM fmembers WHERE email=?").bind(String(b.email || "").toLowerCase()).run();
    return json({ ok: true });
  }
  return json({ error: "not found" }, 404);
}
