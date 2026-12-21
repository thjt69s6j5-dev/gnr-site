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

// --- Parent code and parent sessions (kept in their own tables, never sent to the browser) ---
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const sha = async s => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const SESSION_MS = 2 * 3600e3, MAX_FAILS = 5, LOCK_MS = 10 * 60e3;
async function setPin(db, fam, pin) {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  await db.prepare("INSERT INTO fpins(family,hash,salt,fails,lock_until) VALUES(?,?,?,0,0) ON CONFLICT(family) DO UPDATE SET hash=excluded.hash, salt=excluded.salt, fails=0, lock_until=0").bind(fam, await sha(salt + pin), salt).run();
}
// The family's code record; a family from before this change gets its old code (or 1234) moved here.
async function pinRow(db, fam) {
  let r = await db.prepare("SELECT hash,salt,fails,lock_until FROM fpins WHERE family=?").bind(fam).first();
  if (r) return r;
  const cfg = await db.prepare("SELECT data FROM fdocs WHERE family=? AND path='config/main'").bind(fam).first();
  let old = "1234"; try { const c = JSON.parse(cfg?.data || "{}"); if (/^\d{4}$/.test(String(c.pin || ""))) old = String(c.pin); } catch {}
  await setPin(db, fam, old);
  if (cfg) await db.prepare("UPDATE fdocs SET data=json_remove(data,'$.pin') WHERE family=? AND path='config/main'").bind(fam).run();
  return await db.prepare("SELECT hash,salt,fails,lock_until FROM fpins WHERE family=?").bind(fam).first();
}
async function isParent(req, db, fam) {
  const t = req.headers.get("x-parent") || "";
  if (!t) return false;
  return !!await db.prepare("SELECT 1 FROM psess WHERE token=? AND family=? AND exp>?").bind(t, fam, Date.now()).first();
}

// --- What the kids' screen may write without the parent code ---
const ymdUTC = d => d.toISOString().slice(0, 10);
// "Today" on the family's device must be within a day of the server's date (time zones), so a day can't be closed early.
const nearToday = d => { const n = Date.now(); return typeof d === "string" && [ymdUTC(new Date(n - 864e5)), ymdUTC(new Date(n)), ymdUTC(new Date(n + 864e5))].includes(d); };
const okMarks = (m, isVal) => m === undefined || (m && typeof m === "object" && !Array.isArray(m) && Object.keys(m).length <= 100 && Object.entries(m).every(([k, v]) => k.length <= 40 && isVal(v)));
const okDone = m => okMarks(m, v => v === false || (typeof v === "number" && isFinite(v)));
const okSkip = m => okMarks(m, v => typeof v === "boolean");
function kidDayPatch(o, cur) {
  // Only ticks and "didn't happen" marks on today's (or yesterday's/tomorrow's, for time zones) open day.
  const m = /^days\/(\d{4}-\d{2}-\d{2})_([A-Za-z0-9]+)$/.exec(o.path || "");
  if (!m || !nearToday(m[1]) || cur?.closed) return null;
  const d = o.data || {};
  if (!okDone(d.done) || !okSkip(d.skip)) return null;
  if (o.op === "set" && !cur) {
    const extra = Object.keys(d).filter(k => !["date", "kid", "added", "removed", "done", "skip", "closed"].includes(k));
    if (extra.length || d.date !== m[1] || d.kid !== m[2] || (d.added || []).length || (d.removed || []).length || d.closed) return null;
    return { create: { date: m[1], kid: m[2], added: [], removed: [], done: d.done || {}, skip: d.skip || {}, closed: false } };
  }
  // A "create" that lost a race with another device: keep only its ticks.
  if (o.op === "set" && cur && (d.date !== m[1] || d.kid !== m[2] || (d.added || []).length || (d.removed || []).length)) return null;
  if (o.op !== "set" && Object.keys(d).some(k => k !== "done" && k !== "skip")) return null;
  return { patch: { ...(d.done ? { done: d.done } : {}), ...(d.skip ? { skip: d.skip } : {}) } };
}

// Stars of one day, the same way the page counts them: ticked tasks that are on that day's list, at their current value.
function earnedOf(day, tpl) {
  const [y, mo, dd] = day.date.split("-").map(Number), dow = new Date(Date.UTC(y, mo - 1, dd)).getUTCDay(), rem = day.removed || [];
  const tasks = (tpl || []).filter(t => (t.days || []).includes(dow) && !rem.includes(t.id)).concat(day.added || []);
  const n = v => typeof v === "number" && isFinite(v) ? v : 0;
  return tasks.filter(t => typeof day.done?.[t.id] === "number" && day.skip?.[t.id] !== true).reduce((a, t) => a + n(t.points), 0);
}

// Every query below is limited to the caller's family.
async function api(req, url, db, fam) {
  const ver = async () => (await db.prepare("SELECT v FROM fmeta WHERE family=?").bind(fam).first("v")) || 0;
  const getDoc = async p => { const r = await db.prepare("SELECT data FROM fdocs WHERE family=? AND path=?").bind(fam, p).first(); return r ? JSON.parse(r.data) : null; };
  const put = (p, d) => db.prepare("INSERT INTO fdocs(family,path,col,data,updated) VALUES(?,?,?,?,?) ON CONFLICT(family,path) DO UPDATE SET data=excluded.data, updated=excluded.updated").bind(fam, p, colOf(p), JSON.stringify(d), Date.now());
  const patch = (p, d) => db.prepare("UPDATE fdocs SET data=json_patch(data,?), updated=? WHERE family=? AND path=?").bind(JSON.stringify(d), Date.now(), fam, p);
  const bump = () => db.prepare("INSERT INTO fmeta(family,v) VALUES(?,1) ON CONFLICT(family) DO UPDATE SET v=v+1").bind(fam);
  const noPin = d => { if (d && typeof d === "object") delete d.pin; return d; };
  if (url.pathname === "/api/v") return json({ v: await ver() });
  if (req.method !== "POST" || !(req.headers.get("content-type") || "").includes("application/json")) return json({ error: "method" }, 405);
  let body; try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }

  if (url.pathname === "/api/q") {
    const out = [];
    for (const q of (body.q || []).slice(0, 64)) {
      if (q.path) { out.push(validPath(q.path) ? { data: q.path === "config/main" ? noPin(await getDoc(q.path)) : await getDoc(q.path) } : { error: "path" }); continue; }
      const { results } = await db.prepare("SELECT path,data FROM fdocs WHERE family=? AND col=?").bind(fam, String(q.col || "")).all();
      out.push({ docs: results.map(r => ({ path: r.path, data: r.path === "config/main" ? noPin(JSON.parse(r.data)) : JSON.parse(r.data) })).filter(d => (q.where || []).every(([f, v]) => d.data[f] === v)) });
    }
    return json({ v: await ver(), r: out });
  }

  // Parent code: check it and open a parent session.
  if (url.pathname === "/api/pin") {
    const r = await pinRow(db, fam), now = Date.now();
    if (r.lock_until > now) return json({ error: "locked", wait: Math.ceil((r.lock_until - now) / 60e3) }, 429);
    if (!/^\d{4}$/.test(String(body.pin || "")) || await sha(r.salt + body.pin) !== r.hash) {
      const fails = r.fails + 1;
      await db.prepare("UPDATE fpins SET fails=?, lock_until=? WHERE family=?").bind(fails >= MAX_FAILS ? 0 : fails, fails >= MAX_FAILS ? now + LOCK_MS : 0, fam).run();
      return json({ error: fails >= MAX_FAILS ? "locked" : "wrong", wait: 10 }, fails >= MAX_FAILS ? 429 : 401);
    }
    const token = hex(crypto.getRandomValues(new Uint8Array(24)));
    await db.batch([db.prepare("UPDATE fpins SET fails=0, lock_until=0 WHERE family=?").bind(fam),
      db.prepare("DELETE FROM psess WHERE exp<?").bind(now),
      db.prepare("INSERT INTO psess(token,family,exp) VALUES(?,?,?)").bind(token, fam, now + SESSION_MS)]);
    return json({ token, exp: now + SESSION_MS });
  }
  if (url.pathname === "/api/pin/logout") { await db.prepare("DELETE FROM psess WHERE token=?").bind(req.headers.get("x-parent") || "").run(); return json({ ok: true }); }

  // A brand-new family (no settings yet) may set itself up once without a code; after that, parent changes need the code.
  const parent = await isParent(req, db, fam) || !await db.prepare("SELECT 1 FROM fdocs WHERE family=? AND path='config/main'").bind(fam).first();

  if (url.pathname === "/api/pin/set") {
    if (!parent) return json({ error: "parent" }, 403);
    if (!/^\d{4}$/.test(String(body.pin || ""))) return json({ error: "pin" }, 400);
    await setPin(db, fam, String(body.pin));
    return json({ ok: true });
  }

  // Close finished days: their stars move into the history. Done here, so the page can't invent stars.
  if (url.pathname === "/api/settle") {
    if (!nearToday(body.today)) return json({ error: "date" }, 400);
    const { results } = await db.prepare("SELECT path,data FROM fdocs WHERE family=? AND col='days'").bind(fam).all();
    const open = results.map(r => ({ path: r.path, d: JSON.parse(r.data) })).filter(x => !x.d.closed && x.d.date && x.d.date < body.today && x.d.kid);
    if (!open.length) return json({ closed: [] });
    const tpls = {}, stmts = [], closed = [];
    for (const x of open) {
      if (!(x.d.kid in tpls)) tpls[x.d.kid] = (await getDoc("templates/" + x.d.kid))?.tasks || [];
      const pts = earnedOf(x.d, tpls[x.d.kid]), id = x.path.split("/")[1];
      if (pts > 0) stmts.push(put("ledger/day_" + id, { kid: x.d.kid, amount: pts, reason: "משימות היום", date: x.d.date, ts: Date.parse(x.d.date + "T23:59:59Z"), type: "day" }));
      stmts.push(patch(x.path, { closed: true, earned: pts }));
      closed.push({ id, earned: pts });
    }
    stmts.push(bump());
    await db.batch(stmts);
    return json({ closed });
  }

  if (url.pathname === "/api/w") {
    const stmts = [], res = [];
    try {
      for (const o of (body.ops || []).slice(0, 50)) {
        if (o.op === "add") {
          const col = String(o.col), p = col + "/" + crypto.randomUUID().replace(/-/g, "").slice(0, 16);
          if (!validPath(p)) throw new Error("path");
          let data = o.data || {};
          if (!parent) {
            // A child may only ask for a prize from the store, at its real price.
            if (col !== "requests") throw new Error("parent");
            const pr = validPath("prizes/" + data.prizeId) && await getDoc("prizes/" + data.prizeId);
            if (!pr || typeof data.kid !== "string") throw new Error("parent");
            data = { kid: data.kid, prizeId: data.prizeId, title: pr.title, icon: pr.icon || "🎁", cost: pr.cost, status: "pending", ts: Date.now() };
          }
          stmts.push(put(p, data)); res.push({ path: p }); continue;
        }
        if (!validPath(o.path)) throw new Error("path");
        if (o.path === "config/main" && o.data) o.data = noPin(o.data);
        if (!parent) {
          if (o.op !== "set" && o.op !== "update") throw new Error("parent");
          const cur = await getDoc(o.path), k = kidDayPatch(o, cur);
          if (!k) throw new Error("parent");
          if (k.create) stmts.push(put(o.path, k.create)); else stmts.push(patch(o.path, k.patch));
          res.push({ path: o.path }); continue;
        }
        if (o.op === "set") stmts.push(put(o.path, o.data || {}));
        else if (o.op === "update") {
          if (!await db.prepare("SELECT 1 FROM fdocs WHERE family=? AND path=?").bind(fam, o.path).first()) throw new Error("missing");
          // Merged inside the database in one statement, so two devices ticking at the same moment don't overwrite each other.
          stmts.push(patch(o.path, o.data || {}));
        }
        else if (o.op === "delete") stmts.push(db.prepare("DELETE FROM fdocs WHERE family=? AND path=?").bind(fam, o.path));
        else throw new Error("op");
        res.push({ path: o.path });
      }
    } catch (e) { const m = String(e.message || e); return json({ error: m }, m === "parent" ? 403 : 400); }
    stmts.push(bump());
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
  if (url.pathname === "/admin/family/resetpin") {
    const id = String(b.id || "");
    if (!await db.prepare("SELECT 1 FROM families WHERE id=?").bind(id).first()) return json({ error: "not found" }, 404);
    await setPin(db, id, "1234");
    await db.prepare("DELETE FROM psess WHERE family=?").bind(id).run();
    return json({ ok: true });
  }
  if (url.pathname === "/admin/family/delete") {
    const id = String(b.id || "");
    if (await db.prepare("SELECT 1 FROM fmembers WHERE family_id=?").bind(id).first()) return json({ error: "קודם צריך להוציא את המיילים מהמשפחה" }, 400);
    await db.batch([db.prepare("DELETE FROM families WHERE id=?").bind(id), db.prepare("DELETE FROM fdocs WHERE family=?").bind(id), db.prepare("DELETE FROM fmeta WHERE family=?").bind(id), db.prepare("DELETE FROM fpins WHERE family=?").bind(id), db.prepare("DELETE FROM psess WHERE family=?").bind(id)]);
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
