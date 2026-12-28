// Home Apps hub: home.gnr-solutions.co.il
// - "/" and "/api/admin/*": the owner's admin screen (Cloudflare Access lets only the owner's email in).
// - "/<app>/...": forwards to that app's own Worker through a service binding, after checking that the
//   signed-in email may use the app. The app gets the checked email in x-hub-* headers.
import ADMIN from "./admin.html";
import SHARE_KIDS_IMG from "./share-kids.jpg";

const APPS = [
  { id: "kidsdailytasks", name: "משימות יומיות לילדים", icon: "🌞", binding: "KIDSDAILYTASKS", aud: "APP_AUD_KIDSDAILYTASKS", share: "kids" },
];

const json = (v, s = 200) => new Response(JSON.stringify(v), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), c => c.charCodeAt(0));
let certCache = { at: 0, keys: [] };

// Returns {email, aud} from a valid Cloudflare Access token, or null.
async function access(req, env) {
  if (env.DEV_EMAIL) return { email: env.DEV_EMAIL.toLowerCase(), aud: [env.DEV_AUD || ""] };
  const tok = req.headers.get("cf-access-jwt-assertion");
  if (!tok) return null;
  try {
    const [h, p, sig] = tok.split(".");
    const head = JSON.parse(new TextDecoder().decode(b64u(h)));
    const body = JSON.parse(new TextDecoder().decode(b64u(p)));
    if (body.iss !== env.ACCESS_ISS) return null;
    if (!body.exp || body.exp * 1000 < Date.now()) return null;
    if (Date.now() - certCache.at > 3600e3 || !certCache.keys.some(k => k.kid === head.kid)) {
      const r = await fetch(env.ACCESS_ISS + "/cdn-cgi/access/certs");
      certCache = { at: Date.now(), keys: (await r.json()).keys || [] };
    }
    const jwk = certCache.keys.find(k => k.kid === head.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(sig), new TextEncoder().encode(h + "." + p))) return null;
    return { email: String(body.email || "").toLowerCase(), aud: Array.isArray(body.aud) ? body.aud : [body.aud] };
  } catch { return null; }
}
const isSuper = (env, email) => !!email && String(env.SUPER_EMAILS || "").toLowerCase().split(",").map(s => s.trim()).includes(email);

function deny(email, isApi) {
  if (isApi) return json({ error: "forbidden" }, 403);
  return new Response(`<!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>אין גישה</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#e6f4ff;color:#14213d;font:18px/1.5 system-ui,sans-serif;padding:20px}main{background:#fff;border-radius:24px;padding:28px;max-width:440px;text-align:center}h1{margin:0 0 8px;font-size:30px}a{display:inline-block;margin-top:14px;padding:10px 18px;border-radius:12px;background:#14213d;color:#fff;text-decoration:none}</style></head>
<body><main><div style="font-size:56px">🔒</div><h1>אין גישה</h1><p>המייל ${esc(email || "")} לא מורשה לדף הזה.<br>אם זו טעות, פנו למי ששלח לכם את הקישור.</p><a href="/cdn-cgi/access/logout">כניסה עם מייל אחר</a></main></body></html>`,
    { status: 403, headers: { "content-type": "text/html; charset=utf-8" } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    // Public share links (an Access "bypass" app covers /share): a page link-preview bots can read, with a picture and a title.
    // It holds nothing private, and a person who opens it is sent on to the app, where the usual login applies.
    if (url.pathname.startsWith("/share/")) return share(url);
    const app = APPS.find(a => url.pathname === "/" + a.id || url.pathname.startsWith("/" + a.id + "/"));
    if (app) return appRequest(req, env, url, app);
    // Everything else is the owner's admin area.
    const who = await access(req, env);
    if (!who || !who.aud.includes(env.ROOT_AUD) || !isSuper(env, who.email)) return deny(who?.email, url.pathname.startsWith("/api/"));
    if (url.pathname.startsWith("/api/admin/")) return adminApi(req, env, url);
    if (url.pathname === "/" || url.pathname === "/index.html") return new Response(ADMIN, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
    return new Response("Not found", { status: 404 });
  }
};

async function appRequest(req, env, url, app) {
  const base = "/" + app.id;
  if (url.pathname === base) return Response.redirect(url.origin + base + "/", 301);
  const isApi = !url.pathname.endsWith("/") && !/\.(png|webmanifest|html)$/.test(url.pathname);
  const who = await access(req, env);
  if (!who || !(who.aud.includes(env[app.aud]) || who.aud.includes(env.ROOT_AUD))) return deny(who?.email, isApi);
  const sup = isSuper(env, who.email);
  if (!sup) {
    const m = await env.DB.prepare("SELECT apps FROM members WHERE email=?").bind(who.email).first();
    let apps = []; try { apps = JSON.parse(m?.apps || "[]"); } catch {}
    if (!apps.includes(app.id)) return deny(who.email, isApi);
  }
  // The app gets the checked email; anything inside the app (families etc.) is the app's own business.
  const fwd = new URL(req.url);
  fwd.pathname = url.pathname.slice(base.length) || "/";
  const headers = new Headers(req.headers);
  for (const k of [...headers.keys()]) if (k.startsWith("x-hub-")) headers.delete(k);
  headers.set("x-hub-email", who.email);
  headers.set("x-hub-super", sup ? "1" : "0");
  return env[app.binding].fetch(new Request(fwd, { method: req.method, headers, body: req.body, redirect: "manual" }));
}

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
async function adminApi(req, env, url) {
  const db = env.DB;
  if (url.pathname === "/api/admin/state") {
    const members = (await db.prepare("SELECT email,apps,created FROM members ORDER BY email").all()).results.map(m => ({ ...m, apps: JSON.parse(m.apps || "[]") }));
    return json({ apps: APPS.map(a => ({ id: a.id, name: a.name, icon: a.icon, url: url.origin + "/" + a.id + "/", share: a.share ? url.origin + "/share/" + a.share : url.origin + "/" + a.id + "/" })), members });
  }
  if (req.method !== "POST" || !(req.headers.get("content-type") || "").includes("application/json")) return json({ error: "method" }, 405);
  const b = await req.json().catch(() => ({}));
  const appIds = APPS.map(a => a.id);
  if (url.pathname === "/api/admin/member") {
    const email = String(b.email || "").trim().toLowerCase();
    if (!EMAIL.test(email)) return json({ error: "המייל לא תקין" }, 400);
    const apps = (Array.isArray(b.apps) ? b.apps : []).filter(a => appIds.includes(a));
    await db.prepare("INSERT INTO members(email,family_id,apps,created) VALUES(?,'',?,?) ON CONFLICT(email) DO UPDATE SET apps=excluded.apps")
      .bind(email, JSON.stringify(apps), Date.now()).run();
    return json({ ok: true });
  }
  if (url.pathname === "/api/admin/member/delete") {
    await db.prepare("DELETE FROM members WHERE email=?").bind(String(b.email || "").toLowerCase()).run();
    return json({ ok: true });
  }
  return json({ error: "not found" }, 404);
}

const SHARES = {
  kids: { to: "/kidsdailytasks/", title: "המשימות שלי", desc: "משימות יומיות לילדים: מסמנים משימות, צוברים כוכבים ומקבלים פרסים", img: "/share/kids.jpg" }
};
function share(url) {
  if (url.pathname === "/share/kids.jpg") return new Response(SHARE_KIDS_IMG, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=86400" } });
  const s = SHARES[url.pathname.slice(7).replace(/\/$/, "")];
  if (!s) return new Response("Not found", { status: 404 });
  const o = url.origin, to = o + s.to;
  const html = `<!DOCTYPE html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${s.title}</title><meta name="description" content="${s.desc}">
<meta property="og:type" content="website"><meta property="og:site_name" content="${s.title}"><meta property="og:locale" content="he_IL">
<meta property="og:title" content="${s.title}"><meta property="og:description" content="${s.desc}"><meta property="og:url" content="${o}${url.pathname}">
<meta property="og:image" content="${o}${s.img}"><meta property="og:image:secure_url" content="${o}${s.img}"><meta property="og:image:type" content="image/jpeg"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="${s.title}">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="${o}${s.img}">
<link rel="icon" type="image/png" href="/kidsdailytasks/icons/sun-32.png">
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#ffe9b8;color:#2a1d00}a{background:#ffb300;color:#2a1d00;font-weight:700;text-decoration:none;border-radius:14px;padding:14px 26px}</style>
</head><body><a href="${to}">כניסה ל${s.title}</a><script>location.replace(${JSON.stringify(to)})</script></body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" } });
}
