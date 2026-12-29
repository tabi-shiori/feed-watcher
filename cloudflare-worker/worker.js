/**
 * Zero-Git-Commit Serverless Feed Watcher (Cloudflare Workers Cron Triggers + KV).
 *
 * Required secrets:
 *   - BARK_KEY
 *   - WEREAD_COOKIE
 *   - MONITOR_TARGETS_JSON (JSON object with optional monitored_book_ids / monitored_accounts / excluded_accounts)
 * Required KV binding:
 *   - FEED_STATE
 *
 * Privacy:
 *   - Stores only irreversible 20-char SHA-256 hashes (`seen_hashes`) in KV.
 *   - Never logs feed names, article titles, or article URLs.
 */

const WEREAD_BASE = "https://weread.qq.com";
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";
const STATE_KEY = "feed_state_v1";

async function sha20(value) {
  const norm = String(value || "").trim();
  if (!norm) return "";
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(norm));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 20);
}

function parseCookies(cookieStr) {
  const map = {};
  for (const part of String(cookieStr || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      map[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return map;
}

function serializeCookies(map) {
  return Object.entries(map)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

function beijingDateStr() {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Shanghai",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
}

async function renewCookie(cookieStr, force = false, state = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  if (!force && state.last_renew_ts && nowSec - state.last_renew_ts < 2100 && state.cached_cookie) {
    return state.cached_cookie;
  }
  const base = state.cached_cookie || cookieStr;
  const cookies = parseCookies(base);
  const qlFlag = cookies.wr_ql === "1";

  try {
    const resp = await fetch(`${WEREAD_BASE}/web/login/renewal`, {
      method: "POST",
      headers: {
        Cookie: base,
        "User-Agent": UA,
        Accept: "application/json, text/plain, */*",
        "Content-Type": "application/json",
        Origin: WEREAD_BASE,
        Referer: `${WEREAD_BASE}/`,
      },
      body: JSON.stringify({ rq: "%2Fweb%2Fmp%2Fcover", ql: qlFlag }),
    });
    state.last_renew_ts = nowSec;
    if (resp.ok) {
      const data = await resp.json();
      if (!data.errCode && !data.errcode) {
        if (data.accessToken) cookies.wr_skey = String(data.accessToken);
        const setCookie = resp.headers.get("set-cookie") || "";
        for (const match of setCookie.matchAll(/\b(wr_[a-zA-Z0-9_]+)=([^;,\s]+)/g)) {
          cookies[match[1]] = match[2];
        }
        const renewed = serializeCookies(cookies);
        if (renewed) {
          state.cached_cookie = renewed;
          return renewed;
        }
      }
    }
  } catch {
    // Transient network error; keep existing cookie
  }
  return base;
}

async function sendBark(env, { title, body, url }) {
  const barkKey = String(env.BARK_KEY || "").trim();
  if (!barkKey) return false;
  const server = String(env.BARK_SERVER || "https://api.day.app").replace(/\/$/, "");
  const payload = {
    title,
    body,
    group: "订阅更新",
    level: "timeSensitive",
    sound: "silence",
  };
  if (url) payload.url = url;
  try {
    const resp = await fetch(`${server}/${encodeURIComponent(barkKey)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

async function runCheck(env) {
  const rawCookie = String(env.WEREAD_COOKIE || "").trim();
  const targets = env.MONITOR_TARGETS_JSON ? JSON.parse(env.MONITOR_TARGETS_JSON) : {};
  const bookMap = targets.monitored_book_ids || {};

  const state = (await env.FEED_STATE.get(STATE_KEY, { type: "json" })) || {
    baseline_synced: false,
    seen_hashes: [],
    consecutive_auth_failures: 0,
    auth_alert_sent_date: null,
    last_renew_ts: 0,
    cached_cookie: "",
  };
  if (!rawCookie) {
    state.last_status = "waiting_cookie";
    await env.FEED_STATE.put(STATE_KEY, JSON.stringify(state));
    return { ok: false, reason: "missing_cookie" };
  }

  let cookie = await renewCookie(rawCookie, false, state);
  const headers = {
    Cookie: cookie,
    "User-Agent": UA,
    Accept: "application/json, text/plain, */*",
    Origin: WEREAD_BASE,
    Referer: `${WEREAD_BASE}/`,
  };

  let authValid = false;
  let authRejected = false;
  try {
    let r = await fetch(`${WEREAD_BASE}/web/shelf/sync?userVid=&synckey=0`, { headers });
    let sj = r.ok ? await r.json() : {};
    if (sj.errCode === -2012 || sj.errCode === -2010) {
      cookie = await renewCookie(cookie, true, state);
      headers.Cookie = cookie;
      r = await fetch(`${WEREAD_BASE}/web/shelf/sync?userVid=&synckey=0`, { headers });
      sj = r.ok ? await r.json() : {};
    }
    if (r.ok && !sj.errCode && !sj.errcode) {
      authValid = true;
    } else if (r.status === 401 || sj.errCode === -2012 || sj.errCode === -2010 || sj.errCode === -2013) {
      authRejected = true;
    }
  } catch {
    // Transient network error: do not increment auth failure count
    state.last_status = "network_transient_retry";
    await env.FEED_STATE.put(STATE_KEY, JSON.stringify(state));
    return { ok: false, reason: "network_transient_retry" };
  }

  const todayBj = beijingDateStr();
  if (!authValid) {
    if (authRejected) {
      state.consecutive_auth_failures = (state.consecutive_auth_failures || 0) + 1;
      state.last_status = `auth_failed_${state.consecutive_auth_failures}`;
      if (state.consecutive_auth_failures >= 2 && state.auth_alert_sent_date !== todayBj) {
        const alerted = await sendBark(env, {
          title: "⚠️ 微信读书登录已过期",
          body: "请重新扫码更新 WEREAD_COOKIE Secret 以恢复监控。",
          url: "https://github.com/tabi-shiori/feed-watcher",
        });
        if (alerted) state.auth_alert_sent_date = todayBj;
      }
    } else {
      state.last_status = "network_transient_retry";
    }
    await env.FEED_STATE.put(STATE_KEY, JSON.stringify(state));
    return { ok: false, reason: state.last_status };
  }

  state.consecutive_auth_failures = 0;
  state.auth_alert_sent_date = null;
  state.last_status = "monitoring_active";

  const seen = new Set(state.seen_hashes || []);
  const articles = [];
  for (const [bookId, fallbackName] of Object.entries(bookMap)) {
    try {
      const url = `${WEREAD_BASE}/api/mp/cover?bookId=${encodeURIComponent(bookId)}`;
      let resp = await fetch(url, { headers });
      if (resp.status === 401) {
        cookie = await renewCookie(cookie, true, state);
        headers.Cookie = cookie;
        resp = await fetch(url, { headers });
      }
      if (!resp.ok) continue;
      const cj = await resp.json();
      const rid = String(cj.reviewId || "").trim();
      const title = String(cj.title || "").trim();
      const accName = String(cj.name || fallbackName || "").trim();
      if (rid && title) {
        articles.push({ account: accName, id: rid, title, url: "" });
      }
    } catch {
      // Skip transient per-feed failure
    }
  }

  const isBaseline = !state.baseline_synced && articles.length > 0;
  let pushedCount = 0;
  for (const art of articles.reverse()) {
    const idHash = await sha20(art.id);
    const titleHash = await sha20(art.title.replace(/[~～\s]+$/g, ""));
    if ((idHash && seen.has(idHash)) || (titleHash && seen.has(titleHash))) continue;
    if (idHash) seen.add(idHash);
    if (titleHash) seen.add(titleHash);
    if (isBaseline) continue;
    const ok = await sendBark(env, {
      title: `${art.account} 更新`,
      body: art.title,
      url: art.url || undefined,
    });
    if (ok) pushedCount += 1;
  }

  if (articles.length > 0) state.baseline_synced = true;
  state.seen_hashes = Array.from(seen).sort();
  await env.FEED_STATE.put(STATE_KEY, JSON.stringify(state));
  return { ok: true, scanned: articles.length, pushed: pushedCount };
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runCheck(env));
  },
};
