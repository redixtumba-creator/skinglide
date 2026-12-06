const MAX_REQ_PER_10_SEC = 80;
const HONEYPOT_NICK = "admin";
const HONEYPOT_PASS = "admin123";

let reqWindowStart = Date.now();
let reqCountInWindow = 0;
let lastAlertTime = 0;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    };

    if (request.method === "OPTIONS") return new Response(null, { headers: cors });

    const secBlock = await checkSecurity(request, env, ctx, cors);
    if (secBlock) return secBlock;

    if (url.pathname === "/api/register" && request.method === "POST") return handleRegister(request, env, cors);
    if (url.pathname === "/api/login" && request.method === "POST") return handleLogin(request, env, ctx, cors);
    if (url.pathname === "/api/google-login" && request.method === "POST") return handleGoogleLogin(request, env, cors);
    if (url.pathname === "/api/user" && request.method === "GET") return handleGetUser(request, env, cors);
    if (url.pathname === "/api/save" && request.method === "POST") return handleSave(request, env, cors);

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not found", { status: 404, headers: cors });
  }
};

async function sendEmergencyAlert(env, ctx, title, details) {
  const now = Date.now();
  if (now - lastAlertTime < 120000) return;
  lastAlertTime = now;

  if (!env.TG_BOT_TOKEN || !env.TG_CHAT_ID) return;

  const timeStr = new Date().toLocaleString("ru-RU", { timeZone: "Europe/Minsk" });
  const text = `🚨 <b>ТРЕВОГА SKINGLIDE!</b>\n\n<b>Событие:</b> ${title}\n<b>Детали:</b> ${details}\n<b>Время:</b> ${timeStr}`;

  const task = (async () => {
    for (let i = 1; i <= 3; i++) {
      await fetch(`https://telegram.org{env.TG_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: env.TG_CHAT_ID,
          text: `[СИГНАЛ ${i}/3]\n${text}`,
          parse_mode: "HTML",
          disable_notification: false
        })
      }).catch(() => {});
      await new Promise(r => setTimeout(r, 800));
    }
  })();

  if (ctx && ctx.waitUntil) ctx.waitUntil(task);
}

async function checkSecurity(request, env, ctx, cors) {
  const now = Date.now();
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";

  if (now - reqWindowStart > 10000) {
    reqWindowStart = now;
    reqCountInWindow = 0;
  }
  reqCountInWindow++;

  if (reqCountInWindow > MAX_REQ_PER_10_SEC) {
    sendEmergencyAlert(env, ctx, "DDoS-нагрузка на сервер!", `Поток: ${reqCountInWindow} запросов за 10 сек. Сайт переведён в режим защиты.`);
    return new Response(
      JSON.stringify({ success: false, error: "Сервер переведён в режим защиты от перегрузки. Повторите через минуту." }),
      { status: 503, headers: { ...cors, "Content-Type": "application/json" } }
    );
  }

  if (ip !== "unknown") {
    try {
      const ban = await env.DB.prepare("SELECT banned_until FROM banned_ips WHERE ip = ?").bind(ip).first();
      if (ban && ban.banned_until > now) {
        return new Response(
          JSON.stringify({ success: false, error: "Ваш IP заблокирован системой безопасности SkinGlide." }),
          { status: 403, headers: { ...cors, "Content-Type": "application/json" } }
        );
      }
    } catch (e) {}
  }

  return null;
}

async function registerFailedLogin(request, env, ctx) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (ip === "unknown") return;
  const now = Date.now();

  try {
    const row = await env.DB.prepare("SELECT attempts, first_attempt_at FROM login_attempts WHERE ip = ?").bind(ip).first();
    if (!row || (now - row.first_attempt_at > 15000)) {
      await env.DB.prepare("INSERT OR REPLACE INTO login_attempts (ip, attempts, first_attempt_at) VALUES (?, 1, ?)")
        .bind(ip, now).run();
    } else {
      const newAttempts = row.attempts + 1;
      if (newAttempts >= 4) {
        await env.DB.prepare("INSERT OR REPLACE INTO banned_ips (ip, reason, banned_until) VALUES (?, 'Brute-force', ?)")
          .bind(ip, now + 7200000).run();
        await env.DB.prepare("DELETE FROM login_attempts WHERE ip = ?").bind(ip).run();
        sendEmergencyAlert(env, ctx, "Авто-бан взломщика (Brute-force)", `IP ${ip} пытался подобрать пароль и заблокирован на 2 часа.`);
      } else {
        await env.DB.prepare("UPDATE login_attempts SET attempts = ? WHERE ip = ?")
          .bind(newAttempts, ip).run();
      }
    }
  } catch (e) {}
}

async function hashPassword(pass) {
  const msgBuffer = new TextEncoder().encode(pass);
  const hashBuffer = await crypto.subtle.digest("SHA-256", msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

async function handleRegister(request, env, cors) {
  try {
    const { nick, email, pass } = await request.json();
    if (!nick || !email || !pass) return Response.json({ success: false, error: "Заполните все поля" }, { headers: cors });

    const existing = await env.DB.prepare("SELECT id FROM users WHERE nick = ? OR email = ?").bind(nick, email).first();
    if (existing) return Response.json({ success: false, error: "Ник или E-mail уже заняты" }, { headers: cors });

    const hash = await hashPassword(pass);
    const result = await env.DB.prepare(
      "INSERT INTO users (nick, email, password_hash, avatar, inv) VALUES (?, ?, ?, ?, ?)"
    ).bind(nick, email, hash, "", "[]").run();

    return Response.json({
      success: true,
      user: { id: result.meta.last_row_id, nick, email, avatar: "", isBeta: false, days: 0, inv: [] }
    }, { headers: cors });
  } catch (e) {
    return Response.json({ success: false, error: e.message }, { headers: cors });
  }
}

async function handleLogin(request, env, ctx, cors) {
  try {
    const { nick, pass } = await request.json();
    if (!nick || !pass) return Response.json({ success: false, error: "Введите логин и пароль" }, { headers: cors });

    if (String(nick).toLowerCase() === HONEYPOT_NICK && String(pass) === HONEYPOT_PASS) {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      if (ip !== "unknown") {
        await env.DB.prepare("INSERT OR REPLACE INTO banned_ips (ip, reason, banned_until) VALUES (?, 'Honeypot', ?)")
          .bind(ip, Date.now() + 315360000000).run();
      }
      sendEmergencyAlert(env, ctx, "Сработала ловушка (Honeypot)!", `IP ${ip} ввёл пароль-ловушку и получил вечный бан.`);
      return Response.json({ success: false, error: "Доступ заблокирован системой безопасности." }, { status: 403, headers: cors });
    }

    const row = await env.DB.prepare("SELECT * FROM users WHERE nick = ?").bind(nick).first();
    if (!row) {
      await registerFailedLogin(request, env, ctx);
      return Response.json({ success: false, error: "Пользователь не найден" }, { headers: cors });
    }
    if (!row.password_hash) return Response.json({ success: false, error: "Этот аккаунт создан через Google. Войдите через Google." }, { headers: cors });

    const hash = await hashPassword(pass);
    if (hash !== row.password_hash) {
      await registerFailedLogin(request, env, ctx);
      return Response.json({ success: false, error: "Неверный пароль" }, { headers: cors });
    }

    return Response.json({
      success: true,
      user: {
        id: row.id, nick: row.nick, email: row.email, avatar: row.avatar || "",
        isBeta: Boolean(row.is_beta), days: row.days, inv: JSON.parse(row.inv || "[]")
      }
    }, { headers: cors });
  } catch (e) {
    return Response.json({ success: false, error: e.message }, { headers: cors });
  }
}

async function handleGoogleLogin(request, env, cors) {
  try {
    const { credential } = await request.json();
    if (!credential) return Response.json({ success: false, error: "Нет токена" }, { headers: cors });

    const payload = await verifyGoogleToken(credential, env.GOOGLE_CLIENT_ID);
    if (!payload) return Response.json({ success: false, error: "Неверный токен Google" }, { headers: cors });

    const { sub, email, name, picture } = payload;

    let row = await env.DB.prepare("SELECT * FROM users WHERE google_sub = ?").bind(sub).first();
    if (!row) row = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();

    if (row) {
      if (!row.google_sub) {
        await env.DB.prepare("UPDATE users SET google_sub = ? WHERE id = ?").bind(sub, row.id).run();
      }
      return Response.json({
        success: true,
        user: {
          id: row.id, nick: row.nick, email: row.email, avatar: row.avatar || picture || "",
          isBeta: Boolean(row.is_beta), days: row.days, inv: JSON.parse(row.inv || "[]")
        }
      }, { headers: cors });
    }

    const baseNick = ((name || email.split("@")[0] || "User").trim()) || "User";
    let finalNick = baseNick;
    let suffix = 2;
    while (true) {
      const check = await env.DB.prepare("SELECT id FROM users WHERE nick = ?").bind(finalNick).first();
      if (!check) break;
      finalNick = `${baseNick}_${suffix++}`;
    }
    const result = await env.DB.prepare(
      "INSERT INTO users (google_sub, email, nick, avatar, inv) VALUES (?, ?, ?, ?, ?)"
    ).bind(sub, email, finalNick, picture || "", "[]").run();

    return Response.json({
      success: true,
      user: { id: result.meta.last_row_id, nick: finalNick, email, avatar: picture || "", isBeta: false, days: 0, inv: [] }
    }, { headers: cors });
  } catch (e) {
    return Response.json({ success: false, error: e.message }, { headers: cors });
  }
}

async function handleGetUser(request, env, cors) {
  try {
    const url = new URL(request.url);
    const id = url.searchParams.get("id");
    let row;
    if (id) {
      row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
    } else {
      const nick = url.searchParams.get("nick");
      if (!nick) return Response.json({ success: false, error: "Нет id/nick" }, { headers: cors });
      row = await env.DB.prepare("SELECT * FROM users WHERE nick = ?").bind(nick).first();
    }
    if (!row) return Response.json({ success: false, error: "Не найден" }, { headers: cors });
    return Response.json({
      success: true,
      user: {
        id: row.id, nick: row.nick, email: row.email, avatar: row.avatar || "",
        isBeta: Boolean(row.is_beta), days: row.days, inv: JSON.parse(row.inv || "[]")
      }
    }, { headers: cors });
  } catch (e) {
    return Response.json({ success: false, error: e.message }, { headers: cors });
  }
}

async function handleSave(request, env, cors) {
  try {
    const { id, nick, inv, isBeta, days, avatar } = await request.json();
    if (!id) return Response.json({ success: false, error: "Нет id" }, { headers: cors });

    if (nick) {
      const clash = await env.DB.prepare("SELECT id FROM users WHERE nick = ? AND id != ?").bind(nick, id).first();
      if (clash) return Response.json({ success: false, error: "Ник уже занят" }, { headers: cors });
    }

    await env.DB.prepare(
      "UPDATE users SET nick = COALESCE(?, nick), inv = ?, is_beta = ?, days = ?, avatar = ? WHERE id = ?"
    ).bind(
      nick || null, JSON.stringify(inv || []), isBeta ? 1 : 0, days || 0, avatar || "", id
    ).run();

    return Response.json({ success: true }, { headers: cors });
  } catch (e) {
    return Response.json({ success: false, error: e.message }, { headers: cors });
  }
}

function decodeBase64Url(str) {
  let base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4 !== 0) {
    base64 += "=";
  }
  return atob(base64);
}

async function verifyGoogleToken(token, clientId) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const payload = JSON.parse(decodeBase64Url(parts[1]));
    if (payload.aud !== clientId) return null;
    if (!["https://google.com", "google.com"].includes(payload.iss)) return null;
    if (payload.exp * 1000 < Date.now()) return null;

    const certsRes = await fetch("googleapis.com");
    const certs = await certsRes.json();
    const header = JSON.parse(decodeBase64Url(parts[0]));
    const key = certs.keys.find(k => k.kid === header.kid);
    if (!key) return null;

    const cryptoKey = await crypto.subtle.importKey(
      "jwk", key, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]
    );

    const rawSig = decodeBase64Url(parts[2]);
    const signature = Uint8Array.from(rawSig, c => c.charCodeAt(0));
    const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, data);

    return valid ? payload : null;
  } catch {
    return null;
  }
}
