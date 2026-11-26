export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    };

    if (request.method === "OPTIONS") return new Response(null, { headers: cors });

    if (url.pathname === "/api/register" && request.method === "POST") return handleRegister(request, env, cors);
    if (url.pathname === "/api/login" && request.method === "POST") return handleLogin(request, env, cors);
    if (url.pathname === "/api/google-login" && request.method === "POST") return handleGoogleLogin(request, env, cors);
    if (url.pathname === "/api/user" && request.method === "GET") return handleGetUser(request, env, cors);
    if (url.pathname === "/api/save" && request.method === "POST") return handleSave(request, env, cors);

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not found", { status: 404, headers: cors });
  }
};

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

async function handleLogin(request, env, cors) {
  try {
    const { nick, pass } = await request.json();
    if (!nick || !pass) return Response.json({ success: false, error: "Введите логин и пароль" }, { headers: cors });

    const row = await env.DB.prepare("SELECT * FROM users WHERE nick = ?").bind(nick).first();
    if (!row) return Response.json({ success: false, error: "Пользователь не найден" }, { headers: cors });
    if (!row.password_hash) return Response.json({ success: false, error: "Этот аккаунт создан через Google. Войдите через Google." }, { headers: cors });

    const hash = await hashPassword(pass);
    if (hash !== row.password_hash) return Response.json({ success: false, error: "Неверный пароль" }, { headers: cors });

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
    if (!["https://google.com", "://google.com"].includes(payload.iss)) return null;
    if (payload.exp * 1000 < Date.now()) return null;

    const certsRes = await fetch("https://www.googleapis.com/oauth2/v3/certs");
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
