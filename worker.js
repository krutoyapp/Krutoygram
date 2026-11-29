import { DurableObject } from "cloudflare:workers";

const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const row = (m) => ({ id: m.id, from: m.from_id, text: m.text, ts: m.ts, read: m.read });

async function hashPw(pw, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: unhex(saltHex), iterations: 100000 }, key, 256);
  return hex(bits);
}

export default {
  fetch(req, env) {
    const { pathname } = new URL(req.url);
    if (pathname.startsWith("/api/") || pathname === "/ws") {
      return env.HUB.get(env.HUB.idFromName("main")).fetch(req);
    }
    return new Response("Not found", { status: 404 });
  },
};

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, name TEXT, bio TEXT DEFAULT '', salt TEXT, hash TEXT)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, a INTEGER, b INTEGER, from_id INTEGER, text TEXT, ts INTEGER, read INTEGER DEFAULT 0)");
    this.sql.exec("CREATE INDEX IF NOT EXISTS msgs_ab ON msgs(a, b)");
  }

  user(id) {
    const u = this.sql.exec("SELECT id, username, name, bio FROM users WHERE id=?", id).toArray()[0];
    if (u) u.online = this.ctx.getWebSockets(String(id)).length > 0;
    return u;
  }

  auth(req, url) {
    const t = (req.headers.get("authorization") || "").replace("Bearer ", "") || url.searchParams.get("token") || "";
    const r = this.sql.exec("SELECT user_id FROM sessions WHERE token=?", t).toArray()[0];
    return r ? r.user_id : 0;
  }

  session(id) {
    const token = crypto.randomUUID() + crypto.randomUUID();
    this.sql.exec("INSERT INTO sessions(token, user_id) VALUES(?, ?)", token, id);
    return json({ token, me: this.user(id) });
  }

  push(uid, obj) {
    const s = JSON.stringify(obj);
    for (const w of this.ctx.getWebSockets(String(uid))) w.send(s);
  }

  markRead(me, peer) {
    const a = Math.min(me, peer), b = Math.max(me, peer);
    this.sql.exec("UPDATE msgs SET read=1 WHERE a=? AND b=? AND from_id=? AND read=0", a, b, peer);
    this.push(peer, { type: "read", by: me });
  }

  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/ws") {
      if (req.headers.get("Upgrade") !== "websocket") return new Response("Expected WebSocket", { status: 426 });
      const uid = this.auth(req, url);
      if (!uid) return new Response("Unauthorized", { status: 401 });
      const pair = new WebSocketPair();
      this.ctx.acceptWebSocket(pair[1], [String(uid)]);
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    try {
      return await this.api(req, url);
    } catch (e) {
      return json({ error: "Ошибка сервера" }, 500);
    }
  }

  async api(req, url) {
    const p = url.pathname;
    const body = req.method === "POST" || req.method === "PUT" ? await req.json().catch(() => ({})) : {};

    if (p === "/api/register") {
      const u = String(body.username || "").toLowerCase().replace(/^@/, "");
      const name = String(body.name || "").trim().slice(0, 30);
      const pw = String(body.password || "");
      if (!/^[a-z][a-z0-9_]{4,31}$/.test(u)) return json({ error: "Юзернейм: 5–32 символа, латиница, цифры и «_», начинается с буквы" }, 400);
      if (!name || pw.length < 6) return json({ error: "Введите имя и пароль не короче 6 символов" }, 400);
      if (this.sql.exec("SELECT 1 FROM users WHERE username=?", u).toArray().length) return json({ error: "Этот юзернейм занят" }, 409);
      const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
      const id = this.sql.exec("INSERT INTO users(username, name, salt, hash) VALUES(?, ?, ?, ?) RETURNING id", u, name, salt, await hashPw(pw, salt)).one().id;
      return this.session(id);
    }
    if (p === "/api/login") {
      const u = String(body.username || "").toLowerCase().replace(/^@/, "");
      const r = this.sql.exec("SELECT id, salt, hash FROM users WHERE username=?", u).toArray()[0];
      if (!r || (await hashPw(String(body.password || ""), r.salt)) !== r.hash) return json({ error: "Неверный юзернейм или пароль" }, 401);
      return this.session(r.id);
    }

    const uid = this.auth(req, url);
    if (!uid) return json({ error: "Нужно войти" }, 401);

    if (p === "/api/me" && req.method === "GET") return json(this.user(uid));
    if (p === "/api/me" && req.method === "PUT") {
      const name = String(body.name || "").trim().slice(0, 30);
      if (!name) return json({ error: "Введите имя" }, 400);
      this.sql.exec("UPDATE users SET name=?, bio=? WHERE id=?", name, String(body.bio || "").slice(0, 70), uid);
      return json(this.user(uid));
    }
    if (p === "/api/search") {
      const q = (url.searchParams.get("q") || "").toLowerCase().replace(/^@/, "").slice(0, 32);
      if (!q) return json({ users: [] });
      // Простой поиск в коде: нормально работает с кириллицей. Для большой базы заменить на индекс.
      const all = this.sql.exec("SELECT id, username, name FROM users WHERE id != ?", uid).toArray();
      const hit = all.filter((u) => u.username.startsWith(q) || u.name.toLowerCase().includes(q)).slice(0, 20);
      return json({ users: hit.map((u) => this.user(u.id)) });
    }
    if (p === "/api/chats") {
      const rows = this.sql.exec(
        "SELECT CASE WHEN a=? THEN b ELSE a END AS peer, MAX(id) AS last_id, SUM(CASE WHEN from_id!=? AND read=0 THEN 1 ELSE 0 END) AS unread FROM msgs WHERE a=? OR b=? GROUP BY peer",
        uid, uid, uid, uid).toArray();
      return json({
        chats: rows.map((r) => ({
          user: this.user(r.peer),
          unread: r.unread,
          last: row(this.sql.exec("SELECT id, from_id, text, ts, read FROM msgs WHERE id=?", r.last_id).one()),
        })),
      });
    }
    if (p === "/api/messages") {
      const peer = Number(url.searchParams.get("with"));
      const u = this.user(peer);
      if (!u) return json({ error: "Пользователь не найден" }, 404);
      const a = Math.min(uid, peer), b = Math.max(uid, peer);
      const msgs = this.sql.exec(
        "SELECT * FROM (SELECT id, from_id, text, ts, read FROM msgs WHERE a=? AND b=? ORDER BY id DESC LIMIT 200) ORDER BY id", a, b).toArray().map(row);
      this.markRead(uid, peer);
      return json({ peer: u, msgs });
    }
    return json({ error: "Не найдено" }, 404);
  }

  webSocketMessage(ws, raw) {
    const uid = Number(this.ctx.getTags(ws)[0]);
    let d;
    try { d = JSON.parse(raw); } catch { return; }
    const to = Number(d.to || d.with);
    if (d.type === "send") {
      const text = String(d.text || "").trim().slice(0, 4000);
      if (!text || !this.user(to)) return;
      const ts = Date.now();
      const id = this.sql.exec("INSERT INTO msgs(a, b, from_id, text, ts) VALUES(?, ?, ?, ?, ?) RETURNING id",
        Math.min(uid, to), Math.max(uid, to), uid, text, ts).one().id;
      const msg = { id, from: uid, to, text, ts, read: 0 };
      ws.send(JSON.stringify({ type: "sent", tmp: d.tmp, msg }));
      this.push(to, { type: "msg", msg, user: this.user(uid) });
    } else if (d.type === "typing") {
      this.push(to, { type: "typing", from: uid });
    } else if (d.type === "read") {
      this.markRead(uid, to);
    }
  }

  webSocketClose(ws, code) {
    try { ws.close(code); } catch {}
  }
}
