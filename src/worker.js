import { DurableObject } from "cloudflare:workers";

const enc = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const row = (m) => ({ id: m.id, from: m.from_id, text: m.text, ts: m.ts, read: m.read, kind: m.kind || "", media: m.media_id || 0, dur: m.dur || 0, edited: m.edited || 0, deleted: m.deleted || 0 });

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
    this.sql.exec("CREATE TABLE IF NOT EXISTS media(id INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER, kind TEXT, mime TEXT, data BLOB, ts INTEGER)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS reactions(msg_id INTEGER, user_id INTEGER, emoji TEXT, PRIMARY KEY(msg_id, user_id))");
    this.sql.exec("CREATE TABLE IF NOT EXISTS push(endpoint TEXT PRIMARY KEY, user_id INTEGER)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT)");
    for (const q of ["ALTER TABLE msgs ADD COLUMN kind TEXT DEFAULT ''", "ALTER TABLE msgs ADD COLUMN media_id INTEGER DEFAULT 0", "ALTER TABLE msgs ADD COLUMN dur INTEGER DEFAULT 0", "ALTER TABLE users ADD COLUMN avatar INTEGER DEFAULT 0", "ALTER TABLE msgs ADD COLUMN reply_to INTEGER DEFAULT 0", "ALTER TABLE msgs ADD COLUMN edited INTEGER DEFAULT 0", "ALTER TABLE msgs ADD COLUMN deleted INTEGER DEFAULT 0"]) {
      try { this.sql.exec(q); } catch {}
    }
  }

  user(id) {
    const u = this.sql.exec("SELECT id, username, name, bio, avatar FROM users WHERE id=?", id).toArray()[0];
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
      pair[1].serializeAttachment({ fg: true });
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
    if (p === "/api/media" && req.method === "POST") return this.upload(req, url);
    if (p.startsWith("/api/media/")) return this.media(req, url, p);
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

    if (p === "/api/push-key") return json({ key: (await this.vapid()).pub });
    if (p === "/api/push" && req.method === "POST") {
      const ep = String(body.endpoint || "");
      if (!ep.startsWith("https://")) return json({ error: "Плохой адрес" }, 400);
      if (body.off) this.sql.exec("DELETE FROM push WHERE endpoint=? AND user_id=?", ep, uid);
      else {
        this.sql.exec("INSERT OR REPLACE INTO push(endpoint, user_id) VALUES(?, ?)", ep, uid);
        this.sql.exec("INSERT OR REPLACE INTO kv(k, v) VALUES('host', ?)", url.host);
      }
      return json({ ok: true });
    }
    if (p === "/api/me" && req.method === "GET") return json(this.user(uid));
    if (p === "/api/me" && req.method === "PUT") {
      const name = String(body.name || "").trim().slice(0, 30);
      if (!name) return json({ error: "Введите имя" }, 400);
      let av = null;
      if (body.avatar && this.sql.exec("SELECT 1 FROM media WHERE id=? AND owner=? AND kind='avatar'", Number(body.avatar), uid).toArray().length) av = Number(body.avatar);
      this.sql.exec("UPDATE users SET name=?, bio=?, avatar=COALESCE(?, avatar) WHERE id=?", name, String(body.bio || "").slice(0, 70), av, uid);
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
          last: row(this.sql.exec("SELECT id, from_id, text, ts, read, kind, media_id, dur, reply_to, edited, deleted FROM msgs WHERE id=?", r.last_id).one()),
        })),
      });
    }
    if (p === "/api/messages") {
      const peer = Number(url.searchParams.get("with"));
      const u = this.user(peer);
      if (!u) return json({ error: "Пользователь не найден" }, 404);
      const a = Math.min(uid, peer), b = Math.max(uid, peer);
      const msgs = this.sql.exec(
        "SELECT * FROM (SELECT id, from_id, text, ts, read, kind, media_id, dur, reply_to, edited, deleted FROM msgs WHERE a=? AND b=? ORDER BY id DESC LIMIT 200) ORDER BY id", a, b).toArray().map((m) => this.rowx(m));
      const rx = this.sql.exec("SELECT r.msg_id, r.user_id, r.emoji FROM reactions r JOIN msgs m ON m.id = r.msg_id WHERE m.a=? AND m.b=?", a, b).toArray();
      for (const m of msgs) m.reactions = rx.filter((x) => x.msg_id === m.id).map((x) => ({ user: x.user_id, emoji: x.emoji }));
      this.markRead(uid, peer);
      return json({ peer: u, msgs });
    }
    return json({ error: "Не найдено" }, 404);
  }

  // Сообщение для клиента: добавляем цитату, если это ответ
  rowx(m) {
    const o = row(m);
    if (m.reply_to) {
      const r = this.sql.exec("SELECT from_id, text, kind, deleted FROM msgs WHERE id=?", m.reply_to).toArray()[0];
      if (r) o.reply = { id: m.reply_to, from: r.from_id, text: r.deleted ? "Сообщение удалено" : r.text || (r.kind === "img" ? "Фото" : r.kind === "voice" ? "Голосовое" : "") };
    }
    return o;
  }

  // Ключи для push-уведомлений создаются один раз и хранятся в базе
  async vapid() {
    if (this._v) return this._v;
    let r = this.sql.exec("SELECT v FROM kv WHERE k='vapid'").toArray()[0];
    if (!r) {
      const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const pub = b64u(await crypto.subtle.exportKey("raw", kp.publicKey));
      const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
      r = { v: JSON.stringify({ pub, jwk }) };
      this.sql.exec("INSERT OR REPLACE INTO kv(k, v) VALUES('vapid', ?)", r.v);
    }
    const o = JSON.parse(r.v);
    const key = await crypto.subtle.importKey("jwk", o.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return (this._v = { pub: o.pub, key });
  }

  async jwt(aud, host) {
    const v = await this.vapid();
    const h = b64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
    const c = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 43200, sub: "https://" + host })));
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, v.key, enc.encode(h + "." + c));
    return h + "." + c + "." + b64u(sig);
  }

  // Будим телефон пустым push-сигналом, текст «Новое сообщение» показывает service worker
  async notify(to) {
    const subs = this.sql.exec("SELECT endpoint FROM push WHERE user_id=?", to).toArray();
    if (!subs.length) return;
    const host = (this.sql.exec("SELECT v FROM kv WHERE k='host'").toArray()[0] || {}).v || "localhost";
    const v = await this.vapid();
    await Promise.all(subs.map(async (s) => {
      try {
        const aud = new URL(s.endpoint).origin;
        const r = await fetch(s.endpoint, { method: "POST", headers: { Authorization: "vapid t=" + (await this.jwt(aud, host)) + ", k=" + v.pub, TTL: "86400", Urgency: "high" } });
        if (r.status === 404 || r.status === 410) this.sql.exec("DELETE FROM push WHERE endpoint=?", s.endpoint);
      } catch {}
    }));
  }

  store(id) {
    return this.env.STORE.get(this.env.STORE.idFromName("s" + (id % 4)));
  }

  async upload(req, url) {
    const uid = this.auth(req, url);
    if (!uid) return json({ error: "Нужно войти" }, 401);
    const kind = url.searchParams.get("kind");
    const mime = (req.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    const okMime = kind === "voice" ? ["audio/mp4", "audio/webm", "audio/ogg", "audio/mpeg", "audio/aac", "audio/x-m4a"] : ["image/jpeg"];
    if (!["img", "voice", "avatar"].includes(kind) || !okMime.includes(mime)) return json({ error: "Этот тип файла не поддерживается" }, 400);
    const buf = await req.arrayBuffer();
    if (!buf.byteLength || buf.byteLength > 1500000) return json({ error: "Файл слишком большой" }, 413);
    const id = this.sql.exec("INSERT INTO media(owner, kind, mime, ts) VALUES(?, ?, ?, ?) RETURNING id", uid, kind, mime, Date.now()).one().id;
    try {
      await this.store(id).put(id, buf);
    } catch (e) {
      this.sql.exec("DELETE FROM media WHERE id=?", id);
      return json({ error: "Не удалось сохранить файл" }, 500);
    }
    return json({ id });
  }

  async media(req, url, p) {
    const uid = this.auth(req, url);
    if (!uid) return new Response("Unauthorized", { status: 401 });
    const id = Number(p.split("/").pop());
    const m = this.sql.exec("SELECT owner, kind, mime, data FROM media WHERE id=?", id).toArray()[0];
    if (!m) return new Response("Not found", { status: 404 });
    const ok = m.kind === "avatar" || m.owner === uid || this.sql.exec("SELECT 1 FROM msgs WHERE media_id=? AND (a=? OR b=?)", id, uid, uid).toArray().length > 0;
    if (!ok) return new Response("Forbidden", { status: 403 });
    const headers = { "content-type": m.mime, "cache-control": "private, max-age=31536000, immutable", "x-content-type-options": "nosniff" };
    if (m.data) return new Response(m.data, { headers });
    const data = await this.store(id).get(id);
    if (!data) return new Response("Not found", { status: 404 });
    return new Response(data, { headers });
  }

  async webSocketMessage(ws, raw) {
    const uid = Number(this.ctx.getTags(ws)[0]);
    let d;
    try { d = JSON.parse(raw); } catch { return; }
    const to = Number(d.to || d.with);
    if (d.type === "send") {
      const text = String(d.text || "").trim().slice(0, 4000);
      let kind = "", media = 0, dur = 0;
      if (d.media) {
        const mm = this.sql.exec("SELECT kind FROM media WHERE id=? AND owner=?", Number(d.media), uid).toArray()[0];
        if (!mm || (mm.kind !== "img" && mm.kind !== "voice")) return;
        kind = mm.kind; media = Number(d.media); dur = Math.min(Math.max(Number(d.dur) || 0, 0), 600);
      }
      if ((!text && !media) || !this.user(to)) return;
      const ts = Date.now();
      let replyId = Number(d.reply) || 0;
      const lo = Math.min(uid, to), hi = Math.max(uid, to);
      if (replyId && !this.sql.exec("SELECT 1 FROM msgs WHERE id=? AND a=? AND b=?", replyId, lo, hi).toArray().length) replyId = 0;
      const id = this.sql.exec("INSERT INTO msgs(a, b, from_id, text, ts, kind, media_id, dur, reply_to) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        lo, hi, uid, text, ts, kind, media, dur, replyId).one().id;
      const msg = { ...this.rowx({ id, from_id: uid, text, ts, read: 0, kind, media_id: media, dur, reply_to: replyId, edited: 0, deleted: 0 }), to };
      ws.send(JSON.stringify({ type: "sent", tmp: d.tmp, msg }));
      this.push(to, { type: "msg", msg, user: this.user(uid) });
      if (!this.ctx.getWebSockets(String(to)).some((x) => (x.deserializeAttachment() || {}).fg)) {
        try { await this.notify(to); } catch {}
      }
    } else if (["edit", "del", "react"].includes(d.type)) {
      const m = this.sql.exec("SELECT id, a, b, from_id, kind, deleted FROM msgs WHERE id=?", Number(d.id)).toArray()[0];
      if (!m || m.deleted || (m.a !== uid && m.b !== uid)) return;
      const peer = m.a === uid ? m.b : m.a;
      let ev;
      if (d.type === "edit") {
        const text = String(d.text || "").trim().slice(0, 4000);
        if (m.from_id !== uid || m.kind || !text) return;
        this.sql.exec("UPDATE msgs SET text=?, edited=1 WHERE id=?", text, m.id);
        ev = { type: "edit", id: m.id, text };
      } else if (d.type === "del") {
        if (m.from_id !== uid) return;
        this.sql.exec("UPDATE msgs SET deleted=1, text='', kind='', media_id=0 WHERE id=?", m.id);
        this.sql.exec("DELETE FROM reactions WHERE msg_id=?", m.id);
        ev = { type: "del", id: m.id };
      } else {
        const emoji = String(d.emoji || "");
        if (!["👍", "❤️", "😂", "😮", "😢", "🔥"].includes(emoji)) return;
        const cur = this.sql.exec("SELECT emoji FROM reactions WHERE msg_id=? AND user_id=?", m.id, uid).toArray()[0];
        if (cur && cur.emoji === emoji) {
          this.sql.exec("DELETE FROM reactions WHERE msg_id=? AND user_id=?", m.id, uid);
          ev = { type: "react", id: m.id, user: uid, emoji: "" };
        } else {
          this.sql.exec("INSERT OR REPLACE INTO reactions(msg_id, user_id, emoji) VALUES(?, ?, ?)", m.id, uid, emoji);
          ev = { type: "react", id: m.id, user: uid, emoji };
        }
      }
      this.push(uid, ev);
      this.push(peer, ev);
    } else if (d.type === "vis") {
      ws.serializeAttachment({ fg: !!d.v });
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

// Хранилище файлов: 4 отдельных базы (каждая до 1 ГБ на бесплатном плане)
export class MediaStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS blobs(id INTEGER PRIMARY KEY, data BLOB)");
  }

  put(id, buf) {
    this.ctx.storage.sql.exec("INSERT OR REPLACE INTO blobs(id, data) VALUES(?, ?)", id, buf);
  }

  get(id) {
    const r = this.ctx.storage.sql.exec("SELECT data FROM blobs WHERE id=?", id).toArray()[0];
    return r ? r.data : null;
  }
}
