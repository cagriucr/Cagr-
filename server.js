// Oran Tahmin - Alt Panel Sistemi
// Bağımlılık yok: Node 22+ (node:sqlite, node:http, node:crypto)
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data', 'panel.db');
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
const db = new DatabaseSync(DB_FILE);

db.exec(`
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS panels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  parent_id INTEGER REFERENCES panels(id),
  name TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  pass_hash TEXT NOT NULL,
  ref_code TEXT NOT NULL UNIQUE,
  share REAL NOT NULL DEFAULT 0,          -- bayi komisyonundan bu panele düşen pay (%)
  can_create_sub INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  panel_id INTEGER NOT NULL REFERENCES panels(id),
  full_name TEXT NOT NULL,
  phone TEXT,
  iddaa_id TEXT,                          -- iddaa üye no / kullanıcı adı (bayiportal ile eşleştirme için)
  status TEXT NOT NULL DEFAULT 'bekliyor',-- bekliyor | onaylandi | reddedildi
  source TEXT NOT NULL DEFAULT 'manuel',  -- manuel | link
  note TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE UNIQUE INDEX IF NOT EXISTS members_iddaa ON members(iddaa_id) WHERE iddaa_id IS NOT NULL AND iddaa_id <> '';
CREATE TABLE IF NOT EXISTS turnover (
  member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
  week TEXT NOT NULL,                     -- haftanın pazartesi günü, YYYY-MM-DD
  amount REAL NOT NULL,
  PRIMARY KEY (member_id, week)
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  panel_id INTEGER NOT NULL REFERENCES panels(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT OR IGNORE INTO settings VALUES ('commission_rate', '4');
`);

// ---------- yardımcılar ----------
function hashPass(p) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(p, salt, 64).toString('hex');
}
function checkPass(p, stored) {
  const [salt, h] = stored.split(':');
  const a = Buffer.from(h, 'hex');
  const b = crypto.scryptSync(p, salt, 64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function newRef() { return crypto.randomBytes(4).toString('hex').toUpperCase(); }
const setting = (k) => db.prepare('SELECT value FROM settings WHERE key=?').get(k)?.value;

// İlk açılışta ana yönetici
if (!db.prepare('SELECT 1 FROM panels WHERE parent_id IS NULL').get()) {
  const user = process.env.ADMIN_USER || 'admin';
  const pass = process.env.ADMIN_PASS || crypto.randomBytes(6).toString('base64url');
  db.prepare('INSERT INTO panels (parent_id,name,username,pass_hash,ref_code,share) VALUES (NULL,?,?,?,?,100)')
    .run('Ana Yönetici', user, hashPass(pass), newRef());
  console.log(`\n*** Ana yönetici oluşturuldu → kullanıcı: ${user}  şifre: ${pass}  (girişten sonra değiştirin)\n`);
}

// Bir panelin kendisi + tüm alt panelleri
function subtreeIds(rootId) {
  return db.prepare(`WITH RECURSIVE t(id) AS (SELECT ? UNION ALL SELECT p.id FROM panels p JOIN t ON p.parent_id=t.id)
                     SELECT id FROM t`).all(rootId).map(r => r.id);
}
function canSee(me, panelId) { return subtreeIds(me.id).includes(Number(panelId)); }
const isAdmin = (me) => me.parent_id === null;

function send(res, code, data, headers = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(JSON.stringify(data));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let s = '';
    req.on('data', c => { s += c; if (s.length > 2e6) req.destroy(); });
    req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch { reject(new Error('Geçersiz JSON')); } });
  });
}
function auth(req) {
  const m = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  const s = db.prepare('SELECT * FROM sessions WHERE token=? AND expires>?').get(m[1], Date.now());
  if (!s) return null;
  const p = db.prepare('SELECT * FROM panels WHERE id=? AND active=1').get(s.panel_id);
  return p || null;
}
const publicPanel = (p) => ({ id: p.id, parent_id: p.parent_id, name: p.name, username: p.username,
  ref_code: p.ref_code, share: p.share, can_create_sub: !!p.can_create_sub, active: !!p.active, created_at: p.created_at });
const clean = (v, max = 200) => (v == null ? '' : String(v).trim().slice(0, max));

// Haftanın pazartesisi
function weekOf(d = new Date()) {
  const x = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  const day = (x.getUTCDay() + 6) % 7; x.setUTCDate(x.getUTCDate() - day);
  return x.toISOString().slice(0, 10);
}

// Basit hız sınırı (giriş ve kayıt formu)
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now(); const arr = (hits.get(key) || []).filter(t => now - t < ms);
  arr.push(now); hits.set(key, arr); return arr.length > max;
}

// ---------- API ----------
const routes = [];
const route = (method, pattern, handler) => routes.push({ method, re: new RegExp('^' + pattern.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), handler });

route('POST', '/api/login', async (req, res, b) => {
  const ip = req.socket.remoteAddress;
  if (limited('login:' + ip, 10, 15 * 60e3)) return send(res, 429, { error: 'Çok fazla deneme, 15 dk sonra tekrar deneyin' });
  const p = db.prepare('SELECT * FROM panels WHERE username=?').get(clean(b.username));
  if (!p || !checkPass(String(b.password || ''), p.pass_hash)) return send(res, 401, { error: 'Kullanıcı adı veya şifre hatalı' });
  if (!p.active) return send(res, 403, { error: 'Bu panel pasif durumda' });
  const token = crypto.randomBytes(24).toString('hex');
  db.prepare('INSERT INTO sessions VALUES (?,?,?)').run(token, p.id, Date.now() + 7 * 864e5);
  send(res, 200, { ok: true }, { 'Set-Cookie': `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800` });
});

route('POST', '/api/logout', async (req, res) => {
  const m = /sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  if (m) db.prepare('DELETE FROM sessions WHERE token=?').run(m[1]);
  send(res, 200, { ok: true }, { 'Set-Cookie': 'sid=; Path=/; Max-Age=0' });
});

route('GET', '/api/me', async (req, res, b, me) => {
  send(res, 200, { ...publicPanel(me), is_admin: isAdmin(me), commission_rate: Number(setting('commission_rate')) });
});

route('POST', '/api/me/password', async (req, res, b, me) => {
  if (!checkPass(String(b.old || ''), me.pass_hash)) return send(res, 400, { error: 'Mevcut şifre hatalı' });
  if (String(b.new || '').length < 6) return send(res, 400, { error: 'Yeni şifre en az 6 karakter olmalı' });
  db.prepare('UPDATE panels SET pass_hash=? WHERE id=?').run(hashPass(b.new), me.id);
  send(res, 200, { ok: true });
});

route('GET', '/api/dashboard', async (req, res, b, me) => {
  const ids = subtreeIds(me.id); const ph = ids.map(() => '?').join(',');
  const q = (sql, ...a) => db.prepare(sql).get(...ids, ...a);
  const week = weekOf();
  const rate = Number(setting('commission_rate')) / 100;
  const tw = q(`SELECT COALESCE(SUM(t.amount),0) s FROM turnover t JOIN members m ON m.id=t.member_id WHERE m.panel_id IN (${ph}) AND t.week=?`, week).s;
  const daily = db.prepare(`SELECT date(created_at) d, COUNT(*) n FROM members WHERE panel_id IN (${ph}) AND created_at >= date('now','localtime','-13 days') GROUP BY d ORDER BY d`).all(...ids);
  send(res, 200, {
    panels: ids.length - 1,
    members: q(`SELECT COUNT(*) n FROM members WHERE panel_id IN (${ph})`).n,
    approved: q(`SELECT COUNT(*) n FROM members WHERE panel_id IN (${ph}) AND status='onaylandi'`).n,
    pending: q(`SELECT COUNT(*) n FROM members WHERE panel_id IN (${ph}) AND status='bekliyor'`).n,
    today: q(`SELECT COUNT(*) n FROM members WHERE panel_id IN (${ph}) AND date(created_at)=date('now','localtime')`).n,
    week, week_turnover: tw, week_commission: tw * rate, daily,
  });
});

// Paneller (kendi alt ağacı)
route('GET', '/api/panels', async (req, res, b, me) => {
  const ids = subtreeIds(me.id); const ph = ids.map(() => '?').join(',');
  const rows = db.prepare(`SELECT p.*, (SELECT COUNT(*) FROM members m WHERE m.panel_id=p.id) member_count
                           FROM panels p WHERE p.id IN (${ph}) ORDER BY p.id`).all(...ids);
  send(res, 200, rows.map(r => ({ ...publicPanel(r), member_count: r.member_count })));
});

route('POST', '/api/panels', async (req, res, b, me) => {
  if (!me.can_create_sub) return send(res, 403, { error: 'Alt panel oluşturma yetkiniz yok' });
  const parentId = b.parent_id ? Number(b.parent_id) : me.id;
  if (!canSee(me, parentId)) return send(res, 403, { error: 'Yetkisiz' });
  const name = clean(b.name, 80), username = clean(b.username, 40).toLowerCase(), password = String(b.password || '');
  if (!name || !/^[a-z0-9._-]{3,40}$/.test(username)) return send(res, 400, { error: 'Ad ve geçerli kullanıcı adı (a-z, 0-9, . _ -) gerekli' });
  if (password.length < 6) return send(res, 400, { error: 'Şifre en az 6 karakter olmalı' });
  const parent = db.prepare('SELECT share FROM panels WHERE id=?').get(parentId);
  const share = Math.max(0, Math.min(Number(b.share) || 0, parent.share));
  try {
    const r = db.prepare('INSERT INTO panels (parent_id,name,username,pass_hash,ref_code,share,can_create_sub) VALUES (?,?,?,?,?,?,?)')
      .run(parentId, name, username, hashPass(password), newRef(), share, b.can_create_sub === false ? 0 : 1);
    send(res, 201, { id: Number(r.lastInsertRowid) });
  } catch { send(res, 409, { error: 'Bu kullanıcı adı zaten kullanılıyor' }); }
});

route('PATCH', '/api/panels/:id', async (req, res, b, me, { id }) => {
  id = Number(id);
  if (id === me.id || !canSee(me, id)) return send(res, 403, { error: 'Yetkisiz' });
  const p = db.prepare('SELECT * FROM panels WHERE id=?').get(id);
  const parent = db.prepare('SELECT share FROM panels WHERE id=?').get(p.parent_id);
  const share = b.share != null ? Math.max(0, Math.min(Number(b.share) || 0, parent.share)) : p.share;
  db.prepare('UPDATE panels SET name=?, share=?, active=?, can_create_sub=? WHERE id=?').run(
    b.name ? clean(b.name, 80) : p.name, share,
    b.active != null ? (b.active ? 1 : 0) : p.active,
    b.can_create_sub != null ? (b.can_create_sub ? 1 : 0) : p.can_create_sub, id);
  if (b.password) {
    if (String(b.password).length < 6) return send(res, 400, { error: 'Şifre en az 6 karakter olmalı' });
    db.prepare('UPDATE panels SET pass_hash=? WHERE id=?').run(hashPass(b.password), id);
    db.prepare('DELETE FROM sessions WHERE panel_id=?').run(id);
  }
  if (b.active === false) for (const sid of subtreeIds(id)) db.prepare('DELETE FROM sessions WHERE panel_id=?').run(sid);
  send(res, 200, { ok: true });
});

// Üyeler
route('GET', '/api/members', async (req, res, b, me, p, url) => {
  let ids = subtreeIds(me.id);
  const pf = url.searchParams.get('panel');
  if (pf) { if (!canSee(me, pf)) return send(res, 403, { error: 'Yetkisiz' }); ids = url.searchParams.get('sub') === '1' ? subtreeIds(Number(pf)) : [Number(pf)]; }
  const ph = ids.map(() => '?').join(',');
  const qtext = '%' + clean(url.searchParams.get('q')) + '%';
  const st = url.searchParams.get('status');
  const rows = db.prepare(`SELECT m.*, p.name panel_name,
      (SELECT COALESCE(SUM(amount),0) FROM turnover t WHERE t.member_id=m.id) total_turnover
    FROM members m JOIN panels p ON p.id=m.panel_id
    WHERE m.panel_id IN (${ph}) AND (m.full_name LIKE ? OR COALESCE(m.phone,'') LIKE ? OR COALESCE(m.iddaa_id,'') LIKE ?)
    ${st ? 'AND m.status=?' : ''} ORDER BY m.id DESC LIMIT 2000`).all(...ids, qtext, qtext, qtext, ...(st ? [st] : []));
  send(res, 200, rows);
});

function memberInput(b) {
  return { full_name: clean(b.full_name, 100), phone: clean(b.phone, 30), iddaa_id: clean(b.iddaa_id, 60) || null, note: clean(b.note, 500) };
}

route('POST', '/api/members', async (req, res, b, me) => {
  const panelId = b.panel_id ? Number(b.panel_id) : me.id;
  if (!canSee(me, panelId)) return send(res, 403, { error: 'Yetkisiz' });
  const m = memberInput(b);
  if (!m.full_name) return send(res, 400, { error: 'Ad soyad gerekli' });
  try {
    const r = db.prepare('INSERT INTO members (panel_id,full_name,phone,iddaa_id,note,status) VALUES (?,?,?,?,?,?)')
      .run(panelId, m.full_name, m.phone, m.iddaa_id, m.note, isAdmin(me) && b.status ? clean(b.status, 20) : 'bekliyor');
    send(res, 201, { id: Number(r.lastInsertRowid) });
  } catch { send(res, 409, { error: 'Bu iddaa üye numarası zaten kayıtlı' }); }
});

route('PATCH', '/api/members/:id', async (req, res, b, me, { id }) => {
  const m = db.prepare('SELECT * FROM members WHERE id=?').get(Number(id));
  if (!m || !canSee(me, m.panel_id)) return send(res, 404, { error: 'Bulunamadı' });
  const n = memberInput({ ...m, ...b });
  let status = m.status, panelId = m.panel_id;
  if (isAdmin(me) && ['bekliyor', 'onaylandi', 'reddedildi'].includes(b.status)) status = b.status; // onayı sadece ana yönetici verir
  if (b.panel_id && canSee(me, b.panel_id)) panelId = Number(b.panel_id);
  try {
    db.prepare('UPDATE members SET full_name=?, phone=?, iddaa_id=?, note=?, status=?, panel_id=? WHERE id=?')
      .run(n.full_name, n.phone, n.iddaa_id, n.note, status, panelId, m.id);
    send(res, 200, { ok: true });
  } catch { send(res, 409, { error: 'Bu iddaa üye numarası zaten kayıtlı' }); }
});

route('DELETE', '/api/members/:id', async (req, res, b, me, { id }) => {
  const m = db.prepare('SELECT * FROM members WHERE id=?').get(Number(id));
  if (!m || !canSee(me, m.panel_id)) return send(res, 404, { error: 'Bulunamadı' });
  db.prepare('DELETE FROM members WHERE id=?').run(m.id);
  send(res, 200, { ok: true });
});

// Haftalık oynanan tutarı içe aktarma (sadece ana yönetici). Satır: iddaa_id;tutar
route('POST', '/api/turnover', async (req, res, b, me) => {
  if (!isAdmin(me)) return send(res, 403, { error: 'Sadece ana yönetici' });
  const week = /^\d{4}-\d{2}-\d{2}$/.test(b.week) ? weekOf(new Date(b.week + 'T12:00:00')) : weekOf();
  const lines = String(b.csv || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  let ok = 0; const missing = [];
  const find = db.prepare('SELECT id FROM members WHERE iddaa_id=?');
  const up = db.prepare('INSERT INTO turnover VALUES (?,?,?) ON CONFLICT(member_id,week) DO UPDATE SET amount=excluded.amount');
  for (const line of lines) {
    const [rawId, rawAmt] = line.split(/[;,\t]/).map(s => s.trim());
    const amount = Number(String(rawAmt || '').replace(/\./g, '').replace(',', '.').replace(/[^\d.-]/g, ''));
    if (!rawId || !isFinite(amount) || /tutar|amount|üye/i.test(rawId)) continue;
    const m = find.get(rawId);
    if (!m) { missing.push(rawId); continue; }
    up.run(m.id, week, amount); ok++;
  }
  send(res, 200, { week, imported: ok, missing });
});

// Haftalık rapor: her panelin kendi üyelerinin oynadığı, komisyon ve panel payı
route('GET', '/api/report', async (req, res, b, me, p, url) => {
  const week = url.searchParams.get('week') ? weekOf(new Date(url.searchParams.get('week') + 'T12:00:00')) : weekOf();
  const rate = Number(setting('commission_rate')) / 100;
  const ids = subtreeIds(me.id); const ph = ids.map(() => '?').join(',');
  const rows = db.prepare(`SELECT p.id, p.parent_id, p.name, p.share,
      (SELECT COUNT(*) FROM members m WHERE m.panel_id=p.id) members,
      (SELECT COUNT(DISTINCT t.member_id) FROM turnover t JOIN members m ON m.id=t.member_id WHERE m.panel_id=p.id AND t.week=? AND t.amount>0) active,
      (SELECT COALESCE(SUM(t.amount),0) FROM turnover t JOIN members m ON m.id=t.member_id WHERE m.panel_id=p.id AND t.week=?) turnover
    FROM panels p WHERE p.id IN (${ph}) ORDER BY p.id`).all(week, week, ...ids);
  for (const r of rows) { r.commission = r.turnover * rate; r.payout = r.parent_id === null ? null : r.commission * r.share / 100; }
  const weeks = db.prepare('SELECT DISTINCT week FROM turnover ORDER BY week DESC LIMIT 26').all().map(r => r.week);
  send(res, 200, { week, rate: rate * 100, rows, weeks });
});

route('POST', '/api/settings', async (req, res, b, me) => {
  if (!isAdmin(me)) return send(res, 403, { error: 'Sadece ana yönetici' });
  const r = Number(b.commission_rate);
  if (!(r >= 0 && r <= 100)) return send(res, 400, { error: 'Geçersiz oran' });
  db.prepare("UPDATE settings SET value=? WHERE key='commission_rate'").run(String(r));
  send(res, 200, { ok: true });
});

// Herkese açık: davet linki ile üye ön kaydı
route('GET', '/api/ref/:code', async (req, res, b, me, { code }) => {
  const p = db.prepare('SELECT name FROM panels WHERE ref_code=? AND active=1').get(code);
  p ? send(res, 200, { name: p.name }) : send(res, 404, { error: 'Geçersiz davet linki' });
});

route('POST', '/api/register', async (req, res, b) => {
  if (limited('reg:' + req.socket.remoteAddress, 5, 60 * 60e3)) return send(res, 429, { error: 'Çok fazla kayıt denemesi' });
  const p = db.prepare('SELECT id FROM panels WHERE ref_code=? AND active=1').get(clean(b.ref, 20));
  if (!p) return send(res, 404, { error: 'Geçersiz davet linki' });
  if (!b.adult || !b.consent) return send(res, 400, { error: '18 yaş ve KVKK onayı zorunludur' });
  const m = memberInput(b);
  if (!m.full_name || !m.phone) return send(res, 400, { error: 'Ad soyad ve telefon gerekli' });
  try {
    db.prepare("INSERT INTO members (panel_id,full_name,phone,iddaa_id,note,source) VALUES (?,?,?,?,'','link')").run(p.id, m.full_name, m.phone, m.iddaa_id);
    send(res, 201, { ok: true });
  } catch { send(res, 409, { error: 'Bu iddaa üye numarası zaten kayıtlı' }); }
});

const PUBLIC_ROUTES = new Set(['/api/login', '/api/logout', '/api/register']);

// ---------- sunucu ----------
const STATIC = { '/': 'index.html', '/kayit': 'kayit.html' };
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (!url.pathname.startsWith('/api/')) {
      const f = STATIC[url.pathname];
      if (!f) { res.writeHead(404); return res.end('Bulunamadı'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' });
      return fs.createReadStream(path.join(__dirname, 'public', f)).pipe(res);
    }
    for (const r of routes) {
      const m = r.method === req.method && r.re.exec(url.pathname);
      if (!m) continue;
      const isPublic = PUBLIC_ROUTES.has(url.pathname) || url.pathname.startsWith('/api/ref/');
      const me = auth(req);
      if (!isPublic && !me) return send(res, 401, { error: 'Oturum gerekli' });
      if (req.method !== 'GET' && !isPublic && req.headers['x-requested-with'] !== 'panel') return send(res, 403, { error: 'CSRF' });
      const body = req.method === 'GET' ? {} : await readBody(req);
      return await r.handler(req, res, body, me, m.groups || {}, url);
    }
    send(res, 404, { error: 'Bulunamadı' });
  } catch (e) { console.error(e); send(res, 500, { error: e.message || 'Sunucu hatası' }); }
});
server.listen(PORT, () => console.log(`Panel çalışıyor: http://localhost:${PORT}`));
