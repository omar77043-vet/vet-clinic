// Vet clinic server — persistent storage edition.
// If DATABASE_URL is set (e.g. a free Neon Postgres), all users and clinic
// data live in Postgres and survive Render restarts/redeploys.
// Without it, falls back to the local SQLite file (data lost on free Render).
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
// Never fall back to a known secret: the repo is public, so a fixed default
// would let anyone forge an admin token. A random per-process secret only
// means users log in again after a restart.
const SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.JWT_SECRET) console.warn('JWT_SECRET not set: using a random secret for this process only.');

// ---------- storage layer ----------
let store;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: /sslmode=require|neon\.tech|render\.com/.test(process.env.DATABASE_URL)
      ? { rejectUnauthorized: false } : undefined,
  });
  store = {
    async init() {
      await pool.query(`CREATE TABLE IF NOT EXISTS users(
        id SERIAL PRIMARY KEY, name TEXT, username TEXT UNIQUE, password TEXT, role TEXT);
        CREATE TABLE IF NOT EXISTS items(
        id SERIAL PRIMARY KEY, collection TEXT, data TEXT,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP);`);
    },
    async userCount() { return Number((await pool.query('SELECT COUNT(*)::int c FROM users')).rows[0].c); },
    async createUser(name, username, password, role) {
      const r = await pool.query(
        'INSERT INTO users(name,username,password,role) VALUES($1,$2,$3,$4) RETURNING id',
        [name, username, password, role]);
      return r.rows[0].id;
    },
    async userByUsername(u) { return (await pool.query('SELECT * FROM users WHERE username=$1', [u])).rows[0]; },
    async listUsers() { return (await pool.query('SELECT id,name,username,role FROM users ORDER BY id')).rows; },
    async deleteUser(id, exceptId) { await pool.query('DELETE FROM users WHERE id=$1 AND id<>$2', [id, exceptId]); },
    async listItems(col) {
      const r = await pool.query('SELECT id,data FROM items WHERE collection=$1 ORDER BY id DESC', [col]);
      return r.rows.map(row => ({ id: row.id, ...JSON.parse(row.data) }));
    },
    async createItem(col, data) {
      const r = await pool.query('INSERT INTO items(collection,data) VALUES($1,$2) RETURNING id',
        [col, JSON.stringify(data)]);
      return r.rows[0].id;
    },
    async updateItem(col, id, data) {
      await pool.query('UPDATE items SET data=$1 WHERE id=$2 AND collection=$3',
        [JSON.stringify(data), id, col]);
    },
    async deleteItem(col, id) {
      await pool.query('DELETE FROM items WHERE id=$1 AND collection=$2', [id, col]);
    },
  };
} else {
  const { DatabaseSync } = require('node:sqlite');
  const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new DatabaseSync(path.join(DATA_DIR, 'clinic.db'));
  store = {
    async init() {
      db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,username TEXT UNIQUE,password TEXT,role TEXT);
        CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT,collection TEXT,data TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
    },
    async userCount() { return db.prepare('SELECT COUNT(*) c FROM users').get().c; },
    async createUser(name, username, password, role) {
      return Number(db.prepare('INSERT INTO users(name,username,password,role) VALUES(?,?,?,?)')
        .run(name, username, password, role).lastInsertRowid);
    },
    async userByUsername(u) { return db.prepare('SELECT * FROM users WHERE username=?').get(u); },
    async listUsers() { return db.prepare('SELECT id,name,username,role FROM users ORDER BY id').all(); },
    async deleteUser(id, exceptId) { db.prepare('DELETE FROM users WHERE id=? AND id!=?').run(id, exceptId); },
    async listItems(col) {
      return db.prepare('SELECT id,data FROM items WHERE collection=? ORDER BY id DESC').all(col)
        .map(r => ({ id: r.id, ...JSON.parse(r.data) }));
    },
    async createItem(col, data) {
      return Number(db.prepare('INSERT INTO items(collection,data) VALUES(?,?)')
        .run(col, JSON.stringify(data)).lastInsertRowid);
    },
    async updateItem(col, id, data) {
      db.prepare('UPDATE items SET data=? WHERE id=? AND collection=?').run(JSON.stringify(data), id, col);
    },
    async deleteItem(col, id) { db.prepare('DELETE FROM items WHERE id=? AND collection=?').run(id, col); },
  };
}

// ---------- auth helpers ----------
const hash = p => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(p, s, 64).toString('hex'); };
const verify = (p, h) => { try { const [s, x] = h.split(':'); return crypto.timingSafeEqual(Buffer.from(x, 'hex'), crypto.scryptSync(p, s, 64)); } catch { return false; } };
const sign = u => { const b = Buffer.from(JSON.stringify({ id: u.id, name: u.name, role: u.role, exp: Date.now() + 7 * 864e5 })).toString('base64url'); return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); };
function parseToken(req) {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const [b, s] = t.split('.');
  if (!b || s !== crypto.createHmac('sha256', SECRET).update(b).digest('base64url')) throw 0;
  const u = JSON.parse(Buffer.from(b, 'base64url'));
  if (u.exp < Date.now()) throw 0;
  return u;
}
function auth(req, res, next) {
  try { req.user = parseToken(req); next(); }
  catch { res.status(401).json({ error: 'سجل الدخول أولاً' }); }
}
const wrap = fn => (req, res) => fn(req, res).catch(e => {
  console.error(e); res.status(500).json({ error: 'حدث خطأ في الخادم، حاول مرة أخرى' });
});

// ---------- routes ----------
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const COLS = ['clients', 'pets', 'appointments', 'medical_records', 'medications', 'inventory', 'employees', 'transactions'];

app.get('/api/health', (req, res) => res.json({ ok: true, storage: process.env.DATABASE_URL ? 'postgres' : 'sqlite' }));
app.get('/api/setup-status', wrap(async (req, res) =>
  res.json({ needsSetup: (await store.userCount()) === 0 })));

app.post('/api/register', wrap(async (req, res) => {
  const { name, username, password, role } = req.body || {};
  const count = await store.userCount();
  if (count > 0) { // only admin can add users
    let u; try { u = parseToken(req); } catch { return res.status(401).json({ error: 'غير مصرح' }); }
    if (u.role !== 'admin') return res.status(403).json({ error: 'المدير فقط ينشئ حسابات' });
  }
  if (!name || !username || !password) return res.status(400).json({ error: 'بيانات ناقصة' });
  try {
    const r = count === 0 ? 'admin' : (['admin', 'vet', 'reception'].includes(role) ? role : 'reception');
    const id = await store.createUser(name, username, hash(password), r);
    const user = { id, name, role: r };
    res.json({ token: sign(user), user });
  } catch { res.status(400).json({ error: 'اسم المستخدم موجود' }); }
}));

app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const u = await store.userByUsername(username);
  if (!u || !verify(password || '', u.password))
    return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
  const user = { id: u.id, name: u.name, role: u.role };
  res.json({ token: sign(user), user });
}));

app.get('/api/users', auth, wrap(async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'للمدير فقط' });
  res.json(await store.listUsers());
}));
app.delete('/api/users/:id', auth, wrap(async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'للمدير فقط' });
  await store.deleteUser(req.params.id, req.user.id);
  res.json({ ok: true });
}));

function guard(req, res) {
  if (!COLS.includes(req.params.col)) { res.status(404).json({ error: 'قسم غير موجود' }); return false; }
  if (req.user.role === 'reception' && ['employees', 'transactions'].includes(req.params.col)) {
    res.status(403).json({ error: 'غير متاح لموظف الاستقبال' }); return false;
  }
  return true;
}
app.get('/api/:col', auth, wrap(async (req, res) => {
  if (!guard(req, res)) return;
  res.json(await store.listItems(req.params.col));
}));
app.post('/api/:col', auth, wrap(async (req, res) => {
  if (!guard(req, res)) return;
  const id = await store.createItem(req.params.col, req.body || {});
  res.json({ id, ...req.body });
}));
app.put('/api/:col/:id', auth, wrap(async (req, res) => {
  if (!guard(req, res)) return;
  await store.updateItem(req.params.col, req.params.id, req.body || {});
  res.json({ id: +req.params.id, ...req.body });
}));
app.delete('/api/:col/:id', auth, wrap(async (req, res) => {
  if (!guard(req, res)) return;
  await store.deleteItem(req.params.col, req.params.id);
  res.json({ ok: true });
}));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

store.init()
  .then(() => app.listen(PORT, () => console.log('Vet clinic server on', PORT,
    process.env.DATABASE_URL ? '(Postgres, persistent)' : '(SQLite file)')))
  .catch(e => { console.error('Storage init failed:', e); process.exit(1); });
