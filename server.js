const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'saves.db');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS characters (
  account_id INTEGER PRIMARY KEY,
  data TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
`);

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: true } });

app.use(express.json({ limit: '512kb' }));
app.use(express.static(path.join(__dirname, 'public')));

function issueToken(acc) {
  return jwt.sign({ id: acc.id, u: acc.username }, JWT_SECRET, { expiresIn: '30d' });
}
function verifyToken(t) {
  try { return jwt.verify(t, JWT_SECRET); } catch { return null; }
}
function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : null;
  const p = t && verifyToken(t);
  if (!p) return res.status(401).json({ error: 'Not authenticated' });
  req.acc = p;
  next();
}

app.post('/api/register', (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || !/^[A-Za-z0-9 _-]{2,16}$/.test(username))
    return res.status(400).json({ error: 'Username must be 2-16 letters/numbers' });
  if (typeof password !== 'string' || password.length < 6)
    return res.status(400).json({ error: 'Password must be 6+ characters' });
  try {
    const uname = username.toLowerCase();
    const hash = bcrypt.hashSync(password, 10);
    const info = db.prepare('INSERT INTO accounts (username, password_hash, created_at) VALUES (?,?,?)')
      .run(uname, hash, Date.now());
    res.json({ ok: true, token: issueToken({ id: info.lastInsertRowid, username: uname }), username: uname });
  } catch (e) {
    res.status(409).json({ error: 'Username taken' });
  }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const row = db.prepare('SELECT * FROM accounts WHERE username = ?').get(String(username || '').toLowerCase());
  if (!row || !bcrypt.compareSync(String(password || ''), row.password_hash))
    return res.status(401).json({ error: 'Invalid credentials' });
  res.json({ ok: true, token: issueToken(row), username: row.username });
});

app.get('/api/me', auth, (req, res) => {
  const row = db.prepare('SELECT data FROM characters WHERE account_id = ?').get(req.acc.id);
  res.json({ ok: true, username: req.acc.u, save: row ? JSON.parse(row.data) : null });
});

app.post('/api/save', auth, (req, res) => {
  const data = req.body;
  if (!data || typeof data !== 'object') return res.status(400).json({ error: 'Bad data' });
  const json = JSON.stringify(data);
  if (json.length > 400000) return res.status(413).json({ error: 'Save too large' });
  db.prepare(`INSERT INTO characters (account_id, data, updated_at) VALUES (?,?,?)
    ON CONFLICT(account_id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at`)
    .run(req.acc.id, json, Date.now());
  res.json({ ok: true });
});

const players = new Map();

io.use((socket, next) => {
  const p = verifyToken(socket.handshake.auth?.token);
  if (!p) return next(new Error('unauthorized'));
  socket.data.userId = p.id;
  socket.data.username = p.u;
  next();
});

io.on('connection', (socket) => {
  const user = socket.data.username;
  socket.emit('world', { players: [...players.values()] });

  const state = { id: socket.id, username: user, x: 0, z: 0, face: 0 };
  players.set(socket.id, state);
  socket.broadcast.emit('join', state);

  socket.on('move', (d) => {
    if (!d || !isFinite(d.x) || !isFinite(d.z)) return;
    if (Math.abs(d.x) > 200 || Math.abs(d.z) > 200) return;
    state.x = d.x; state.z = d.z; state.face = d.face || 0;
    socket.broadcast.emit('move', { id: socket.id, x: state.x, z: state.z, face: state.face });
  });

  socket.on('chat', (msg) => {
    if (typeof msg !== 'string') return;
    const clean = msg.slice(0, 80).replace(/[<>]/g, '').trim();
    if (clean) io.emit('chat', { username: user, msg: clean });
  });

  socket.on('disconnect', () => {
    players.delete(socket.id);
    io.emit('leave', { id: socket.id });
  });
});

server.listen(PORT, () => console.log('Live on port ' + PORT));