require('dotenv').config();
const express = require('express');
const http = require('http');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const { Server } = require('socket.io');
const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const crypto = require('crypto');

const app = express();
const api = express.Router();
app.use(cors());
app.use(express.json());

const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  connectionLimit: 10,
});
const s3 = new S3Client({ region: process.env.AWS_REGION });
const sign = (u) => jwt.sign({ id: u.id, username: u.username }, process.env.JWT_SECRET, { expiresIn: '7d' });

// ---------- Auth middleware ----------
function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'Unauthorized' }); }
}

// ---------- Health check (use this path in ALB target group) ----------
api.get('/health', (_, res) => res.json({ ok: true }));

// ---------- Auth ----------
api.post('/signup', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 6)
    return res.status(400).json({ error: 'Username and password (min 6 chars) required' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const [r] = await db.query('INSERT INTO users (username, password_hash) VALUES (?, ?)', [username, hash]);
    const user = { id: r.insertId, username };
    res.json({ token: sign(user), user });
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'Username taken' });
    res.status(500).json({ error: 'Server error' });
  }
});

api.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const [rows] = await db.query('SELECT * FROM users WHERE username = ?', [username]);
  if (!rows.length || !(await bcrypt.compare(password, rows[0].password_hash)))
    return res.status(401).json({ error: 'Invalid credentials' });
  const user = { id: rows[0].id, username: rows[0].username };
  res.json({ token: sign(user), user });
});

api.get('/users/search', auth, async (req, res) => {
  const [rows] = await db.query(
    'SELECT id, username FROM users WHERE username LIKE ? AND id != ? LIMIT 20',
    [`${req.query.q || ''}%`, req.user.id]);
  res.json(rows);
});

// ---------- Chats ----------
api.get('/chats', auth, async (req, res) => {
  const [rows] = await db.query(`
    SELECT c.id, c.is_group,
      COALESCE(c.name, (SELECT u.username FROM chat_members m2
         JOIN users u ON u.id = m2.user_id
         WHERE m2.chat_id = c.id AND m2.user_id != ? LIMIT 1)) AS name,
      (SELECT COALESCE(text, '[media]') FROM messages WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS last_message,
      (SELECT COUNT(*) FROM messages WHERE chat_id = c.id AND id > m.last_read_id AND sender_id != ?) AS unread
    FROM chats c JOIN chat_members m ON m.chat_id = c.id AND m.user_id = ?
    ORDER BY c.id DESC`, [req.user.id, req.user.id, req.user.id]);
  res.json(rows);
});

// body: { userIds: [2,3], name: "Group name" (optional) }
api.post('/chats', auth, async (req, res) => {
  const ids = [...new Set([req.user.id, ...(req.body.userIds || [])])];
  if (ids.length < 2) return res.status(400).json({ error: 'Need at least one other user' });
  const isGroup = ids.length > 2;

  if (!isGroup) { // reuse existing 1-to-1 chat
    const [ex] = await db.query(`
      SELECT c.id FROM chats c
      JOIN chat_members a ON a.chat_id = c.id AND a.user_id = ?
      JOIN chat_members b ON b.chat_id = c.id AND b.user_id = ?
      WHERE c.is_group = 0 LIMIT 1`, [ids[0], ids[1]]);
    if (ex.length) return res.json({ id: ex[0].id });
  }
  const [r] = await db.query('INSERT INTO chats (name, is_group) VALUES (?, ?)',
    [isGroup ? (req.body.name || 'New group') : null, isGroup ? 1 : 0]);
  await db.query('INSERT INTO chat_members (chat_id, user_id) VALUES ?', [ids.map((u) => [r.insertId, u])]);
  ids.forEach((u) => io.to('user:' + u).emit('chat:new', { id: r.insertId }));
  res.json({ id: r.insertId });
});

async function isMember(chatId, userId) {
  const [r] = await db.query('SELECT 1 FROM chat_members WHERE chat_id = ? AND user_id = ?', [chatId, userId]);
  return r.length > 0;
}

// Message history (pagination: ?before=<messageId>)
api.get('/chats/:id/messages', auth, async (req, res) => {
  if (!(await isMember(req.params.id, req.user.id))) return res.status(403).json({ error: 'Forbidden' });
  const before = parseInt(req.query.before) || 9e15;
  const [rows] = await db.query(`
    SELECT m.id, m.chat_id, m.sender_id, u.username AS sender, m.text, m.media_url, m.created_at
    FROM messages m JOIN users u ON u.id = m.sender_id
    WHERE m.chat_id = ? AND m.id < ? ORDER BY m.id DESC LIMIT 50`, [req.params.id, before]);
  res.json(rows.reverse());
});

// ---------- S3 pre-signed upload (frontend uploads directly to S3) ----------
api.post('/upload-url', auth, async (req, res) => {
  const { contentType = 'application/octet-stream', ext = 'bin' } = req.body;
  const key = `uploads/${req.user.id}/${crypto.randomUUID()}.${ext}`;
  const url = await getSignedUrl(s3,
    new PutObjectCommand({ Bucket: process.env.S3_BUCKET, Key: key, ContentType: contentType }),
    { expiresIn: 300 });
  res.json({ uploadUrl: url, fileUrl: `https://${process.env.S3_BUCKET}.s3.${process.env.AWS_REGION}.amazonaws.com/${key}` });
});

app.use('/api', api); // works with or without nginx stripping /api
app.use('/', api);

// ---------- Socket.IO (real-time) ----------
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

(async () => { // Redis adapter: only needed when running 2+ app servers
  if (!process.env.REDIS_URL) return;
  const { createClient } = require('redis');
  const { createAdapter } = require('@socket.io/redis-adapter');
  const pub = createClient({ url: process.env.REDIS_URL });
  const sub = pub.duplicate();
  await Promise.all([pub.connect(), sub.connect()]);
  io.adapter(createAdapter(pub, sub));
  console.log('Redis adapter enabled');
})();

io.use((socket, next) => {
  try {
    socket.user = jwt.verify(socket.handshake.auth.token, process.env.JWT_SECRET);
    next();
  } catch { next(new Error('Unauthorized')); }
});

const online = new Map(); // userId -> connection count (use Redis for multi-server)

io.on('connection', async (socket) => {
  const uid = socket.user.id;
  online.set(uid, (online.get(uid) || 0) + 1);
  io.emit('presence', { userId: uid, online: true });

  // join a room for every chat the user is in
  const [chats] = await db.query('SELECT chat_id FROM chat_members WHERE user_id = ?', [uid]);
  chats.forEach((c) => socket.join(`chat:${c.chat_id}`));
  socket.join(`user:${uid}`);

  // new chat created -> tell client to join its room
  socket.on('chat:join', async (chatId) => {
    if (await isMember(chatId, uid)) socket.join(`chat:${chatId}`);
  });

  socket.on('message:send', async ({ chatId, text, mediaUrl }, ack) => {
    if (!(await isMember(chatId, uid)) || (!text && !mediaUrl)) return ack?.({ error: 'Invalid' });
    const [r] = await db.query(
      'INSERT INTO messages (chat_id, sender_id, text, media_url) VALUES (?, ?, ?, ?)',
      [chatId, uid, text || null, mediaUrl || null]);
    const msg = { id: r.insertId, chat_id: chatId, sender_id: uid, sender: socket.user.username,
                  text: text || null, media_url: mediaUrl || null, created_at: new Date().toISOString() };
    io.to(`chat:${chatId}`).emit('message:new', msg);
    ack?.({ ok: true, id: r.insertId });
  });

  socket.on('typing', ({ chatId, isTyping }) =>
    socket.to(`chat:${chatId}`).emit('typing', { chatId, userId: uid, username: socket.user.username, isTyping }));

  // read receipt: user has read up to messageId
  socket.on('chat:read', async ({ chatId, messageId }) => {
    await db.query('UPDATE chat_members SET last_read_id = GREATEST(last_read_id, ?) WHERE chat_id = ? AND user_id = ?',
      [messageId, chatId, uid]);
    socket.to(`chat:${chatId}`).emit('chat:read', { chatId, userId: uid, messageId });
  });

  socket.on('disconnect', () => {
    const n = (online.get(uid) || 1) - 1;
    if (n <= 0) { online.delete(uid); io.emit('presence', { userId: uid, online: false }); }
    else online.set(uid, n);
  });
});

server.listen(process.env.PORT || 4000, () => console.log('Chatly backend running'));
