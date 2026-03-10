const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'vaultmsg-change-this-in-production';

app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

// In-memory store (resets on server restart)
const users = {};
const messages = {};
const userSockets = {};

function getRoomId(a, b) { return [a, b].sort().join('::'); }

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid token' }); }
}

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Fill in all fields' });
  if (username.length < 3) return res.status(400).json({ error: 'Username must be 3+ characters' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be 6+ characters' });
  if (users[username.toLowerCase()]) return res.status(409).json({ error: 'Username already taken' });
  const passwordHash = await bcrypt.hash(password, 10);
  const id = uuidv4();
  users[username.toLowerCase()] = { id, username, passwordHash };
  const token = jwt.sign({ id, username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username, id });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(401).json({ error: 'Wrong username or password' });
  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: 'Wrong username or password' });
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username: user.username, id: user.id });
});

app.get('/api/users', authMiddleware, (req, res) => {
  const list = Object.values(users)
    .filter(u => u.username !== req.user.username)
    .map(u => ({ id: u.id, username: u.username, online: !!userSockets[u.username] }));
  res.json(list);
});

app.get('/api/messages/:other', authMiddleware, (req, res) => {
  const roomId = getRoomId(req.user.username, req.params.other);
  res.json(messages[roomId] || []);
});

io.use((socket, next) => {
  try { socket.user = jwt.verify(socket.handshake.auth.token, JWT_SECRET); next(); }
  catch { next(new Error('Auth failed')); }
});

io.on('connection', (socket) => {
  const username = socket.user.username;
  userSockets[username] = socket.id;
  io.emit('user_status', { username, online: true });

  socket.on('send_message', (data) => {
    const { to, ciphertext, iv } = data;
    if (!to || !ciphertext) return;
    const roomId = getRoomId(username, to);
    if (!messages[roomId]) messages[roomId] = [];
    const msg = { id: uuidv4(), from: username, to, ciphertext, iv, timestamp: Date.now() };
    messages[roomId].push(msg);
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('new_message', msg);
    socket.emit('message_sent', msg);
  });

  socket.on('typing', ({ to, typing }) => {
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('typing', { from: username, typing });
  });

  socket.on('disconnect', () => {
    delete userSockets[username];
    io.emit('user_status', { username, online: false });
  });
});

server.listen(PORT, () => console.log(`VaultMsg running on port ${PORT}`));
