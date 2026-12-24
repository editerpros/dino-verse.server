require('dotenv').config();
const express = require('express');
const http = require('http');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const {
  isSupabaseConfigured,
  sanitizePublicPlayer,
  verifySupabaseAccessToken,
  findPlayerByUsernameLower,
  findPlayerByGoogleId,
  findPlayerById,
  createPlayer,
  createGooglePlayer,
  updatePlayerUsername,
  updatePlayerScoreAndProfile,
  getPlayerRank,
  getTopLeaderboard
} = require('./supabaseClient');

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dino-verse-dev-jwt-secret-change-in-prod';

// Allow itch.io embeds (*.itch.zone, *.hwcdn.net), localhost, and optional custom origin
const ALLOWED_ORIGIN_PATTERNS = [
  /^https?:\/\/([a-z0-9-]+\.)?itch\.zone(:\d+)?$/i,
  /^https?:\/\/([a-z0-9-]+\.)?hwcdn\.net(:\d+)?$/i,
  /^https?:\/\/itch\.io(:\d+)?$/i,
  /^https?:\/\/localhost(:\d+)?$/i,
  /^https?:\/\/127\.0\.0\.1(:\d+)?$/i
];

if (process.env.CLIENT_ORIGIN) {
  const customOrigins = process.env.CLIENT_ORIGIN.split(',').map((s) => s.trim()).filter(Boolean);
  for (const origin of customOrigins) {
    ALLOWED_ORIGIN_PATTERNS.push(origin);
  }
}

function isOriginAllowed(origin, callback) {
  // Allow non-browser clients (e.g., health checks, curl) with no Origin header
  if (!origin) return callback(null, true);
  const allowed = ALLOWED_ORIGIN_PATTERNS.some((pattern) => {
    if (typeof pattern === 'string') return pattern === origin;
    return pattern.test(origin);
  });
  if (allowed) {
    return callback(null, true);
  }
  return callback(new Error(`Origin not allowed by CORS: ${origin}`));
}

app.use(cors({ origin: isOriginAllowed, credentials: true }));
app.use(express.json());

// Render.com health check endpoint
app.get('/health', (_req, res) => {
  res.status(200).json({
    status: 'ok',
    uptime: Math.floor(process.uptime()),
    rooms: rooms.size,
    timestamp: Date.now()
  });
});

app.get('/', (_req, res) => {
  res.status(200).send('Dino-Verse Multiplayer Server is running.');
});

// === Live Author Events CMS ===
const EVENTS_FILE = process.env.EVENTS_FILE || path.join(__dirname, 'events.json');
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'dino-admin';

function loadAuthorEvents() {
  try {
    if (fs.existsSync(EVENTS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(EVENTS_FILE, 'utf8'));
      return Array.isArray(parsed) ? parsed : [];
    }
  } catch {
    // Fallback
  }
  return [];
}

function saveAuthorEvents(events) {
  try {
    fs.writeFileSync(EVENTS_FILE, JSON.stringify(events, null, 2), 'utf8');
  } catch {
    // Ignore read-only fs
  }
}

let authorEvents = loadAuthorEvents();

function checkAdminAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const headerSecret = req.headers['x-admin-secret'] || bearer;
  if (!headerSecret || headerSecret !== ADMIN_SECRET) {
    return res.status(401).json({ error: 'Unauthorized: invalid ADMIN_SECRET' });
  }
  return next();
}

app.get('/api/events', (_req, res) => {
  res.status(200).json({ events: authorEvents });
});

app.get('/events.json', (_req, res) => {
  res.status(200).json({ events: authorEvents });
});

app.post('/api/admin/events', checkAdminAuth, (req, res) => {
  const ev = req.body;
  if (!ev || typeof ev.id !== 'string' || typeof ev.title !== 'string' || !ev.id.trim()) {
    return res.status(400).json({ error: 'Event must include valid id and title' });
  }
  const idx = authorEvents.findIndex((e) => e.id === ev.id);
  if (idx >= 0) {
    authorEvents[idx] = ev;
  } else {
    authorEvents.push(ev);
  }
  saveAuthorEvents(authorEvents);
  return res.status(201).json({ event: ev, events: authorEvents });
});

app.delete('/api/admin/events/:id', checkAdminAuth, (req, res) => {
  const { id } = req.params;
  authorEvents = authorEvents.filter((e) => e.id !== id);
  saveAuthorEvents(authorEvents);
  return res.status(200).json({ deleted: id, events: authorEvents });
});

// === Supabase Auth & Verified Global Leaderboard ===
const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,16}$/;

function signPlayerToken(player) {
  return jwt.sign({ id: player.id, username: player.username }, JWT_SECRET, {
    expiresIn: '30d'
  });
}

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token) {
    return res.status(401).json({ error: 'Missing authorization token' });
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.post('/api/auth/register', async (req, res) => {
  try {
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!USERNAME_REGEX.test(rawUser)) {
      return res
        .status(400)
        .json({ error: 'Username must be 3-16 characters (letters, numbers, underscores).' });
    }
    if (password.length < 4) {
      return res.status(400).json({ error: 'Password must be at least 4 characters.' });
    }

    const usernameLower = rawUser.toLowerCase();
    const existing = await findPlayerByUsernameLower(usernameLower);
    if (existing) {
      return res.status(409).json({ error: 'Username already taken.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const created = await createPlayer({
      username: rawUser,
      usernameLower,
      passwordHash
    });
    const token = signPlayerToken(created);
    return res.status(201).json({ token, player: sanitizePublicPlayer(created) });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!rawUser || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const player = await findPlayerByUsernameLower(rawUser.toLowerCase());
    if (!player) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }
    if (!player.password_hash) {
      return res.status(401).json({ error: 'This account uses Google Sign-In.' });
    }

    const valid = await bcrypt.compare(password, player.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Wrong password.' });
    }

    const token = signPlayerToken(player);
    return res.status(200).json({ token, player: sanitizePublicPlayer(player) });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

app.post('/api/auth/google', async (req, res) => {
  try {
    const accessToken = typeof req.body?.access_token === 'string' ? req.body.access_token.trim() : '';
    if (!accessToken) {
      return res.status(400).json({ error: 'Missing Google access_token' });
    }

    const user = await verifySupabaseAccessToken(accessToken);
    let player = await findPlayerByGoogleId(user.id);
    let needsUsername = false;

    if (!player) {
      const rawName = (user.user_metadata?.full_name || user.email?.split('@')[0] || 'DinoPlayer')
        .replace(/[^a-zA-Z0-9_]/g, '')
        .slice(0, 11) || 'DinoPlayer';
      const suffix = Math.floor(100 + Math.random() * 900);
      const defaultName = `${rawName}_${suffix}`.slice(0, 16);
      player = await createGooglePlayer({
        username: defaultName,
        usernameLower: defaultName.toLowerCase(),
        googleId: user.id
      });
      needsUsername = true;
    }

    const token = signPlayerToken(player);
    return res.status(200).json({ token, player: sanitizePublicPlayer(player), needsUsername });
  } catch (err) {
    console.error('Google auth error:', err);
    return res.status(401).json({ error: err.message || 'Google authentication failed.' });
  }
});

app.post('/api/auth/set-username', requireAuth, async (req, res) => {
  try {
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    if (!USERNAME_REGEX.test(rawUser)) {
      return res
        .status(400)
        .json({ error: 'Username must be 3-16 characters (letters, numbers, underscores).' });
    }
    const usernameLower = rawUser.toLowerCase();
    const existing = await findPlayerByUsernameLower(usernameLower);
    if (existing && existing.id !== req.user.id) {
      return res.status(409).json({ error: 'Username already taken.' });
    }

    const updated = await updatePlayerUsername(req.user.id, {
      username: rawUser,
      usernameLower
    });
    if (!updated) {
      return res.status(404).json({ error: 'Player not found' });
    }
    const token = signPlayerToken(updated);
    return res.status(200).json({ token, player: sanitizePublicPlayer(updated) });
  } catch (err) {
    console.error('Set username error:', err);
    return res.status(500).json({ error: 'Failed to update username.' });
  }
});

app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const player = await findPlayerById(req.user.id);
    if (!player) {
      return res.status(404).json({ error: 'Player not found' });
    }
    const rank = await getPlayerRank(player.high_score || 0);
    return res.status(200).json({ player: sanitizePublicPlayer(player), rank });
  } catch (err) {
    console.error('Auth me error:', err);
    return res.status(500).json({ error: 'Failed to load profile' });
  }
});

app.post('/api/leaderboard/submit', requireAuth, async (req, res) => {
  try {
    const player = await findPlayerById(req.user.id);
    if (!player) {
      return res.status(404).json({ error: 'Player not found' });
    }

    const { score, dinoLevel, equippedSkin, coins, profileData } = req.body || {};
    const numScore = Number(score);
    if (!Number.isFinite(numScore) || numScore < 0 || numScore > 500000) {
      return res.status(400).json({ error: 'Invalid or impossible score' });
    }

    const nextHighScore = Math.max(player.high_score || 0, Math.floor(numScore));
    const nextLevel = Math.max(player.dino_level || 1, Math.min(999, Number(dinoLevel) || 1));
    const nextCoins = Math.max(0, Math.floor(Number(coins) ?? player.coins ?? 0));
    const nextSkin =
      typeof equippedSkin === 'string' && equippedSkin.trim()
        ? equippedSkin.trim().slice(0, 32)
        : player.equipped_skin || 'classic';
    const nextProfile =
      profileData && typeof profileData === 'object' ? profileData : player.profile_data || {};

    const updated = await updatePlayerScoreAndProfile(player.id, {
      highScore: nextHighScore,
      dinoLevel: nextLevel,
      equippedSkin: nextSkin,
      coins: nextCoins,
      profileData: nextProfile
    });

    const rank = await getPlayerRank(updated.high_score || 0);
    return res.status(200).json({ high_score: updated.high_score, rank });
  } catch (err) {
    console.error('Leaderboard submit error:', err);
    return res.status(500).json({ error: 'Failed to submit score' });
  }
});

app.post('/api/profile/sync', requireAuth, async (req, res) => {
  try {
    const player = await findPlayerById(req.user.id);
    if (!player) {
      return res.status(404).json({ error: 'Player not found' });
    }

    const { highScore, dinoLevel, coins, equippedSkin, profileData } = req.body || {};
    const numScore = Number(highScore);
    const safeScore =
      Number.isFinite(numScore) && numScore >= 0 && numScore <= 500000 ? Math.floor(numScore) : 0;

    const nextHighScore = Math.max(player.high_score || 0, safeScore);
    const nextLevel = Math.max(
      player.dino_level || 1,
      Math.min(999, Math.floor(Number(dinoLevel) || 1))
    );
    const nextCoins = Math.max(0, Math.min(9999999, Math.floor(Number(coins) ?? player.coins ?? 0)));
    const nextSkin =
      typeof equippedSkin === 'string' && equippedSkin.trim()
        ? equippedSkin.trim().slice(0, 32)
        : player.equipped_skin || 'classic';
    const nextProfile =
      profileData && typeof profileData === 'object' ? profileData : player.profile_data || {};

    const updated = await updatePlayerScoreAndProfile(player.id, {
      highScore: nextHighScore,
      dinoLevel: nextLevel,
      equippedSkin: nextSkin,
      coins: nextCoins,
      profileData: nextProfile
    });

    const rank = await getPlayerRank(updated.high_score || 0);
    return res.status(200).json({ player: sanitizePublicPlayer(updated), rank });
  } catch (err) {
    console.error('Profile sync error:', err);
    return res.status(500).json({ error: 'Failed to sync profile' });
  }
});

app.get('/api/leaderboard', async (_req, res) => {
  try {
    const entries = await getTopLeaderboard(50);
    return res.status(200).json({ entries });
  } catch (err) {
    console.error('Leaderboard fetch error:', err);
    return res.status(500).json({ error: 'Failed to fetch leaderboard' });
  }
});

// === Global Leaderboards (Top 20 per category) ===
const LEADERBOARD_FILE =
  process.env.LEADERBOARD_FILE || path.join(__dirname, 'leaderboard.json');
const LEADERBOARD_CATEGORIES = ['survival', 'doomsday', 'dune', 'bossrush'];

function loadLeaderboards() {
  try {
    if (fs.existsSync(LEADERBOARD_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(LEADERBOARD_FILE, 'utf8'));
      return {
        survival: Array.isArray(parsed.survival) ? parsed.survival : [],
        doomsday: Array.isArray(parsed.doomsday) ? parsed.doomsday : [],
        dune: Array.isArray(parsed.dune) ? parsed.dune : [],
        bossrush: Array.isArray(parsed.bossrush) ? parsed.bossrush : []
      };
    }
  } catch {
    // Fallback to empty
  }
  return { survival: [], doomsday: [], dune: [], bossrush: [] };
}

function saveLeaderboards(data) {
  try {
    fs.writeFileSync(LEADERBOARD_FILE, JSON.stringify(data, null, 2), 'utf8');
  } catch {
    // Ignore disk write issues on read-only containers
  }
}

let leaderboards = loadLeaderboards();

app.get('/api/leaderboard/:category', (req, res) => {
  const { category } = req.params;
  if (!LEADERBOARD_CATEGORIES.includes(category)) {
    return res.status(400).json({ error: 'Invalid leaderboard category' });
  }
  return res.status(200).json({ category, entries: leaderboards[category] || [] });
});

app.post('/api/leaderboard/:category', (req, res) => {
  const { category } = req.params;
  if (!LEADERBOARD_CATEGORIES.includes(category)) {
    return res.status(400).json({ error: 'Invalid leaderboard category' });
  }

  const { name, dinoLevel, skinId, value } = req.body || {};
  const numVal = Number(value);
  if (!Number.isFinite(numVal)) {
    return res.status(400).json({ error: 'Invalid score/time value' });
  }

  // Anti-cheat sanity checks
  if (category === 'survival' && (numVal <= 0 || numVal > 500000)) {
    return res.status(400).json({ error: 'Score out of valid range' });
  }
  if (
    (category === 'doomsday' || category === 'dune' || category === 'bossrush') &&
    (numVal < 5 || numVal > 3600)
  ) {
    return res.status(400).json({ error: 'Speedrun time out of valid range' });
  }

  const cleanName = sanitizeName(name);
  const entry = {
    name: cleanName,
    dinoLevel: Math.max(1, Math.min(999, Number(dinoLevel) || 1)),
    skinId: typeof skinId === 'string' && skinId.trim() ? skinId.trim().slice(0, 32) : 'classic',
    value: category === 'survival' ? Math.floor(numVal) : Number(numVal.toFixed(2)),
    updatedAt: Date.now()
  };

  const list = leaderboards[category] || [];
  list.push(entry);
  list.sort((a, b) => (category === 'survival' ? b.value - a.value : a.value - b.value));
  leaderboards[category] = list.slice(0, 20);
  saveLeaderboards(leaderboards);

  return res.status(201).json({ category, entries: leaderboards[category] });
});

const io = new Server(server, {
  cors: {
    origin: isOriginAllowed,
    methods: ['GET', 'POST'],
    credentials: true
  },
  pingInterval: 10000,
  pingTimeout: 10000
});

const MAX_PLAYERS_PER_ROOM = 4;
const BROADCAST_RATE_MS = 40; // 25Hz throttled state broadcast
const rooms = new Map();

function generateRoomCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // Exclude I and O to avoid confusion
  let code = '';
  for (let i = 0; i < 4; i++) {
    code += chars[Math.floor(Math.random() * chars.length)];
  }
  return rooms.has(code) ? generateRoomCode() : code;
}

function generateSeed() {
  return Math.floor(100000 + Math.random() * 900000);
}

function sanitizeName(name) {
  if (typeof name !== 'string') return 'Dino';
  const cleaned = name.trim().slice(0, 14).replace(/[<>]/g, '');
  return cleaned || 'Dino';
}

function serializeRoom(room) {
  return {
    code: room.code,
    status: room.status,
    hostId: room.hostId,
    seed: room.seed,
    chaosMode: Boolean(room.chaosMode),
    winnerId: room.winnerId,
    players: Array.from(room.players.values()).map((p) => ({
      id: p.id,
      name: p.name,
      skinId: p.skinId || 'classic',
      petId: p.petId || null,
      dinoLevel: p.dinoLevel || 1,
      ready: p.ready,
      y: p.y,
      isDucking: p.isDucking,
      isAlive: p.isAlive,
      score: p.score,
      colorIndex: p.colorIndex
    }))
  };
}

function createRoom(hostSocket, playerName, skinId, dinoLevel, chaosMode = false, petId = null) {
  const code = generateRoomCode();
  const room = {
    code,
    hostId: hostSocket.id,
    status: 'lobby', // 'lobby' | 'countdown' | 'playing' | 'finished'
    seed: generateSeed(),
    chaosMode: Boolean(chaosMode),
    winnerId: null,
    players: new Map(),
    countdownTimer: null,
    broadcastTimer: null
  };
  rooms.set(code, room);
  addPlayerToRoom(room, hostSocket, playerName, skinId, dinoLevel, petId);
  return room;
}

function addPlayerToRoom(room, socket, playerName, skinId = 'classic', dinoLevel = 1, petId = null) {
  const usedColors = new Set(Array.from(room.players.values()).map((p) => p.colorIndex));
  let colorIndex = 0;
  while (usedColors.has(colorIndex) && colorIndex < MAX_PLAYERS_PER_ROOM) {
    colorIndex++;
  }

  room.players.set(socket.id, {
    id: socket.id,
    name: sanitizeName(playerName),
    skinId: typeof skinId === 'string' && skinId.trim() ? skinId.trim().slice(0, 32) : 'classic',
    petId: typeof petId === 'string' && petId.trim() ? petId.trim().slice(0, 32) : null,
    dinoLevel: Math.max(1, Math.min(999, Number(dinoLevel) || 1)),
    ready: false,
    y: 0,
    isDucking: false,
    isAlive: true,
    score: 0,
    colorIndex
  });
  socket.join(room.code);
  socket.data.roomCode = room.code;
}

function startCountdown(room) {
  if (room.status !== 'lobby' && room.status !== 'finished') return;
  if (room.countdownTimer) clearInterval(room.countdownTimer);
  if (room.broadcastTimer) clearInterval(room.broadcastTimer);

  room.status = 'countdown';
  room.seed = generateSeed();
  room.winnerId = null;

  for (const player of room.players.values()) {
    player.y = 0;
    player.isDucking = false;
    player.isAlive = true;
    player.score = 0;
  }

  io.to(room.code).emit('room_update', serializeRoom(room));

  let count = 3;
  io.to(room.code).emit('match_countdown', { count, seed: room.seed });

  room.countdownTimer = setInterval(() => {
    count -= 1;
    if (count > 0) {
      io.to(room.code).emit('match_countdown', { count, seed: room.seed });
    } else {
      clearInterval(room.countdownTimer);
      room.countdownTimer = null;
      startMatch(room);
    }
  }, 1000);
}

function startMatch(room) {
  room.status = 'playing';
  io.to(room.code).emit('match_start', {
    seed: room.seed,
    chaosMode: Boolean(room.chaosMode),
    players: serializeRoom(room).players
  });

  if (room.broadcastTimer) clearInterval(room.broadcastTimer);
  room.broadcastTimer = setInterval(() => {
    if (room.status !== 'playing') {
      clearInterval(room.broadcastTimer);
      room.broadcastTimer = null;
      return;
    }
    const snapshot = Array.from(room.players.values()).map((p) => ({
      id: p.id,
      name: p.name,
      skinId: p.skinId || 'classic',
      petId: p.petId || null,
      dinoLevel: p.dinoLevel || 1,
      y: p.y,
      isDucking: p.isDucking,
      isAlive: p.isAlive,
      score: p.score,
      colorIndex: p.colorIndex
    }));
    io.to(room.code).emit('players_state', snapshot);
  }, BROADCAST_RATE_MS);
}

function checkMatchEnd(room) {
  if (room.status !== 'playing') return;
  const players = Array.from(room.players.values());
  const alivePlayers = players.filter((p) => p.isAlive);

  // Solo test in room: end when that 1 player dies. Multi-player: end when <= 1 alive.
  const shouldEnd = players.length <= 1 ? alivePlayers.length === 0 : alivePlayers.length <= 1;
  if (!shouldEnd) return;

  room.status = 'finished';
  if (room.broadcastTimer) {
    clearInterval(room.broadcastTimer);
    room.broadcastTimer = null;
  }

  let winner = null;
  if (alivePlayers.length === 1) {
    winner = alivePlayers[0];
  } else {
    winner = players.slice().sort((a, b) => b.score - a.score)[0] || null;
  }
  room.winnerId = winner ? winner.id : null;

  for (const p of players) {
    p.ready = false;
  }

  io.to(room.code).emit('match_end', {
    winnerId: room.winnerId,
    winnerName: winner ? winner.name : null,
    leaderboard: players
      .slice()
      .sort((a, b) => {
        if (a.isAlive !== b.isAlive) return a.isAlive ? -1 : 1;
        return b.score - a.score;
      })
      .map((p) => ({
        id: p.id,
        name: p.name,
        score: p.score,
        isAlive: p.isAlive,
        colorIndex: p.colorIndex
      }))
  });
}

function removePlayerFromRoom(socket) {
  const code = socket.data.roomCode;
  if (!code) return;
  const room = rooms.get(code);
  if (!room) return;

  const player = room.players.get(socket.id);
  if (room.status === 'playing' && player) {
    // Mark eliminated during active match, then remove if room empties
    player.isAlive = false;
    room.players.delete(socket.id);
    io.to(room.code).emit('player_left', { id: socket.id, name: player.name });
    checkMatchEnd(room);
  } else {
    room.players.delete(socket.id);
  }

  socket.leave(code);
  socket.data.roomCode = null;

  if (room.players.size === 0) {
    if (room.countdownTimer) clearInterval(room.countdownTimer);
    if (room.broadcastTimer) clearInterval(room.broadcastTimer);
    rooms.delete(code);
    return;
  }

  if (room.hostId === socket.id) {
    room.hostId = room.players.keys().next().value;
  }

  io.to(room.code).emit('room_update', serializeRoom(room));
}

io.on('connection', (socket) => {
  socket.on('create_room', ({ name, skinId, dinoLevel, chaosMode, petId } = {}) => {
    removePlayerFromRoom(socket);
    const room = createRoom(socket, name, skinId, dinoLevel, chaosMode, petId);
    socket.emit('room_joined', serializeRoom(room));
  });

  socket.on('join_room', ({ code, name, skinId, dinoLevel, petId } = {}) => {
    const normalized = typeof code === 'string' ? code.trim().toUpperCase() : '';
    const room = rooms.get(normalized);
    if (!room) {
      socket.emit('room_error', { message: 'Room not found. Check the 4-letter code.' });
      return;
    }
    if (room.players.size >= MAX_PLAYERS_PER_ROOM) {
      socket.emit('room_error', { message: 'Room is full (max 4 players).' });
      return;
    }
    if (room.status === 'playing' || room.status === 'countdown') {
      socket.emit('room_error', { message: 'Match already in progress.' });
      return;
    }
    removePlayerFromRoom(socket);
    addPlayerToRoom(room, socket, name, skinId, dinoLevel, petId);
    socket.emit('room_joined', serializeRoom(room));
    io.to(room.code).emit('room_update', serializeRoom(room));
  });

  socket.on('quick_match', ({ name, skinId, dinoLevel, petId } = {}) => {
    removePlayerFromRoom(socket);
    let targetRoom = null;
    for (const room of rooms.values()) {
      if (
        (room.status === 'lobby' || room.status === 'finished') &&
        room.players.size < MAX_PLAYERS_PER_ROOM
      ) {
        targetRoom = room;
        break;
      }
    }
    if (!targetRoom) {
      targetRoom = createRoom(socket, name, skinId, dinoLevel, false, petId);
      socket.emit('room_joined', serializeRoom(targetRoom));
    } else {
      addPlayerToRoom(targetRoom, socket, name, skinId, dinoLevel, petId);
      socket.emit('room_joined', serializeRoom(targetRoom));
      io.to(targetRoom.code).emit('room_update', serializeRoom(targetRoom));
    }
  });

  socket.on('toggle_ready', () => {
    const code = socket.data.roomCode;
    const room = rooms.get(code);
    if (!room || (room.status !== 'lobby' && room.status !== 'finished')) return;
    const player = room.players.get(socket.id);
    if (!player) return;

    player.ready = !player.ready;
    io.to(room.code).emit('room_update', serializeRoom(room));

    const players = Array.from(room.players.values());
    const allReady = players.length >= 2 && players.every((p) => p.ready);
    if (allReady) {
      startCountdown(room);
    }
  });

  socket.on('force_start', () => {
    const code = socket.data.roomCode;
    const room = rooms.get(code);
    if (!room || room.hostId !== socket.id) return;
    if (room.status !== 'lobby' && room.status !== 'finished') return;
    startCountdown(room);
  });

  socket.on('player_update', ({ y, isDucking, isAlive, score } = {}) => {
    const code = socket.data.roomCode;
    const room = rooms.get(code);
    if (!room || room.status !== 'playing') return;
    const player = room.players.get(socket.id);
    if (!player) return;

    if (typeof y === 'number' && Number.isFinite(y)) player.y = y;
    if (typeof isDucking === 'boolean') player.isDucking = isDucking;
    if (typeof score === 'number' && Number.isFinite(score)) {
      player.score = Math.max(0, Math.floor(score));
    }

    if (typeof isAlive === 'boolean' && player.isAlive && !isAlive) {
      player.isAlive = false;
      io.to(room.code).emit('player_eliminated', {
        id: player.id,
        name: player.name,
        score: player.score
      });
      checkMatchEnd(room);
    }
  });

  socket.on('room:chaosEffect', ({ effect } = {}) => {
    const code = socket.data.roomCode;
    const room = rooms.get(code);
    if (!room || !room.chaosMode || room.status !== 'playing') return;
    const player = room.players.get(socket.id);
    if (!player) return;
    const allowed = ['speed_surge', 'sandstorm_blind', 'low_grav', 'speed_trap'];
    if (!allowed.includes(effect)) return;
    io.to(room.code).emit('room:chaosEffect', {
      senderId: socket.id,
      senderName: player.name,
      effect
    });
  });

  socket.on('player:emote', ({ emote } = {}) => {
    const code = socket.data.roomCode;
    const room = rooms.get(code);
    if (!room) return;
    const player = room.players.get(socket.id);
    if (!player) return;
    const allowed = ['👋', '🔥', '😎', '💀'];
    if (!allowed.includes(emote)) return;
    io.to(room.code).emit('player:emote', {
      id: socket.id,
      name: player.name,
      emote
    });
  });

  socket.on('play_again', () => {
    const code = socket.data.roomCode;
    const room = rooms.get(code);
    if (!room) return;
    const player = room.players.get(socket.id);
    if (!player) return;
    if (room.status === 'finished') {
      room.status = 'lobby';
    }
    player.ready = true;
    io.to(room.code).emit('room_update', serializeRoom(room));

    const players = Array.from(room.players.values());
    if (players.length >= 2 && players.every((p) => p.ready)) {
      startCountdown(room);
    }
  });

  socket.on('leave_room', () => {
    removePlayerFromRoom(socket);
  });

  socket.on('disconnect', () => {
    removePlayerFromRoom(socket);
  });
});

server.listen(PORT, () => {
  console.log(`Dino-Verse server listening on port ${PORT}`);
  console.log(
    isSupabaseConfigured
      ? '[Auth] Supabase connected'
      : '[Auth] Missing SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY'
  );
});
