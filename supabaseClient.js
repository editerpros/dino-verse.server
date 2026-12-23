const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const isSupabaseConfigured = Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
const supabase = isSupabaseConfigured
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false }
    })
  : null;

// Graceful local JSON fallback when Supabase env vars are not set in local dev
const LOCAL_PLAYERS_FILE = path.join(__dirname, 'players.local.json');

function loadLocalPlayers() {
  try {
    if (fs.existsSync(LOCAL_PLAYERS_FILE)) {
      const data = JSON.parse(fs.readFileSync(LOCAL_PLAYERS_FILE, 'utf8'));
      return Array.isArray(data) ? data : [];
    }
  } catch {
    // Fallback
  }
  return [];
}

function saveLocalPlayers(players) {
  try {
    fs.writeFileSync(LOCAL_PLAYERS_FILE, JSON.stringify(players, null, 2), 'utf8');
  } catch {
    // Ignore read-only fs
  }
}

function sanitizePublicPlayer(row) {
  if (!row) return null;
  const { password_hash, google_id, ...safe } = row;
  return safe;
}

async function verifySupabaseAccessToken(accessToken) {
  if (!supabase) {
    throw new Error('Google OAuth requires SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY on the server.');
  }
  const { data, error } = await supabase.auth.getUser(accessToken);
  if (error || !data?.user) {
    throw new Error('Invalid Google access token');
  }
  return data.user;
}

async function findPlayerByGoogleId(googleId) {
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .select('*')
      .eq('google_id', googleId)
      .maybeSingle();
    if (error) throw error;
    return data;
  }
  const players = loadLocalPlayers();
  return players.find((p) => p.google_id === googleId) || null;
}

async function createGooglePlayer({ username, usernameLower, googleId }) {
  const now = new Date().toISOString();
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .insert({
        username,
        username_lower: usernameLower,
        password_hash: null,
        google_id: googleId,
        high_score: 0,
        dino_level: 1,
        coins: 0,
        equipped_skin: 'classic',
        profile_data: {},
        created_at: now,
        updated_at: now
      })
      .select('*')
      .single();
    if (error) throw error;
    return data;
  }

  const players = loadLocalPlayers();
  const row = {
    id: crypto.randomUUID(),
    username,
    username_lower: usernameLower,
    password_hash: null,
    google_id: googleId,
    high_score: 0,
    dino_level: 1,
    coins: 0,
    equipped_skin: 'classic',
    profile_data: {},
    created_at: now,
    updated_at: now
  };
  players.push(row);
  saveLocalPlayers(players);
  return row;
}

async function updatePlayerUsername(id, { username, usernameLower }) {
  const now = new Date().toISOString();
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .update({ username, username_lower: usernameLower, updated_at: now })
      .eq('id', id)
      .select('*')
      .single();
    if (error) throw error;
    return data;
  }
  const players = loadLocalPlayers();
  const idx = players.findIndex((p) => p.id === id);
  if (idx < 0) return null;
  players[idx] = { ...players[idx], username, username_lower: usernameLower, updated_at: now };
  saveLocalPlayers(players);
  return players[idx];
}

async function findPlayerByUsernameLower(usernameLower) {
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .select('*')
      .eq('username_lower', usernameLower)
      .maybeSingle();
    if (error) throw error;
    return data;
  }
  const players = loadLocalPlayers();
  return players.find((p) => p.username_lower === usernameLower) || null;
}

async function findPlayerById(id) {
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .select('*')
      .eq('id', id)
      .maybeSingle();
    if (error) throw error;
    return data;
  }
  const players = loadLocalPlayers();
  return players.find((p) => p.id === id) || null;
}

async function createPlayer({ username, usernameLower, passwordHash }) {
  const now = new Date().toISOString();
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .insert({
        username,
        username_lower: usernameLower,
        password_hash: passwordHash,
        high_score: 0,
        dino_level: 1,
        coins: 0,
        equipped_skin: 'classic',
        profile_data: {},
        created_at: now,
        updated_at: now
      })
      .select('*')
      .single();
    if (error) throw error;
    return data;
  }

  const players = loadLocalPlayers();
  const row = {
    id: crypto.randomUUID(),
    username,
    username_lower: usernameLower,
    password_hash: passwordHash,
    high_score: 0,
    dino_level: 1,
    coins: 0,
    equipped_skin: 'classic',
    profile_data: {},
    created_at: now,
    updated_at: now
  };
  players.push(row);
  saveLocalPlayers(players);
  return row;
}

async function updatePlayerScoreAndProfile(id, { highScore, dinoLevel, equippedSkin, coins, profileData }) {
  const now = new Date().toISOString();
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .update({
        high_score: highScore,
        dino_level: dinoLevel,
        equipped_skin: equippedSkin,
        coins,
        profile_data: profileData,
        updated_at: now
      })
      .eq('id', id)
      .select('*')
      .single();
    if (error) throw error;
    return data;
  }

  const players = loadLocalPlayers();
  const idx = players.findIndex((p) => p.id === id);
  if (idx < 0) return null;
  players[idx] = {
    ...players[idx],
    high_score: highScore,
    dino_level: dinoLevel,
    equipped_skin: equippedSkin,
    coins,
    profile_data: profileData,
    updated_at: now
  };
  saveLocalPlayers(players);
  return players[idx];
}

async function getPlayerRank(highScore) {
  if (supabase) {
    const { count, error } = await supabase
      .from('players')
      .select('id', { count: 'exact', head: true })
      .gt('high_score', highScore);
    if (error) throw error;
    return (count || 0) + 1;
  }
  const players = loadLocalPlayers();
  const higher = players.filter((p) => (p.high_score || 0) > highScore).length;
  return higher + 1;
}

async function getTopLeaderboard(limit = 50) {
  if (supabase) {
    const { data, error } = await supabase
      .from('players')
      .select('username, high_score, dino_level, equipped_skin')
      .order('high_score', { ascending: false })
      .limit(limit);
    if (error) throw error;
    return data || [];
  }
  const players = loadLocalPlayers();
  return players
    .slice()
    .sort((a, b) => (b.high_score || 0) - (a.high_score || 0))
    .slice(0, limit)
    .map((p) => ({
      username: p.username,
      high_score: p.high_score || 0,
      dino_level: p.dino_level || 1,
      equipped_skin: p.equipped_skin || 'classic'
    }));
}

module.exports = {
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
};
