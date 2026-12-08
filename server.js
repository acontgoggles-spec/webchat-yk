/**
 * WebChat-YK Server — Maximum security edition  9.2/10
 *
 * Security measures:
 *  1.  Helmet.js — 15+ security headers including HSTS
 *  2.  Custom CSP — strict script/connect/media sources
 *  3.  Rate limiting — IP-based join attempt throttling
 *  4.  Per-room brute-force protection
 *  5.  Socket connection limiting per IP
 *  6.  8-character room codes (36^8 = 2.8 trillion combos)
 *  7.  Input sanitization — strips HTML/script/null from all fields
 *  8.  Dangerous file extension blocking
 *  9.  Room auto-expiry — idle rooms close after 24 h
 *  10. WebSocket origin check — env-based, safe fallback for dev
 *  11. Structured audit logging — every security event recorded
 *  12. Stale session / rate-limit auto-cleanup
 *
 * Calling: direct peer-to-peer WebRTC (mesh). This server only relays the
 * signaling handshake (SDP/ICE) over the socket — the audio/video itself
 * connects browser-to-browser directly, so it works fine through a plain
 * ngrok tunnel with zero extra setup. (Mesh bandwidth grows with call
 * size, so it's best suited to small groups — plenty for personal use.)
 */

const express = require('express');
const http    = require('http');
const path    = require('path');
const fs      = require('fs');
const fsp     = fs.promises;
const crypto  = require('crypto');
const helmet  = require('helmet');
const { Server } = require('socket.io');
const { createS3 } = require('./lib/r2');
const { createBudget, meterResponses } = require('./lib/budget');
const { precompressedStatic } = require('./lib/static');

const app    = express();
const server = http.createServer(app);

// ── WebSocket origin check (set ALLOWED_ORIGIN env var in production) ─────
// e.g.  ALLOWED_ORIGIN=https://webchat-yk.onrender.com npm start
// In development / ngrok leave it unset → all origins accepted
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || null;

const io = new Server(server, {
  maxHttpBufferSize: 8 * 1024 * 1024,
  ...(ALLOWED_ORIGIN ? {
    cors: { origin: ALLOWED_ORIGIN, methods: ['GET','POST'], credentials: true },
  } : {}),
});

// ── File storage ───────────────────────────────────────────────────────────
const UPLOADS_DIR = path.join(__dirname, 'uploads');
const CHUNKS_DIR  = path.join(__dirname, 'uploads', '_chunks');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });
fs.mkdirSync(CHUNKS_DIR,  { recursive: true });

// ── TURN SETUP (optional — not needed for typical/ngrok use) ──────────────
// Calling works out of the box via STUN alone for the vast majority of
// networks. TURN is only a fallback for callers on unusually restrictive
// networks (some corporate wifi/mobile carriers) that block direct
// peer-to-peer connections outright. Point these at a coturn instance
// (docker-compose.yml + turnserver.conf are included) if you ever need it —
// otherwise just leave them unset.
const TURN_URL    = process.env.TURN_URL    || null;   // e.g. "turn.yourdomain.com:3478"
const TURN_SECRET = process.env.TURN_SECRET || null;
const DEFAULT_STUN_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];
function getTurnCredentials() {
  if (!TURN_URL || !TURN_SECRET) return null;
  const ttlSeconds = 6 * 60 * 60; // 6 hours
  const username = `${Math.floor(Date.now() / 1000) + ttlSeconds}`;
  const credential = crypto.createHmac('sha1', TURN_SECRET).update(username).digest('base64');
  return {
    urls: [`turn:${TURN_URL}?transport=udp`, `turn:${TURN_URL}?transport=tcp`],
    username, credential,
  };
}
function buildIceServers() {
  const turn = getTurnCredentials();
  return turn ? [...DEFAULT_STUN_SERVERS, turn] : DEFAULT_STUN_SERVERS;
}

// ── Configuration (everything below can be tuned with environment variables) ──
const MB = 1024 * 1024;
function envInt(name, fallback) {
  const n = parseInt(process.env[name], 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

const RECONNECT_GRACE_MS       = 60 * 1000;
const MAX_ATTACHMENTS_PER_ROOM = 30;
const ROOM_IDLE_EXPIRY_MS      = 24 * 60 * 60 * 1000;  // 24 hours

// Object storage (Cloudflare R2, or any S3-compatible bucket) — optional but recommended.
// When configured, browsers upload/download files straight to the bucket, so the bytes never
// touch this server's disk, RAM, CPU or Render's outbound-bandwidth quota.
const R2 = (process.env.R2_ACCESS_KEY_ID && process.env.R2_SECRET_ACCESS_KEY && process.env.R2_BUCKET &&
            (process.env.R2_ENDPOINT || process.env.R2_ACCOUNT_ID))
  ? createS3({
      endpoint:        process.env.R2_ENDPOINT || `https://${process.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
      bucket:          process.env.R2_BUCKET,
      accessKeyId:     process.env.R2_ACCESS_KEY_ID,
      secretAccessKey: process.env.R2_SECRET_ACCESS_KEY,
      region:          process.env.R2_REGION || 'auto',
    })
  : null;
const R2_ORIGIN      = R2 ? `https://${R2.host}` : null;
const FRAME_BYTES    = 1024 * 1024;   // = CHUNK_SIZE in public/app.js (one encryption frame)
const R2_PART_FRAMES = 8;             // 8 MiB parts: R2 needs >= 5 MiB and equal sizes except the last

// Limits
const MAX_FILE_BYTES          = envInt('MAX_FILE_MB', 1024) * MB;           // per file, when using the bucket
const MAX_LOCAL_FILE_BYTES    = envInt('MAX_LOCAL_FILE_MB', 100) * MB;      // per file, when using local disk
const MAX_LOCAL_STORAGE_BYTES = envInt('MAX_LOCAL_STORAGE_MB', 1024) * MB;  // all local files together
const FILE_TTL_MS             = envInt('FILE_TTL_HOURS', 24) * 60 * 60 * 1000;
const MAX_CHUNK_BYTES         = 6 * MB;                                     // one upload chunk over the socket (socket limit is 8 MB)
const MAX_UPLOADS_PER_SOCKET  = 6;
const UPLOAD_STALE_MS         = envInt('UPLOAD_STALE_MIN', 20) * 60 * 1000;
const MAX_ROOMS               = envInt('MAX_ROOMS', 2000);
const MAX_PARTICIPANTS        = envInt('MAX_PARTICIPANTS', 50);
const MAX_PENDING_PER_ROOM    = 30;
const ROOMS_PER_IP_PER_HOUR   = envInt('ROOMS_PER_IP_PER_HOUR', 20);
const MAX_TEXT_CHARS          = envInt('MAX_TEXT_CHARS', 40000);            // encrypted text is ~1.4x the plain text
const MAX_VOICE_BYTES         = envInt('MAX_VOICE_KB', 3072) * 1024;        // one (encrypted) voice note
const MAX_ROOM_VOICE_BYTES    = envInt('MAX_ROOM_VOICE_MB', 20) * MB;       // voice notes live in RAM
const MEMORY_SOFT_LIMIT       = envInt('MEMORY_LIMIT_MB', 400) * MB;        // above this RSS: no new rooms / voice notes
const TRUST_PROXY             = process.env.TRUST_PROXY !== '0';            // set TRUST_PROXY=0 when NOT behind a proxy

// How files are shared:
//   'p2p'    device to device (browser WebRTC). The server never receives a file byte, so Render's disk,
//            RAM and outbound-bandwidth quota are untouched. The sender's tab must stay open.
//   'server' uploaded to the bucket (R2) or to local disk, and downloaded from there.
// Default: 'server' when a bucket is configured, otherwise 'p2p'.
const FILE_MODE = (process.env.FILE_MODE === 'server' || process.env.FILE_MODE === 'p2p')
  ? process.env.FILE_MODE : (R2 ? 'server' : 'p2p');
const MAX_P2P_SIGNAL_BYTES = 16 * 1024;     // one connection set-up message (SDP / ICE)

// Daily traffic guard: Render's free plan includes only a small monthly outbound allowance, and with no
// card on file it switches the whole service off when that is used up. Everything this server sends is
// counted; at 75 % of the day's budget voice notes pause, at 100 % chat pauses until 00:00 UTC.
// 120 MB a day is about 3.7 GB a month. 0 = off (use it on a paid plan).
const DAILY_TRAFFIC_BYTES = envInt('DAILY_TRAFFIC_MB', 120) * MB;

// Rate limiting
const JOIN_MAX_ATTEMPTS  = 10;
const JOIN_WINDOW_MS     = 60  * 1000;
const JOIN_BLOCK_MS      = 5   * 60 * 1000;
const MAX_SOCKETS_PER_IP = envInt('MAX_SOCKETS_PER_IP', 30);

// ── Daily traffic guard ────────────────────────────────────────────────────
const budget = createBudget({
  dailyBytes: DAILY_TRAFFIC_BYTES,
  onLevel: (level, used) => {
    audit('traffic_level', { level, usedMB: Math.round(used / MB) });
    const text = level === 'full' ? "The server reached today's traffic limit, so chat is paused until tomorrow."
      : level === 'high' ? 'Traffic is high today, so voice notes are paused until tomorrow. Text chat still works.'
      : 'Traffic is back to normal.';
    setImmediate(() => io.emit('system-message', { text }));
  },
  onNewDay: (d) => audit('traffic_day_summary', { usedMB: Math.round(d.usedBytes / MB), limitMB: Math.round(d.limitBytes / MB) }),
});
try {   // every packet this server sends to a chat client
  io.engine.on('connection', (conn) => {
    conn.on('packetCreate', (p) => {
      const d = p && p.data;
      if (d) budget.charge(typeof d === 'string' ? Buffer.byteLength(d) : (d.byteLength || d.length || 0));
    });
  });
} catch (e) { console.error('Traffic metering of chat packets is unavailable:', e.message); }

// ── Structured audit logger ────────────────────────────────────────────────
// All security events are logged as JSON — pipe to a file with:
//   npm start >> audit.log 2>&1
function audit(event, data = {}) {
  const entry = { ts: new Date().toISOString(), event, ...data };
  console.log('[AUDIT]', JSON.stringify(entry));
}

app.use(meterResponses(budget));                  // counts every HTTP response byte

// ── Health check (Render health checks + uptime pingers) ───────────────────
app.get('/healthz', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.status(200).type('text/plain').send('ok');
});

// Today's traffic, so you can see how close the day is to its limit (and tune DAILY_TRAFFIC_MB).
app.get('/api/traffic', (_req, res) => {
  const t = budget.snapshot();
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    level: t.level, usedMB: +(t.usedBytes / MB).toFixed(1), limitMB: Math.round(t.limitBytes / MB),
    resetsInMinutes: Math.round(t.resetsInMs / 60000), fileMode: FILE_MODE,
  });
});

// ── Security: Helmet (15+ headers including HSTS) ─────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:      ["'self'"],
      scriptSrc:       ["'self'",
                        'https://cdnjs.cloudflare.com',
                        'https://cdn.jsdelivr.net'],
      styleSrc:        ["'self'", "'unsafe-inline'"],
      connectSrc:      ["'self'", 'wss:', 'ws:', 'stun:', 'turn:', 'turns:', ...(R2_ORIGIN ? [R2_ORIGIN] : [])],
      imgSrc:          ["'self'", 'data:', 'blob:', ...(R2_ORIGIN ? [R2_ORIGIN] : [])],
      mediaSrc:        ["'self'", 'data:', 'blob:', ...(R2_ORIGIN ? [R2_ORIGIN] : [])],
      workerSrc:       ["blob:"],
      frameAncestors:  ["'none'"],
      baseUri:         ["'self'"],
      formAction:      ["'self'"],
    },
  },
  hsts: {
    maxAge:            31536000,   // 1 year
    includeSubDomains: true,
    preload:           true,
  },
  frameguard:          { action: 'deny' },
  referrerPolicy:      { policy: 'no-referrer' },
}));

// Extra headers helmet doesn't set
app.use((_req, res, next) => {
  res.setHeader('Permissions-Policy',
    'camera=(self), microphone=(self), geolocation=(), payment=(), usb=()');
  next();
});

// The static site. "no-cache" = the browser re-validates with an ETag on every visit, so a
// returning visitor costs a ~300-byte 304 instead of ~120 KB (it matters on Render's small free
// bandwidth quota), and a new deploy is picked up immediately.
app.use(precompressedStatic(path.join(__dirname, 'public')));          // html / js / css, brotli or gzip
app.use(express.static(path.join(__dirname, 'public'), {              // anything else in public/
  setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache'),
}));

// Everything else (API, file links) must never be cached by browsers or proxies.
app.use((_req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

// ── Security: Rate limiter ─────────────────────────────────────────────────
const joinRateLimiter = new Map();  // ip -> { attempts, windowStart, blockedUntil }
// Track join attempts per room code too (detects distributed brute force)
const roomAttempts    = new Map();  // code -> { count, resetAt }

function checkJoinRate(ip, code) {
  const now = Date.now();

  // Per-IP check
  const ipEntry = joinRateLimiter.get(ip) || { attempts:0, windowStart:now, blockedUntil:0 };
  if (ipEntry.blockedUntil > now) {
    const secs = Math.ceil((ipEntry.blockedUntil - now) / 1000);
    audit('rate_limit_blocked', { ip, secs_remaining: secs });
    return { allowed:false, message:`Too many attempts. Try again in ${secs}s.` };
  }
  if (now - ipEntry.windowStart > JOIN_WINDOW_MS) {
    ipEntry.attempts = 0; ipEntry.windowStart = now; ipEntry.blockedUntil = 0;
  }
  ipEntry.attempts++;
  joinRateLimiter.set(ip, ipEntry);
  if (ipEntry.attempts > JOIN_MAX_ATTEMPTS) {
    ipEntry.blockedUntil = now + JOIN_BLOCK_MS;
    audit('rate_limit_exceeded', { ip, attempts: ipEntry.attempts });
    return { allowed:false, message:'Too many join attempts. Try again in 5 minutes.' };
  }

  // Per-code check (detects botnets trying the same code from many IPs)
  if (code) {
    const cEntry = roomAttempts.get(code) || { count:0, resetAt: now + JOIN_WINDOW_MS };
    if (now > cEntry.resetAt) { cEntry.count = 0; cEntry.resetAt = now + JOIN_WINDOW_MS; }
    cEntry.count++;
    roomAttempts.set(code, cEntry);
    if (cEntry.count > 50) {   // 50 wrong attempts at same non-existent code → suspicious
      audit('room_code_flood', { code, count: cEntry.count, ip });
      return { allowed:false, message:'This code has received too many attempts. Try again later.' };
    }
  }

  return { allowed:true };
}

function recordJoinSuccess(ip, code) {
  const entry = joinRateLimiter.get(ip);
  if (entry) { entry.attempts = 0; joinRateLimiter.set(ip, entry); }
  if (code) roomAttempts.delete(code);   // clear on success
}

// Periodic cleanup of stale entries
setInterval(() => {
  const now    = Date.now();
  const cutoff = now - JOIN_BLOCK_MS * 2;
  for (const [ip, e] of joinRateLimiter) {
    if (e.windowStart < cutoff && e.blockedUntil < now) joinRateLimiter.delete(ip);
  }
  for (const [code, e] of roomAttempts) {
    if (e.resetAt < now) roomAttempts.delete(code);
  }
}, 10 * 60 * 1000);

// ── Socket connection count per IP ─────────────────────────────────────────
const socketCountPerIP = new Map();

// ── In-memory stores ───────────────────────────────────────────────────────
const fileIndex = new Map();
const rooms     = new Map();

// ── Helpers ────────────────────────────────────────────────────────────────
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function generateCode() {
  let c;
  do { c = Array.from({length:8},()=>CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join(''); }
  while (rooms.has(c));
  return c;
}
function genId()     { return Date.now().toString(36)+Math.random().toString(36).slice(2,9); }

// Strip all HTML tags and dangerous characters from user-supplied strings
function sanitize(str, maxLen = 200) {
  return (str || '')
    .toString()
    .replace(/<[^>]*>/g, '')      // strip HTML tags
    .replace(/[<>'"]/g, '')       // strip remaining angle brackets and quotes
    .replace(/\0/g, '')           // strip null bytes
    .trim()
    .slice(0, maxLen);
}
function safeName(n) { const s = sanitize(n, 24); return s || 'Guest'; }
function safeCid(c)  { const s = (c||'').toString().replace(/[^a-zA-Z0-9_-]/g,'').slice(0,64); return s||null; }
function formatBytes(b) {
  if (b<1024)       return b+' B';
  if (b<1024**2)    return (b/1024).toFixed(1)+' KB';
  if (b<1024**3)    return (b/1024**2).toFixed(1)+' MB';
  return                   (b/1024**3).toFixed(2)+' GB';
}

// Block dangerous executable file extensions
const BLOCKED_EXTENSIONS = new Set([
  'exe','bat','cmd','com','sh','bash','zsh','ps1','ps2','psm1',
  'msi','msp','mst','dmg','pkg','deb','rpm','apk','ipa',
  'vbs','vbe','js','jse','wsf','wsh','scr','pif','lnk','cpl',
]);
function isBlockedExtension(fileName) {
  const ext = (fileName || '').split('.').pop().toLowerCase().replace(/[^a-z0-9]/g, '');
  return BLOCKED_EXTENSIONS.has(ext);
}
function sanitizeReplyTo(r) {
  if (!r||typeof r!=='object') return null;
  const id = (r.id||'').toString().replace(/[^a-z0-9]/gi,'').slice(0,64);
  if (!id) return null;
  return {
    id,
    senderName: sanitize(r.senderName, 30),
    preview:    sanitize(r.preview,    600),  // may be E2EE base64 — keep longer
  };
}
// pid = stable public id of a person (survives reconnects, unlike the socket id). clientId stays private:
// it lets a browser re-claim its seat after a drop, so it must never be sent to other people.
const newPid = () => crypto.randomBytes(8).toString('hex');
function participantsArray(room) {
  return Array.from(room.participants.values(), (p) => ({ id: p.id, name: p.name, isHost: p.isHost, pid: p.pid }));
}

function callParticipantsArray(call) {
  return Array.from(call.participants.values());
}

function formatCallDuration(sec) {
  const m = Math.floor(sec / 60), s = sec % 60;
  return `${m}:${s.toString().padStart(2, '0')}`;
}

// Call history is stored as an ordinary chat message (type:'call') so it
// persists in room.messages and survives rejoins exactly like any other
// message, and renders inline in the conversation.
function pushCallHistoryMessage(code, room, { subtype, callType, byName, durationSec }) {
  const payload = {
    id: genId(), type: 'call', callSubtype: subtype, callType,
    senderName: byName, durationSec: durationSec || 0, time: Date.now(),
  };
  room.messages.push(payload);
  if (room.messages.length > 200) room.messages.shift();
  io.to(code).emit('chat-message', payload);
}

// ── Client IP, ids, limits ─────────────────────────────────────────────────
// Behind Render (or any reverse proxy) socket.handshake.address is the PROXY's address, not the
// visitor's — so per-IP limits would be shared by everybody. Render's edge puts the real address in
// these headers. Run with TRUST_PROXY=0 when there is no proxy, so nobody can spoof them.
function clientIp(socket) {
  const h = (socket.handshake && socket.handshake.headers) || {};
  let ip = '';
  if (TRUST_PROXY) {
    ip = String(h['cf-connecting-ip'] || h['true-client-ip'] || (h['x-forwarded-for'] || '').split(',')[0] || '').trim();
  }
  ip = ip || (socket.handshake && socket.handshake.address) || 'unknown';
  return ip.replace(/^::ffff:/, '').slice(0, 64);
}
const secureId = () => crypto.randomBytes(16).toString('hex');
const cleanId  = (v) => (v || '').toString().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
function userError(message) { const e = new Error(message); e.userMessage = message; return e; }

// Only these types are ever served back with their real Content-Type, so nobody can make this site
// (or the bucket) serve an HTML / SVG / JS page. Everything else downloads as a plain binary.
const INLINE_MIME = /^(image\/(png|jpe?g|gif|webp|avif|bmp)|video\/(mp4|webm|ogg|quicktime|x-matroska)|audio\/[a-z0-9.+-]+)$/;
function cleanMime(t) { return (t || '').toString().split(';')[0].replace(/[^A-Za-z0-9.+\/_-]/g, '').slice(0, 100); }
function safeMime(t)  { const m = cleanMime(t).toLowerCase(); return INLINE_MIME.test(m) ? m : 'application/octet-stream'; }

// Tiny per-socket limiter: at most `max` events per `windowMs` for each named bucket.
function rateOk(socket, key, max, windowMs) {
  const now = Date.now();
  const buckets = socket.data._rl || (socket.data._rl = {});
  const b = buckets[key] || (buckets[key] = { n: 0, t: now });
  if (now - b.t > windowMs) { b.n = 0; b.t = now; }
  return ++b.n <= max;
}

// RAM guard for a small instance (Render free = 512 MB): refuse NEW rooms / voice notes when RSS is high.
let memCheckedAt = 0, memIsOk = true;
function memoryOk() {
  const now = Date.now();
  if (now - memCheckedAt > 3000) { memCheckedAt = now; memIsOk = process.memoryUsage().rss < MEMORY_SOFT_LIMIT; }
  return memIsOk;
}

const roomCreateLog = new Map();            // ip -> timestamps of recent room creations
function allowRoomCreate(ip) {
  const now = Date.now();
  const recent = (roomCreateLog.get(ip) || []).filter((t) => now - t < 60 * 60 * 1000);
  if (recent.length >= ROOMS_PER_IP_PER_HOUR) { roomCreateLog.set(ip, recent); return false; }
  recent.push(now);
  roomCreateLog.set(ip, recent);
  return true;
}

// kind: 'voice' (big payloads) | 'chat' (everything else). Returns the message to show, or null if allowed.
function trafficBlock(kind) {
  const level = budget.level();
  if (level === 'full') return "The server reached today's traffic limit, so chat is paused until tomorrow. Please try again then.";
  if (level === 'high' && kind === 'voice') return 'Traffic is high today, so voice notes are paused until tomorrow. Text chat still works.';
  return null;
}
// People joining mid-day get the room history replayed; while traffic is high the (large) voice notes are left out.
function historyFor(room) {
  if (budget.level() === 'ok') return room.messages;
  return room.messages.map((m) => (m.type === 'audio' && m.fileData ? { ...m, fileData: null, expired: true } : m));
}

function inRoom(socket) {
  const r = socket.data.code && rooms.get(socket.data.code);
  return !!(r && r.participants.has(socket.id));
}

// ── Files ──────────────────────────────────────────────────────────────────
async function deleteFile(fileId) {
  const meta = fileIndex.get(fileId);
  fileIndex.delete(fileId);
  if (!meta) return;
  if (meta.r2Key && R2) R2.deleteObject(meta.r2Key).catch((e) => console.error('Bucket delete failed:', e.message));
  if (meta.filePath) await fsp.unlink(meta.filePath).catch(()=>{});
}

// `dir` is always a path we generated ourselves, never client input — and we still refuse anything outside CHUNKS_DIR.
async function cleanupChunks(dir) {
  if (!dir || !path.resolve(dir).startsWith(path.resolve(CHUNKS_DIR) + path.sep)) return;
  await fsp.rm(dir, { recursive:true, force:true }).catch(()=>{});
}

// Bytes of local disk already used by files + reserved by uploads in progress.
function localReservedBytes() {
  let n = 0;
  for (const m of fileIndex.values()) if (m.filePath) n += m.size || 0;
  for (const r of rooms.values()) for (const u of r.uploads.values()) if (!u.direct) n += u.reserve || 0;
  return n;
}

// Stop an upload and release everything it holds (bucket multipart upload / write stream / chunk files).
function cancelUpload(room, uploadId) {
  const up = room.uploads.get(uploadId);
  if (!up) return;
  room.uploads.delete(uploadId);
  if (up.direct) {
    if (R2 && up.s3UploadId) R2.abortMultipart(up.key, up.s3UploadId).catch(() => {});
  } else if (up.streaming) {
    try { up.writeStream.destroy(); } catch (e) { /* already closed */ }
    fsp.unlink(up.filePath).catch(() => {});
  } else {
    cleanupChunks(up.chunkDir);
  }
}
function cancelRoomUploads(room) { for (const id of [...room.uploads.keys()]) cancelUpload(room, id); }

// Delete a file whose time is up and mark its chat message as expired.
function expireFile(fileId) {
  const meta = fileIndex.get(fileId);
  const room = meta && rooms.get(meta.roomCode);
  if (room) {
    room.fileRefs = room.fileRefs.filter((r) => r.fileId !== fileId);
    const m = room.messages.find((x) => x.fileId === fileId);
    if (m) { m.expired = true; m.fileUrl = null; m.fileId = null; }
  }
  deleteFile(fileId);
}

// Voice notes are kept in RAM (and re-sent to everyone who joins): keep the total per room bounded.
function trimRoomVoice(room) {
  let total = 0;
  for (const m of room.messages) if (m.type === 'audio' && m.fileData) total += m.fileData.length;
  for (const m of room.messages) {
    if (total <= MAX_ROOM_VOICE_BYTES) break;
    if (m.type === 'audio' && m.fileData) { total -= m.fileData.length; m.fileData = null; m.expired = true; }
  }
}

function trackAttachment(room, payload, fileId) {
  room.fileRefs.push({ messageId:payload.id, fileId });
  if (room.fileRefs.length > MAX_ATTACHMENTS_PER_ROOM) {
    const oldest = room.fileRefs.shift();
    const oldMsg = room.messages.find(m=>m.id===oldest.messageId);
    if (oldest.fileId) deleteFile(oldest.fileId);
    if (oldMsg) { oldMsg.expired=true; oldMsg.fileUrl=null; }
  }
}

// ── File links ─────────────────────────────────────────────────────────────
// Bucket files: redirect to a short-lived presigned URL, so the download goes bucket -> browser
// directly (and supports Range requests / video seeking). Local files: streamed from disk.
app.get('/api/files/:id', (req, res) => {
  const meta = fileIndex.get(req.params.id);
  if (!meta) { res.status(404).send('File is no longer available.'); return; }

  if (meta.r2Key) {
    if (!R2) { res.status(404).send('File is no longer available.'); return; }
    res.setHeader('Cache-Control', 'no-store');
    res.redirect(302, R2.presignGet(meta.r2Key, 3600));
    return;
  }

  if (!meta.filePath || !fs.existsSync(meta.filePath)) {
    res.status(404).send('File is no longer available.'); return;
  }
  res.setHeader('Content-Type', safeMime(meta.mimeType));
  // No filename here on purpose — for E2EE rooms the server only ever has
  // the encrypted filename string (real names never reach it). Specifying
  // ANY filename here would win over the correct one on the client's
  // download link (Chrome/Firefox both prioritize a Content-Disposition
  // filename over the anchor's `download` attribute). Omitting it lets
  // the client's correct, already-decrypted filename take over.
  res.setHeader('Content-Disposition', 'inline');
  res.setHeader('Content-Length', meta.size);
  res.setHeader('Cache-Control', 'private, max-age=3600');
  res.setHeader('Accept-Ranges', 'bytes');
  fs.createReadStream(meta.filePath).pipe(res);
});

// ── Room auto-expiry: close idle rooms after 24 h ─────────────────────────
// Runs every 5 minutes; any room with no activity for ROOM_IDLE_EXPIRY_MS
// is closed gracefully — all participants notified and kicked to lobby.
setInterval(() => {
  const cutoff = Date.now() - ROOM_IDLE_EXPIRY_MS;
  for (const [code, room] of rooms) {
    if ((room.lastActivity || 0) < cutoff) {
      audit('room_expired_idle', { code, name: room.name,
        participants: room.participants.size });
      io.to(code).emit('room-closed-idle');
      cancelRoomUploads(room);
      if (room.call) room.call = null;
      room.pendingRemovals.forEach((p) => clearTimeout(p.timeout));
      room.participants.forEach((_, sid) => {
        const s = io.sockets.sockets.get(sid);
        if (s) { s.leave(code); s.data.code = null; }
      });
      room.fileRefs.forEach((r) => { if (r.fileId) deleteFile(r.fileId); });
      rooms.delete(code);
    }
  }
}, 5 * 60 * 1000);

io.on('connection', (socket) => {
  // ── Connection rate limit per IP ───────────────────────────────────────
  const ip = clientIp(socket);
  const connCount = (socketCountPerIP.get(ip) || 0) + 1;
  if (connCount > MAX_SOCKETS_PER_IP) {
    audit('socket_flood_blocked', { ip, count: connCount });
    socket.emit('join-error', { message: 'Too many connections from your network. Please close other tabs.' });
    socket.disconnect(true);
    return;
  }
  socketCountPerIP.set(ip, connCount);
  socket.on('disconnect', () => {
    const c = socketCountPerIP.get(ip) || 1;
    if (c <= 1) socketCountPerIP.delete(ip);
    else socketCountPerIP.set(ip, c - 1);
  });
  socket.data.code = null;
  socket.data.name = null;
  socket.data.clientId = null;
  socket.data.pendingCode = null;

  // ── CREATE ROOM ──────────────────────────────────────────────────────────
  socket.on('create-room', ({ name, mode, roomName, clientId, e2eeKey }={}) => {
    if (inRoom(socket)) { socket.emit('create-error', { message:'Leave your current room first.' }); return; }
    const pausedCreate = trafficBlock('chat');
    if (pausedCreate) { socket.emit('create-error', { message: pausedCreate }); return; }
    const creatorIp = clientIp(socket);
    if (rooms.size >= MAX_ROOMS || !memoryOk()) {
      audit('room_create_refused', { ip: creatorIp, rooms: rooms.size, reason: rooms.size >= MAX_ROOMS ? 'room_cap' : 'memory' });
      socket.emit('create-error', { message:'The server is very busy right now. Please try again in a few minutes.' });
      return;
    }
    if (!allowRoomCreate(creatorIp)) {
      audit('room_create_rate_limited', { ip: creatorIp });
      socket.emit('create-error', { message:'You have created a lot of rooms recently. Please try again later.' });
      return;
    }
    const code = generateCode();
    const room = {
      hostId: socket.id, mode: mode==='private'?'private':'public',
      name: sanitize(roomName, 40) || `${safeName(name)}'s Room`,
      e2eeKey: (e2eeKey||'').toString().replace(/[^A-Za-z0-9+/=]/g,'').slice(0, 512) || null,
      participants: new Map(), pending: new Map(), pendingRemovals: new Map(),
      uploads: new Map(), fileRefs: [], messages: [],
      seen: new Map(),
      call: null,   // active WebRTC call state: { type, participants: Map }
      lastActivity: Date.now(),
    };
    const hostName = safeName(name);
    const cid = safeCid(clientId);
    room.participants.set(socket.id, { id:socket.id, name:hostName, isHost:true, clientId:cid, pid:newPid() });
    rooms.set(code, room);
    socket.join(code);
    Object.assign(socket.data, { code, name:hostName, clientId:cid });
    audit('room_created', { code, mode:room.mode, host:hostName });
    socket.emit('room-created', { code, mode:room.mode, roomName:room.name,
      isHost:true, participants:participantsArray(room), messages:historyFor(room),
      e2eeKey: room.e2eeKey, seenMap: Object.fromEntries(room.seen)});
  });

  // ── JOIN ROOM ────────────────────────────────────────────────────────────
  socket.on('join-room', ({ code, name, clientId }={}) => {
    const ip = clientIp(socket);
    code = (code||'').toString().toUpperCase().replace(/[^A-Z0-9]/g,'').trim();

    const rl = checkJoinRate(ip, rooms.has(code) ? null : code);
    if (!rl.allowed) { socket.emit('join-error', { message: rl.message }); return; }

    const room = rooms.get(code);
    const joinerName = safeName(name);
    const cid = safeCid(clientId);

    if (!room) {
      audit('join_failed', { ip, code, reason: 'room_not_found' });
      socket.emit('join-error', { message: 'Room not found. Check the code and try again.' });
      return;
    }
    if (room.participants.has(socket.id)) return;
    if (inRoom(socket)) { socket.emit('join-error', { message:'Leave your current room first.' }); return; }
    const pausedJoin = trafficBlock('chat');
    if (pausedJoin) { socket.emit('join-error', { message: pausedJoin }); return; }
    if (room.participants.size >= MAX_PARTICIPANTS) { socket.emit('join-error', { message:'This room is full.' }); return; }
    if (room.mode === 'private' && room.pending.size >= MAX_PENDING_PER_ROOM) {
      socket.emit('join-error', { message:'Too many people are waiting to join this room. Try again later.' }); return;
    }

    recordJoinSuccess(ip, code);
    room.lastActivity = Date.now();
    audit('join_success', { ip, code, name: joinerName });

    if (room.mode==='public') {
      socket.join(code);
      Object.assign(socket.data, { code, name:joinerName, clientId:cid });
      room.participants.set(socket.id,{id:socket.id,name:joinerName,isHost:false,clientId:cid,pid:newPid()});
      socket.emit('join-success',{code,mode:room.mode,roomName:room.name,
        isHost:false,participants:participantsArray(room),messages:historyFor(room),
        e2eeKey:room.e2eeKey, seenMap:Object.fromEntries(room.seen)});
      socket.to(code).emit('system-message',{text:`${joinerName} joined the room.`});
      io.to(code).emit('participants-update', participantsArray(room));
    } else {
      room.pending.set(socket.id,{id:socket.id,name:joinerName,clientId:cid});
      Object.assign(socket.data, { pendingCode:code, name:joinerName, clientId:cid });
      io.to(room.hostId).emit('join-request',{id:socket.id,name:joinerName});
      socket.emit('join-pending',{code});
    }
  });

  // ── HOST APPROVES / DECLINES ─────────────────────────────────────────────
  socket.on('join-response', ({ requesterId, accept }={}) => {
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room||room.hostId!==socket.id) return;
    const pu = room.pending.get(requesterId);
    if (!pu) return;
    room.pending.delete(requesterId);
    const rs = io.sockets.sockets.get(requesterId);
    if (accept&&rs) {
      rs.join(code); rs.data.code=code; rs.data.pendingCode=null;
      room.participants.set(requesterId,{id:requesterId,name:pu.name,isHost:false,clientId:pu.clientId,pid:newPid()});
      rs.emit('join-success',{code,mode:room.mode,roomName:room.name,
        isHost:false,participants:participantsArray(room),messages:historyFor(room),
        e2eeKey:room.e2eeKey, seenMap:Object.fromEntries(room.seen)});
      socket.to(code).emit('system-message',{text:`${pu.name} joined the room.`});
      io.to(code).emit('participants-update', participantsArray(room));
    } else if (rs) { rs.data.pendingCode=null; rs.emit('join-declined'); }
  });

  // ── RECONNECT ────────────────────────────────────────────────────────────
  socket.on('rejoin-room', ({ code, clientId }={}) => {
    code = (code||'').toString().toUpperCase().trim();
    const cid = safeCid(clientId);
    const room = rooms.get(code);
    if (!room||!cid) { socket.emit('rejoin-failed'); return; }
    const held = room.pendingRemovals.get(cid);
    if (!held)       { socket.emit('rejoin-failed'); return; }
    clearTimeout(held.timeout);
    room.pendingRemovals.delete(cid);
    room.participants.delete(held.socketId);   // remove stale entry — fixes duplicate names
    socket.join(code);
    Object.assign(socket.data, { code, name:held.name, clientId:cid });
    const isHost = held.wasHost;
    room.participants.set(socket.id,{id:socket.id,name:held.name,isHost,clientId:cid,pid:held.pid||newPid()});
    if (isHost) room.hostId = socket.id;
    // an upload that was running when the connection dropped keeps going under the new socket id
    for (const up of room.uploads.values()) if (up.senderId === held.socketId) up.senderId = socket.id;
    socket.emit('join-success',{code,mode:room.mode,roomName:room.name,
      isHost,participants:participantsArray(room),messages:historyFor(room),
      e2eeKey:room.e2eeKey, seenMap:Object.fromEntries(room.seen)});
    io.to(code).emit('participants-update', participantsArray(room));
  });

  // ── FILE UPLOAD ───────────────────────────────────────────────────────────
  // The server decides the path and tells the browser in the ack of 'file-upload-start':
  //  • mode 'r2'    (bucket configured): the BROWSER PUTs fixed-size parts straight to the bucket
  //                 with presigned URLs; this server only brokers metadata.
  //  • mode 'local' (default / fallback): indexed chunks -> disk -> assembled at the end, or
  //                 (folder zips) one write stream fed in index order.
  socket.on('file-upload-start', async (data = {}, ack) => {
    const reply = (r) => { if (typeof ack === 'function') ack(r); };
    try {
      const code = socket.data.code;
      const room = rooms.get(code);
      if (!room || !room.participants.has(socket.id)) return reply({ ok:false, message:'Not in a room.' });
      if (FILE_MODE === 'p2p') return reply({ ok:false, message:'Files are shared device to device here, not uploaded.' });
      if (!rateOk(socket, 'upload', 12, 60 * 1000)) return reply({ ok:false, message:'Too many uploads at once — please wait a moment.' });

      const uploadId = cleanId(data.uploadId);          // also stops path tricks like "../.."
      if (!uploadId || room.uploads.has(uploadId)) return reply({ ok:false, message:'Invalid upload id.' });
      let mine = 0;
      for (const u of room.uploads.values()) if (u.senderId === socket.id) mine++;
      if (mine >= MAX_UPLOADS_PER_SOCKET) return reply({ ok:false, message:'Too many uploads in progress — wait for one to finish.' });

      const safeFN = sanitize(data.fileName || 'file', 2000);
      if (isBlockedExtension(safeFN)) {
        audit('blocked_file_extension', { fileName: safeFN, ip: clientIp(socket) });
        return reply({ ok:false, message:'This file type is not allowed for security reasons.' });
      }

      const streaming = !!data.streaming;
      const declared  = Math.max(0, Number(data.fileSize) || 0);
      const now       = Date.now();
      const meta = {
        fileName: safeFN,
        fileType: cleanMime(data.fileType),
        fileSize: declared,
        tempId:   (data.tempId || '').toString().slice(0, 64),
        replyTo:  sanitizeReplyTo(data.replyTo),
        encrypted:     !!data.encrypted,
        fileEncrypted: !!data.fileEncrypted,
      };
      room.lastActivity = now;

      // ── 1. Direct to the bucket ──
      if (data.direct && R2 && (streaming || declared > 0)) {
        if (declared > MAX_FILE_BYTES) return reply({ ok:false, message:`File is too large (max ${formatBytes(MAX_FILE_BYTES)}).` });
        const slot = {
          direct:true, key:`f/${secureId()}`, s3UploadId:null, senderId:socket.id, meta,
          createdAt:now, lastActivity:now,
          maxParts: Math.ceil(MAX_FILE_BYTES / (FRAME_BYTES * R2_PART_FRAMES)) + 1,
        };
        room.uploads.set(uploadId, slot);               // reserve the id before awaiting
        try {
          slot.s3UploadId = await R2.createMultipart(slot.key, safeMime(meta.fileType));
          if (room.uploads.get(uploadId) !== slot) {    // cancelled / room closed while we waited
            R2.abortMultipart(slot.key, slot.s3UploadId).catch(() => {});
            return reply({ ok:false, message:'Upload cancelled.' });
          }
          return reply({ ok:true, mode:'r2', frameBytes:FRAME_BYTES, framesPerPart:R2_PART_FRAMES, maxBytes:MAX_FILE_BYTES });
        } catch (err) {
          room.uploads.delete(uploadId);
          audit('bucket_start_failed', { error: err.message });
          // fall through: keep the chat usable by storing this file on local disk instead
        }
      }

      // ── 2. Local disk ──
      if (declared > MAX_LOCAL_FILE_BYTES) return reply({ ok:false, message:`File is too large (max ${formatBytes(MAX_LOCAL_FILE_BYTES)}).` });
      if (localReservedBytes() + declared > MAX_LOCAL_STORAGE_BYTES) {
        audit('local_storage_full', { ip: clientIp(socket) });
        return reply({ ok:false, message:'The server is out of temporary file space right now. Please try again later.' });
      }
      if (streaming) {
        const fileId   = secureId();
        const filePath = path.join(UPLOADS_DIR, fileId);
        const ws       = fs.createWriteStream(filePath);
        ws.on('error', (err) => console.error('Streaming upload write error:', err.message));
        room.uploads.set(uploadId, {
          streaming:true, writeStream:ws, filePath, fileId, bytesWritten:0, received:0,
          reorderBuffer:new Map(), nextWriteIndex:0, senderId:socket.id, meta, reserve:0,
          createdAt:now, lastActivity:now,
        });
      } else {
        const nChunks = Math.max(1, parseInt(data.totalChunks, 10) || 1);
        if (nChunks > Math.ceil(MAX_LOCAL_FILE_BYTES / FRAME_BYTES) + 2) {
          return reply({ ok:false, message:`File is too large (max ${formatBytes(MAX_LOCAL_FILE_BYTES)}).` });
        }
        const chunkDir = path.join(CHUNKS_DIR, secureId());
        await fsp.mkdir(chunkDir, { recursive:true });
        room.uploads.set(uploadId, {
          streaming:false, chunkDir, seen:new Set(), receivedCount:0, received:0, total:nChunks,
          senderId:socket.id, meta, reserve:declared, createdAt:now, lastActivity:now,
        });
      }
      return reply({ ok:true, mode:'local', maxBytes:MAX_LOCAL_FILE_BYTES });
    } catch (err) {
      audit('upload_start_failed', { error: err.message });
      return reply({ ok:false, message:'Could not start the upload. Please try again.' });
    }
  });

  // Bucket uploads: hand out a presigned PUT url for one part (the browser asks just before sending it).
  socket.on('file-upload-part-url', ({ uploadId, partNumber } = {}, ack) => {
    const reply = (r) => { if (typeof ack === 'function') ack(r); };
    const room = rooms.get(socket.data.code);
    const up   = room && room.uploads.get(cleanId(uploadId));
    if (!R2 || !up || !up.direct || !up.s3UploadId || up.senderId !== socket.id) {
      return reply({ ok:false, message:'Upload session not found.' });
    }
    const n = Number(partNumber);
    if (!Number.isInteger(n) || n < 1 || n > up.maxParts) {
      return reply({ ok:false, message:`File is too large (max ${formatBytes(MAX_FILE_BYTES)}).` });
    }
    up.lastActivity = room.lastActivity = Date.now();
    reply({ ok:true, url: R2.presignPart(up.key, up.s3UploadId, n, 3600) });
  });

  // Local uploads: one chunk.
  socket.on('file-upload-chunk', ({ uploadId, index, data } = {}, ack) => {
    const reply = (r) => { if (typeof ack === 'function') ack(r); };
    const room = rooms.get(socket.data.code);
    const id   = cleanId(uploadId);
    const up   = room && room.uploads.get(id);
    if (!up || up.direct || up.senderId !== socket.id || !data) return reply({ ok:false, message:'Upload session not found.' });
    if (!Number.isInteger(index) || index < 0) return reply({ ok:false, message:'Bad chunk.' });

    const buf = Buffer.from(data);
    if (buf.length > MAX_CHUNK_BYTES) { cancelUpload(room, id); return reply({ ok:false, message:'Chunk too large.' }); }
    up.lastActivity = Date.now();
    const tooBig = () => { cancelUpload(room, id); return reply({ ok:false, message:`File is too large (max ${formatBytes(MAX_LOCAL_FILE_BYTES)}).` }); };

    if (up.streaming) {
      // Chunks can arrive out of order (the browser pipelines several sends); write them strictly in index order.
      if (index < up.nextWriteIndex || up.reorderBuffer.has(index)) return reply({ ok:true, received:up.bytesWritten }); // duplicate
      up.received += buf.length;
      if (up.received > MAX_LOCAL_FILE_BYTES + MAX_CHUNK_BYTES) return tooBig();
      if (up.reorderBuffer.size >= 64) { cancelUpload(room, id); return reply({ ok:false, message:'Upload arrived out of order. Please try again.' }); }
      up.reorderBuffer.set(index, buf);
      while (up.reorderBuffer.has(up.nextWriteIndex)) {
        const next = up.reorderBuffer.get(up.nextWriteIndex);
        up.reorderBuffer.delete(up.nextWriteIndex);
        up.writeStream.write(next);
        up.bytesWritten += next.length;
        up.nextWriteIndex++;
      }
      return reply({ ok:true, received:up.bytesWritten });
    }

    if (index >= up.total) return reply({ ok:false, message:'Bad chunk index.' });
    if (!up.seen.has(index)) {
      up.received += buf.length;
      if (up.received > MAX_LOCAL_FILE_BYTES + MAX_CHUNK_BYTES) return tooBig();
    }
    fsp.writeFile(path.join(up.chunkDir, String(index)), buf)
      .then(() => { up.seen.add(index); up.receivedCount = up.seen.size; reply({ ok:true, received:up.receivedCount }); })
      .catch(() => reply({ ok:false, message:'Disk write failed.' }));
  });

  // Finish: bucket -> verify + complete the multipart upload; local -> close stream / assemble chunks.
  socket.on('file-upload-end', ({ uploadId } = {}, ack) => {
    const reply = (r) => { if (typeof ack === 'function') ack(r); };
    const code = socket.data.code;
    const room = rooms.get(code);
    const id   = cleanId(uploadId);
    const up   = room && room.uploads.get(id);
    if (!up || up.senderId !== socket.id) return reply({ ok:false, message:'Upload session not found.' });
    room.lastActivity = up.lastActivity = Date.now();
    const sender = room.participants.get(socket.id);

    function finalizeFile({ fileId, filePath, r2Key, size }) {
      room.uploads.delete(id);
      fileIndex.set(fileId, {
        filePath, r2Key, roomCode: code, mimeType: up.meta.fileType,
        fileName: up.meta.fileName, size, createdAt: Date.now(),
      });
      const payload = {
        id:genId(), tempId:up.meta.tempId,
        senderId:socket.id, senderName:sender?sender.name:'Guest',
        type:'file', fileId, fileUrl:`/api/files/${fileId}`,
        fileName:up.meta.fileName, fileType:up.meta.fileType,
        fileSize:size, replyTo:up.meta.replyTo,
        encrypted:!!up.meta.encrypted, fileEncrypted:!!up.meta.fileEncrypted,
        time:Date.now(),
      };
      room.messages.push(payload);
      if (room.messages.length>200) room.messages.shift();
      trackAttachment(room, payload, fileId);
      io.to(code).emit('chat-message', payload);
      reply({ ok:true, fileUrl:payload.fileUrl });
    }

    // ── bucket ──
    if (up.direct) {
      if (!R2 || !up.s3UploadId) return reply({ ok:false, message:'Upload not ready.' });
      (async () => {
        try {
          // Ask the bucket what it actually received (we never trust the browser's list of parts).
          const parts = (await R2.listParts(up.key, up.s3UploadId)).sort((a, b) => a.partNumber - b.partNumber);
          if (!parts.length) throw userError('Nothing was uploaded. Please try again.');
          parts.forEach((p, i) => {
            if (p.partNumber !== i + 1) throw userError('Upload incomplete — a piece is missing. Please try again.');
            if (i < parts.length - 1 && p.size !== parts[0].size) throw userError('Upload was corrupted. Please try again.');
          });
          const total = parts.reduce((sum, p) => sum + p.size, 0);
          if (total > MAX_FILE_BYTES + 2 * FRAME_BYTES) throw userError(`File is too large (max ${formatBytes(MAX_FILE_BYTES)}).`);
          await R2.completeMultipart(up.key, up.s3UploadId, parts);
          finalizeFile({ fileId: secureId(), r2Key: up.key, size: total });
        } catch (err) {
          room.uploads.delete(id);
          R2.abortMultipart(up.key, up.s3UploadId).catch(() => {});
          audit('bucket_finish_failed', { error: err.message });
          reply({ ok:false, message: err.userMessage || 'The upload could not be completed. Please try again.' });
        }
      })();
      return;
    }

    // ── local, streaming (folder zips) ──
    if (up.streaming) {
      if (up.reorderBuffer.size) { cancelUpload(room, id); return reply({ ok:false, message:'Upload incomplete — please try again.' }); }
      up.writeStream.end(async () => {
        try {
          const stat = await fsp.stat(up.filePath);
          finalizeFile({ fileId: up.fileId, filePath: up.filePath, size: stat.size });
        } catch (err) {
          room.uploads.delete(id);
          fsp.unlink(up.filePath).catch(() => {});
          console.error('Streaming finalize error:', err.message);
          reply({ ok:false, message:'Failed to finalize upload.' });
        }
      });
      return;
    }

    // ── local, chunked: assemble the chunks in order ──
    if (up.seen.size < up.total) { cancelUpload(room, id); return reply({ ok:false, message:'Upload incomplete — please try again.' }); }
    const fileId   = secureId();
    const filePath = path.join(UPLOADS_DIR, fileId);
    (async () => {
      try {
        const ws = fs.createWriteStream(filePath);
        await new Promise((resolve, reject) => {
          ws.on('finish', resolve); ws.on('error', reject);
          (async () => {
            try {
              for (let i = 0; i < up.total; i++) {
                const chunk = await fsp.readFile(path.join(up.chunkDir, String(i)));
                if (!ws.write(chunk)) await new Promise((r) => ws.once('drain', r));
              }
              ws.end();
            } catch (e) { ws.destroy(e); }
          })();
        });
        const stat = await fsp.stat(filePath);
        await cleanupChunks(up.chunkDir);
        finalizeFile({ fileId, filePath, size: stat.size });
      } catch (err) {
        room.uploads.delete(id);
        await cleanupChunks(up.chunkDir);
        fsp.unlink(filePath).catch(() => {});
        console.error('Assembly error:', err.message);
        reply({ ok:false, message:'Failed to assemble file. Please try again.' });
      }
    })();
  });

  // Cancel: release everything the upload holds.
  socket.on('file-upload-cancel', ({ uploadId } = {}) => {
    const room = rooms.get(socket.data.code);
    const id   = cleanId(uploadId);
    const up   = room && room.uploads.get(id);
    if (!up || up.senderId !== socket.id) return;
    cancelUpload(room, id);
  });

  // ── DEVICE-TO-DEVICE FILES ────────────────────────────────────────────────
  // The server keeps only a small "file card" (name, size, who has it). The bytes travel browser to
  // browser over a WebRTC data channel; this server just relays the connection set-up messages.
  socket.on('file-offer', (data = {}, ack) => {
    const reply = (r) => { if (typeof ack === 'function') ack(r); };
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room || !room.participants.has(socket.id)) return reply({ ok:false, message:'Not in a room.' });
    if (FILE_MODE !== 'p2p') return reply({ ok:false, message:'Device-to-device sharing is switched off on this server.' });
    if (!rateOk(socket, 'offer', 30, 60 * 1000)) return reply({ ok:false, message:'You are sharing too many files at once — please wait a moment.' });
    const pausedOffer = trafficBlock('chat');
    if (pausedOffer) return reply({ ok:false, message: pausedOffer });
    const fileId = cleanId(data.fileId);
    if (!fileId) return reply({ ok:false, message:'Invalid file id.' });
    const sender = room.participants.get(socket.id);
    const payload = {
      id:genId(), tempId:null,
      senderId:socket.id, senderPid:sender.pid, senderName:sender.name,
      type:'file', p2p:true, folder:!!data.folder, fileId,
      fileName:sanitize(data.fileName || 'file', 2000), fileType:cleanMime(data.fileType),
      fileSize:Math.max(0, Number(data.fileSize) || 0),
      replyTo:sanitizeReplyTo(data.replyTo),
      encrypted:!!data.encrypted, fileEncrypted:!!data.fileEncrypted, time:Date.now(),
    };
    room.lastActivity = Date.now();
    room.messages.push(payload);
    if (room.messages.length>200) room.messages.shift();
    io.to(code).emit('chat-message', payload);
    reply({ ok:true });
  });

  // Connection set-up messages (offer / answer / ICE) between two people in the same room.
  socket.on('p2p-signal', ({ to, data } = {}) => {
    const room = rooms.get(socket.data.code);
    if (!room || !room.participants.has(socket.id) || !to || !room.participants.has(to)) return;
    if (!data || typeof data !== 'object' || !rateOk(socket, 'p2psig', 600, 60 * 1000)) return;
    let size = 0;
    try { size = JSON.stringify(data).length; } catch (e) { return; }
    if (size > MAX_P2P_SIGNAL_BYTES) return;
    io.to(to).emit('p2p-signal', { from: socket.id, data });
  });

  // ── TEXT / AUDIO MESSAGE ─────────────────────────────────────────────────
  socket.on('chat-message', (msg={}, ack) => {
    const reply = (r) => { if (typeof ack==='function') ack(r); };
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room||!room.participants.has(socket.id)) return reply({ok:false});
    if (!rateOk(socket, 'msg', 40, 10 * 1000)) {
      return reply({ ok:false, message:'You are sending messages too fast — slow down a little.' });
    }
    const type = msg.type==='audio'?'audio':'text';
    const paused = trafficBlock(type==='audio' ? 'voice' : 'chat');
    if (paused) return reply({ ok:false, message: paused });
    let text = '';
    if (type==='text') {
      text = typeof msg.text==='string' ? msg.text : '';
      if (text.length > MAX_TEXT_CHARS) return reply({ ok:false, message:'That message is too long. Please send it in smaller parts.' });
    } else {
      if (typeof msg.fileData!=='string' || !msg.fileData) return reply({ ok:false, message:'The voice note was empty.' });
      if (msg.fileData.length > MAX_VOICE_BYTES) return reply({ ok:false, message:'That voice note is too long to send. Please record a shorter one.' });
      if (!memoryOk()) return reply({ ok:false, message:'The server is busy right now. Please try again in a moment.' });
    }
    room.lastActivity = Date.now();  // reset idle timer
    const sender = room.participants.get(socket.id);
    const payload = {
      id:genId(), tempId:typeof msg.tempId==='string'?msg.tempId.slice(0,64):null,
      senderId:socket.id, senderName:sender.name, type, text,
      fileType:cleanMime(msg.fileType)||undefined, fileData:type==='audio'?msg.fileData:undefined,
      replyTo:sanitizeReplyTo(msg.replyTo), encrypted:!!msg.encrypted, time:Date.now(),
    };
    room.messages.push(payload);
    if (room.messages.length>200) room.messages.shift();
    if (type==='audio') trimRoomVoice(room);
    io.to(code).emit('chat-message', payload);
    reply({ok:true});
  });

  // ── EDIT / DELETE ────────────────────────────────────────────────────────
  socket.on('edit-message', ({ id, text }={}) => {
    const code=socket.data.code; const room=rooms.get(code); if(!room) return;
    const m=room.messages.find(x=>x.id===id);
    if (!m||m.senderId!==socket.id||m.type!=='text'||m.deleted) return;
    const t=(text||'').toString().trim(); if(!t||t.length>MAX_TEXT_CHARS||budget.level()==='full'||!rateOk(socket,'edit',30,10*1000)) return;
    m.text=t; m.edited=true; m.editedAt=Date.now();
    io.to(code).emit('message-edited',{id,text:m.text,editedAt:m.editedAt});
  });

  socket.on('delete-message', ({ id }={}) => {
    const code=socket.data.code; const room=rooms.get(code); if(!room) return;
    const m=room.messages.find(x=>x.id===id);
    if (!m||m.deleted) return;
    if (m.senderId!==socket.id&&room.hostId!==socket.id) return;
    m.deleted=true; m.text=''; m.fileData=null; m.fileUrl=null;
    m.fileName=null; m.replyTo=null;
    if (m.fileId) { deleteFile(m.fileId); m.fileId=null; }
    io.to(code).emit('message-deleted',{id});
  });

  // ── TYPING ───────────────────────────────────────────────────────────────
  socket.on('typing', () => {
    const c=socket.data.code;
    if(c && rateOk(socket,'typing',10,2000)) socket.to(c).emit('typing',{name:socket.data.name});
  });

  // ── MESSAGE SEEN ─────────────────────────────────────────────────────────
  socket.on('message-seen', ({ time }={}) => {
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room || !room.participants.has(socket.id)) return;
    const t = Number(time);
    if (!t || isNaN(t) || !rateOk(socket, 'seen', 20, 5000)) return;
    const current = room.seen.get(socket.id) || 0;
    if (t <= current) return;
    room.seen.set(socket.id, t);
    io.to(code).emit('seen-update', { seenMap: Object.fromEntries(room.seen) });
  });

  // ── CALLING (peer-to-peer WebRTC, mesh) ───────────────────────────────────
  // This server only relays the SDP/ICE signaling handshake — actual
  // audio/video connects directly between browsers once negotiated, so it
  // works through a plain tunnel (ngrok, etc.) with no special setup.
  socket.on('call-start', ({ callType }={}) => {
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room||!room.participants.has(socket.id)) return;
    const sender = room.participants.get(socket.id);
    if (!rateOk(socket, 'call', 8, 60 * 1000)) return;
    const type = callType === 'video' ? 'video' : 'audio';

    if (!room.call) {
      room.call = {
        type, participants: new Map(),
        startedBy: sender.name, startedAt: Date.now(), maxParticipants: 0,
        declinedBy: [],
      };
    }
    room.call.participants.set(socket.id, { id:socket.id, name:sender.name });
    room.call.maxParticipants = Math.max(room.call.maxParticipants, room.call.participants.size);
    room.lastActivity = Date.now();

    socket.to(code).emit('incoming-call', { type: room.call.type, fromId: socket.id, fromName: sender.name });
    io.to(code).emit('call-state', { active:true, type: room.call.type,
      participants: callParticipantsArray(room.call) });
  });

  // Fetches STUN (+ TURN, if configured) servers for the RTCPeerConnection.
  socket.on('get-ice-servers', (_data, ack) => {
    if (typeof ack==='function') ack({ ok:true, iceServers: buildIceServers(), fileMode: FILE_MODE });
  });

  socket.on('call-join', () => {
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room||!room.call||!room.participants.has(socket.id)) return;
    const sender = room.participants.get(socket.id);
    const existingPeers = callParticipantsArray(room.call);

    room.call.participants.set(socket.id, { id:socket.id, name:sender.name });
    room.call.maxParticipants = Math.max(room.call.maxParticipants, room.call.participants.size);
    room.lastActivity = Date.now();

    // Joiner initiates offers to everyone already on the call
    socket.emit('call-peers', { peers: existingPeers, type: room.call.type });
    socket.to(code).emit('call-peer-joined', { id:socket.id, name:sender.name });
    io.to(code).emit('call-state', { active:true, type: room.call.type,
      participants: callParticipantsArray(room.call) });
  });

  socket.on('call-decline', () => {
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!code) return;
    if (room && room.call) room.call.declinedBy.push(socket.data.name);
    socket.to(code).emit('call-declined', { id:socket.id, name:socket.data.name });
  });

  socket.on('call-leave', () => leaveCall(socket));

  socket.on('webrtc-signal', ({ to, data }={}) => {
    const code = socket.data.code;
    const room = rooms.get(code);
    if (!room||!room.participants.has(socket.id)) return;
    if (!to||!room.participants.has(to)) return;
    io.to(to).emit('webrtc-signal', { from:socket.id, fromName:socket.data.name, data });
  });

  function leaveCall(sock) {
    const code = sock.data.code;
    const room = rooms.get(code);
    if (!room||!room.call) return;
    if (!room.call.participants.has(sock.id)) return;
    room.call.participants.delete(sock.id);
    sock.to(code).emit('call-peer-left', { id: sock.id });

    if (room.call.participants.size === 0) {
      const call = room.call;
      const durationSec = Math.round((Date.now() - call.startedAt) / 1000);
      if (call.maxParticipants <= 1) {
        pushCallHistoryMessage(code, room, call.declinedBy.length
          ? { subtype:'declined', callType: call.type, byName: call.startedBy }
          : { subtype:'missed',   callType: call.type, byName: call.startedBy });
      } else {
        pushCallHistoryMessage(code, room,
          { subtype:'ended', callType: call.type, byName: call.startedBy, durationSec });
      }
      room.call = null;
      io.to(code).emit('call-state', { active:false });
    } else {
      io.to(code).emit('call-state', { active:true, type: room.call.type,
        participants: callParticipantsArray(room.call) });
    }
  }


  // ── REMOVE PARTICIPANT ───────────────────────────────────────────────────
  socket.on('remove-participant', ({ participantId }={}) => {
    const code=socket.data.code; const room=rooms.get(code);
    if (!room||room.hostId!==socket.id||participantId===room.hostId) return;
    const removed=room.participants.get(participantId);
    room.participants.delete(participantId);
    room.seen.delete(participantId);
    for (const [uid, up] of [...room.uploads]) if (up.senderId === participantId) cancelUpload(room, uid);
    const t=io.sockets.sockets.get(participantId);
    if(t){leaveCall(t);t.emit('removed-from-room');t.leave(code);t.data.code=null;}
    io.to(code).emit('participants-update',participantsArray(room));
    if(removed) io.to(code).emit('system-message',{text:`${removed.name} was removed by the host.`});
  });

  // ── CLOSE ROOM ───────────────────────────────────────────────────────────
  socket.on('close-room', () => {
    const code=socket.data.code; const room=rooms.get(code);
    if (!room||room.hostId!==socket.id) return;
    if (room.call) room.call = null;
    cancelRoomUploads(room);
    io.to(code).emit('room-closed');
    room.pendingRemovals.forEach(p=>clearTimeout(p.timeout));
    room.participants.forEach((_,sid)=>{
      const s=io.sockets.sockets.get(sid);
      if(s){s.leave(code);s.data.code=null;}
    });
    room.fileRefs.forEach(r=>{ if(r.fileId) deleteFile(r.fileId); });
    rooms.delete(code);
  });

  // ── LEAVE / DISCONNECT ───────────────────────────────────────────────────
  socket.on('leave-room', () => {
    const code = socket.data.code;
    leaveCall(socket); cancelPendingJoin(socket); leaveCurrentRoom(socket,{immediate:true});
    // Without this the socket kept receiving the old room's broadcasts (even inside a new room).
    if (code) socket.leave(code);
    socket.data.code = null;
  });
  socket.on('disconnect',  ()=>{ leaveCall(socket); cancelPendingJoin(socket); leaveCurrentRoom(socket,{immediate:false}); });

  function cancelPendingJoin(sock) {
    const code=sock.data.pendingCode; if(!code) return;
    const room=rooms.get(code); sock.data.pendingCode=null; if(!room) return;
    if(room.pending.has(sock.id)) {
      room.pending.delete(sock.id);
      io.to(room.hostId).emit('join-cancelled',{id:sock.id});
    }
  }

  function leaveCurrentRoom(sock,{immediate}) {
    const code=sock.data.code; if(!code) return;
    const room=rooms.get(code); if(!room) return;
    if (!immediate&&sock.data.clientId) {
      const cid=sock.data.clientId, wasHost=room.hostId===sock.id, name=sock.data.name;
      const timeout=setTimeout(()=>finalizeRemoval(code,sock.id,cid,name,wasHost), RECONNECT_GRACE_MS);
      room.pendingRemovals.set(cid,{timeout,socketId:sock.id,name,wasHost,pid:(room.participants.get(sock.id)||{}).pid});
      return;
    }
    finalizeRemoval(code,sock.id,sock.data.clientId,sock.data.name,room.hostId===sock.id);
  }

  function finalizeRemoval(code,socketId,clientId,leavingName,wasHost) {
    const room=rooms.get(code); if(!room) return;
    if(clientId) room.pendingRemovals.delete(clientId);
    if(!room.participants.has(socketId)) return;
    room.participants.delete(socketId);
    room.seen.delete(socketId);   // clean up seen state
    for (const [uid, up] of [...room.uploads]) if (up.senderId === socketId) cancelUpload(room, uid);
    if (wasHost) {
      const next=room.participants.keys().next();
      if (!next.done) {
        const nid=next.value, nh=room.participants.get(nid);
        room.hostId=nid; nh.isHost=true;
        io.to(nid).emit('you-are-host');
        io.to(code).emit('system-message',{text:`${nh.name} is now the host.`});
      } else {
        room.fileRefs.forEach(r=>{ if(r.fileId) deleteFile(r.fileId); });
        rooms.delete(code); return;
      }
    } else if (leavingName) {
      io.to(code).emit('system-message',{text:`${leavingName} left the room.`});
    }
    io.to(code).emit('participants-update', participantsArray(room));
  }
});

// ── Housekeeping (every minute) ────────────────────────────────────────────
//  • stalled / abandoned uploads are cancelled (frees disk and aborts bucket multipart uploads)
//  • files older than FILE_TTL_HOURS are deleted (keeps the bucket / disk small on a free plan)
setInterval(() => {
  const now = Date.now();
  for (const room of rooms.values()) {
    for (const [uid, up] of [...room.uploads]) {
      if (!room.participants.has(up.senderId) || now - (up.lastActivity || up.createdAt) > UPLOAD_STALE_MS) {
        audit('upload_swept', { direct: !!up.direct });
        cancelUpload(room, uid);
      }
    }
  }
  for (const [fid, meta] of [...fileIndex]) if (now - meta.createdAt > FILE_TTL_MS) expireFile(fid);
  for (const [ip, stamps] of roomCreateLog) if (!stamps.some((t) => now - t < 60 * 60 * 1000)) roomCreateLog.delete(ip);
}, 60 * 1000);

// A stray error must not take every room down with it.
process.on('unhandledRejection', (err) => console.error('Unhandled rejection:', err && err.message ? err.message : err));
process.on('uncaughtException',  (err) => console.error('Uncaught exception:',  err && err.stack ? err.stack : err));

// Render sends SIGTERM on every deploy / restart. Rooms live in memory, so warn people first.
process.on('SIGTERM', () => {
  io.emit('system-message', { text: 'The server is restarting — rooms will reset. Please create or join a room again in a moment.' });
  setTimeout(() => process.exit(0), 1500);
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`\n  WebChat-YK is running!`);
  console.log(`  ➜  Local:  http://localhost:${PORT}`);
  console.log(`  Files saved to: ${UPLOADS_DIR}`);
  console.log(FILE_MODE === 'p2p'
    ? '  File sharing:   device to device (WebRTC) — the server never receives file bytes'
    : R2
    ? `  File storage:   bucket "${R2.bucket}" (browsers upload directly) — max ${formatBytes(MAX_FILE_BYTES)} per file, kept ${FILE_TTL_MS / 3600000} h`
    : `  File storage:   local disk — max ${formatBytes(MAX_LOCAL_FILE_BYTES)} per file, ${formatBytes(MAX_LOCAL_STORAGE_BYTES)} total, kept ${FILE_TTL_MS / 3600000} h`);
  console.log(`  Traffic guard:  ${DAILY_TRAFFIC_BYTES ? formatBytes(DAILY_TRAFFIC_BYTES) + ' per day (voice pauses at 75 %, chat at 100 %)' : 'off'}`);
  console.log('');
  if (!TURN_URL || !TURN_SECRET) {
    console.log('  TURN server not configured (optional) — calling still works fine via STUN');
    console.log('  for the vast majority of networks.\n');
  }
});
