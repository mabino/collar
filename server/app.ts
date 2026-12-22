import { coownerGrant, readDeviceAccess, updateDeviceAccess, verifyAdminAction } from './device-access.js';
import { KID_RE, getKeys, isV2, kidFor, ownerId, registerKeys, validKeyPair, verifyHybrid, verifyMlDsa, verifyOwnerStatement, verifySubjectStatement } from './pq.js';
import {
  accessMode,
  authenticate,
  claimOwnerInvite,
  createInvite,
  isMember,
  noteSeen,
  readAccess,
  redeemInvite,
  relinquish,
  removeMember,
  revokeInvite,
  setAccessMode,
} from './membership.js';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, WebSocket } from 'ws';
import { CollarDB, type MessageEnvelope } from './db.js';
import { RoomHub, type LiveType } from './hub.js';
import { LiveKeyRegistry, liveKeyStatement, parseLiveKeyBody } from './live-keys.js';
import { PushService } from './push.js';
import {
  bufferToBase64Url,
  computeFingerprint,
  envelopeSigningDigest,
  verifyEnvelopeSignature,
  verifyRoomCloseSignature,
} from './crypto.js';
import {
  RateLimiter,
  ReplayGuard,
  isAllowedPushEndpoint,
  parsePushHostPatterns,
} from './security.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;

function resolveProjectRoot(): string {
  // Works in both tsx (server/) and compiled dist/server/
  if (fs.existsSync(path.resolve(__dirname, '../web'))) {
    return path.resolve(__dirname, '..');
  }
  return path.resolve(__dirname, '../..');
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.md': 'text/markdown; charset=utf-8',
};

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error('Payload too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? (JSON.parse(text) as Record<string, unknown>) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function deriveRequestOrigin(req: IncomingMessage): string {
  // X-Forwarded-Host is deliberately ignored: it is client-controllable unless every
  // proxy overwrites it. Set PUBLIC_ORIGIN for a fixed, trusted origin.
  const rawProto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim().toLowerCase();
  const proto = rawProto === 'https' ? 'https' : 'http';
  const rawHost = req.headers.host || `localhost:${process.env.PORT || 8787}`;
  const host = /^[A-Za-z0-9.-]+(:\d{1,5})?$|^\[[0-9A-Fa-f:.]+\](:\d{1,5})?$/.test(rawHost)
    ? rawHost
    : `localhost:${process.env.PORT || 8787}`;
  return `${proto}://${host}`;
}

function normalizePublicOrigin(raw?: string): string {
  if (!raw) return '';
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return u.origin;
  } catch {
    return '';
  }
}

function readSecret(value?: string, file?: string): string {
  if (value && value.trim()) return value.trim();
  if (file && file.trim()) {
    try {
      return fs.readFileSync(file.trim(), 'utf8').trim();
    } catch {
      throw new Error(`Unable to read secret file ${file}`);
    }
  }
  return '';
}

function envNumber(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export interface CollarAppOptions {
  /**
   * Answer only /health, /api/* and the /ws upgrade. Serve the web app, installer and CLI from a
   * separately trusted origin, so a compromised relay host cannot deliver code to clients.
   */
  apiOnly?: boolean;
  requireV2Rooms?: boolean;
  requireInvites?: boolean;
  disableLiveKeys?: boolean;
  dbPath?: string;
  basePath?: string;
  createRoomToken?: string;
  createRoomAllowedEmails?: string;
  createRoomEmailHeader?: string;
  roomTtlDays?: number;
  /** Shared secret a trusted reverse proxy sends as X-Collar-Proxy-Secret; required before trusting the email header. */
  trustedProxySecret?: string;
  /** Fixed public origin (e.g. https://collar.example.com) used in generated links and CSP. */
  publicOrigin?: string;
  /** Extra comma-separated Web Push host patterns (e.g. "push.example.com,*.push.example.net"). */
  pushAllowedHosts?: string;
  limits?: Partial<CollarLimits>;
}

export interface CollarLimits {
  /** Max ciphertext length (chars) for stored messages. */
  maxStoredCiphertext: number;
  /** Max stored messages per room; the oldest are pruned beyond this. */
  roomMaxMessages: number;
  /** Max total stored ciphertext (chars) per room; the oldest are pruned beyond this. */
  roomMaxBytes: number;
  /** Stored-message rate per room (per second) and burst. */
  storedRatePerSec: number;
  storedBurst: number;
  /** Ephemeral (presence/term/screen) frame rate per room (per second) and burst. */
  ephemeralRatePerSec: number;
  ephemeralBurst: number;
  /** Live (term/screen) ciphertext bytes accepted per room per second, and burst. */
  liveIngressBytesPerSec: number;
  liveIngressBurstBytes: number;
  /** Live-frame bytes the whole relay may fan out per second, and burst (hard egress ceiling). */
  liveEgressBytesPerSec: number;
  liveEgressBurstBytes: number;
  /** Bytes queued on one connection before it stops receiving live frames. */
  liveMaxBufferedBytes: number;
  /** Rejected live frames within 10s after which a WebSocket sender is disconnected (1008). */
  liveStrikeLimit: number;
  /** Max concurrent SSE + WebSocket subscribers per room and overall. */
  maxRoomConnections: number;
  maxTotalConnections: number;
  /** Max WebSocket frame size in bytes. */
  wsMaxPayload: number;
  /** Max push subscriptions per room. */
  maxPushSubscriptionsPerRoom: number;
}

function resolveLimits(overrides: Partial<CollarLimits> = {}): CollarLimits {
  return {
    maxStoredCiphertext: envNumber('MAX_STORED_CIPHERTEXT', 256 * 1024),
    roomMaxMessages: envNumber('ROOM_MAX_MESSAGES', 5000),
    roomMaxBytes: envNumber('ROOM_MAX_BYTES', 50 * 1024 * 1024),
    storedRatePerSec: envNumber('ROOM_MESSAGE_RATE', 10),
    storedBurst: envNumber('ROOM_MESSAGE_BURST', 60),
    ephemeralRatePerSec: envNumber('ROOM_FRAME_RATE', 100),
    ephemeralBurst: envNumber('ROOM_FRAME_BURST', 400),
    liveIngressBytesPerSec: envNumber('ROOM_LIVE_BYTES_PER_SEC', 256 * 1024),
    liveIngressBurstBytes: envNumber('ROOM_LIVE_BURST_BYTES', 1024 * 1024),
    liveEgressBytesPerSec: envNumber('RELAY_LIVE_EGRESS_BYTES_PER_SEC', 512 * 1024),
    liveEgressBurstBytes: envNumber('RELAY_LIVE_EGRESS_BURST_BYTES', 2 * 1024 * 1024),
    liveMaxBufferedBytes: envNumber('LIVE_MAX_BUFFERED_BYTES', 256 * 1024),
    liveStrikeLimit: envNumber('LIVE_STRIKE_LIMIT', 100),
    maxRoomConnections: envNumber('MAX_ROOM_CONNECTIONS', 64),
    maxTotalConnections: envNumber('MAX_TOTAL_CONNECTIONS', 2000),
    wsMaxPayload: envNumber('WS_MAX_PAYLOAD', 1024 * 1024),
    maxPushSubscriptionsPerRoom: envNumber('MAX_PUSH_SUBSCRIPTIONS_PER_ROOM', 50),
    ...overrides,
  };
}

function normalizeBasePath(raw?: string): string {
  if (!raw) return '';
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed || trimmed === '/') return '';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function escapeAttr(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function safeTokenEquals(a: string, b: string): boolean {
  const ha = createHash('sha256').update(a, 'utf8').digest();
  const hb = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(ha, hb);
}

export interface CollarApp {
  server: http.Server;
  wss: WebSocketServer;
  db: CollarDB;
  hub: RoomHub;
  push: PushService;
  close(): Promise<void>;
}

function policyFlag(name: string): boolean {
  const value = process.env[name]?.trim().toLowerCase();
  if (value === undefined || value === 'false' || value === '0') return false;
  if (value === 'true' || value === '1') return true;
  throw new Error(name + ' must be true, false, 1 or 0');
}

export function createApp(options: CollarAppOptions = {}): CollarApp {
  const projectRoot = resolveProjectRoot();
  const webDir = path.join(projectRoot, 'web');
  const clientFile = path.join(projectRoot, 'client', 'collar.mjs');
  const installHostFile = path.join(projectRoot, 'client', 'install-host.sh');
  const agentsMdFile = path.join(projectRoot, 'docs', 'agents.md');
  // Content hash of everything under web/ (minus vendor-src, the bundler input). The page loads
  // its scripts, styles and icons from /v/<assetVersion>/..., so relative module imports inherit
  // the version too and every such file can be cached forever (by browsers and by Cloudflare).
  const assetVersion = (() => {
    const h = createHash('sha256');
    const walk = (dir: string) => {
      for (const name of fs.readdirSync(dir).sort()) {
        const full = path.join(dir, name);
        if (fs.statSync(full).isDirectory()) {
          if (name !== 'vendor-src') walk(full);
        } else {
          h.update(path.relative(webDir, full)).update(fs.readFileSync(full));
        }
      }
    };
    if (fs.existsSync(webDir)) walk(webDir);
    return h.digest('hex').slice(0, 10);
  })();
  // Never served from /v/: the page is a template, and a service worker's scope is its own path.
  const UNVERSIONED_WEB_FILES = new Set(['index.html', 'sw.js']);

  const dbPath =
    options.dbPath ?? path.join(process.env.DATA_DIR || path.join(projectRoot, 'data'), 'collar.sqlite');
  const basePath = normalizeBasePath(options.basePath ?? process.env.BASE_PATH);
  const apiOnly = options.apiOnly ?? policyFlag('API_ONLY');
  const requireV2Rooms = options.requireV2Rooms ?? policyFlag('REQUIRE_V2_ROOMS');
  const requireInvites = options.requireInvites ?? policyFlag('REQUIRE_INVITES');
  const disableLiveKeys = options.disableLiveKeys ?? policyFlag('DISABLE_LIVE_KEYS');
  const createRoomToken = (options.createRoomToken ?? process.env.CREATE_ROOM_TOKEN ?? '').trim();
  const allowedEmailsRaw =
    options.createRoomAllowedEmails ?? process.env.CREATE_ROOM_ALLOWED_EMAILS ?? '';
  const allowedEmails = new Set(
    allowedEmailsRaw
      .split(',')
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean)
  );
  // The identity header is only trusted when explicitly configured (or implied by an email
  // allowlist), and — when a proxy secret is set — only on requests carrying that secret.
  const configuredEmailHeader = (options.createRoomEmailHeader ?? process.env.CREATE_ROOM_EMAIL_HEADER ?? '')
    .trim()
    .toLowerCase();
  const emailHeader = configuredEmailHeader || (allowedEmails.size > 0 ? 'x-auth-email' : '');
  const trustedProxySecret = readSecret(
    options.trustedProxySecret ?? process.env.TRUSTED_PROXY_SECRET,
    process.env.TRUSTED_PROXY_SECRET_FILE
  );
  const publicOrigin = normalizePublicOrigin(options.publicOrigin ?? process.env.PUBLIC_ORIGIN);
  const limits = resolveLimits(options.limits);
  const pushHostPatterns = parsePushHostPatterns(options.pushAllowedHosts ?? process.env.PUSH_ALLOWED_HOSTS);
  const roomCreationGated = Boolean(createRoomToken || allowedEmails.size > 0);
  const rawTtlDays = options.roomTtlDays ?? Number(process.env.ROOM_TTL_DAYS || 0);
  const roomTtlDays = Number.isFinite(rawTtlDays) && rawTtlDays > 0 ? rawTtlDays : 0;
  const roomTtlMs = roomTtlDays > 0 ? Math.round(roomTtlDays * 86_400_000) : 0;

  const db = new CollarDB(dbPath);
  const liveEgress = new RateLimiter(limits.liveEgressBytesPerSec, limits.liveEgressBurstBytes);
  const hub = new RoomHub({
    maxBufferedBytes: limits.liveMaxBufferedBytes,
    takeEgress: (bytes) => liveEgress.take('relay', Date.now(), bytes),
  });
  const push = new PushService(db, pushHostPatterns);
  const replayGuard = new ReplayGuard();
  const storedLimiter = new RateLimiter(limits.storedRatePerSec, limits.storedBurst);
  const ephemeralLimiter = new RateLimiter(limits.ephemeralRatePerSec, limits.ephemeralBurst);
  const liveIngress = new RateLimiter(limits.liveIngressBytesPerSec, limits.liveIngressBurstBytes);
  const liveKeys = new LiveKeyRegistry();
  // Room for the event wrapper and signatures around a live frame's ciphertext. A frame whose
  // ciphertext exceeds the per-connection buffer minus this could never be delivered to anyone.
  const LIVE_FRAME_OVERHEAD = 8192;
  const maxLiveCiphertext = Math.max(0, limits.liveMaxBufferedBytes - LIVE_FRAME_OVERHEAD);

  // Remove any push subscriptions registered before endpoint validation existed.
  const purgedSubs = db.deletePushSubscriptionsWhere((ep) => !isAllowedPushEndpoint(ep, pushHostPatterns));
  if (purgedSubs > 0) console.log(`Removed ${purgedSubs} push subscription(s) with non-allowlisted endpoints`);

  const clientSha256 = fs.existsSync(clientFile)
    ? createHash('sha256').update(fs.readFileSync(clientFile)).digest('hex')
    : '';
  const installHostScript = fs.existsSync(installHostFile)
    ? fs.readFileSync(installHostFile, 'utf8').replaceAll('{{CLIENT_SHA256}}', clientSha256)
    : '';
  const installHostSha256 = installHostScript
    ? createHash('sha256').update(installHostScript, 'utf8').digest('hex')
    : '';

  function getRequestOrigin(req: IncomingMessage): string {
    return publicOrigin || deriveRequestOrigin(req);
  }

  function contentSecurityPolicy(req: IncomingMessage): string {
    const origin = new URL(getRequestOrigin(req));
    const wsOrigin = `${origin.protocol === 'https:' ? 'wss' : 'ws'}://${origin.host}`;
    return [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "font-src 'self' data:",
      `connect-src 'self' ${wsOrigin}`,
      "worker-src 'self'",
      "manifest-src 'self'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "object-src 'none'",
    ].join('; ');
  }

  function setSecurityHeaders(req: IncomingMessage, res: ServerResponse): void {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    res.setHeader('Content-Security-Policy', contentSecurityPolicy(req));
  }

  let totalConnections = 0;
  const roomConnections = new Map<string, number>();
  function tryAcquireConnection(roomId: string): (() => void) | null {
    const current = roomConnections.get(roomId) || 0;
    if (current >= limits.maxRoomConnections || totalConnections >= limits.maxTotalConnections) return null;
    roomConnections.set(roomId, current + 1);
    totalConnections++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      totalConnections--;
      const n = (roomConnections.get(roomId) || 1) - 1;
      if (n <= 0) roomConnections.delete(roomId);
      else roomConnections.set(roomId, n);
    };
  }

  const sweepTimer = setInterval(() => {
    replayGuard.sweep();
    storedLimiter.sweep();
    ephemeralLimiter.sweep();
    liveIngress.sweep();
  }, 60_000);
  sweepTimer.unref();

  function pruneNow(): void {
    if (roomTtlMs <= 0) return;
    const prunedIds = db.pruneExpiredRooms(roomTtlMs);
    const closedAt = Date.now();
    for (const id of prunedIds) {
      hub.broadcast(id, { event: 'room_closed', data: { roomId: id, closedAt } });
      hub.closeRoomConnections(id);
      liveKeys.forgetRoom(id);
    }
  }

  pruneNow();
  const pruneTimer =
    roomTtlMs > 0
      ? setInterval(pruneNow, Math.min(3_600_000, Math.max(60_000, Math.floor(roomTtlMs / 4))))
      : null;
  pruneTimer?.unref();

  function getAuthEmail(req: IncomingMessage): string | null {
    if (!emailHeader) return null;
    if (trustedProxySecret) {
      const rawSecret = req.headers['x-collar-proxy-secret'];
      const provided = (Array.isArray(rawSecret) ? rawSecret[0] : rawSecret || '').trim();
      if (!provided || !safeTokenEquals(provided, trustedProxySecret)) return null;
    }
    const raw = req.headers[emailHeader];
    const val = Array.isArray(raw) ? raw[0] : raw;
    const cleaned = val?.trim().toLowerCase();
    return cleaned || null;
  }

  function isRoomCreationAuthorized(req: IncomingMessage): {
    allowed: boolean;
    emailAllowed: boolean;
    authEmail: string | null;
  } {
    const authEmail = getAuthEmail(req);
    const emailAllowed = Boolean(authEmail && allowedEmails.has(authEmail));
    if (!roomCreationGated) {
      return { allowed: true, emailAllowed, authEmail };
    }
    if (emailAllowed) {
      return { allowed: true, emailAllowed: true, authEmail };
    }
    if (createRoomToken) {
      const authz = req.headers.authorization || '';
      const bearer = authz.toLowerCase().startsWith('bearer ') ? authz.slice(7).trim() : '';
      const xTokenRaw = req.headers['x-create-token'];
      const xToken = (Array.isArray(xTokenRaw) ? xTokenRaw[0] : xTokenRaw || '').trim();
      const provided = bearer || xToken;
      if (provided && safeTokenEquals(provided, createRoomToken)) {
        return { allowed: true, emailAllowed: false, authEmail };
      }
    }
    return { allowed: false, emailAllowed: false, authEmail };
  }

  function validateAndAcceptMessage(
    roomId: string,
    body: Record<string, unknown>,
    origin?: object
  ): { ok: true; envelope: MessageEnvelope; viewers?: number }
    | { ok: false; status: number; error: string; retryAfterMs?: number; maxBytes?: number } {
    const room = db.getRoom(roomId);
    if (!room) return { ok: false, status: 404, error: 'Room not found' };
    if (room.closed_at !== null) return { ok: false, status: 410, error: 'Room is closed' };

    const id = typeof body.id === 'string' && body.id.length <= 128 ? body.id : bufferToBase64Url(randomBytes(12));
    const type = body.type;
    const ciphertext = body.ciphertext;
    const iv = body.iv;
    const senderPubKey = body.senderPubKey;
    const signature = body.signature;
    const notify = Boolean(body.notify);

    if (
      (type !== 'msg' &&
        type !== 'status' &&
        type !== 'presence' &&
        type !== 'control' &&
        type !== 'term' &&
        type !== 'screen') ||
      typeof ciphertext !== 'string' ||
      typeof iv !== 'string' ||
      typeof senderPubKey !== 'string' ||
      typeof signature !== 'string' ||
      iv.length > 64 ||
      senderPubKey.length > 64 ||
      signature.length > 128
    ) {
      return { ok: false, status: 400, error: 'Invalid message envelope' };
    }

    const ephemeral = type === 'presence' || type === 'term' || type === 'screen';
    const live = type === 'term' || type === 'screen';
    if (!ephemeral && ciphertext.length > limits.maxStoredCiphertext) {
      return { ok: false, status: 413, error: 'Message too large' };
    }
    // Refuse up front a live frame no viewer could ever receive, and say how big one may be.
    if (live && ciphertext.length > maxLiveCiphertext) {
      return { ok: false, status: 413, error: 'Live frame too large', maxBytes: maxLiveCiphertext };
    }
    // `bulk` marks term_out / screen_frame: delivered only to viewers watching that type.
    const bulk = live && body.bulk === true;

    const limiter = ephemeral ? ephemeralLimiter : storedLimiter;
    if (!limiter.take(roomId)) {
      return { ok: false, status: 429, error: 'Rate limit exceeded for this room' };
    }

    if (!verifyEnvelopeSignature({ roomId, iv, ciphertext, senderPubKey, signature })) {
      return { ok: false, status: 403, error: 'Invalid Ed25519 signature' };
    }

    // Version-2 rooms: the sender is a kid and the envelope also carries an ML-DSA-65 signature.
    let senderId = senderPubKey;
    let senderKid: string | undefined;
    let pqSignature: string | undefined;
    if (isV2(room)) {
      const kid = body.senderKid;
      const pq = body.pqSignature;
      if (!disableLiveKeys && live && pq === undefined && typeof kid === 'string') {
        // Live-key frame: Ed25519-signed (checked above) by a session key the member registered
        // with a hybrid-signed statement.
        const rec = liveKeys.get(roomId, senderPubKey);
        if (!rec || rec.kid !== kid) return { ok: false, status: 403, error: 'Unknown live key' };
      } else {
        const keys = typeof kid === 'string' && KID_RE.test(kid) ? getKeys(db, room, kid) : null;
        if (!keys || keys.ed !== senderPubKey || typeof pq !== 'string' || pq.length > 4500 ||
            !verifyMlDsa(keys.pq, envelopeSigningDigest(roomId, iv, ciphertext), pq)) {
          return { ok: false, status: 403, error: 'Invalid post-quantum signature' };
        }
        pqSignature = pq;
      }
      senderId = kid as string;
      senderKid = kid as string;
    }

    if (!isMember(db, room, senderId)) {
      return { ok: false, status: 403, error: 'Invite required' };
    }
    // Byte budget for live frames, checked only for members so outsiders cannot drain it.
    if ((type === 'term' || type === 'screen') && !liveIngress.take(roomId, Date.now(), ciphertext.length)) {
      // Senders that honour retryAfterMs stop uploading frames the relay would refuse anyway.
      return { ok: false, status: 429, error: 'Live frame bandwidth exceeded for this room', retryAfterMs: 1000 };
    }
    noteSeen(db, roomId, senderId);

    // Replay protection: identical signature == identical (roomId, iv, ciphertext) from the same key.
    if (db.hasSignature(roomId, signature) || !replayGuard.checkAndRemember(roomId, signature)) {
      return { ok: false, status: 409, error: 'Replayed envelope rejected' };
    }

    if (ephemeral) {
      const envelope: MessageEnvelope = {
        seq: 0,
        id,
        roomId,
        type,
        ciphertext,
        iv,
        senderPubKey,
        signature,
        ...(senderKid ? { senderKid, pqSignature } : {}),
        notify: false,
        createdAt: Date.now(),
      };
      if (bulk) {
        // Nobody is watching: skip the fan-out and tell the host so it can stop capturing.
        const viewers = hub.viewersFor(roomId, origin, senderId)[type as LiveType];
        if (viewers === 0) return { ok: true, envelope, viewers };
        hub.broadcast(roomId, { event: type as LiveType, data: envelope }, { exclude: origin, senderSubject: senderId, bulk });
        return { ok: true, envelope, viewers };
      }
      hub.broadcast(roomId, { event: type, data: envelope }, { exclude: origin, senderSubject: senderId });
      return { ok: true, envelope };
    }

    try {
      const envelope = db.insertMessage({
        id,
        roomId,
        type,
        ciphertext,
        iv,
        senderPubKey,
        signature,
        senderKid,
        pqSignature,
        notify,
      });
      db.enforceRoomQuota(roomId, limits.roomMaxMessages, limits.roomMaxBytes);
      hub.broadcast(roomId, { event: 'message', data: envelope });
      if (notify) {
        const senderDeviceId =
          typeof body.senderDeviceId === 'string' && body.senderDeviceId.length <= 128
            ? body.senderDeviceId
            : undefined;
        // The preview carries the Ed25519 signature so the service worker can verify it. In v2
        // rooms the ML-DSA-65 signature cannot fit in a Web Push payload, so no preview is sent and
        // the notification stays generic rather than showing content checked by Ed25519 alone.
        void push.notifyRoom(
          roomId,
          envelope.id,
          isV2(room)
            ? undefined
            : {
                iv: envelope.iv,
                ciphertext: envelope.ciphertext,
                senderPubKey: envelope.senderPubKey,
                signature: envelope.signature,
              },
          senderDeviceId
        );
      }
      return { ok: true, envelope };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Database error';
      if (msg.includes('UNIQUE constraint failed')) {
        return {
          ok: false,
          status: 409,
          error: msg.includes('signature') ? 'Replayed envelope rejected' : 'Duplicate message id',
        };
      }
      return { ok: false, status: 500, error: 'Failed to store message' };
    }
  }

  function serveStaticFile(
    res: ServerResponse,
    filePath: string,
    cacheControl = 'no-store, no-cache, must-revalidate'
  ): boolean {
    if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
      return false;
    }
    const ext = path.extname(filePath);
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(filePath);
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': cacheControl,
    });
    res.end(content);
    return true;
  }

  const server = http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    const url = new URL(req.url || '/', getRequestOrigin(req));
    const pathname = url.pathname;
    setSecurityHeaders(req, res);

    try {
      // The pathname is already normalized, so dot segments cannot reach the client routes below.
      if (apiOnly && pathname !== '/health' && !pathname.startsWith('/api/')) {
        return sendJson(res, 404, { error: 'Not found' });
      }

      // Health check
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { ok: true });
      }

      // Public runtime config (never exposes secrets)
      if (method === 'GET' && pathname === '/api/config') {
        const auth = isRoomCreationAuthorized(req);
        return sendJson(res, 200, {
          basePath,
          roomCreationGated,
          tokenAccepted: Boolean(createRoomToken),
          emailAllowed: auth.emailAllowed,
          authEmail: auth.emailAllowed ? auth.authEmail : null,
          canCreateRoom: auth.allowed,
          roomTtlDays,
        });
      }

      // Push VAPID public key
      if (method === 'GET' && pathname === '/api/push/vapid-public-key') {
        return sendJson(res, 200, { publicKey: push.publicKey });
      }

      // Authenticated user's active rooms (created via trusted proxy email header)
      if (method === 'GET' && pathname === '/api/my-rooms') {
        const authEmail = getAuthEmail(req);
        if (!authEmail) {
          return sendJson(res, 401, { error: 'Authentication required' });
        }
        const rows = db.getRoomsByCreator(authEmail);
        return sendJson(res, 200, {
          email: authEmail,
          rooms: rows.map((r) => ({
            id: r.id,
            ownerFingerprint: r.owner_fingerprint,
            createdAt: r.created_at,
            lastActivityAt: r.last_activity_at ?? r.created_at,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/my-rooms/close') {
        const authEmail = getAuthEmail(req);
        if (!authEmail) {
          return sendJson(res, 401, { error: 'Authentication required' });
        }
        const body = await readJsonBody(req);
        const roomId = typeof body.roomId === 'string' ? body.roomId : '';
        if (!ROOM_ID_RE.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid roomId' });
        }
        const room = db.getRoom(roomId);
        if (!room) return sendJson(res, 404, { error: 'Room not found' });
        if (room.creator_email !== authEmail) {
          return sendJson(res, 403, { error: 'Not authorized to close this room' });
        }
        if (room.closed_at !== null) {
          return sendJson(res, 200, { ok: true, alreadyClosed: true });
        }
        db.closeRoom(roomId);
        replayGuard.forgetRoom(roomId);
        const closedAt = Date.now();
        hub.broadcast(roomId, { event: 'room_closed', data: { roomId, closedAt } });
        hub.closeRoomConnections(roomId);
        liveKeys.forgetRoom(roomId);
        return sendJson(res, 200, { ok: true, closedAt });
      }

      // Create room
      if (method === 'POST' && pathname === '/api/rooms') {
        const auth = isRoomCreationAuthorized(req);
        if (!auth.allowed) {
          return sendJson(res, 401, {
            error: createRoomToken
              ? 'Room creation requires a valid passcode or authorized account'
              : 'Room creation is restricted to authorized accounts',
          });
        }
        const body = await readJsonBody(req);
        const ownerPubKey = body.ownerPubKey;
        if (typeof ownerPubKey !== 'string') {
          return sendJson(res, 400, { error: 'ownerPubKey is required' });
        }
        let ownerFingerprint: string;
        try {
          ownerFingerprint = computeFingerprint(ownerPubKey);
        } catch {
          return sendJson(res, 400, { error: 'Invalid Ed25519 ownerPubKey' });
        }
        let roomId = typeof body.id === 'string' ? body.id : bufferToBase64Url(randomBytes(16));
        if (!ROOM_ID_RE.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid room id format' });
        }
        if (db.getRoom(roomId)) {
          return sendJson(res, 409, { error: 'Room already exists' });
        }
        const mode = body.accessMode === 'invite' ? 'invite' : 'open';
        if (requireInvites && mode !== 'invite') return sendJson(res, 403, { error: 'Invite-only rooms required' });
        if (requireV2Rooms && body.ownerPqPub === undefined) {
          return sendJson(res, 403, { error: 'Version 2 rooms required' });
        }
        // Version 2: the owner also sends an ML-DSA-65 key; the room pins their kid.
        let ownerPqPub: string | null = null;
        if (body.ownerPqPub !== undefined) {
          if (!validKeyPair(ownerPubKey, body.ownerPqPub)) {
            return sendJson(res, 400, { error: 'Invalid ML-DSA-65 ownerPqPub' });
          }
          ownerPqPub = body.ownerPqPub as string;
          ownerFingerprint = kidFor(ownerPubKey, ownerPqPub);
        }
        const room = db.createRoom(roomId, ownerPubKey, ownerFingerprint, auth.authEmail, mode, ownerPqPub);
        return sendJson(res, 201, {
          id: room.id,
          ownerPubKey: room.owner_pub_key,
          ownerFingerprint: room.owner_fingerprint,
          createdAt: room.created_at,
          accessMode: mode,
          keyVersion: ownerPqPub ? 2 : 1,
        });
      }

      // Room-scoped API routes: /api/rooms/:id/...
      const roomMatch = pathname.match(/^\/api\/rooms\/([A-Za-z0-9_-]{12,64})(\/.*)?$/);
      if (roomMatch) {
        const roomId = roomMatch[1];
        const subPath = roomMatch[2] || '';

        if (method === 'GET' && subPath === '') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          const caller = authenticate(db, room, req, url);
          return sendJson(res, 200, {
            id: room.id,
            ownerPubKey: room.owner_pub_key,
            ownerFingerprint: room.owner_fingerprint,
            createdAt: room.created_at,
            closed: room.closed_at !== null,
            closedAt: room.closed_at,
            accessMode: accessMode(room),
            member: caller ? isMember(db, room, caller) : null,
            keyVersion: isV2(room) ? 2 : 1,
            ...(isV2(room) ? { ownerPqPub: room.owner_pq_pub } : {}),
          });
        }

        // ── Live (session) keys for term/screen frames: see server/live-keys.ts ──
        if (subPath === '/live-keys') {
          // Existing hosts use full identity signatures when this endpoint is unavailable.
          if (disableLiveKeys) return sendJson(res, 404, { error: 'Live keys disabled' });
          const room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room unavailable' });
          if (!isV2(room)) return sendJson(res, 400, { error: 'This room uses version-1 keys' });
          if (method === 'GET') {
            const caller = authenticate(db, room, req, url);
            if (!isMember(db, room, caller)) return sendJson(res, 403, { error: 'Invite required' });
            const pubs = (url.searchParams.get('pub') || '').split(',').filter(Boolean).slice(0, 20);
            const keys = pubs.map((p) => liveKeys.get(roomId, p)).filter(Boolean);
            return sendJson(res, 200, { keys });
          }
          if (method === 'POST') {
            const body = await readJsonBody(req);
            const rec = parseLiveKeyBody(body);
            if (!rec) return sendJson(res, 400, { error: 'Invalid live key registration' });
            if (!isMember(db, room, rec.kid)) return sendJson(res, 403, { error: 'Invite required' });
            const statement = liveKeyStatement(roomId, rec.kid, rec.livePub, rec.issued, rec.expires);
            if (!verifySubjectStatement(db, room, rec.kid, statement, rec.signature, rec.pqSignature)) {
              return sendJson(res, 403, { error: 'Invalid signature' });
            }
            if (!liveKeys.add(roomId, rec)) return sendJson(res, 409, { error: 'Live key unavailable' });
            return sendJson(res, 201, { livePub: rec.livePub, expires: rec.expires });
          }
          return sendJson(res, 405, { error: 'Method not allowed' });
        }

        // ── Version-2 key registry ──
        if (subPath === '/keys') {
          const room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room unavailable' });
          if (!isV2(room)) return sendJson(res, 400, { error: 'This room uses version-1 keys' });
          if (method === 'GET') {
            const kids = (url.searchParams.get('kid') || '').split(',').filter((k) => KID_RE.test(k)).slice(0, 50);
            const keys = kids.map((k) => getKeys(db, room, k)).filter(Boolean);
            return sendJson(res, 200, { keys });
          }
          if (method === 'POST') {
            // Self-signed: collar-key-v2|room|kid|ts with both keys. The kid is a hash of the
            // keys, so registering can never replace or impersonate another key.
            const body = await readJsonBody(req);
            const { ed, pq, ts, signature, pqSignature } = body;
            if (!validKeyPair(ed, pq) || typeof ts !== 'string' || !/^\d{13}$/.test(ts) ||
                Math.abs(Date.now() - Number(ts)) > 120_000) return sendJson(res, 400, { error: 'Invalid key registration' });
            const kid = kidFor(ed, pq as string);
            if (!verifyHybrid({ ed, pq: pq as string }, Buffer.from(`collar-key-v2|${roomId}|${kid}|${ts}`), signature, pqSignature)) {
              return sendJson(res, 403, { error: 'Invalid signature' });
            }
            const count = db.db.prepare('SELECT COUNT(*) AS n FROM room_keys WHERE room_id = ?').get(roomId) as { n: number };
            if (count.n >= 1000 && !getKeys(db, room, kid)) return sendJson(res, 429, { error: 'Too many keys in this room' });
            registerKeys(db, roomId, ed, pq as string);
            return sendJson(res, 201, { kid });
          }
          return sendJson(res, 405, { error: 'Method not allowed' });
        }

        // ── Invites & membership ──
        const accessRoute = ['/invites', '/invites/revoke', '/invites/redeem', '/invites/claim', '/access', '/access-mode',
          '/members/remove', '/relinquish'].includes(subPath);
        if (accessRoute) {
          let room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room unavailable' });
          const dropNonMembers = () => {
            const fresh = db.getRoom(roomId);
            if (fresh) hub.disconnectWhere(roomId, (subject) => !isMember(db, fresh, subject));
          };
          const announce = () => {
            const fresh = db.getRoom(roomId);
            hub.broadcast(roomId, { event: 'access_changed', data: { roomId, accessMode: fresh ? accessMode(fresh) : 'open' } });
          };
          if (method === 'GET' && subPath === '/access') {
            const actor = authenticate(db, room, req, url);
            if (actor !== ownerId(room) && !coownerGrant(db, room, actor)) {
              return sendJson(res, 403, { error: 'Only the room owner can list invites' });
            }
            return sendJson(res, 200, readAccess(db, room));
          }
          if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' });
          const body = await readJsonBody(req);
          room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room unavailable' });
          if (subPath === '/invites') {
            const status = createInvite(db, room, body);
            if (status === 201) announce();
            return sendJson(res, status, { ok: status === 201 });
          }
          if (subPath === '/invites/revoke') {
            const status = revokeInvite(db, room, body);
            if (status === 200) announce();
            return sendJson(res, status, { ok: status === 200 });
          }
          if (subPath === '/invites/redeem') {
            const result = redeemInvite(db, room, body);
            if (result.status === 201) announce();
            return sendJson(res, result.status, result.error ? { error: result.error } : { ok: true });
          }
          if (subPath === '/invites/claim') {
            const result = claimOwnerInvite(db, room, body);
            if (result.status === 200) announce();
            return sendJson(res, result.status, result.error ? { error: result.error } : { bundle: result.bundle, inviteId: result.inviteId });
          }
          if (subPath === '/access-mode') {
            const result = setAccessMode(db, room, body, requireInvites);
            if (result.status === 200) {
              dropNonMembers();
              hub.broadcast(roomId, { event: 'device_access', data: { roomId } });
              announce();
            }
            return sendJson(res, result.status, { ok: result.status === 200, accessMode: result.mode });
          }
          if (subPath === '/members/remove') {
            const result = removeMember(db, room, body);
            if (result.status === 200) {
              hub.disconnectWhere(roomId, (subject) => subject === result.subject ||
                !isMember(db, db.getRoom(roomId) ?? room, subject));
              hub.broadcast(roomId, { event: 'device_access', data: { roomId } });
              announce();
            }
            return sendJson(res, result.status, { ok: result.status === 200 });
          }
          if (subPath === '/relinquish') {
            const result = relinquish(db, room, body);
            if (result.status === 200) {
              hub.broadcast(roomId, { event: 'device_access', data: { roomId } });
              if (result.scope === 'leave') {
                if (accessMode(room) === 'invite') hub.disconnectWhere(roomId, (subject) => subject === result.subject);
                announce();
              }
            }
            return sendJson(res, result.status, { ok: result.status === 200 });
          }
        }

        if (subPath === '/device-access' && (method === 'GET' || method === 'POST')) {
          const room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room unavailable' });
          if (method === 'GET') {
            if (accessMode(room) === 'invite' && !isMember(db, room, authenticate(db, room, req, url))) {
              return sendJson(res, 403, { error: 'Invite required' });
            }
            return sendJson(res, 200, readDeviceAccess(db, room, url.searchParams.get('subject')));
          }
          const body = await readJsonBody(req);
          const fresh = db.getRoom(roomId);
          if (!fresh || fresh.closed_at !== null) return sendJson(res, 410, { error: 'Room closed' });
          const status = updateDeviceAccess(db, fresh, body);
          if (status === 201) hub.broadcast(roomId, { event: 'device_access', data: { roomId } });
          return sendJson(res, status, { ok: status === 200 || status === 201 });
        }

        if (method === 'POST' && subPath === '/close') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          if (room.closed_at !== null) return sendJson(res, 200, { ok: true, alreadyClosed: true });

          const body = await readJsonBody(req);
          const signature = body.signature;
          const closeOk = body.actor !== undefined
            ? typeof body.ts === 'number' && Math.abs(Date.now() - body.ts) <= 120000 &&
              verifyAdminAction(db, room, body, `CLOSE:${roomId}:${body.ts}`)
            : isV2(room)
            ? verifyOwnerStatement(room, `CLOSE:${roomId}`, signature, body.pqSignature)
            : typeof signature === 'string' && verifyRoomCloseSignature(roomId, room.owner_pub_key, signature);
          if (!closeOk) {
            return sendJson(res, 403, { error: 'Only the room owner can close this room' });
          }

          db.closeRoom(roomId);
          replayGuard.forgetRoom(roomId);
          const closedAt = Date.now();
          hub.broadcast(roomId, { event: 'room_closed', data: { roomId, closedAt } });
          hub.closeRoomConnections(roomId);
          liveKeys.forgetRoom(roomId);
          return sendJson(res, 200, { ok: true, closedAt });
        }

        if (method === 'GET' && subPath === '/messages') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          if (room.closed_at !== null) return sendJson(res, 410, { error: 'Room is closed' });
          const caller = authenticate(db, room, req, url);
          if (!isMember(db, room, caller)) return sendJson(res, 403, { error: 'Invite required' });
          noteSeen(db, roomId, caller);

          const after = Number(url.searchParams.get('after') || '0') || 0;
          const limit = Number(url.searchParams.get('limit') || '200') || 200;
          const messages = db.getMessages(roomId, after, limit, url.searchParams.get('recentControl') === '1');
          return sendJson(res, 200, { messages });
        }

        if (method === 'POST' && subPath === '/messages') {
          const body = await readJsonBody(req);
          const result = validateAndAcceptMessage(roomId, body);
          if (!result.ok) return sendJson(res, result.status, { error: result.error, retryAfterMs: result.retryAfterMs, maxBytes: result.maxBytes });
          // Ephemeral frames are acknowledged without their ciphertext: echoing a screen frame back
          // in the response would double the sender's traffic for every frame.
          const { envelope } = result;
          if (envelope.seq === 0) {
            return sendJson(res, 201, { message: { id: envelope.id, type: envelope.type, seq: 0 }, ...(result.viewers !== undefined ? { viewers: result.viewers } : {}) });
          }
          return sendJson(res, 201, { message: envelope });
        }

        if (method === 'GET' && subPath === '/events') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          if (room.closed_at !== null) return sendJson(res, 410, { error: 'Room is closed' });
          const caller = authenticate(db, room, req, url);
          if (!isMember(db, room, caller)) return sendJson(res, 403, { error: 'Invite required' });
          noteSeen(db, roomId, caller);

          const release = tryAcquireConnection(roomId);
          if (!release) return sendJson(res, 503, { error: 'Too many connections' });
          res.on('close', release);

          const after = Number(url.searchParams.get('after') || '0') || 0;
          // Live terminal/screen frames are opt-in on SSE: agents waiting for chat never pay for them.
          const wantsLive = url.searchParams.get('live') === '1';
          res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-transform',
            Connection: 'keep-alive',
            'X-Accel-Buffering': 'no',
          });
          res.write(`: connected\n\n`);

          const missed = db.getMessages(roomId, after, 500);
          for (const msg of missed) {
            res.write(`event: message\ndata: ${JSON.stringify(msg)}\n\n`);
          }

          hub.addSSE(roomId, res, caller, wantsLive);
          const keepalive = setInterval(() => {
            if (!res.writableEnded) res.write(`: ping\n\n`);
          }, 25000);
          req.on('close', () => clearInterval(keepalive));
          return;
        }

        if (method === 'POST' && subPath === '/push/subscribe') {
          const room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room not found' });
          const caller = authenticate(db, room, req, url);
          if (!isMember(db, room, caller)) return sendJson(res, 403, { error: 'Invite required' });
          const body = await readJsonBody(req);
          const sub = body.subscription as { endpoint?: string; keys?: { p256dh?: string; auth?: string } } | undefined;
          const deviceId =
            typeof body.deviceId === 'string' && body.deviceId.length <= 128 ? body.deviceId : 'unknown';
          if (
            !sub?.endpoint ||
            typeof sub.keys?.p256dh !== 'string' ||
            typeof sub.keys?.auth !== 'string' ||
            sub.keys.p256dh.length > 256 ||
            sub.keys.auth.length > 128
          ) {
            return sendJson(res, 400, { error: 'Invalid push subscription' });
          }
          if (!isAllowedPushEndpoint(sub.endpoint, pushHostPatterns)) {
            return sendJson(res, 400, { error: 'Push endpoint is not a recognized Web Push service' });
          }
          const existingSubs = db.getPushSubscriptions(roomId);
          if (
            existingSubs.length >= limits.maxPushSubscriptionsPerRoom &&
            !existingSubs.some((s) => s.endpoint === sub.endpoint)
          ) {
            return sendJson(res, 429, { error: 'Too many push subscriptions for this room' });
          }
          db.savePushSubscription({
            roomId,
            deviceId,
            endpoint: sub.endpoint,
            p256dh: sub.keys.p256dh,
            auth: sub.keys.auth,
            subject: caller,
          });
          return sendJson(res, 200, { ok: true });
        }

        if (method === 'POST' && subPath === '/push/unsubscribe') {
          const body = await readJsonBody(req);
          if (typeof body.endpoint === 'string') {
            db.deletePushSubscription(roomId, body.endpoint);
          }
          return sendJson(res, 200, { ok: true });
        }
      }

      // Self-hosted xterm.js assets for in-room E2EE terminal sharing
      if (method === 'GET' && pathname.startsWith('/vendor/xterm/')) {
        const vendorMap: Record<string, string> = {
          '/vendor/xterm/xterm.js': path.join(projectRoot, 'node_modules/@xterm/xterm/lib/xterm.js'),
          '/vendor/xterm/xterm.css': path.join(projectRoot, 'node_modules/@xterm/xterm/css/xterm.css'),
          '/vendor/xterm/addon-fit.js': path.join(projectRoot, 'node_modules/@xterm/addon-fit/lib/addon-fit.js'),
        };
        const target = vendorMap[pathname];
        if (target && serveStaticFile(res, target, 'public, max-age=86400')) return;
        return sendJson(res, 404, { error: 'Vendor asset not found' });
      }

      // Agent script & protocol guide
      if (method === 'GET' && pathname === '/collar.mjs') {
        if (serveStaticFile(res, clientFile, 'no-cache')) return;
        return sendJson(res, 404, { error: 'collar.mjs not found' });
      }

      if (method === 'GET' && pathname === '/collar.mjs.sha256') {
        if (!clientSha256) return sendJson(res, 404, { error: 'collar.mjs not found' });
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-cache' });
        res.end(`${clientSha256}  collar.mjs\n`);
        return;
      }

      if (method === 'GET' && pathname === '/install-host.sh') {
        if (!installHostScript) return sendJson(res, 404, { error: 'install-host.sh not found' });
        res.writeHead(200, { 'Content-Type': 'text/x-shellscript; charset=utf-8', 'Cache-Control': 'no-cache' });
        res.end(installHostScript);
        return;
      }

      if (method === 'GET' && pathname === '/install-host.sh.sha256') {
        if (!installHostSha256) return sendJson(res, 404, { error: 'install-host.sh not found' });
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-cache' });
        res.end(`${installHostSha256}  install-host.sh\n`);
        return;
      }

      if (method === 'GET' && pathname === '/agents.md') {
        if (fs.existsSync(agentsMdFile)) {
          const origin = `${getRequestOrigin(req)}${basePath}`;
          const md = fs
            .readFileSync(agentsMdFile, 'utf8')
            .replaceAll('{{ORIGIN}}', origin)
            .replaceAll('{{CLIENT_SHA256}}', clientSha256)
            .replaceAll('{{INSTALL_HOST_SHA256}}', installHostSha256);
          res.writeHead(200, {
            'Content-Type': 'text/markdown; charset=utf-8',
            'Cache-Control': 'no-cache',
          });
          res.end(md);
          return;
        }
        return sendJson(res, 404, { error: 'agents.md not found' });
      }

      // Dynamic PWA manifest honoring BASE_PATH
      if (method === 'GET' && pathname === '/manifest.webmanifest') {
        const manifest = {
          name: 'Collar',
          short_name: 'Collar',
          description: 'Self-hosted, encrypted messaging and remote access for people, machines, and agents.',
          start_url: `${basePath}/`,
          scope: `${basePath}/`,
          display: 'standalone',
          background_color: '#0b1120',
          theme_color: '#0f172a',
          icons: [
            {
              src: `${basePath}/icon-192.png`,
              sizes: '192x192',
              type: 'image/png',
              purpose: 'any maskable',
            },
            {
              src: `${basePath}/icon-512.png`,
              sizes: '512x512',
              type: 'image/png',
              purpose: 'any maskable',
            },
          ],
        };
        res.writeHead(200, {
          'Content-Type': 'application/manifest+json; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        res.end(JSON.stringify(manifest, null, 2));
        return;
      }

      // Web UI routes (inject BASE_PATH and content-hash asset version so CDN/browsers never serve stale JS)
      if (method === 'GET' && (pathname === '/' || /^\/r\/[A-Za-z0-9_-]{12,64}$/.test(pathname))) {
        const indexPath = path.join(webDir, 'index.html');
        if (fs.existsSync(indexPath)) {
          const html = fs
            .readFileSync(indexPath, 'utf8')
            .replaceAll('{{BASE_PATH}}', escapeAttr(basePath))
            .replaceAll('{{ASSET_V}}', assetVersion)
            .replaceAll('{{CLIENT_SHA256}}', clientSha256)
            .replaceAll('{{INSTALL_HOST_SHA256}}', installHostSha256);
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store, no-cache, must-revalidate',
          });
          res.end(html);
          return;
        }
      }

      // Content-versioned static assets. Only the current version is immutable: an old /v/<hash>/
      // URL serves today's file, so it must not be cached (it is no longer that hash's content).
      const versioned = method === 'GET' ? /^\/v\/([0-9a-f]{10})\/(.+)$/.exec(pathname) : null;
      if (versioned) {
        const rel = path.normalize(versioned[2]).replace(/^(\.\.[/\\])+/, '');
        const candidate = path.join(webDir, rel);
        if (candidate.startsWith(webDir + path.sep) && !rel.startsWith('vendor-src') && !UNVERSIONED_WEB_FILES.has(rel) &&
            serveStaticFile(res, candidate, versioned[1] === assetVersion ? 'public, max-age=31536000, immutable' : 'no-cache')) {
          return;
        }
        return sendJson(res, 404, { error: 'Not found' });
      }

      if (method === 'GET') {
        const safeRel = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
        const candidate = path.join(webDir, safeRel);
        if (candidate.startsWith(webDir) && serveStaticFile(res, candidate)) {
          return;
        }
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : '';
      const status = msg === 'Payload too large' ? 413 : msg === 'Invalid JSON' ? 400 : 500;
      if (status === 500) console.error('Unhandled request error:', err);
      if (!res.headersSent) {
        // Only well-known client errors are echoed; internal error details stay in server logs.
        sendJson(res, status, { error: status === 500 ? 'Internal server error' : msg });
      }
    }
  });

  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: limits.wsMaxPayload });

  wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
    ws.on('error', () => ws.terminate());
    const url = new URL(req.url || '/ws', 'http://localhost');
    const roomId = url.searchParams.get('room') || '';
    const after = Number(url.searchParams.get('after') || '0') || 0;

    if (!ROOM_ID_RE.test(roomId)) {
      ws.close(4004, 'Invalid room');
      return;
    }

    const room = db.getRoom(roomId);
    if (!room) {
      ws.close(4004, 'Room not found');
      return;
    }
    if (room.closed_at !== null) {
      ws.send(JSON.stringify({ event: 'room_closed', data: { roomId, closedAt: room.closed_at } }));
      ws.close(4000, 'Room closed');
      return;
    }

    const caller = authenticate(db, room, req, url);
    if (!isMember(db, room, caller)) {
      ws.close(4003, 'Invite required');
      return;
    }
    noteSeen(db, roomId, caller);

    const release = tryAcquireConnection(roomId);
    if (!release) {
      ws.close(1013, 'Too many connections');
      return;
    }
    ws.on('close', release);

    const missed = db.getMessages(roomId, after, 500);
    for (const msg of missed) {
      ws.send(JSON.stringify({ event: 'message', data: msg }));
    }

    hub.addWebSocket(roomId, ws, caller, url.searchParams.get('livesub') === '1');

    // A sender that keeps blowing through the live-frame budget is disconnected, so the
    // relay (and the VPS in front of it) stops paying ingress for frames it would drop.
    let strikes: number[] = [];
    const lastIdle: Record<string, number> = {};
    ws.on('message', (raw) => {
      try {
        const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (parsed.action === 'live') {
          hub.setWatching(roomId, ws, parsed.types);
          return;
        }
        if (parsed.action === 'send' && parsed.envelope && typeof parsed.envelope === 'object') {
          const result = validateAndAcceptMessage(roomId, parsed.envelope as Record<string, unknown>, ws);
          if (result.ok && result.viewers === 0) {
            // At most every 2 s per type: the host is uploading frames nobody receives.
            const type = String(result.envelope.type);
            const now = Date.now();
            if (now - (lastIdle[type] || 0) >= 2000) {
              lastIdle[type] = now;
              ws.send(JSON.stringify({ event: 'live_idle', data: { type } }));
            }
          }
          if (!result.ok && result.status === 429) {
            const now = Date.now();
            strikes = strikes.filter((t) => now - t < 10_000);
            strikes.push(now);
            if (strikes.length >= limits.liveStrikeLimit) {
              ws.close(1008, 'Live frame bandwidth exceeded');
              return;
            }
          }
          if (!result.ok) {
            ws.send(JSON.stringify({ event: 'error', data: { error: result.error, status: result.status, retryAfterMs: result.retryAfterMs, maxBytes: result.maxBytes } }));
          }
        }
      } catch {
        // Ignore malformed client frames
      }
    });
  });

  return {
    server,
    wss,
    db,
    hub,
    push,
    async close() {
      if (pruneTimer) clearInterval(pruneTimer);
      clearInterval(sweepTimer);
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    },
  };
}
