import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, WebSocket } from 'ws';
import { CollarDB, type MessageEnvelope } from './db.js';
import { RoomHub } from './hub.js';
import { PushService } from './push.js';
import {
  bufferToBase64Url,
  computeFingerprint,
  verifyEnvelopeSignature,
  verifyRoomCloseSignature,
} from './crypto.js';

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

function getRequestOrigin(req: IncomingMessage): string {
  const proto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() || 'http';
  const host =
    (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() ||
    req.headers.host ||
    `localhost:${process.env.PORT || 8787}`;
  return `${proto}://${host}`;
}

export interface CollarAppOptions {
  dbPath?: string;
  basePath?: string;
  createRoomToken?: string;
  createRoomAllowedEmails?: string;
  createRoomEmailHeader?: string;
  roomTtlDays?: number;
}

function normalizeBasePath(raw?: string): string {
  if (!raw) return '';
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed || trimmed === '/') return '';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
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

export function createApp(options: CollarAppOptions = {}): CollarApp {
  const projectRoot = resolveProjectRoot();
  const webDir = path.join(projectRoot, 'web');
  const clientFile = path.join(projectRoot, 'client', 'collar.mjs');
  const agentsMdFile = path.join(projectRoot, 'docs', 'agents.md');
  const assetVersion = (() => {
    const h = createHash('sha256');
    for (const f of ['app.js', 'styles.css', 'crypto.js', 'qr.js']) {
      const p = path.join(webDir, f);
      if (fs.existsSync(p)) h.update(fs.readFileSync(p));
    }
    return h.digest('hex').slice(0, 10);
  })();

  const dbPath =
    options.dbPath ?? path.join(process.env.DATA_DIR || path.join(projectRoot, 'data'), 'collar.sqlite');
  const basePath = normalizeBasePath(options.basePath ?? process.env.BASE_PATH);
  const createRoomToken = (options.createRoomToken ?? process.env.CREATE_ROOM_TOKEN ?? '').trim();
  const allowedEmailsRaw =
    options.createRoomAllowedEmails ?? process.env.CREATE_ROOM_ALLOWED_EMAILS ?? '';
  const allowedEmails = new Set(
    allowedEmailsRaw
      .split(',')
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean)
  );
  const emailHeader = (
    options.createRoomEmailHeader ??
    process.env.CREATE_ROOM_EMAIL_HEADER ??
    'x-auth-email'
  )
    .trim()
    .toLowerCase();
  const roomCreationGated = Boolean(createRoomToken || allowedEmails.size > 0);
  const rawTtlDays = options.roomTtlDays ?? Number(process.env.ROOM_TTL_DAYS || 0);
  const roomTtlDays = Number.isFinite(rawTtlDays) && rawTtlDays > 0 ? rawTtlDays : 0;
  const roomTtlMs = roomTtlDays > 0 ? Math.round(roomTtlDays * 86_400_000) : 0;

  const db = new CollarDB(dbPath);
  const hub = new RoomHub();
  const push = new PushService(db);

  function pruneNow(): void {
    if (roomTtlMs <= 0) return;
    const prunedIds = db.pruneExpiredRooms(roomTtlMs);
    const closedAt = Date.now();
    for (const id of prunedIds) {
      hub.broadcast(id, { event: 'room_closed', data: { roomId: id, closedAt } });
      hub.closeRoomConnections(id);
    }
  }

  pruneNow();
  const pruneTimer =
    roomTtlMs > 0
      ? setInterval(pruneNow, Math.min(3_600_000, Math.max(60_000, Math.floor(roomTtlMs / 4))))
      : null;
  pruneTimer?.unref();

  function getAuthEmail(req: IncomingMessage): string | null {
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
    body: Record<string, unknown>
  ): { ok: true; envelope: MessageEnvelope } | { ok: false; status: number; error: string } {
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
      typeof signature !== 'string'
    ) {
      return { ok: false, status: 400, error: 'Invalid message envelope' };
    }

    if (!verifyEnvelopeSignature({ roomId, iv, ciphertext, senderPubKey, signature })) {
      return { ok: false, status: 403, error: 'Invalid Ed25519 signature' };
    }

    if (type === 'presence' || type === 'term' || type === 'screen') {
      const envelope: MessageEnvelope = {
        seq: 0,
        id,
        roomId,
        type,
        ciphertext,
        iv,
        senderPubKey,
        signature,
        notify: false,
        createdAt: Date.now(),
      };
      hub.broadcast(roomId, { event: type, data: envelope });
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
        notify,
      });
      hub.broadcast(roomId, { event: 'message', data: envelope });
      if (notify) {
        const senderDeviceId =
          typeof body.senderDeviceId === 'string' ? body.senderDeviceId : undefined;
        void push.notifyRoom(
          roomId,
          envelope.id,
          {
            iv: envelope.iv,
            ciphertext: envelope.ciphertext,
            senderPubKey: envelope.senderPubKey,
          },
          senderDeviceId
        );
      }
      return { ok: true, envelope };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Database error';
      if (msg.includes('UNIQUE constraint failed')) {
        return { ok: false, status: 409, error: 'Duplicate message id' };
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

    try {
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
        const closedAt = Date.now();
        hub.broadcast(roomId, { event: 'room_closed', data: { roomId, closedAt } });
        hub.closeRoomConnections(roomId);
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
        const room = db.createRoom(roomId, ownerPubKey, ownerFingerprint, auth.authEmail);
        return sendJson(res, 201, {
          id: room.id,
          ownerPubKey: room.owner_pub_key,
          ownerFingerprint: room.owner_fingerprint,
          createdAt: room.created_at,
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
          return sendJson(res, 200, {
            id: room.id,
            ownerPubKey: room.owner_pub_key,
            ownerFingerprint: room.owner_fingerprint,
            createdAt: room.created_at,
            closed: room.closed_at !== null,
            closedAt: room.closed_at,
          });
        }

        if (method === 'POST' && subPath === '/close') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          if (room.closed_at !== null) return sendJson(res, 200, { ok: true, alreadyClosed: true });

          const body = await readJsonBody(req);
          const signature = body.signature;
          if (typeof signature !== 'string' || !verifyRoomCloseSignature(roomId, room.owner_pub_key, signature)) {
            return sendJson(res, 403, { error: 'Only the room owner can close this room' });
          }

          db.closeRoom(roomId);
          const closedAt = Date.now();
          hub.broadcast(roomId, { event: 'room_closed', data: { roomId, closedAt } });
          hub.closeRoomConnections(roomId);
          return sendJson(res, 200, { ok: true, closedAt });
        }

        if (method === 'GET' && subPath === '/messages') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          if (room.closed_at !== null) return sendJson(res, 410, { error: 'Room is closed' });

          const after = Number(url.searchParams.get('after') || '0') || 0;
          const limit = Number(url.searchParams.get('limit') || '200') || 200;
          const messages = db.getMessages(roomId, after, limit);
          return sendJson(res, 200, { messages });
        }

        if (method === 'POST' && subPath === '/messages') {
          const body = await readJsonBody(req);
          const result = validateAndAcceptMessage(roomId, body);
          if (!result.ok) return sendJson(res, result.status, { error: result.error });
          return sendJson(res, 201, { message: result.envelope });
        }

        if (method === 'GET' && subPath === '/events') {
          const room = db.getRoom(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found' });
          if (room.closed_at !== null) return sendJson(res, 410, { error: 'Room is closed' });

          const after = Number(url.searchParams.get('after') || '0') || 0;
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

          hub.addSSE(roomId, res);
          const keepalive = setInterval(() => {
            if (!res.writableEnded) res.write(`: ping\n\n`);
          }, 25000);
          req.on('close', () => clearInterval(keepalive));
          return;
        }

        if (method === 'POST' && subPath === '/push/subscribe') {
          const room = db.getRoom(roomId);
          if (!room || room.closed_at !== null) return sendJson(res, 404, { error: 'Room not found' });
          const body = await readJsonBody(req);
          const sub = body.subscription as { endpoint?: string; keys?: { p256dh?: string; auth?: string } } | undefined;
          const deviceId = typeof body.deviceId === 'string' ? body.deviceId : 'unknown';
          if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) {
            return sendJson(res, 400, { error: 'Invalid push subscription' });
          }
          db.savePushSubscription({
            roomId,
            deviceId,
            endpoint: sub.endpoint,
            p256dh: sub.keys.p256dh,
            auth: sub.keys.auth,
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

      if (method === 'GET' && pathname === '/agents.md') {
        if (fs.existsSync(agentsMdFile)) {
          const origin = `${getRequestOrigin(req)}${basePath}`;
          const md = fs.readFileSync(agentsMdFile, 'utf8').replaceAll('{{ORIGIN}}', origin);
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
          description: 'End-to-end encrypted messaging for your AI agents',
          start_url: `${basePath}/`,
          scope: `${basePath}/`,
          display: 'standalone',
          background_color: '#0b1120',
          theme_color: '#0f172a',
          icons: [
            {
              src: `${basePath}/icon.svg`,
              sizes: 'any',
              type: 'image/svg+xml',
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
            .replaceAll('{{BASE_PATH}}', basePath)
            .replaceAll('{{ASSET_V}}', assetVersion);
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store, no-cache, must-revalidate',
          });
          res.end(html);
          return;
        }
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
      const msg = err instanceof Error ? err.message : 'Internal server error';
      const status = msg === 'Payload too large' ? 413 : msg === 'Invalid JSON' ? 400 : 500;
      if (!res.headersSent) {
        sendJson(res, status, { error: msg });
      }
    }
  });

  const wss = new WebSocketServer({ server, path: '/ws' });

  wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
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

    const missed = db.getMessages(roomId, after, 500);
    for (const msg of missed) {
      ws.send(JSON.stringify({ event: 'message', data: msg }));
    }

    hub.addWebSocket(roomId, ws);

    ws.on('message', (raw) => {
      try {
        const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (parsed.action === 'send' && parsed.envelope && typeof parsed.envelope === 'object') {
          const result = validateAndAcceptMessage(roomId, parsed.envelope as Record<string, unknown>);
          if (!result.ok) {
            ws.send(JSON.stringify({ event: 'error', data: { error: result.error, status: result.status } }));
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
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    },
  };
}
