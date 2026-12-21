import { createHash } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { CollarDB, RoomRecord } from './db.js';
import { coownerGrant, verifyAdminAction } from './device-access.js';
import { verifyEd25519Signature } from './crypto.js';
import { getKeys, isV2, kidFor, ownerId, registerKeys, validKeyPair, verifyHybrid, verifySubjectStatement } from './pq.js';

// Single-use invites and room membership.
//
// A room is 'open' (the guest link alone admits anyone, as before) or 'invite'
// (only the owner and admitted members may read or post). Every state change is
// a '|'-separated statement signed with Ed25519: owner actions with the room
// owner key, a member's own actions (redeem, relinquish, request auth) with that
// member's key. The relay never learns names: it sees only public keys.

const FRESH_MS = 120_000;
const MAX_INVITE_MS = 30 * 24 * 3600_000;
const MAX_KEEP = 64;
const KEY_RE = /^[\w-]{43}$/;
const ID_RE = /^[\w-]{22}$/;
const SIG_RE = /^[\w-]{86}$/;
const TS_RE = /^\d{13}$/;

export type AccessMode = 'open' | 'invite';

export interface InviteRecord {
  id: string;
  issuedAt: number;
  expiresAt: number;
  usedAt: number | null;
  usedBy: string | null;
  revokedAt: number | null;
}

export function isValidKey(subject: unknown): subject is string {
  return typeof subject === 'string' && KEY_RE.test(subject) &&
    Buffer.from(subject, 'base64url').toString('base64url') === subject;
}

export function hashInviteToken(token: string): string {
  return createHash('sha256').update(token).digest('base64url');
}

function fresh(ts: string, now = Date.now()): boolean {
  return TS_RE.test(ts) && Math.abs(now - Number(ts)) <= FRESH_MS;
}

function ownerSigned(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): boolean {
  const { statement } = body;
  return typeof statement === 'string' && statement.length <= 4096 &&
    verifyAdminAction(db, room, body, statement);
}

export function accessMode(room: RoomRecord): AccessMode {
  return (room as RoomRecord & { access_mode?: AccessMode }).access_mode === 'invite' ? 'invite' : 'open';
}

/**
 * Reads the caller's key from `X-Collar-Auth` (or `?auth=` for WebSocket/SSE, which
 * cannot set headers). v1: `<ed25519 key>.<ts>.<sig>`; v2: `<kid>.<ts>.<ed sig>.<ml-dsa sig>`,
 * both over "collar-auth-v1|room|ts". Returns the verified subject, or null.
 */
export function authenticate(db: CollarDB, room: RoomRecord, req: IncomingMessage, url: URL): string | null {
  const header = req.headers['x-collar-auth'];
  const raw = (Array.isArray(header) ? header[0] : header) || url.searchParams.get('auth') || '';
  if (raw.length > 6000) return null;
  const [subject, ts, sig, pqSig, ...extra] = raw.split('.');
  if (extra.length || !isValidKey(subject) || !fresh(ts ?? '') || !SIG_RE.test(sig ?? '')) return null;
  const message = Buffer.from(`collar-auth-v1|${room.id}|${ts}`);
  if (isV2(room)) {
    const keys = getKeys(db, room, subject);
    return keys && verifyHybrid(keys, message, sig, pqSig) ? subject : null;
  }
  return pqSig === undefined && verifyEd25519Signature(subject, message, sig) ? subject : null;
}

export function isMember(db: CollarDB, room: RoomRecord, subject: string | null): boolean {
  if (accessMode(room) === 'open') return true;
  if (!subject) return false;
  if (subject === ownerId(room)) return true;
  return Boolean(db.db.prepare('SELECT 1 FROM room_members WHERE room_id = ? AND subject = ?').get(room.id, subject));
}

const seenWrites = new Map<string, number>();
/** Remember a key seen in the room, at most once a minute per key. */
export function noteSeen(db: CollarDB, roomId: string, subject: string | null): void {
  if (!subject || !isValidKey(subject)) return;
  const key = `${roomId}|${subject}`;
  const now = Date.now();
  if (now - (seenWrites.get(key) ?? 0) < 60_000) return;
  seenWrites.set(key, now);
  if (seenWrites.size > 20_000) seenWrites.clear();
  try {
    db.db.prepare(`INSERT INTO room_seen (room_id, subject, last_seen) VALUES (?, ?, ?)
      ON CONFLICT(room_id, subject) DO UPDATE SET last_seen = excluded.last_seen`).run(roomId, subject, now);
  } catch {
    // Room may have been pruned concurrently.
  }
}

/** Owner creates an invite: collar-invite-v1|room|inviteId|tokenHash|issued|expires */
export function createInvite(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): number {
  if (!ownerSigned(db, room, body)) return 403;
  const f = String(body.statement).split('|');
  const [version, roomId, id, tokenHash, issued, expires] = f;
  if (f.length !== 6 || version !== 'collar-invite-v1' || roomId !== room.id || !ID_RE.test(id) ||
      !/^[\w-]{43}$/.test(tokenHash) || !fresh(issued) || !TS_RE.test(expires) ||
      Number(expires) <= Number(issued) || Number(expires) - Number(issued) > MAX_INVITE_MS) return 400;
  const pending = db.db.prepare(`SELECT COUNT(*) AS n FROM room_invites WHERE room_id = ? AND used_at IS NULL
    AND revoked_at IS NULL AND expires_at > ?`).get(room.id, Date.now()) as { n: number };
  if (pending.n >= 100) return 429;
  // Owner invites carry the owner keys as ciphertext (the key is only in the link fragment).
  const bundle = body.ownerBundle;
  if (bundle !== undefined && body.actor !== undefined) return 403;
  if (bundle !== undefined && (typeof bundle !== 'string' || !/^[\w-]{40,16000}$/.test(bundle))) return 400;
  try {
    db.db.prepare(`INSERT INTO room_invites (room_id, id, token_hash, issued_at, expires_at, kind, owner_bundle) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(room.id, id, tokenHash, Number(issued), Number(expires), bundle ? 'owner' : 'member', bundle ?? null);
  } catch {
    return 409;
  }
  return 201;
}

/** Owner revokes an unused invite: collar-invite-revoke-v1|room|inviteId|ts */
export function revokeInvite(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): number {
  if (!ownerSigned(db, room, body)) return 403;
  const f = String(body.statement).split('|');
  const [version, roomId, id, ts] = f;
  if (f.length !== 4 || version !== 'collar-invite-revoke-v1' || roomId !== room.id || !ID_RE.test(id) || !fresh(ts)) return 400;
  db.db.prepare('UPDATE room_invites SET revoked_at = ?, owner_bundle = NULL WHERE room_id = ? AND id = ? AND used_at IS NULL AND revoked_at IS NULL')
    .run(Date.now(), room.id, id);
  return 200;
}

/**
 * A new device redeems an invite once. Body: { token, subject, ts, signature } where the
 * subject signs collar-redeem-v1|room|sha256(token)|subject|ts. Redeeming again with the
 * same key is idempotent, so a retried request does not lock the device out.
 */
export function redeemInvite(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): { status: number; error?: string } {
  const { token, subject, ts, signature } = body;
  if (typeof token !== 'string' || !/^[\w-]{22,64}$/.test(token) || !isValidKey(subject) ||
      typeof ts !== 'string' || !fresh(ts) || typeof signature !== 'string' || !SIG_RE.test(signature)) {
    return { status: 400, error: 'Invalid invite request' };
  }
  const tokenHash = hashInviteToken(token);
  const message = Buffer.from(`collar-redeem-v1|${room.id}|${tokenHash}|${subject}|${ts}`);
  if (isV2(room)) {
    // v2: the redeemer sends both public keys; the subject must be their kid.
    if (!validKeyPair(body.ed, body.pq) || kidFor(body.ed, body.pq as string) !== subject ||
        !verifyHybrid({ ed: body.ed, pq: body.pq as string }, message, signature, body.pqSignature)) {
      return { status: 403, error: 'Invalid signature' };
    }
  } else if (!verifyEd25519Signature(subject, message, signature)) {
    return { status: 403, error: 'Invalid signature' };
  }
  return db.db.transaction(() => {
    const invite = db.db.prepare('SELECT * FROM room_invites WHERE room_id = ? AND token_hash = ?').get(room.id, tokenHash) as
      { id: string; expires_at: number; used_at: number | null; used_by: string | null; revoked_at: number | null; kind: string } | undefined;
    if (!invite) return { status: 404, error: 'This invite does not exist. Ask the room owner for a new one.' };
    if (invite.kind === 'owner') return { status: 409, error: 'This is an owner invite. Open it in a browser to add an owner device.' };
    if (invite.used_at !== null) {
      return invite.used_by === subject
        ? { status: 200 }
        : { status: 410, error: 'This invite was already used. Ask the room owner for a new one.' };
    }
    if (invite.revoked_at !== null) return { status: 410, error: 'This invite was revoked. Ask the room owner for a new one.' };
    if (invite.expires_at <= Date.now()) return { status: 410, error: 'This invite has expired. Ask the room owner for a new one.' };
    const now = Date.now();
    if (isV2(room)) registerKeys(db, room.id, body.ed as string, body.pq as string);
    db.db.prepare('UPDATE room_invites SET used_at = ?, used_by = ? WHERE room_id = ? AND id = ?').run(now, subject, room.id, invite.id);
    db.db.prepare(`INSERT INTO room_members (room_id, subject, invite_id, admitted_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(room_id, subject) DO NOTHING`).run(room.id, subject, invite.id, now);
    return { status: 201 };
  })();
}

/**
 * A new owner device claims an owner invite: possession of the token is the credential (the
 * bundle is useless without the key in the link fragment). Returns the bundle exactly once,
 * then deletes it.
 */
export function claimOwnerInvite(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): { status: number; error?: string; bundle?: string; inviteId?: string } {
  const { token } = body;
  if (typeof token !== 'string' || !/^[\w-]{22,64}$/.test(token)) return { status: 400, error: 'Invalid invite request' };
  const tokenHash = hashInviteToken(token);
  return db.db.transaction(() => {
    const invite = db.db.prepare('SELECT * FROM room_invites WHERE room_id = ? AND token_hash = ?').get(room.id, tokenHash) as
      { id: string; expires_at: number; used_at: number | null; revoked_at: number | null; kind: string; owner_bundle: string | null } | undefined;
    if (!invite || invite.kind !== 'owner') return { status: 404, error: 'This owner invite does not exist. Ask the owner for a new one.' };
    if (invite.used_at !== null || !invite.owner_bundle) return { status: 410, error: 'This owner invite was already used. Ask the owner for a new one.' };
    if (invite.revoked_at !== null) return { status: 410, error: 'This owner invite was revoked. Ask the owner for a new one.' };
    if (invite.expires_at <= Date.now()) return { status: 410, error: 'This owner invite has expired. Ask the owner for a new one.' };
    db.db.prepare("UPDATE room_invites SET used_at = ?, used_by = 'owner-device', owner_bundle = NULL WHERE room_id = ? AND id = ?")
      .run(Date.now(), room.id, invite.id);
    return { status: 200, bundle: invite.owner_bundle, inviteId: invite.id };
  })();
}

/**
 * Owner switches the room mode: collar-mode-v1|room|open|invite|ts|keep1,keep2,...
 * Switching to 'invite' admits the listed keys; everyone else loses access.
 */
export function setAccessMode(db: CollarDB, room: RoomRecord, body: Record<string, unknown>, requireInvites = false): { status: number; mode?: AccessMode } {
  if (!ownerSigned(db, room, body)) return { status: 403 };
  const f = String(body.statement).split('|');
  const [version, roomId, mode, ts, keepRaw] = f;
  const keep = keepRaw ? keepRaw.split(',') : [];
  const changedAt = (room as RoomRecord & { access_mode_changed_at?: number }).access_mode_changed_at ?? 0;
  if (f.length !== 5 || version !== 'collar-mode-v1' || roomId !== room.id || (mode !== 'open' && mode !== 'invite') ||
      !fresh(ts) || Number(ts) <= changedAt || keep.length > MAX_KEEP || !keep.every(isValidKey)) return { status: 400 };
  if (requireInvites && mode === 'open') return { status: 403 };
  db.db.transaction(() => {
    db.db.prepare('UPDATE rooms SET access_mode = ?, access_mode_changed_at = ? WHERE id = ?').run(mode, Number(ts), room.id);
    if (mode === 'invite') {
      const add = db.db.prepare(`INSERT INTO room_members (room_id, subject, invite_id, admitted_at) VALUES (?, ?, NULL, ?)
        ON CONFLICT(room_id, subject) DO NOTHING`);
      for (const subject of keep) if (subject !== ownerId(room)) add.run(room.id, subject, Date.now());
      // Co-owners changing an open room to invite-only cannot evict the other co-owners.
      if (body.actor !== undefined) {
        const holders = db.db.prepare('SELECT subject FROM device_access WHERE room_id = ? AND issuer IS NULL').all(room.id) as { subject: string }[];
        for (const { subject } of holders) if (coownerGrant(db, room, subject)) add.run(room.id, subject, Date.now());
      }
      db.db.prepare(`DELETE FROM device_access WHERE room_id = ? AND subject NOT IN
        (SELECT subject FROM room_members WHERE room_id = ?)`).run(room.id, room.id);
    }
  })();
  return { status: 200, mode };
}

function dropSubject(db: CollarDB, roomId: string, subject: string, leave: boolean): void {
  db.db.transaction(() => {
    db.db.prepare('DELETE FROM device_access WHERE room_id = ? AND subject = ?').run(roomId, subject);
    if (leave) {
      db.db.prepare('DELETE FROM room_members WHERE room_id = ? AND subject = ?').run(roomId, subject);
      db.db.prepare('DELETE FROM room_seen WHERE room_id = ? AND subject = ?').run(roomId, subject);
      db.db.prepare('DELETE FROM push_subscriptions WHERE room_id = ? AND subject = ?').run(roomId, subject);
    }
  })();
}

/** Owner removes a member: collar-member-remove-v1|room|subject|ts */
export function removeMember(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): { status: number; subject?: string } {
  if (!ownerSigned(db, room, body)) return { status: 403 };
  const f = String(body.statement).split('|');
  const [version, roomId, subject, ts] = f;
  if (f.length !== 4 || version !== 'collar-member-remove-v1' || roomId !== room.id || !isValidKey(subject) ||
      subject === ownerId(room) || !fresh(ts)) return { status: 400 };
  if (body.actor !== undefined && coownerGrant(db, room, subject)) return { status: 403 };
  dropSubject(db, room.id, subject, true);
  return { status: 200, subject };
}

/**
 * A device gives up its own access: collar-relinquish-v1|room|subject|control|leave|ts,
 * signed by that device. 'control' drops its operator grant; 'leave' also drops its
 * membership and push subscriptions.
 */
export function relinquish(db: CollarDB, room: RoomRecord, body: Record<string, unknown>): { status: number; subject?: string; scope?: string } {
  const { statement, signature, pqSignature } = body;
  if (typeof statement !== 'string' || statement.length > 400 || typeof signature !== 'string' || !SIG_RE.test(signature)) return { status: 400 };
  const f = statement.split('|');
  const [version, roomId, subject, scope, ts] = f;
  if (f.length !== 5 || version !== 'collar-relinquish-v1' || roomId !== room.id || !isValidKey(subject) ||
      subject === ownerId(room) || (scope !== 'control' && scope !== 'leave') || !fresh(ts)) return { status: 400 };
  if (!verifySubjectStatement(db, room, subject, statement, signature, pqSignature)) return { status: 403 };
  dropSubject(db, room.id, subject, scope === 'leave');
  return { status: 200, subject, scope };
}

/** Owner view: invites, members and recently seen keys (for the keep list). */
export function readAccess(db: CollarDB, room: RoomRecord) {
  const invites = (db.db.prepare(`SELECT id, issued_at, expires_at, used_at, used_by, revoked_at, kind FROM room_invites
    WHERE room_id = ? ORDER BY issued_at DESC LIMIT 200`).all(room.id) as Array<Record<string, number | string | null>>)
    .map((r) => ({ id: r.id, issuedAt: r.issued_at, expiresAt: r.expires_at, usedAt: r.used_at, usedBy: r.used_by, revokedAt: r.revoked_at, kind: r.kind }));
  const members = (db.db.prepare('SELECT subject, invite_id, admitted_at FROM room_members WHERE room_id = ? ORDER BY admitted_at')
    .all(room.id) as Array<{ subject: string; invite_id: string | null; admitted_at: number }>)
    .map((r) => ({ subject: r.subject, inviteId: r.invite_id, admittedAt: r.admitted_at }));
  const seen = (db.db.prepare(`SELECT subject, last_seen FROM room_seen WHERE room_id = ? AND subject != ?
    ORDER BY last_seen DESC LIMIT ?`).all(room.id, ownerId(room), MAX_KEEP) as Array<{ subject: string; last_seen: number }>)
    .map((r) => ({ subject: r.subject, lastSeen: r.last_seen }));
  const operators = (db.db.prepare('SELECT subject FROM device_access WHERE room_id = ?').all(room.id) as Array<{ subject: string }>)
    .map((r) => r.subject);
  return { accessMode: accessMode(room), invites, members, seen, operators };
}
