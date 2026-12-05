/**
 * Live (session) keys for version-2 rooms.
 *
 * Every envelope in a v2 room carries an Ed25519 and an ML-DSA-65 signature. For live terminal
 * and screen frames the ML-DSA-65 half (3,309 bytes, ~4.4 KB as base64url) can outweigh the frame
 * itself. A host may instead register a short-lived Ed25519 key with one hybrid-signed statement
 *
 *   collar-live-v1|<roomId>|<kid>|<livePub>|<issued ms>|<expires ms>
 *
 * and sign its live frames with that key alone. The binding stays post-quantum (the statement is
 * hybrid-signed by the member's registered keys and viewers re-verify it themselves); only the
 * per-frame signatures are classical, under a key that lives at most LIVE_KEY_MAX_TTL_MS.
 * Live keys are accepted only for `term`/`screen` envelopes, and clients accept them only for
 * host-originated live payload kinds, never for chat, control or remote input.
 */
import { KID_RE } from './pq.js';

export const LIVE_KEY_MAX_TTL_MS = 24 * 60 * 60 * 1000;
const LIVE_KEY_CLOCK_SKEW_MS = 2 * 60 * 1000;
const LIVE_KEYS_PER_ROOM = 256;
const ED_PUB_RE = /^[\w-]{43}$/;

export interface LiveKeyRecord {
  kid: string;
  livePub: string;
  issued: number;
  expires: number;
  signature: string;
  pqSignature: string;
}

export function liveKeyStatement(roomId: string, kid: string, livePub: string, issued: number, expires: number): string {
  return `collar-live-v1|${roomId}|${kid}|${livePub}|${issued}|${expires}`;
}

/** Parses a registration body; null when malformed or outside the allowed time window. */
export function parseLiveKeyBody(body: Record<string, unknown>, now = Date.now()): LiveKeyRecord | null {
  const { kid, livePub, issued, expires, signature, pqSignature } = body;
  if (typeof kid !== 'string' || !KID_RE.test(kid)) return null;
  if (typeof livePub !== 'string' || !ED_PUB_RE.test(livePub)) return null;
  if (typeof signature !== 'string' || typeof pqSignature !== 'string' || pqSignature.length > 4500) return null;
  if (!Number.isSafeInteger(issued) || !Number.isSafeInteger(expires)) return null;
  const i = issued as number;
  const e = expires as number;
  if (Math.abs(now - i) > LIVE_KEY_CLOCK_SKEW_MS || e <= now || e <= i || e - i > LIVE_KEY_MAX_TTL_MS) return null;
  return { kid, livePub, issued: i, expires: e, signature, pqSignature };
}

export class LiveKeyRegistry {
  private readonly rooms = new Map<string, Map<string, LiveKeyRecord>>();

  /** Stores a verified registration. Returns false when the room already holds too many keys. */
  add(roomId: string, rec: LiveKeyRecord, now = Date.now()): boolean {
    let keys = this.rooms.get(roomId);
    if (!keys) {
      keys = new Map();
      this.rooms.set(roomId, keys);
    }
    for (const [pub, k] of keys) if (k.expires <= now) keys.delete(pub);
    const existing = keys.get(rec.livePub);
    // A live key belongs to one member for good: it can never be re-bound to another kid.
    if (existing && existing.kid !== rec.kid) return false;
    if (!existing && keys.size >= LIVE_KEYS_PER_ROOM) return false;
    keys.set(rec.livePub, rec);
    return true;
  }

  /** The unexpired registration for `livePub`, if any. */
  get(roomId: string, livePub: string, now = Date.now()): LiveKeyRecord | null {
    const rec = this.rooms.get(roomId)?.get(livePub);
    return rec && rec.expires > now ? rec : null;
  }

  forgetRoom(roomId: string): void {
    this.rooms.delete(roomId);
  }
}
