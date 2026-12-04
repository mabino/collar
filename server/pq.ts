import { createHash } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { CollarDB, RoomRecord } from './db.js';
import { base64UrlToBuffer, bufferToBase64Url, verifyEd25519Signature } from './crypto.js';

// Version-2 (post-quantum hybrid) identities.
//
// A v2 identity is an Ed25519 key plus an ML-DSA-65 (FIPS 204) key. It is named by its
// kid = base64url(SHA-256("collar-kid-v2" || ed25519 public key || ML-DSA-65 public key)),
// which links pin and statements use as the subject. Every v2 signature is a pair and both
// halves must verify, so forging one needs both Ed25519 and ML-DSA-65 broken.

export const KID_RE = /^[\w-]{43}$/;
const ED_RE = /^[\w-]{43}$/;
const PQ_PUB_LEN = 1952;
const PQ_SIG_LEN = 3309;

export interface KeyRecord {
  kid: string;
  ed: string;
  pq: string;
}

export function kidFor(edPub: string, pqPub: string): string {
  const ed = base64UrlToBuffer(edPub);
  const pq = base64UrlToBuffer(pqPub);
  if (ed.length !== 32 || pq.length !== PQ_PUB_LEN) throw new Error('Invalid v2 public keys');
  return bufferToBase64Url(createHash('sha256').update('collar-kid-v2').update(ed).update(pq).digest());
}

export function validKeyPair(edPub: unknown, pqPub: unknown): edPub is string {
  if (typeof edPub !== 'string' || typeof pqPub !== 'string' || !ED_RE.test(edPub) || pqPub.length > 2700) return false;
  try {
    kidFor(edPub, pqPub);
    return true;
  } catch {
    return false;
  }
}

export function verifyMlDsa(pqPub: string, message: Buffer | Uint8Array, signature: string): boolean {
  try {
    const sig = base64UrlToBuffer(signature);
    const pub = base64UrlToBuffer(pqPub);
    if (sig.length !== PQ_SIG_LEN || pub.length !== PQ_PUB_LEN) return false;
    return ml_dsa65.verify(sig, message, pub);
  } catch {
    return false;
  }
}

/** Both halves of a hybrid signature must verify. */
export function verifyHybrid(keys: { ed: string; pq: string }, message: Buffer | Uint8Array, edSig: unknown, pqSig: unknown): boolean {
  return typeof edSig === 'string' && typeof pqSig === 'string' && edSig.length <= 128 && pqSig.length <= 4500 &&
    verifyEd25519Signature(keys.ed, message, edSig) && verifyMlDsa(keys.pq, message, pqSig);
}

export function isV2(room: RoomRecord): boolean {
  return (room as RoomRecord & { key_version?: number }).key_version === 2;
}

/** The room owner's subject id: the kid in v2 rooms, the Ed25519 key in v1 rooms. */
export function ownerId(room: RoomRecord): string {
  return isV2(room) ? room.owner_fingerprint : room.owner_pub_key;
}

export function ownerKeys(room: RoomRecord): KeyRecord {
  return { kid: room.owner_fingerprint, ed: room.owner_pub_key, pq: (room as RoomRecord & { owner_pq_pub?: string }).owner_pq_pub ?? '' };
}

export function getKeys(db: CollarDB, room: RoomRecord, kid: string): KeyRecord | null {
  if (kid === room.owner_fingerprint && isV2(room)) return ownerKeys(room);
  const row = db.db.prepare('SELECT kid, ed_pub, pq_pub FROM room_keys WHERE room_id = ? AND kid = ?').get(room.id, kid) as
    { kid: string; ed_pub: string; pq_pub: string } | undefined;
  return row ? { kid: row.kid, ed: row.ed_pub, pq: row.pq_pub } : null;
}

/** Stores a key pair under its kid. The kid is a hash of both keys, so a write can never replace another key. */
export function registerKeys(db: CollarDB, roomId: string, edPub: string, pqPub: string): string {
  const kid = kidFor(edPub, pqPub);
  db.db.prepare(`INSERT INTO room_keys (room_id, kid, ed_pub, pq_pub, created_at) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(room_id, kid) DO NOTHING`).run(roomId, kid, edPub, pqPub, Date.now());
  return kid;
}

/** Verifies a statement signed by the room owner (hybrid in v2 rooms). */
export function verifyOwnerStatement(room: RoomRecord, message: string, signature: unknown, pqSignature: unknown): boolean {
  if (typeof signature !== 'string' || !/^[\w-]{86}$/.test(signature)) return false;
  if (isV2(room)) return verifyHybrid(ownerKeys(room), Buffer.from(message), signature, pqSignature);
  return verifyEd25519Signature(room.owner_pub_key, Buffer.from(message), signature);
}

/** Verifies a statement signed by `subject` (a kid in v2 rooms, an Ed25519 key in v1 rooms). */
export function verifySubjectStatement(db: CollarDB, room: RoomRecord, subject: string, message: string,
  signature: unknown, pqSignature: unknown): boolean {
  if (typeof signature !== 'string' || !/^[\w-]{86}$/.test(signature)) return false;
  if (isV2(room)) {
    const keys = getKeys(db, room, subject);
    return Boolean(keys) && verifyHybrid(keys!, Buffer.from(message), signature, pqSignature);
  }
  return verifyEd25519Signature(subject, Buffer.from(message), signature);
}
