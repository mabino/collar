// Browser Web Crypto E2EE primitives matching server/crypto.ts and client/collar.mjs
import { ml_dsa65 } from './vendor/mldsa.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64uEncode(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64uDecode(str) {
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (norm.length % 4)) % 4;
  const bin = atob(norm + '='.repeat(pad));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomB64u(len) {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return b64uEncode(buf);
}

export function formatFingerprint(fp) {
  // Version-2 kids are 43 characters; show the first 20, grouped, for comparing by eye.
  const shown = fp.length > 16 ? fp.slice(0, 20) : fp;
  return shown.replace(/(.{4})(?=.)/g, '$1 ') + (fp.length > 16 ? ' …' : '');
}

export async function computeFingerprint(rawPubB64u) {
  const raw = b64uDecode(rawPubB64u);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  return b64uEncode(digest.subarray(0, 12));
}

export async function generateEd25519Identity() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const pubKey = jwk.x;
  const privSeed = jwk.d;
  const fingerprint = await computeFingerprint(pubKey);
  return { pubKey, privSeed, fingerprint };
}

async function importPrivateKey(identity) {
  return crypto.subtle.importKey(
    'jwk',
    {
      kty: 'OKP',
      crv: 'Ed25519',
      d: identity.privSeed,
      x: identity.pubKey,
      ext: true,
    },
    { name: 'Ed25519' },
    false,
    ['sign']
  );
}

async function importPublicKey(rawPubB64u) {
  const raw = b64uDecode(rawPubB64u);
  return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
}

async function deriveRoomKey(roomSecretB64u, roomId) {
  const ikm = b64uDecode(roomSecretB64u);
  const baseKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`collar-room-v1:${roomId}`),
      info: enc.encode('aes-256-gcm'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function envelopeDigest(roomId, iv, ciphertext) {
  return new Uint8Array(
    await crypto.subtle.digest('SHA-256', enc.encode(`${roomId}\n${iv}\n${ciphertext}`))
  );
}

// ─── Version-2 (post-quantum hybrid) identities ──────────────────────────────
// Ed25519 + ML-DSA-65 (FIPS 204). The kid = SHA-256("collar-kid-v2" || ed25519 || ml-dsa-65)
// names the pair; every v2 signature carries both halves and both must verify.

const PQ_PUB_LEN = 1952;
const PQ_SIG_LEN = 3309;
const pqSecrets = new Map(); // pqSeed -> expanded ML-DSA-65 secret key

/** True for a 43-character v2 kid (v1 fingerprints are 16 characters). */
export function isV2Fingerprint(fp) {
  return typeof fp === 'string' && /^[\w-]{43}$/.test(fp);
}

export async function kidFor(edPubB64u, pqPubB64u) {
  const ed = b64uDecode(edPubB64u);
  const pq = b64uDecode(pqPubB64u);
  if (ed.length !== 32 || pq.length !== PQ_PUB_LEN) throw new Error('Invalid v2 public keys');
  const label = enc.encode('collar-kid-v2');
  const buf = new Uint8Array(label.length + ed.length + pq.length);
  buf.set(label, 0);
  buf.set(ed, label.length);
  buf.set(pq, label.length + ed.length);
  return b64uEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
}

/** Adds an ML-DSA-65 key (from a 32-byte seed) to an Ed25519 identity. */
export async function upgradeIdentity(identity, pqSeed = randomB64u(32)) {
  const { publicKey, secretKey } = ml_dsa65.keygen(b64uDecode(pqSeed));
  pqSecrets.set(pqSeed, secretKey);
  const pqPub = b64uEncode(publicKey);
  const kid = await kidFor(identity.pubKey, pqPub);
  return { version: 2, pubKey: identity.pubKey, privSeed: identity.privSeed, pqSeed, pqPub, kid, fingerprint: kid };
}

export async function generateIdentity({ v2 = false } = {}) {
  const base = await generateEd25519Identity();
  return v2 ? upgradeIdentity(base) : base;
}

/** The id other parties use for this identity: the kid (v2) or the Ed25519 key (v1). */
export function identityId(identity) {
  return identity.version === 2 ? identity.kid : identity.pubKey;
}

function pqSecret(identity) {
  let sk = pqSecrets.get(identity.pqSeed);
  if (!sk) {
    sk = ml_dsa65.keygen(b64uDecode(identity.pqSeed)).secretKey;
    pqSecrets.set(identity.pqSeed, sk);
  }
  return sk;
}

export function verifyMlDsa(pqPubB64u, bytes, sigB64u) {
  try {
    const sig = b64uDecode(sigB64u);
    const pub = b64uDecode(pqPubB64u);
    return sig.length === PQ_SIG_LEN && pub.length === PQ_PUB_LEN && ml_dsa65.verify(sig, bytes, pub);
  } catch {
    return false;
  }
}

/** Signs bytes: { signature } for v1 identities, { signature, pqSignature } for v2. */
export async function hybridSign(identity, bytes) {
  const signature = b64uEncode(new Uint8Array(await crypto.subtle.sign('Ed25519', await importPrivateKey(identity), bytes)));
  if (identity.version !== 2) return { signature };
  return { signature, pqSignature: b64uEncode(ml_dsa65.sign(bytes, pqSecret(identity))) };
}

/** Verifies a hybrid signature with keys { ed, pq } (both halves required). */
export async function verifyHybrid(keys, bytes, signature, pqSignature) {
  if (typeof signature !== 'string' || typeof pqSignature !== 'string') return false;
  try {
    const ok = await crypto.subtle.verify('Ed25519', await importPublicKey(keys.ed), b64uDecode(signature), bytes);
    return ok && verifyMlDsa(keys.pq, bytes, pqSignature);
  } catch {
    return false;
  }
}

/** Self-signed registration of a v2 identity's public keys with the relay. */
export async function keyRegistrationBody(identity, roomId) {
  const ts = String(Date.now());
  const sig = await hybridSign(identity, enc.encode(`collar-key-v2|${roomId}|${identity.kid}|${ts}`));
  return { ed: identity.pubKey, pq: identity.pqPub, ts, ...sig };
}

export async function encryptAndSign({ roomId, roomSecret, identity, payload, type = 'msg', notify = false }) {
  const aesKey = await deriveRoomKey(roomSecret, roomId);
  const ivBytes = new Uint8Array(12);
  crypto.getRandomValues(ivBytes);
  const iv = b64uEncode(ivBytes);
  const aad = enc.encode(`${roomId}:${identity.pubKey}:${iv}`);

  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ivBytes, additionalData: aad, tagLength: 128 },
    aesKey,
    enc.encode(JSON.stringify(payload))
  );
  const ciphertext = b64uEncode(new Uint8Array(cipherBuf));

  const digest = await envelopeDigest(roomId, iv, ciphertext);
  const { signature, pqSignature } = await hybridSign(identity, digest);

  return {
    id: randomB64u(12),
    type,
    ciphertext,
    iv,
    senderPubKey: identity.pubKey,
    signature,
    ...(identity.version === 2 ? { senderKid: identity.kid, pqSignature } : {}),
    notify,
  };
}

/**
 * Verifies and decrypts an envelope. In v2 rooms (`v2Room`) the envelope must name its
 * sender's kid and carry an ML-DSA-65 signature; `resolveKeys(kid)` returns that kid's
 * { ed, pq } keys, already checked against the kid hash.
 */
export async function verifyAndDecrypt({ roomId, roomSecret, envelope, v2Room = false, resolveKeys = null }) {
  try {
    const pubKey = await importPublicKey(envelope.senderPubKey);
    const digest = await envelopeDigest(roomId, envelope.iv, envelope.ciphertext);
    const sig = b64uDecode(envelope.signature);
    const valid = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, sig, digest);
    if (!valid) return null;
    let senderKid = null;
    if (v2Room) {
      if (!isV2Fingerprint(envelope.senderKid) || typeof envelope.pqSignature !== 'string' || !resolveKeys) return null;
      const keys = await resolveKeys(envelope.senderKid);
      if (!keys || keys.ed !== envelope.senderPubKey || !verifyMlDsa(keys.pq, digest, envelope.pqSignature)) return null;
      senderKid = envelope.senderKid;
    }

    const aesKey = await deriveRoomKey(roomSecret, roomId);
    const ivBytes = b64uDecode(envelope.iv);
    const cipherBytes = b64uDecode(envelope.ciphertext);
    const aad = enc.encode(`${roomId}:${envelope.senderPubKey}:${envelope.iv}`);

    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes, additionalData: aad, tagLength: 128 },
      aesKey,
      cipherBytes
    );
    const payload = JSON.parse(dec.decode(plainBuf));
    const senderFingerprint = senderKid || await computeFingerprint(envelope.senderPubKey);
    // senderId: the subject other statements use for this sender (kid in v2, Ed25519 key in v1).
    return { payload, senderFingerprint, senderId: senderKid || envelope.senderPubKey, envelope };
  } catch {
    return null;
  }
}

export async function signRoomClose(roomId, identity) {
  return (await hybridSign(identity, enc.encode(`CLOSE:${roomId}`))).signature;
}

/** Body for /close: { signature } (v1) or { signature, pqSignature } (v2). */
export async function roomCloseBody(roomId, identity) {
  return hybridSign(identity, enc.encode(`CLOSE:${roomId}`));
}

export async function signDeviceAccess(identity, statement) {
  const signature = await crypto.subtle.sign('Ed25519', await importPrivateKey(identity), enc.encode(statement));
  return b64uEncode(signature);
}

/** `owner` is the owner's Ed25519 key (v1 rooms) or { ed, pq } keys (v2 rooms). */
export async function verifyDeviceAccess(owner, record, roomId) {
  const [version, room, subject, revision, issued, expires, role, id, ...extra] = record.statement.split('|');
  if (extra.length || version !== 'collar-access-v1' || room !== roomId ||
      !/^[\w-]{43}$/.test(subject) || !/^[1-9]\d{0,8}$/.test(revision) ||
      !/^\d{13}$/.test(issued) || !/^(0|\d{13})$/.test(expires) ||
      !['operator', 'revoked'].includes(role) || !/^[\w-]{22}$/.test(id)) return null;
  if (typeof owner === 'object' && owner) {
    if (!await verifyHybrid(owner, enc.encode(record.statement), record.signature, record.pqSignature)) return null;
  } else if (!await crypto.subtle.verify('Ed25519', await importPublicKey(owner), b64uDecode(record.signature),
      enc.encode(record.statement))) return null;
  return { subject, revision: Number(revision), issued: Number(issued), expires: Number(expires), role, id };
}

export async function pairingCode(roomId, subject, request) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(['collar-request-v1', roomId, subject, request].join('|')));
  return Array.from(new Uint8Array(bytes).slice(0, 5), b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

// ─── Invites & membership ────────────────────────────────────────────────────

/** Sign an arbitrary '|'-separated statement with this identity's Ed25519 key. */
export async function signStatement(identity, statement) {
  return signDeviceAccess(identity, statement);
}

/** `X-Collar-Auth` value proving this key, fresh for two minutes. */
export async function authToken(identity, roomId) {
  const ts = String(Date.now());
  const { signature, pqSignature } = await hybridSign(identity, enc.encode(`collar-auth-v1|${roomId}|${ts}`));
  return identity.version === 2
    ? `${identity.kid}.${ts}.${signature}.${pqSignature}`
    : `${identity.pubKey}.${ts}.${signature}`;
}

export async function inviteTokenHash(token) {
  return b64uEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(token))));
}

/** Owner-signed request creating a single-use invite. Returns the token and request body. */
export async function createInviteRequest(owner, roomId, ttlMs) {
  const token = randomB64u(24);
  const id = randomB64u(16);
  const issued = Date.now();
  const statement = ['collar-invite-v1', roomId, id, await inviteTokenHash(token), issued, issued + ttlMs].join('|');
  return { id, token, issued, expires: issued + ttlMs, body: await ownerStatement(owner, statement.split('|')) };
}

/** Body redeeming an invite token for this identity. */
export async function redeemInviteRequest(identity, roomId, token) {
  const ts = String(Date.now());
  const subject = identityId(identity);
  const statement = `collar-redeem-v1|${roomId}|${await inviteTokenHash(token)}|${subject}|${ts}`;
  const sig = await hybridSign(identity, enc.encode(statement));
  return { token, subject, ts, ...sig, ...(identity.version === 2 ? { ed: identity.pubKey, pq: identity.pqPub } : {}) };
}

/** Owner-signed statement for the access-mode, invite-revoke and member-remove endpoints. */
export async function ownerStatement(owner, fields) {
  const statement = fields.join('|');
  return { statement, ...(await hybridSign(owner, enc.encode(statement))) };
}

// ─── Owner invites ───────────────────────────────────────────────────────────
// The owner keys travel to a new owner device as AES-256-GCM ciphertext stored with a
// single-use invite. The key exists only in the invite link's fragment, so the relay
// holds ciphertext it cannot open, and deletes it when the invite is claimed.

function bundleAad(roomId, inviteId) {
  return enc.encode(`collar-owner-bundle-v1|${roomId}|${inviteId}`);
}

export async function sealOwnerBundle(roomId, inviteId, data) {
  const keyBytes = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: bundleAad(roomId, inviteId) },
    key, enc.encode(JSON.stringify(data))));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return { key: b64uEncode(keyBytes), bundle: b64uEncode(out) };
}

export async function openOwnerBundle(roomId, inviteId, keyB64u, bundleB64u) {
  const raw = b64uDecode(bundleB64u);
  const key = await crypto.subtle.importKey('raw', b64uDecode(keyB64u), 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: bundleAad(roomId, inviteId) },
    key, raw.subarray(12));
  return JSON.parse(dec.decode(plain));
}
