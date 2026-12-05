// Browser Web Crypto E2EE primitives matching server/crypto.ts and client/collar.mjs
import { verifyGrant } from './access-grants.js';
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

// ─── Live frames: binary payloads and session ("live") keys ──────────────────
// See server/live-keys.ts. Only these host-originated kinds may be signed by a live key; chat,
// control and remote input (term_in, screen_input, *_sync) always carry the full hybrid signature.
export const LIVE_HOST_KINDS = /^(term_(start|state|out|end)|screen_(start|state|frame|error|end))$/;
export const LIVE_KEY_TTL_MS = 12 * 60 * 60 * 1000;
const BIN1 = 0x01;

/**
 * Plaintext for a payload. A payload with `bin` (Uint8Array) is sent as bin1 —
 * 0x01, u16 header length, header JSON, raw bytes — instead of base64 inside JSON.
 */
export function encodePayload(payload) {
  if (!(payload && payload.bin instanceof Uint8Array)) return enc.encode(JSON.stringify(payload));
  const { bin, ...header } = payload;
  const h = enc.encode(JSON.stringify(header));
  if (h.length > 0xffff) throw new Error('Payload header too large');
  const out = new Uint8Array(3 + h.length + bin.length);
  out[0] = BIN1;
  out[1] = h.length >> 8;
  out[2] = h.length & 0xff;
  out.set(h, 3);
  out.set(bin, 3 + h.length);
  return out;
}

export function decodePayload(bytes) {
  if (bytes[0] === BIN1) {
    const n = (bytes[1] << 8) | bytes[2];
    const header = JSON.parse(dec.decode(bytes.subarray(3, 3 + n)));
    if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('Bad bin1 header');
    header.bin = bytes.slice(3 + n);
    return header;
  }
  return JSON.parse(dec.decode(bytes));
}

export function liveKeyStatement(roomId, kid, livePub, issued, expires) {
  return `collar-live-v1|${roomId}|${kid}|${livePub}|${issued}|${expires}`;
}

/** A fresh live key for a v2 identity, plus the hybrid-signed body to POST to /live-keys. */
export async function createLiveKey(identity, roomId, ttlMs = LIVE_KEY_TTL_MS) {
  if (identity.version !== 2) throw new Error('Live keys need a version-2 identity');
  const live = await generateEd25519Identity();
  const issued = Date.now();
  const expires = issued + ttlMs;
  const { signature, pqSignature } = await hybridSign(identity, enc.encode(liveKeyStatement(roomId, identity.kid, live.pubKey, issued, expires)));
  return {
    liveKey: { pubKey: live.pubKey, privSeed: live.privSeed, expires },
    body: { kid: identity.kid, livePub: live.pubKey, issued, expires, signature, pqSignature },
  };
}

/** Checks a live-key record from the relay against the member's own keys { ed, pq }. */
export async function verifyLiveKey(rec, roomId, keys, now = Date.now()) {
  if (!rec || !keys || typeof rec.kid !== 'string' || typeof rec.livePub !== 'string') return false;
  if (!Number.isSafeInteger(rec.issued) || !Number.isSafeInteger(rec.expires)) return false;
  if (rec.expires <= now || rec.expires <= rec.issued || rec.expires - rec.issued > 24 * 60 * 60 * 1000) return false;
  return verifyHybrid(keys, enc.encode(liveKeyStatement(roomId, rec.kid, rec.livePub, rec.issued, rec.expires)), rec.signature, rec.pqSignature);
}

/**
 * Encrypts and signs a payload. With `liveKey` (v2 identities, term/screen only) the envelope is
 * signed by that session key alone; `bulk` marks term_out/screen_frame for viewer-only delivery.
 */
export async function encryptAndSign({ roomId, roomSecret, identity, payload, type = 'msg', notify = false, liveKey = null, bulk = false }) {
  if (liveKey && (identity.version !== 2 || (type !== 'term' && type !== 'screen') || !LIVE_HOST_KINDS.test(String(payload?.kind || '')))) {
    throw new Error('Live keys only sign host term/screen frames in version-2 rooms');
  }
  const signer = liveKey || identity;
  const aesKey = await deriveRoomKey(roomSecret, roomId);
  const ivBytes = new Uint8Array(12);
  crypto.getRandomValues(ivBytes);
  const iv = b64uEncode(ivBytes);
  const aad = enc.encode(`${roomId}:${signer.pubKey}:${iv}`);

  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ivBytes, additionalData: aad, tagLength: 128 },
    aesKey,
    encodePayload(payload)
  );
  const ciphertext = b64uEncode(new Uint8Array(cipherBuf));

  const digest = await envelopeDigest(roomId, iv, ciphertext);
  const { signature, pqSignature } = liveKey
    ? { signature: b64uEncode(new Uint8Array(await crypto.subtle.sign('Ed25519', await importPrivateKey(liveKey), digest))) }
    : await hybridSign(identity, digest);

  return {
    id: randomB64u(12),
    type,
    ciphertext,
    iv,
    senderPubKey: signer.pubKey,
    signature,
    ...(identity.version === 2 ? { senderKid: identity.kid, ...(liveKey ? {} : { pqSignature }) } : {}),
    ...(bulk ? { bulk: true } : {}),
    notify,
  };
}

/**
 * Verifies and decrypts an envelope. In v2 rooms (`v2Room`) the envelope must name its
 * sender's kid and carry an ML-DSA-65 signature; `resolveKeys(kid)` returns that kid's
 * { ed, pq } keys, already checked against the kid hash.
 */
export async function verifyAndDecrypt({ roomId, roomSecret, envelope, v2Room = false, resolveKeys = null, resolveLiveKey = null }) {
  try {
    const pubKey = await importPublicKey(envelope.senderPubKey);
    const digest = await envelopeDigest(roomId, envelope.iv, envelope.ciphertext);
    const sig = b64uDecode(envelope.signature);
    const valid = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, sig, digest);
    if (!valid) return null;
    let senderKid = null;
    let viaLiveKey = false;
    if (v2Room) {
      if (!isV2Fingerprint(envelope.senderKid) || !resolveKeys) return null;
      const keys = await resolveKeys(envelope.senderKid);
      if (!keys) return null;
      if (typeof envelope.pqSignature === 'string') {
        if (keys.ed !== envelope.senderPubKey || !verifyMlDsa(keys.pq, digest, envelope.pqSignature)) return null;
      } else {
        // Live-key frame: the Ed25519 signature above is by a session key the member bound to
        // their kid with a hybrid-signed statement, which is checked here (never trusted from the relay).
        if ((envelope.type !== 'term' && envelope.type !== 'screen') || !resolveLiveKey) return null;
        const rec = await resolveLiveKey(envelope.senderPubKey);
        if (!rec || rec.kid !== envelope.senderKid || rec.livePub !== envelope.senderPubKey) return null;
        if (!(await verifyLiveKey(rec, roomId, keys))) return null;
        viaLiveKey = true;
      }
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
    const payload = decodePayload(new Uint8Array(plainBuf));
    if (viaLiveKey && !LIVE_HOST_KINDS.test(String(payload?.kind || ''))) return null;
    const senderFingerprint = senderKid || await computeFingerprint(envelope.senderPubKey);
    // senderId: the subject other statements use for this sender (kid in v2, Ed25519 key in v1).
    return { payload, senderFingerprint, senderId: senderKid || envelope.senderPubKey, envelope, viaLiveKey };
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
  return verifyGrant(owner, record, roomId, async (signer, row) => {
    const bytes = enc.encode(row.statement);
    if (typeof signer === 'object') return verifyHybrid(signer, bytes, row.signature, row.pqSignature);
    return crypto.subtle.verify('Ed25519', await importPublicKey(signer), b64uDecode(row.signature), bytes);
  }, kidFor);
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

export async function signAccessGrant(identity, fields) {
  const body = await ownerStatement(identity, fields);
  if (fields[6] !== 'coowner') return body;
  const control = [...fields];
  control[6] = 'operator';
  const proof = await ownerStatement(identity, control);
  return { ...body, controlSignature: proof.signature, controlPqSignature: proof.pqSignature };
}

// Bind a co-owner's admin action to this particular grant, including across revocation/re-promotion.
export async function adminAction(identity, roomId, grantId, statement) {
  const sig = await hybridSign(identity, enc.encode(`collar-admin-v1|${roomId}|${grantId}|${statement}`));
  return { actor: identityId(identity), statement, ...sig };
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
