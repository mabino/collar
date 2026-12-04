// Browser Web Crypto E2EE primitives matching server/crypto.ts and client/collar.mjs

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
  return fp.replace(/(.{4})(?=.)/g, '$1 ');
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

  const privKey = await importPrivateKey(identity);
  const digest = await envelopeDigest(roomId, iv, ciphertext);
  const sigBuf = await crypto.subtle.sign({ name: 'Ed25519' }, privKey, digest);

  return {
    id: randomB64u(12),
    type,
    ciphertext,
    iv,
    senderPubKey: identity.pubKey,
    signature: b64uEncode(new Uint8Array(sigBuf)),
    notify,
  };
}

export async function verifyAndDecrypt({ roomId, roomSecret, envelope }) {
  try {
    const pubKey = await importPublicKey(envelope.senderPubKey);
    const digest = await envelopeDigest(roomId, envelope.iv, envelope.ciphertext);
    const sig = b64uDecode(envelope.signature);
    const valid = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, sig, digest);
    if (!valid) return null;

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
    const senderFingerprint = await computeFingerprint(envelope.senderPubKey);
    return { payload, senderFingerprint, envelope };
  } catch {
    return null;
  }
}

export async function signRoomClose(roomId, identity) {
  const privKey = await importPrivateKey(identity);
  const sigBuf = await crypto.subtle.sign({ name: 'Ed25519' }, privKey, enc.encode(`CLOSE:${roomId}`));
  return b64uEncode(new Uint8Array(sigBuf));
}

export async function signDeviceAccess(identity, statement) {
  const signature = await crypto.subtle.sign('Ed25519', await importPrivateKey(identity), enc.encode(statement));
  return b64uEncode(signature);
}

export async function verifyDeviceAccess(owner, record, roomId) {
  const [version, room, subject, revision, issued, expires, role, id, ...extra] = record.statement.split('|');
  if (extra.length || version !== 'collar-access-v1' || room !== roomId ||
      !/^[\w-]{43}$/.test(subject) || !/^[1-9]\d{0,8}$/.test(revision) ||
      !/^\d{13}$/.test(issued) || !/^(0|\d{13})$/.test(expires) ||
      !['operator', 'revoked'].includes(role) || !/^[\w-]{22}$/.test(id)) return null;
  if (!await crypto.subtle.verify('Ed25519', await importPublicKey(owner), b64uDecode(record.signature),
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
  return `${identity.pubKey}.${ts}.${await signStatement(identity, `collar-auth-v1|${roomId}|${ts}`)}`;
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
  return { id, token, issued, expires: issued + ttlMs, body: { statement, signature: await signStatement(owner, statement) } };
}

/** Body redeeming an invite token for this identity. */
export async function redeemInviteRequest(identity, roomId, token) {
  const ts = String(Date.now());
  const statement = `collar-redeem-v1|${roomId}|${await inviteTokenHash(token)}|${identity.pubKey}|${ts}`;
  return { token, subject: identity.pubKey, ts, signature: await signStatement(identity, statement) };
}

/** Owner-signed statement for the access-mode, invite-revoke and member-remove endpoints. */
export async function ownerStatement(owner, fields) {
  const statement = fields.join('|');
  return { statement, signature: await signStatement(owner, statement) };
}
