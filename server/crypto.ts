import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';

// Ed25519 SPKI DER header for a 32-byte raw public key
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function base64UrlToBuffer(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

export function bufferToBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function computeFingerprint(rawPubKeyBase64Url: string): string {
  const raw = base64UrlToBuffer(rawPubKeyBase64Url);
  if (raw.length !== 32) {
    throw new Error('Invalid Ed25519 public key length (expected 32 bytes)');
  }
  const digest = createHash('sha256').update(raw).digest();
  return bufferToBase64Url(digest.subarray(0, 12)); // 16 base64url chars
}

export function verifyEd25519Signature(
  rawPubKeyBase64Url: string,
  payload: Buffer | Uint8Array,
  signatureBase64Url: string
): boolean {
  try {
    const rawPub = base64UrlToBuffer(rawPubKeyBase64Url);
    const sig = base64UrlToBuffer(signatureBase64Url);
    if (rawPub.length !== 32 || sig.length !== 64) {
      return false;
    }
    const spki = Buffer.concat([ED25519_SPKI_PREFIX, rawPub]);
    const keyObj = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    return cryptoVerify(null, payload, keyObj, sig);
  } catch {
    return false;
  }
}

export function envelopeSigningDigest(roomId: string, iv: string, ciphertext: string): Buffer {
  return createHash('sha256')
    .update(`${roomId}\n${iv}\n${ciphertext}`, 'utf8')
    .digest();
}

export function verifyEnvelopeSignature(params: {
  roomId: string;
  iv: string;
  ciphertext: string;
  senderPubKey: string;
  signature: string;
}): boolean {
  const digest = envelopeSigningDigest(params.roomId, params.iv, params.ciphertext);
  return verifyEd25519Signature(params.senderPubKey, digest, params.signature);
}

export function verifyRoomCloseSignature(
  roomId: string,
  ownerPubKey: string,
  signature: string
): boolean {
  const payload = Buffer.from(`CLOSE:${roomId}`, 'utf8');
  return verifyEd25519Signature(ownerPubKey, payload, signature);
}
