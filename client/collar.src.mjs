#!/usr/bin/env node
/**
 * collar.mjs — Zero-dependency E2EE agent client & MCP server for Collar.
 * Requires Node.js 20+.
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
// ML-DSA-65 (FIPS 204) for post-quantum hybrid signatures; bundled into collar.mjs at build time.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { verifyGrant } from '../web/access-grants.js';
import {
  buildHostArgs,
  hostPaths,
  renderLaunchdPlist,
  renderSystemdUnit,
  sanitizeHostSlug,
  validateTmuxSession,
} from './host-service.mjs';
import {
  createLeaderTracker,
  createOscAlertTracker,
  createOscScanner,
  createSyncRateLimiter,
  detectStatelessQueries,
  isTerminalQueryReply,
  trimScrollback,
} from './term-protocol.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chooseHostRuntime, containerSession } from './host-runtime.mjs';
import { findHostAgent, launchHostAgent } from './host-agent.mjs';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

// ─── Base64url & Crypto Helpers ──────────────────────────────────────────────

function b64uEncode(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function b64uDecode(str) {
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (norm.length % 4)) % 4;
  return Buffer.from(norm + '='.repeat(pad), 'base64');
}

// ─── Version-2 (post-quantum hybrid) identities ──────────────────────────────
// Ed25519 + ML-DSA-65; kid = SHA-256("collar-kid-v2" || ed25519 || ml-dsa-65) names the
// pair, and every v2 signature carries both halves.

const PQ_PUB_LEN = 1952;
const PQ_SIG_LEN = 3309;
const pqSecrets = new Map();

function isV2Fingerprint(fp) {
  return typeof fp === 'string' && /^[\w-]{43}$/.test(fp);
}

function isV2Room(state) {
  return isV2Fingerprint(state.ownerFingerprint);
}

function kidFor(edB64u, pqB64u) {
  const ed = b64uDecode(edB64u);
  const pq = b64uDecode(pqB64u);
  if (ed.length !== 32 || pq.length !== PQ_PUB_LEN) throw new Error('Invalid v2 public keys');
  return b64uEncode(createHash('sha256').update('collar-kid-v2').update(ed).update(pq).digest());
}

function upgradeIdentity(identity, pqSeed = b64uEncode(randomBytes(32))) {
  const { publicKey, secretKey } = ml_dsa65.keygen(b64uDecode(pqSeed));
  pqSecrets.set(pqSeed, secretKey);
  const pqPub = b64uEncode(Buffer.from(publicKey));
  const kid = kidFor(identity.pubKey, pqPub);
  return { version: 2, pubKey: identity.pubKey, privSeed: identity.privSeed, pqSeed, pqPub, kid, fingerprint: kid };
}

/** The id others use for this identity: kid (v2) or Ed25519 key (v1). */
function identityId(identity) {
  return identity.version === 2 ? identity.kid : identity.pubKey;
}

function pqSign(identity, bytes) {
  let sk = pqSecrets.get(identity.pqSeed);
  if (!sk) {
    sk = ml_dsa65.keygen(b64uDecode(identity.pqSeed)).secretKey;
    pqSecrets.set(identity.pqSeed, sk);
  }
  return b64uEncode(Buffer.from(ml_dsa65.sign(bytes, sk)));
}

function verifyMlDsa(pqB64u, bytes, sigB64u) {
  try {
    const sig = b64uDecode(sigB64u);
    const pub = b64uDecode(pqB64u);
    return sig.length === PQ_SIG_LEN && pub.length === PQ_PUB_LEN && ml_dsa65.verify(sig, bytes, pub);
  } catch {
    return false;
  }
}

function verifyEd(edB64u, bytes, sigB64u) {
  try {
    const raw = b64uDecode(edB64u);
    const sig = b64uDecode(sigB64u);
    if (raw.length !== 32 || sig.length !== 64) return false;
    return cryptoVerify(null, bytes, createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: 'der', type: 'spki' }), sig);
  } catch {
    return false;
  }
}

/** { signature } (v1) or { signature, pqSignature } (v2) over bytes. */
function hybridSign(identity, bytes) {
  const signature = signText(identity, bytes);
  return identity.version === 2 ? { signature, pqSignature: pqSign(identity, bytes) } : { signature };
}

/** Public keys for a kid: the owner's from room metadata, others from the relay; always hash-checked. */
// Process-lifetime cache, keyed per room. It must never live on `state`: saveState would
// write the Map to disk as {} and every later process would then fail to verify anyone else.
const keyCache = new Map();
async function resolveKeys(state, kid) {
  if (state.identity?.version === 2 && kid === state.identity.kid) return { ed: state.identity.pubKey, pq: state.identity.pqPub };
  const cacheKey = `${state.origin}|${state.roomId}|${kid}`;
  if (!keyCache.has(cacheKey)) {
    keyCache.set(cacheKey, (async () => {
      try {
        const res = await fetch(`${state.origin}/api/rooms/${state.roomId}/keys?kid=${encodeURIComponent(kid)}`, { signal: AbortSignal.timeout(5000) });
        const { keys } = await res.json();
        const k = (keys || []).find((x) => x.kid === kid);
        return k && kidFor(k.ed, k.pq) === kid ? { ed: k.ed, pq: k.pq } : null;
      } catch {
        keyCache.delete(cacheKey);
        return null;
      }
    })());
  }
  return keyCache.get(cacheKey);
}

function generateIdentity(options = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const rawPub = spki.subarray(12, 44);
  const rawSeed = pkcs8.subarray(16, 48);
  const pubKey = b64uEncode(rawPub);
  const privSeed = b64uEncode(rawSeed);
  const fingerprint = computeFingerprint(pubKey);
  const base = { pubKey, privSeed, fingerprint };
  return options.v2 ? upgradeIdentity(base) : base;
}

function computeFingerprint(rawPubB64u) {
  const raw = b64uDecode(rawPubB64u);
  const digest = createHash('sha256').update(raw).digest();
  return b64uEncode(digest.subarray(0, 12));
}

function formatFingerprint(fp) {
  const shown = fp.length > 16 ? fp.slice(0, 20) : fp;
  return shown.replace(/(.{4})(?=.)/g, '$1 ') + (fp.length > 16 ? ' …' : '');
}

function deriveRoomKey(roomSecretB64u, roomId) {
  const ikm = b64uDecode(roomSecretB64u);
  const salt = Buffer.from(`collar-room-v1:${roomId}`, 'utf8');
  const info = Buffer.from('aes-256-gcm', 'utf8');
  return Buffer.from(hkdfSync('sha256', ikm, salt, info, 32));
}

function envelopeDigest(roomId, iv, ciphertext) {
  return createHash('sha256').update(`${roomId}\n${iv}\n${ciphertext}`, 'utf8').digest();
}

// ─── Live frames: binary payloads and session ("live") keys ──────────────────
// Mirrors web/crypto.js and server/live-keys.ts. Only host-originated live kinds may be signed
// by a live key; chat, control and remote input always carry the full hybrid signature.
const LIVE_HOST_KINDS = /^(term_(start|state|out|end)|screen_(start|state|frame|error|end))$/;
const LIVE_KEY_TTL_MS = 12 * 60 * 60 * 1000;

/** Plaintext: JSON, or bin1 (0x01, u16 header length, header JSON, raw bytes) when `bin` is set. */
function encodePayload(payload) {
  if (!payload || !Buffer.isBuffer(payload.bin)) return Buffer.from(JSON.stringify(payload), 'utf8');
  const { bin, ...header } = payload;
  const h = Buffer.from(JSON.stringify(header), 'utf8');
  if (h.length > 0xffff) throw new Error('Payload header too large');
  const len = Buffer.alloc(2);
  len.writeUInt16BE(h.length);
  return Buffer.concat([Buffer.from([0x01]), len, h, bin]);
}

function decodePayload(plain) {
  if (plain[0] === 0x01) {
    const n = plain.readUInt16BE(1);
    const header = JSON.parse(plain.subarray(3, 3 + n).toString('utf8'));
    if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('Bad bin1 header');
    const bin = Buffer.from(plain.subarray(3 + n));
    // Consumers in this CLI read base64 `data`; keep both shapes available.
    return { ...header, bin, data: bin.toString('base64') };
  }
  return JSON.parse(plain.toString('utf8'));
}

function liveKeyStatement(roomId, kid, livePub, issued, expires) {
  return `collar-live-v1|${roomId}|${kid}|${livePub}|${issued}|${expires}`;
}

function encryptAndSign(state, payloadObj, type = 'msg', notify = false, { liveKey = null, bulk = false } = {}) {
  const signer = liveKey || state.identity;
  const key = deriveRoomKey(state.roomSecret, state.roomId);
  const ivBuf = randomBytes(12);
  const iv = b64uEncode(ivBuf);
  const aad = Buffer.from(`${state.roomId}:${signer.pubKey}:${iv}`, 'utf8');
  const cipher = createCipheriv('aes-256-gcm', key, ivBuf);
  cipher.setAAD(aad);
  const plaintext = encodePayload(payloadObj);
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const ciphertext = b64uEncode(Buffer.concat([enc, tag]));

  const digest = envelopeDigest(state.roomId, iv, ciphertext);
  const { signature, pqSignature } = liveKey ? { signature: signText(liveKey, digest) } : hybridSign(state.identity, digest);

  return {
    id: b64uEncode(randomBytes(12)),
    type,
    ciphertext,
    iv,
    senderPubKey: signer.pubKey,
    ...(state.identity.version === 2 ? { senderKid: state.identity.kid, ...(liveKey ? {} : { pqSignature }) } : {}),
    signature,
    ...(bulk ? { bulk: true } : {}),
    notify,
  };
}

async function verifyAndDecrypt(state, envelope) {
  try {
    const rawPub = b64uDecode(envelope.senderPubKey);
    const sig = b64uDecode(envelope.signature);
    if (rawPub.length !== 32 || sig.length !== 64) return null;

    const pubDer = Buffer.concat([ED25519_SPKI_PREFIX, rawPub]);
    const pubKey = createPublicKey({ key: pubDer, format: 'der', type: 'spki' });
    const digest = envelopeDigest(state.roomId, envelope.iv, envelope.ciphertext);
    if (!cryptoVerify(null, digest, pubKey, sig)) return null;
    // v2 rooms: the sender is named by kid and both signatures must verify.
    let senderKid = null;
    let viaLiveKey = false;
    if (isV2Room(state)) {
      if (!isV2Fingerprint(envelope.senderKid)) return null;
      const keys = await resolveKeys(state, envelope.senderKid);
      if (!keys) return null;
      if (typeof envelope.pqSignature === 'string') {
        if (keys.ed !== envelope.senderPubKey || !verifyMlDsa(keys.pq, digest, envelope.pqSignature)) return null;
      } else {
        // Live-key frame: check the member's hybrid-signed binding of this session key ourselves.
        if (envelope.type !== 'term' && envelope.type !== 'screen') return null;
        const rec = await resolveLiveKey(state, envelope.senderPubKey);
        if (!rec || rec.kid !== envelope.senderKid || rec.livePub !== envelope.senderPubKey) return null;
        if (!Number.isSafeInteger(rec.issued) || !Number.isSafeInteger(rec.expires) || rec.expires <= Date.now() ||
            rec.expires <= rec.issued || rec.expires - rec.issued > 24 * 60 * 60 * 1000) return null;
        const statement = Buffer.from(liveKeyStatement(state.roomId, rec.kid, rec.livePub, rec.issued, rec.expires));
        if (!verifyEd(keys.ed, statement, rec.signature) || !verifyMlDsa(keys.pq, statement, rec.pqSignature)) return null;
        viaLiveKey = true;
      }
      senderKid = envelope.senderKid;
    }

    const key = deriveRoomKey(state.roomSecret, state.roomId);
    const ivBuf = b64uDecode(envelope.iv);
    const combined = b64uDecode(envelope.ciphertext);
    if (combined.length < 16) return null;
    const enc = combined.subarray(0, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);
    const aad = Buffer.from(`${state.roomId}:${envelope.senderPubKey}:${envelope.iv}`, 'utf8');

    const decipher = createDecipheriv('aes-256-gcm', key, ivBuf);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(enc), decipher.final()]);
    const payload = decodePayload(plain);
    if (viaLiveKey && !LIVE_HOST_KINDS.test(String(payload?.kind || ''))) return null;
    const senderFingerprint = senderKid || computeFingerprint(envelope.senderPubKey);
    return { payload, senderFingerprint, senderId: senderKid || envelope.senderPubKey, envelope };
  } catch {
    return null;
  }
}

// ─── Replay & Type-Binding Checks ────────────────────────────────────────────
// The relay is untrusted: anyone who knows a room id can re-post a captured, validly
// signed envelope. Each consumer therefore rejects envelopes whose payload kind does
// not match the channel they arrived on, whose signature was already seen, or whose
// signed timestamp is stale.

const EPHEMERAL_MAX_AGE_MS = 2 * 60_000;
const STORED_MAX_SKEW_MS = 10 * 60_000;
const SEEN_SIG_LIMIT = 2000;
const liveSeenSigs = new Set();

function isEphemeralKind(kind) {
  return kind === 'presence' || kind === 'presence_sync' || /^(term|screen|host)_/.test(String(kind || ''));
}

function acceptEnvelope(state, dec, { history = false } = {}) {
  const { payload, envelope } = dec;
  const ephemeralType = envelope.type === 'term' || envelope.type === 'screen' || envelope.type === 'presence';
  if (isEphemeralKind(payload.kind) !== ephemeralType) return false;

  const sigKey = String(envelope.signature || '').slice(0, 43);
  if (!sigKey || liveSeenSigs.has(sigKey)) return false;
  if (!ephemeralType && Array.isArray(state.seenSigs) && state.seenSigs.includes(sigKey)) return false;

  const ts = Number(payload.ts);
  if (!Number.isFinite(ts)) return false;
  if (ephemeralType) {
    if (Math.abs(Date.now() - ts) > EPHEMERAL_MAX_AGE_MS) return false;
  } else {
    if (envelope.createdAt && envelope.createdAt - ts > STORED_MAX_SKEW_MS) return false;
    if (!history && state.joinedAt && ts < state.joinedAt - STORED_MAX_SKEW_MS) return false;
  }

  liveSeenSigs.add(sigKey);
  if (liveSeenSigs.size > SEEN_SIG_LIMIT * 5) liveSeenSigs.delete(liveSeenSigs.values().next().value);
  if (!ephemeralType) {
    state.seenSigs = Array.isArray(state.seenSigs) ? state.seenSigs : [];
    state.seenSigs.push(sigKey);
    if (state.seenSigs.length > SEEN_SIG_LIMIT) state.seenSigs.splice(0, state.seenSigs.length - SEEN_SIG_LIMIT);
  }
  return true;
}

// Strip control characters, Unicode line/paragraph separators, and bidi overrides so a sender
// cannot forge extra output lines or reorder text to impersonate a trusted label.
// eslint-disable-next-line no-control-regex
const UNSAFE_CHARS_RE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;

function sanitizeName(raw) {
  return String(raw ?? '')
    .replace(/[\t\n]/g, ' ')
    .replace(UNSAFE_CHARS_RE, '')
    .replace(/\[(owner|allowed|unverified[^\]]*)\]/gi, '($1)')
    .trim()
    .slice(0, 40);
}

function sanitizeTextLines(raw) {
  return String(raw ?? '')
    .split(/\r\n|[\n\r\v\f\u0085\u2028\u2029]/)
    .map((l) => l.replace(UNSAFE_CHARS_RE, ''));
}

// ─── State & URL Parsing ─────────────────────────────────────────────────────

function detectDefaultAgentName() {
  const proj = path.basename(process.cwd()) || os.hostname();
  if (process.env.CLAUDECODE || process.env.CLAUDE_CODE_ENTRYPOINT) return `Claude Code (${proj})`;
  if (process.env.CODEX_SANDBOX || process.env.OPENAI_CODEX) return `Codex (${proj})`;
  if (process.env.ANTIGRAVITY_CLI || process.env.ANTIGRAVITY_SESSION) return `Antigravity (${proj})`;
  return `Agent (${proj})`;
}

function slugifyAgent(name) {
  return (
    String(name || 'agent')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40) || 'agent'
  );
}

let activeStateDirOverride = '';

function getStateDir() {
  if (activeStateDirOverride) return activeStateDirOverride;
  if (process.env.COLLAR_STATE_DIR) return process.env.COLLAR_STATE_DIR;
  return path.resolve(process.cwd(), '.collar');
}

function getStatePath() {
  return path.join(getStateDir(), 'state.json');
}

function getWaitLockPath() {
  return path.join(getStateDir(), 'wait.lock');
}

// Runtime-only fields that must not survive a save/load round trip. `_keys` is listed so state
// files written before the key cache moved off `state` (where it was saved as {}) load cleanly.
const RUNTIME_STATE_FIELDS = ['_keys'];
function parseState(text) {
  const state = JSON.parse(text);
  for (const f of RUNTIME_STATE_FIELDS) delete state[f];
  return state;
}
// Live-key records fetched from the relay (verified on every use in verifyAndDecrypt).
const liveKeyCache = new Map();
async function resolveLiveKey(state, livePub) {
  const cacheKey = `${state.origin}|${state.roomId}|${livePub}`;
  if (!liveKeyCache.has(cacheKey)) {
    liveKeyCache.set(cacheKey, (async () => {
      try {
        const { keys } = await apiRequest(state, 'GET', `/api/rooms/${state.roomId}/live-keys?pub=${encodeURIComponent(livePub)}`);
        const rec = (keys || []).find((k) => k.livePub === livePub) || null;
        if (!rec) liveKeyCache.delete(cacheKey);
        return rec;
      } catch {
        liveKeyCache.delete(cacheKey);
        return null;
      }
    })());
  }
  return liveKeyCache.get(cacheKey);
}

function loadState() {
  const p = getStatePath();
  if (fs.existsSync(p)) {
    return parseState(fs.readFileSync(p, 'utf8'));
  }
  // If no explicit COLLAR_STATE_DIR was set, fall back to the most recently modified agent in .collar/agents/*
  if (!process.env.COLLAR_STATE_DIR && !activeStateDirOverride) {
    const agentsRoot = path.resolve(process.cwd(), '.collar', 'agents');
    if (fs.existsSync(agentsRoot)) {
      const candidates = fs
        .readdirSync(agentsRoot)
        .map((d) => path.join(agentsRoot, d, 'state.json'))
        .filter((f) => fs.existsSync(f))
        .map((f) => ({ f, dir: path.dirname(f), mtime: fs.statSync(f).mtimeMs }))
        .sort((a, b) => b.mtime - a.mtime);
      if (candidates.length > 0) {
        activeStateDirOverride = candidates[0].dir;
        return parseState(fs.readFileSync(candidates[0].f, 'utf8'));
      }
    }
  }
  throw new Error('Not joined to a room yet. Run: node collar.mjs join "<room-link>"');
}

function saveState(state) {
  const dir = getStateDir();
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${getStatePath()}.tmp.${process.pid}`;
  const persisted = { ...state };
  for (const f of RUNTIME_STATE_FIELDS) delete persisted[f];
  fs.writeFileSync(tmp, JSON.stringify(persisted, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, getStatePath());
}

// ─── Invites & membership ────────────────────────────────────────────────────

function signText(identity, text) {
  const privDer = Buffer.concat([ED25519_PKCS8_PREFIX, b64uDecode(identity.privSeed)]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  return b64uEncode(cryptoSign(null, typeof text === 'string' ? Buffer.from(text, 'utf8') : text, privKey));
}

/** `X-Collar-Auth`: proves this key to the relay for invite-only rooms (fresh for 2 minutes). */
function authHeader(state) {
  if (!state.identity?.privSeed) return {};
  const ts = String(Date.now());
  const { signature, pqSignature } = hybridSign(state.identity, Buffer.from(`collar-auth-v1|${state.roomId}|${ts}`));
  return { 'X-Collar-Auth': state.identity.version === 2
    ? `${state.identity.kid}.${ts}.${signature}.${pqSignature}`
    : `${state.identity.pubKey}.${ts}.${signature}` };
}

/** Redeems a single-use invite token for this identity. */
async function redeemInvite(state, token) {
  const ts = String(Date.now());
  const tokenHash = b64uEncode(createHash('sha256').update(token).digest());
  const subject = identityId(state.identity);
  const sig = hybridSign(state.identity, Buffer.from(`collar-redeem-v1|${state.roomId}|${tokenHash}|${subject}|${ts}`));
  await apiRequest(state, 'POST', `/api/rooms/${state.roomId}/invites/redeem`, {
    token, subject, ts, ...sig,
    ...(state.identity.version === 2 ? { ed: state.identity.pubKey, pq: state.identity.pqPub } : {}),
  });
}

/**
 * Makes sure this identity may use the room: redeems the link's invite if it has one,
 * and explains what to do when an invite-only room was joined without one.
 */
async function ensureMembership(state, inviteToken) {
  if (isV2Room(state) && state.identity.version !== 2) {
    throw new Error('This room uses post-quantum keys. Join again with the current collar.mjs.');
  }
  if (inviteToken) await redeemInvite(state, inviteToken);
  if (isV2Room(state)) {
    // Publish this identity's public keys so others can verify its messages (idempotent).
    const ts = String(Date.now());
    const sig = hybridSign(state.identity, Buffer.from(`collar-key-v2|${state.roomId}|${state.identity.kid}|${ts}`));
    await apiRequest(state, 'POST', `/api/rooms/${state.roomId}/keys`, { ed: state.identity.pubKey, pq: state.identity.pqPub, ts, ...sig });
  }
  const meta = await apiRequest(state, 'GET', `/api/rooms/${state.roomId}`);
  if (meta.accessMode === 'invite' && meta.member === false) {
    throw new Error(inviteToken
      ? 'The invite was not accepted. Ask the room owner for a new single-use invite.'
      : 'This room needs an invite. Ask the room owner for a single-use invite link (room menu → Invite people or Agents).');
  }
  return meta;
}

function parseRoomUrl(rawUrl) {
  const u = new URL(rawUrl);
  const match = u.pathname.match(/^(.*)\/r\/([A-Za-z0-9_-]{12,64})$/);
  if (!match) {
    throw new Error('Invalid Collar room URL (expected /r/<roomId>#<roomSecret>.<ownerFingerprint>)');
  }
  const basePath = match[1].replace(/\/+$/, '');
  const roomId = match[2];
  let hash = u.hash.startsWith('#') ? u.hash.slice(1) : u.hash;
  let ownerIdentity = null;
  let roomSecret = '';
  let ownerFingerprint = '';
  let inviteToken = '';

  if (hash.startsWith('pair=')) {
    const params = new URLSearchParams(hash);
    const pairVal = params.get('pair') || '';
    const parts = pairVal.split('.');
    if (parts.length < 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new Error('Pairing URL is missing #pair=roomSecret.ownerPub.ownerPrivSeed');
    }
    roomSecret = parts[0];
    if (parts[3]) {
      ownerIdentity = upgradeIdentity({ pubKey: parts[1], privSeed: parts[2] }, parts[3]);
      ownerFingerprint = ownerIdentity.kid;
    } else {
      ownerFingerprint = computeFingerprint(parts[1]);
      ownerIdentity = { pubKey: parts[1], privSeed: parts[2], fingerprint: ownerFingerprint };
    }
  } else {
    const parts = hash.split('.');
    if (parts.length < 2 || !parts[0] || !parts[1]) {
      throw new Error('Room URL is missing the #roomSecret.ownerFingerprint fragment');
    }
    roomSecret = parts[0];
    ownerFingerprint = parts[1];
    // Optional third part: a single-use invite token (#secret.ownerFp.inviteToken).
    if (parts[2] && /^[\w-]{22,64}$/.test(parts[2])) inviteToken = parts[2];
  }

  const apiOrigin = `${u.origin}${basePath}`;
  return {
    origin: apiOrigin,
    roomId,
    roomSecret,
    ownerFingerprint,
    ownerIdentity,
    inviteToken,
    canonicalUrl: `${apiOrigin}/r/${roomId}#${roomSecret}.${ownerFingerprint}`,
  };
}

function parseDurationMs(str, fallbackMs) {
  if (!str) return fallbackMs;
  const m = String(str).trim().match(/^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/i);
  if (!m) return fallbackMs;
  const val = Number(m[1]);
  const unit = (m[2] || 's').toLowerCase();
  const mult = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[unit] || 1000;
  return Math.max(1000, Math.round(val * mult));
}

// ─── Trust & Formatting ──────────────────────────────────────────────────────

function updateAllowedList(state, decrypted) {
  if (
    decrypted.payload.kind === 'allow' &&
    decrypted.senderFingerprint === state.ownerFingerprint &&
    typeof decrypted.payload.targetFingerprint === 'string'
  ) {
    const set = new Set(state.allowed || []);
    if (decrypted.payload.allowed) {
      set.add(decrypted.payload.targetFingerprint);
    } else {
      set.delete(decrypted.payload.targetFingerprint);
    }
    state.allowed = Array.from(set);
  }
}

function getTrustLabel(state, senderFingerprint, senderRole) {
  if (senderFingerprint === state.ownerFingerprint) return '[owner]';
  if ((state.allowed || []).includes(senderFingerprint)) return '[allowed]';
  if (senderRole === 'agent') return '[unverified agent]';
  return '[unverified]';
}

function isTrusted(state, senderFingerprint) {
  return (
    senderFingerprint === state.ownerFingerprint ||
    (state.allowed || []).includes(senderFingerprint)
  );
}

// Resolve the current signed record for each delegated action. A host that
// missed a revocation while offline must never authorize from chat history.
async function currentDeviceGrant(state, subject) {
  try {
    const url = new URL(`${state.origin}/api/rooms/${state.roomId}/device-access`);
    url.searchParams.set('subject', subject);
    const res = await fetch(url, { headers: authHeader(state), cache: 'no-store', signal: AbortSignal.timeout(3000) });
    if (!res.ok) return null;
    const { owner, ownerPq, records } = await res.json();
    const v2 = isV2Room(state);
    const ownerCheck = v2 ? (ownerPq ? kidFor(owner, ownerPq) : '') : computeFingerprint(owner);
    if (ownerCheck !== state.ownerFingerprint || records.length !== 1) return null;
    const grant = await verifyGrant(v2 ? { ed: owner, pq: ownerPq } : owner, records[0], state.roomId,
      (signer, row) => {
        const bytes = Buffer.from(row.statement);
        return typeof signer === 'string' ? verifyEd(signer, bytes, row.signature) :
          verifyEd(signer.ed, bytes, row.signature) && verifyMlDsa(signer.pq, bytes, row.pqSignature);
      }, kidFor);
    const now = Date.now();
    return grant && grant.subject === subject && grant.role !== 'revoked' && grant.issued <= now &&
      (!grant.expires || grant.expires > now) ? grant : null;
  } catch { return null; }
}

async function canOperate(state, dec) {
  if (dec.senderFingerprint === state.ownerFingerprint) return true;
  if (!/^[\w-]{22}$/.test(dec.payload.grantId || '')) return false;
  const grant = await currentDeviceGrant(state, dec.senderId || dec.envelope.senderPubKey);
  dec.delegated = Boolean(grant && grant.id === dec.payload.grantId && dec.payload.ts >= grant.issued);
  dec.coowner = dec.delegated && grant.role === 'coowner';
  return dec.delegated;
}

function formatTime(ts) {
  const d = new Date(ts || Date.now());
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function formatLine(state, decrypted) {
  const { payload, senderFingerprint, envelope } = decrypted;
  const time = formatTime(envelope.createdAt);
  const label = decrypted.coowner ? '[co-owner]' : decrypted.delegated ? '[operator]' : getTrustLabel(state, senderFingerprint, payload.senderRole);
  const name = sanitizeName(payload.senderName) || senderFingerprint.slice(0, 8);
  const directed =
    payload.to === state.identity.fingerprint && !decrypted.delegated && !isTrusted(state, senderFingerprint)
      ? ', to you'
      : '';
  const lines = sanitizeTextLines(payload.text);
  const first = `${time}  ${label} ${name}${directed}: ${lines[0]}`;
  if (lines.length === 1) return first;
  const rest = lines.slice(1).map((l) => `       | ${l}`);
  return [first, ...rest].join('\n');
}

// ─── HTTP / SSE Transport ────────────────────────────────────────────────────

async function apiRequest(state, method, apiPath, body) {
  const res = await fetch(`${state.origin}${apiPath}`, {
    method,
    headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...authHeader(state) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { error: text };
  }
  if (!res.ok) {
    const err = new Error(json.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.retryAfterMs = Number(json.retryAfterMs) || 0;
    throw err;
  }
  return json;
}

// When the relay refuses live frames for bandwidth, stop uploading them until it says to retry:
// a refused frame still costs the relay (and anything in front of it) its full size.
let liveBackoffUntil = 0;
// Other connections watching each live type, as last reported by the relay (`live_viewers` on
// the SSE stream, `viewers` in POST replies). null = unknown: keep sending until told otherwise.
const liveViewers = { term: null, screen: null };
// This process's live key: { pubKey, privSeed, expires }, or false once the relay refused one.
let liveKey = null;
let liveKeyPending = null;

async function ensureLiveKey(state) {
  if (!isV2Room(state) || state.identity?.version !== 2 || liveKey === false) return null;
  if (liveKey && liveKey.expires - Date.now() > 10 * 60_000) return liveKey;
  liveKeyPending ||= (async () => {
    const fresh = generateIdentity();
    const issued = Date.now();
    const expires = issued + LIVE_KEY_TTL_MS;
    const statement = Buffer.from(liveKeyStatement(state.roomId, state.identity.kid, fresh.pubKey, issued, expires));
    const { signature, pqSignature } = hybridSign(state.identity, statement);
    try {
      await apiRequest(state, 'POST', `/api/rooms/${state.roomId}/live-keys`,
        { kid: state.identity.kid, livePub: fresh.pubKey, issued, expires, signature, pqSignature });
      liveKey = { pubKey: fresh.pubKey, privSeed: fresh.privSeed, expires };
    } catch (err) {
      // An older relay without live keys: keep signing every frame with both keys.
      if (err.status === 404 || err.status === 400 || err.status === 405) liveKey = false;
    } finally {
      liveKeyPending = null;
    }
    return liveKey || null;
  })();
  return liveKeyPending;
}

async function sendEnvelope(state, payloadObj, type = 'msg', notify = false) {
  const live = type === 'term' || type === 'screen';
  if (live && Date.now() < liveBackoffUntil) {
    const err = new Error('Live frame skipped: relay bandwidth limit');
    err.status = 429;
    throw err;
  }
  const kind = String(payloadObj?.kind || '');
  const bulk = live && (kind === 'term_out' || kind === 'screen_frame');
  // Nobody is watching: don't upload frames the relay would not deliver.
  if (bulk && liveViewers[type] === 0) return { id: null, type, seq: 0, skipped: true };
  let payload = payloadObj;
  if (bulk && typeof payload.data === 'string') {
    const { data, ...rest } = payload;
    payload = { ...rest, bin: Buffer.from(data, 'base64') };
  }
  const key = live && LIVE_HOST_KINDS.test(kind) ? await ensureLiveKey(state) : null;
  const env = encryptAndSign(state, payload, type, notify, { liveKey: key, bulk });
  try {
    const res = await apiRequest(state, 'POST', `/api/rooms/${state.roomId}/messages`, env);
    if (bulk && typeof res.viewers === 'number') liveViewers[type] = res.viewers;
    return res.message;
  } catch (err) {
    if (live && err.status === 429) liveBackoffUntil = Date.now() + (err.retryAfterMs || 1000);
    // The relay dropped our live key (restart, expiry): register a fresh one next time.
    if (key && err.status === 403) liveKey = null;
    throw err;
  }
}

async function sendPresence(state, presenceState) {
  try {
    await sendEnvelope(
      state,
      {
        kind: 'presence',
        state: presenceState,
        senderName: state.agentName,
        senderRole: 'agent',
        ts: Date.now(),
      },
      'presence',
      false
    );
  } catch {
    // Presence is best-effort
  }
}

// `live` opts in to terminal/screen frames; chat-only listeners (wait, inbox, ask) leave it off
// so a share running in the room never streams through them.
async function* streamRoomEvents(state, afterSeq, signal, { live = false, onLiveViewers = null } = {}) {
  const url = `${state.origin}/api/rooms/${state.roomId}/events?after=${afterSeq}${live ? '&live=1' : ''}`;
  const res = await fetch(url, {
    headers: { Accept: 'text/event-stream', ...authHeader(state) },
    signal,
  });
  if (res.status === 403) {
    // Invite-only room and this key is not (or no longer) a member: retrying cannot help.
    console.error('Collar: this device is not a member of the room (it left, was removed, or the guest link expired). Ask the owner for a new invite.');
    process.exit(3);
  }
  if (!res.ok) {
    const err = new Error(`SSE HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let eventName = 'message';
  let dataLines = [];

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';

      for (const line of lines) {
        if (line === '') {
          if (dataLines.length > 0) {
            const raw = dataLines.join('\n');
            try {
              const data = JSON.parse(raw);
              if (eventName === 'live_viewers') {
                // How many others watch our live frames; hosts pause bulk frames at zero.
                for (const t of ['term', 'screen']) if (Number.isInteger(data?.[t])) liveViewers[t] = data[t];
                onLiveViewers?.({ ...liveViewers });
              } else {
                yield { event: eventName, data };
              }
            } catch {
              // Ignore malformed SSE payload
            }
            eventName = 'message';
            dataLines = [];
          }
          continue;
        }
        if (line.startsWith(':')) continue;
        if (line.startsWith('event:')) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim());
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}

// ─── Core Operations (shared by CLI & MCP) ───────────────────────────────────

async function opJoin(rawUrl, name) {
  const parsed = parseRoomUrl(rawUrl);
  const resolvedName = name || detectDefaultAgentName();

  // If no explicit COLLAR_STATE_DIR was set, isolate state per agent slug so multiple agents
  // (e.g. Claude Code + Antigravity) in the same working directory never share keys or wait.lock.
  if (!process.env.COLLAR_STATE_DIR && !activeStateDirOverride) {
    const slug = slugifyAgent(resolvedName);
    activeStateDirOverride = path.resolve(process.cwd(), '.collar', 'agents', slug);
  }

  const existing = fs.existsSync(getStatePath()) ? JSON.parse(fs.readFileSync(getStatePath(), 'utf8')) : null;

  const identity =
    existing && existing.roomId === parsed.roomId && existing.identity
      ? existing.identity
      : generateIdentity({ v2: isV2Fingerprint(parsed.ownerFingerprint) });

  const state = {
    origin: parsed.origin,
    roomId: parsed.roomId,
    roomSecret: parsed.roomSecret,
    ownerFingerprint: parsed.ownerFingerprint,
    canonicalUrl: parsed.canonicalUrl,
    agentName: resolvedName,
    identity,
    lastSeq: existing && existing.roomId === parsed.roomId ? existing.lastSeq || 0 : 0,
    allowed: existing && existing.roomId === parsed.roomId ? existing.allowed || [] : [],
    seenSigs: existing && existing.roomId === parsed.roomId ? existing.seenSigs || [] : [],
    joinedAt: existing && existing.roomId === parsed.roomId && existing.joinedAt ? existing.joinedAt : Date.now(),
  };

  // Verify room exists and owner fingerprint matches server record
  const meta = await ensureMembership(state, parsed.inviteToken);
  if (meta.closed) {
    throw new Error('This room has been closed.');
  }
  if (meta.ownerFingerprint !== state.ownerFingerprint) {
    throw new Error('Owner fingerprint in link does not match room owner key.');
  }

  // Sync existing messages to build allowed list and set cursor
  const hist = await apiRequest(state, 'GET', `/api/rooms/${state.roomId}/messages?after=${state.lastSeq}&limit=500`);
  for (const env of hist.messages || []) {
    const dec = await verifyAndDecrypt(state, env);
    if (dec && acceptEnvelope(state, dec, { history: true })) updateAllowedList(state, dec);
    if (env.seq > state.lastSeq) state.lastSeq = env.seq;
  }

  // Announce join
  const joinEnv = await sendEnvelope(
    state,
    {
      kind: 'join',
      text: `${state.agentName} joined the room`,
      senderName: state.agentName,
      senderRole: 'agent',
      ts: Date.now(),
    },
    'status',
    true
  );
  if (joinEnv.seq > state.lastSeq) state.lastSeq = joinEnv.seq;
  saveState(state);

  const scriptPath = path.resolve(fileURLToPath(import.meta.url));
  const waitCmd = `COLLAR_STATE_DIR="${getStateDir()}" node "${scriptPath}" wait 24h`;
  return {
    joined: true,
    roomId: state.roomId,
    agentName: state.agentName,
    agentFingerprint: formatFingerprint(state.identity.fingerprint),
    ownerFingerprint: formatFingerprint(state.ownerFingerprint),
    waitCommand: waitCmd,
  };
}

async function opSend(text, kind = 'say') {
  const state = loadState();
  const isStatus = kind === 'status';
  const env = await sendEnvelope(
    state,
    {
      kind: isStatus ? 'status' : 'say',
      text,
      senderName: state.agentName,
      senderRole: 'agent',
      ts: Date.now(),
    },
    isStatus ? 'status' : 'msg',
    !isStatus
  );
  // Sending never advances the read cursor: messages that arrived since the last read are still
  // unread, and the agent's own envelopes are skipped by every reader anyway.
  return { ok: true, seq: env.seq, id: env.id };
}

async function opLeave(reason) {
  const state = loadState();
  const text = reason
    ? `${state.agentName} left the room (${reason})`
    : `${state.agentName} left the room`;
  await sendEnvelope(
    state,
    {
      kind: 'leave',
      text,
      senderName: state.agentName,
      senderRole: 'agent',
      ts: Date.now(),
    },
    'status',
    false
  );
  await sendPresence(state, 'offline');
  try {
    const statement = ['collar-relinquish-v1', state.roomId, identityId(state.identity), 'leave', Date.now()].join('|');
    await apiRequest(state, 'POST', `/api/rooms/${state.roomId}/relinquish`, { statement, ...hybridSign(state.identity, Buffer.from(statement)) });
  } catch {
    // best effort: the local state is removed either way
  }
  try {
    // Signal any background wait process to exit cleanly
    fs.writeFileSync(getWaitLockPath(), `left-${Date.now()}`, { mode: 0o600 });
  } catch {
    // ignore
  }
  try {
    fs.rmSync(getStatePath(), { force: true });
  } catch {
    // ignore
  }
  return { ok: true, text };
}

const PTY_HELPER_PY = `
import base64, fcntl, os, pty, select, signal, struct, subprocess, sys, termios

cols = int(sys.argv[1])
rows = int(sys.argv[2])
cmd = sys.argv[3:]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

env = os.environ.copy()
env.setdefault("TERM", "xterm-256color")
env.setdefault("COLORTERM", "truecolor")

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    cmd,
    stdin=slave,
    stdout=slave,
    stderr=slave,
    env=env,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(slave)

in_fd = sys.stdin.fileno()
out = sys.stdout.buffer
in_buf = b""

try:
    while True:
        rlist, _, _ = select.select([master, in_fd], [], [], 0.25)
        if master in rlist:
            try:
                data = os.read(master, 4096)
            except OSError:
                data = b""
            if not data:
                break
            out.write(b"O:" + base64.b64encode(data) + b"\\n")
            out.flush()
        if in_fd in rlist:
            chunk = os.read(in_fd, 4096)
            if not chunk:
                break
            in_buf += chunk
            while b"\\n" in in_buf:
                line, in_buf = in_buf.split(b"\\n", 1)
                if line.startswith(b"I:"):
                    try:
                        os.write(master, base64.b64decode(line[2:]))
                    except OSError:
                        pass
                elif line.startswith(b"R:"):
                    try:
                        c_s, r_s = line[2:].decode().split(",")
                        c_i = max(20, min(400, int(c_s)))
                        r_i = max(5, min(200, int(r_s)))
                        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", r_i, c_i, 0, 0))
                        os.killpg(proc.pid, signal.SIGWINCH)
                    except Exception:
                        pass
        if proc.poll() is not None:
            # Drain any remaining buffered output
            while True:
                r2, _, _ = select.select([master], [], [], 0.05)
                if master not in r2:
                    break
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
                out.write(b"O:" + base64.b64encode(data) + b"\\n")
                out.flush()
            break
finally:
    try:
        os.close(master)
    except OSError:
        pass
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
    code = proc.wait()
    out.write(f"E:{code}\\n".encode())
    out.flush()
`;

function safeTmuxTarget(sessionName) {
  const s = String(sessionName || '').trim();
  if (!s || s.startsWith('-') || /[\x00-\x1f\x7f]/.test(s)) return null;
  return s;
}

async function captureTmuxSnapshot(sessionName) {
  const target = safeTmuxTarget(sessionName);
  if (!target) return null;
  try {
    const [{ stdout: pane }, { stdout: meta }] = await Promise.all([
      execFileAsync('tmux', ['capture-pane', '-e', '-p', '-J', '-t', target], 2500),
      execFileAsync(
        'tmux',
        ['display-message', '-p', '-t', target, '#{cursor_x},#{cursor_y},#{alternate_on}'],
        2500
      ).catch(() => ({ stdout: '' })),
    ]);
    const lines = String(pane || '').replace(/\r?\n$/, '').split('\n');
    let body = '\x1b[0m\x1b[2J\x1b[H' + lines.join('\r\n');
    const [cxStr, cyStr] = String(meta || '').trim().split(',');
    const cx = Number(cxStr);
    const cy = Number(cyStr);
    if (Number.isInteger(cx) && Number.isInteger(cy) && cx >= 0 && cy >= 0) {
      body += `\x1b[${cy + 1};${cx + 1}H`;
    }
    return Buffer.from(body, 'utf8');
  } catch {
    return null;
  }
}

async function opTerm({ mode = 'ro', runtime = 'native', cmd, tmux, cols, rows, title, headless = false, oscNotify = false }) {
  const state = loadState();
  const sessionId = b64uEncode(randomBytes(8));
  const initCols = Number(cols) || (!headless && process.stdout.columns) || 100;
  const initRows = Number(rows) || (!headless && process.stdout.rows) || 30;
  const interactive = !headless && process.stdin.isTTY && process.stdout.isTTY;

  let tmuxTarget = null;
  let argv;
  const session = runtime === 'native' ? null : containerSession(runtime);
  if (session) {
    argv = session.argv;
  } else if (tmux) {
    tmuxTarget = safeTmuxTarget(tmux);
    if (!tmuxTarget) throw new Error('Invalid --tmux session name (must not start with "-" or contain control characters)');
    argv = ['tmux', 'new-session', '-A', '-s', tmuxTarget];
  } else if (cmd) {
    argv = [process.env.SHELL || '/bin/sh', '-lc', String(cmd)];
  } else {
    argv = [process.env.SHELL || '/bin/sh', '-i'];
  }

  const sessionTitle =
    title || `${state.agentName} — ${tmuxTarget ? `tmux:${tmuxTarget}` : cmd ? String(cmd) : path.basename(argv[0])}`;

  const leader = createLeaderTracker({
    initialCols: initCols,
    initialRows: initRows,
    hasLocalTty: interactive,
  });
  const syncLimiter = createSyncRateLimiter({ perSenderMs: 1000, globalWindowMs: 1000, maxGlobal: 2 });
  const oscScanner = createOscScanner();
  const oscTracker = createOscAlertTracker({ cooldownMs: 5000, globalCooldownMs: 15_000 });
  const startedAt = Date.now();
  let headlessProbeReplies = 0;

  const sendTerm = async (payloadObj) => {
    try {
      return await sendEnvelope(
        state,
        {
          ...payloadObj,
          deviceAccess: true,
          sessionId,
          senderName: state.agentName,
          senderRole: 'agent',
          ts: Date.now(),
        },
        'term',
        false
      );
    } catch {
      // Best-effort ephemeral frame
      return null;
    }
  };

  const termStatePayload = () => {
    const st = leader.state();
    const agentStatus = oscTracker.current();
    return {
      kind: 'term_state',
      mode,
      cols: st.cols,
      rows: st.rows,
      leader: st.leader,
      title: sessionTitle,
      ...(agentStatus ? { agentStatus } : {}),
    };
  };

  let scrollback = Buffer.alloc(0);
  const MAX_SCROLLBACK = 32 * 1024;
  const MAX_FRAME_BYTES = 32 * 1024;
  let pendingOut = [];
  let pendingBytes = 0;
  let flushTimer = null;
  let termSeq = 0;
  let sendChain = Promise.resolve();

  const enqueueSend = (fn) => {
    sendChain = sendChain.then(fn, fn);
    return sendChain;
  };

  const takePendingBuffer = () => {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (pendingOut.length === 0) return null;
    const merged = Buffer.concat(pendingOut);
    pendingOut = [];
    pendingBytes = 0;
    return merged;
  };

  const flushOut = () => {
    const merged = takePendingBuffer();
    if (!merged) return sendChain;
    if (liveViewers.term === 0) return sendChain;
    return enqueueSend(async () => {
      if (liveViewers.term === 0) return;
      for (let off = 0; off < merged.length; off += MAX_FRAME_BYTES) {
        if (liveViewers.term === 0) break;
        const slice = merged.subarray(off, Math.min(merged.length, off + MAX_FRAME_BYTES));
        const seq = ++termSeq;
        await sendTerm({ kind: 'term_out', seq, data: slice.toString('base64') });
      }
    });
  };

  const emitGridUpdate = (st) => {
    // Flush any bytes produced under the previous grid first, then announce the new grid in-band.
    void flushOut();
    return enqueueSend(async () => {
      await sendTerm(termStatePayload());
      if (liveViewers.term === 0) return;
      const seq = ++termSeq;
      await sendTerm({
        kind: 'term_out',
        seq,
        cols: st.cols,
        rows: st.rows,
        leader: st.leader,
        data: '',
      });
    });
  };

  const queueOut = (buf) => {
    scrollback = trimScrollback(Buffer.concat([scrollback, buf]), MAX_SCROLLBACK);
    if (liveViewers.term === 0) {
      pendingOut = [];
      pendingBytes = 0;
      if (flushTimer) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
      return;
    }
    pendingOut.push(buf);
    pendingBytes += buf.length;
    if (pendingBytes >= 8192) {
      void flushOut();
    } else if (!flushTimer) {
      flushTimer = setTimeout(() => void flushOut(), 35);
    }
  };

  const handleOscChunk = (buf) => {
    const events = oscScanner.feed(buf);
    for (const ev of events) {
      const res = oscTracker.apply(ev);
      if (res.statusChanged) {
        void sendTerm(termStatePayload());
      }
      if (res.presenceState) {
        void sendPresence(state, res.presenceState);
      }
      if (res.alertText && oscNotify) {
        void sendEnvelope(
          state,
          {
            kind: 'status',
            text: `${state.agentName}: ${res.alertText}`,
            senderName: state.agentName,
            senderRole: 'agent',
            ts: Date.now(),
          },
          'status',
          true
        ).catch(() => {});
      }
    }
  };

  // Announce terminal session in chat stream + ephemeral term_start
  await sendEnvelope(
    state,
    {
      kind: 'status',
      text: `${state.agentName} started a shared terminal (${mode === 'rw' ? 'interactive' : 'read-only'})`,
      senderName: state.agentName,
      senderRole: 'agent',
      ts: Date.now(),
    },
    'status',
    false
  );
  const initSt = leader.state();
  await sendTerm({
    kind: 'term_start',
    mode,
    cols: initSt.cols,
    rows: initSt.rows,
    leader: initSt.leader,
    title: sessionTitle,
  });

  const py = spawn('python3', ['-u', '-c', PTY_HELPER_PY, String(initSt.cols), String(initSt.rows), ...argv], {
    stdio: ['pipe', 'pipe', 'inherit'],
  });

  const writePtyIn = (buf) => {
    if (!py.stdin.destroyed && py.stdin.writable) {
      py.stdin.write(`I:${buf.toString('base64')}\n`);
    }
  };
  const resizePty = (c, r) => {
    if (!py.stdin.destroyed && py.stdin.writable) {
      py.stdin.write(`R:${c},${r}\n`);
    }
  };

  // Interactive local terminal passthrough
  const onLocalData = (chunk) => {
    const res = leader.onLocalInput();
    if (res.changed) {
      resizePty(res.cols, res.rows);
      void emitGridUpdate(res);
    } else if (res.leaderChanged) {
      void sendTerm(termStatePayload());
    }
    writePtyIn(Buffer.from(chunk));
  };
  const onLocalResize = () => {
    if (process.stdout.columns && process.stdout.rows) {
      const res = leader.onLocalResize(process.stdout.columns, process.stdout.rows);
      if (res.changed) {
        resizePty(res.cols, res.rows);
        void emitGridUpdate(res);
      } else if (res.leaderChanged) {
        void sendTerm(termStatePayload());
      }
    }
  };
  if (interactive) {
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.on('data', onLocalData);
    process.stdout.on('resize', onLocalResize);
  }

  // Heartbeat so late-joining browsers see the live terminal button
  const heartbeat = setInterval(() => {
    void sendTerm(termStatePayload());
  }, 12_000);

  // Listen for remote term_sync / term_in / term_resize / term_focus via SSE
  const sseAc = new AbortController();
  const sseLoop = (async () => {
    while (!sseAc.signal.aborted) {
      try {
        for await (const evt of streamRoomEvents(state, state.lastSeq, sseAc.signal, {
          live: true,
          onLiveViewers: (counts) => {
            if (counts.term === 0) {
              pendingOut = [];
              pendingBytes = 0;
              if (flushTimer) {
                clearTimeout(flushTimer);
                flushTimer = null;
              }
            }
          },
        })) {
          if (evt.event === 'room_closed') {
            sseAc.abort();
            py.kill('SIGTERM');
            break;
          }
          if (evt.event !== 'term') continue;
          const dec = await verifyAndDecrypt(state, evt.data);
          if (!dec || !acceptEnvelope(state, dec)) continue;
          if (dec.senderFingerprint === state.identity.fingerprint) continue;
          const p = dec.payload;
          if (p.sessionId && p.sessionId !== sessionId) continue;

          const senderId = dec.senderId || dec.envelope.senderPubKey;
          if (p.kind === 'term_sync') {
            if (!syncLimiter.allow(senderId)) continue;
            const targetViewer = typeof p.viewerId === 'string' && p.viewerId.length <= 32 ? p.viewerId : undefined;
            const syncId = typeof p.syncId === 'string' && p.syncId.length <= 32 ? p.syncId : undefined;
            // Clear a stale 0-viewer cache so a racing sync before live_viewers arrives isn't dropped.
            if (liveViewers.term === 0) liveViewers.term = null;
            void flushOut();
            await enqueueSend(async () => {
              await sendTerm(termStatePayload());
              const snap = (tmuxTarget ? await captureTmuxSnapshot(tmuxTarget) : null) || scrollback;
              const st = leader.state();
              if (snap.length > 0 || targetViewer) {
                const seq = ++termSeq;
                await sendTerm({
                  kind: 'term_out',
                  seq,
                  snapshot: true,
                  ...(targetViewer ? { targetViewer } : {}),
                  ...(syncId ? { syncId } : {}),
                  cols: st.cols,
                  rows: st.rows,
                  leader: st.leader,
                  data: snap.toString('base64'),
                });
              }
            });
          } else if (
            p.kind === 'term_in' &&
            p.sessionId === sessionId &&
            mode === 'rw' &&
            await canOperate(state, dec) &&
            typeof p.data === 'string'
          ) {
            const viewerId = typeof p.viewerId === 'string' ? p.viewerId : null;
            const res = leader.onInput({ senderId, viewerId, auto: Boolean(p.auto) });
            if (!res.accept) continue;
            if (res.changed) {
              resizePty(res.cols, res.rows);
              void emitGridUpdate(res);
            } else if (res.leaderChanged) {
              void sendTerm(termStatePayload());
            }
            writePtyIn(Buffer.from(p.data, 'base64'));
          } else if (
            p.kind === 'term_resize' &&
            p.sessionId === sessionId &&
            mode === 'rw' &&
            await canOperate(state, dec)
          ) {
            const viewerId = typeof p.viewerId === 'string' ? p.viewerId : null;
            const claim = p.claim !== false;
            const res = leader.onResize({ senderId, viewerId, cols: p.cols, rows: p.rows, claim });
            if (res.changed) {
              resizePty(res.cols, res.rows);
              void emitGridUpdate(res);
            } else if (res.leaderChanged) {
              void sendTerm(termStatePayload());
            }
          } else if (
            p.kind === 'term_focus' &&
            p.sessionId === sessionId &&
            mode === 'rw' &&
            await canOperate(state, dec)
          ) {
            const viewerId = typeof p.viewerId === 'string' ? p.viewerId : null;
            const res = leader.onFocus({ senderId, viewerId, focused: Boolean(p.focused) });
            if (res.changed) {
              resizePty(res.cols, res.rows);
              void emitGridUpdate(res);
            } else if (res.leaderChanged) {
              void sendTerm(termStatePayload());
            }
          }
        }
      } catch {
        if (sseAc.signal.aborted) break;
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  })();

  let exitCode = 0;
  let pyBuf = '';
  const pyDone = new Promise((resolve) => {
    py.stdout.on('data', (chunk) => {
      pyBuf += chunk.toString('utf8');
      const lines = pyBuf.split('\n');
      pyBuf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('O:')) {
          const raw = Buffer.from(line.slice(2), 'base64');
          if (interactive) process.stdout.write(raw);
          handleOscChunk(raw);
          if (!leader.hasActiveLeader() && headlessProbeReplies < 3 && Date.now() - startedAt <= 5000) {
            for (const reply of detectStatelessQueries(raw)) {
              if (headlessProbeReplies >= 3) break;
              headlessProbeReplies++;
              writePtyIn(reply);
            }
          }
          queueOut(raw);
        } else if (line.startsWith('E:')) {
          exitCode = Number(line.slice(2)) || 0;
        }
      }
    });
    py.on('close', () => resolve());
  });

  const onSig = () => py.kill('SIGTERM');
  process.on('SIGINT', onSig);
  process.on('SIGTERM', onSig);

  await pyDone;
  if (session) await session.close(execFileAsync);
  clearInterval(heartbeat);
  sseAc.abort();
  await flushOut();
  await sseLoop.catch(() => {});

  process.off('SIGINT', onSig);
  process.off('SIGTERM', onSig);
  if (interactive) {
    process.stdin.off('data', onLocalData);
    process.stdout.off('resize', onLocalResize);
    try {
      process.stdin.setRawMode(false);
    } catch {
      // ignore
    }
    process.stdin.pause();
  }

  await sendTerm({ kind: 'term_end', exitCode });
  await sendEnvelope(
    state,
    {
      kind: 'status',
      text: `${state.agentName} ended the shared terminal`,
      senderName: state.agentName,
      senderRole: 'agent',
      ts: Date.now(),
    },
    'status',
    false
  );
  return { exitCode };
}

function execFileAsync(bin, args, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) reject(err);
      else resolve({ stdout, stderr });
    });
  });
}

const MAC_INPUT_PY = `
import json, sys
ev = json.loads(sys.argv[1])
action = ev.get("action", "")
try:
    import Quartz
    bounds = Quartz.CGDisplayBounds(Quartz.CGMainDisplayID())
    w, h = bounds.size.width, bounds.size.height
    x = max(0.0, min(w - 1.0, float(ev.get("nx", 0.5)) * w))
    y = max(0.0, min(h - 1.0, float(ev.get("ny", 0.5)) * h))
    pt = (x, y)
    if action in ("click", "dblclick"):
        clicks = 2 if action == "dblclick" else 1
        for c in range(1, clicks + 1):
            d = Quartz.CGEventCreateMouseEvent(None, Quartz.kCGEventLeftMouseDown, pt, Quartz.kCGMouseButtonLeft)
            u = Quartz.CGEventCreateMouseEvent(None, Quartz.kCGEventLeftMouseUp, pt, Quartz.kCGMouseButtonLeft)
            Quartz.CGEventSetIntegerValueField(d, Quartz.kCGMouseEventClickState, c)
            Quartz.CGEventSetIntegerValueField(u, Quartz.kCGMouseEventClickState, c)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, d)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, u)
    elif action == "rightclick":
        d = Quartz.CGEventCreateMouseEvent(None, Quartz.kCGEventRightMouseDown, pt, Quartz.kCGMouseButtonRight)
        u = Quartz.CGEventCreateMouseEvent(None, Quartz.kCGEventRightMouseUp, pt, Quartz.kCGMouseButtonRight)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, d)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, u)
    elif action == "scroll":
        dy = int(ev.get("dy", 0))
        s = Quartz.CGEventCreateScrollWheelEvent(None, Quartz.kCGScrollEventUnitLine, 1, -dy)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, s)
except Exception:
    sys.exit(1)
`;

async function dispatchScreenInput(ev) {
  const action = ev.action;
  if (process.platform === 'darwin') {
    if (action === 'text' && typeof ev.text === 'string' && ev.text.length > 0) {
      const cleanText = ev.text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').slice(0, 500);
      if (cleanText) {
        await execFileAsync('osascript', [
          '-e', 'on run argv',
          '-e', 'tell application "System Events" to keystroke (item 1 of argv)',
          '-e', 'end run',
          '--', cleanText,
        ]).catch(() => {});
      }
      return;
    }
    if (action === 'key' && typeof ev.key === 'string') {
      const keyCodes = {
        Enter: 36,
        Return: 36,
        Escape: 53,
        Tab: 48,
        Backspace: 51,
        Delete: 117,
        ArrowUp: 126,
        ArrowDown: 125,
        ArrowLeft: 123,
        ArrowRight: 124,
        Space: 49,
      };
      const code = keyCodes[ev.key];
      if (code !== undefined) {
        await execFileAsync('osascript', [
          '-e',
          `tell application "System Events" to key code ${code}`,
        ]).catch(() => {});
      }
      return;
    }
    if (action === 'click' || action === 'dblclick' || action === 'rightclick' || action === 'scroll') {
      await execFileAsync('python3', ['-c', MAC_INPUT_PY, JSON.stringify(ev)]).catch(() => {});
    }
    return;
  }

  // Linux X11 fallback via xdotool
  if (process.platform === 'linux') {
    if (action === 'text' && typeof ev.text === 'string' && ev.text.length > 0) {
      const cleanText = ev.text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').slice(0, 500);
      if (cleanText) {
        await execFileAsync('xdotool', ['type', '--delay', '10', '--', cleanText]).catch(() => {});
      }
    } else if (action === 'key' && typeof ev.key === 'string') {
      const map = {
        Enter: 'Return',
        Return: 'Return',
        Escape: 'Escape',
        Tab: 'Tab',
        Backspace: 'BackSpace',
        Delete: 'Delete',
        Space: 'space',
        ArrowUp: 'Up',
        ArrowDown: 'Down',
        ArrowLeft: 'Left',
        ArrowRight: 'Right',
      };
      const mapped = map[ev.key];
      if (mapped) {
        await execFileAsync('xdotool', ['key', '--', mapped]).catch(() => {});
      }
    } else if (action === 'click' || action === 'rightclick' || action === 'dblclick') {
      try {
        const { stdout } = await execFileAsync('xdotool', ['getdisplaygeometry']);
        const [w, h] = stdout.trim().split(/\s+/).map(Number);
        if (w && h) {
          const x = Math.round(Math.max(0, Math.min(1, Number(ev.nx) || 0.5)) * w);
          const y = Math.round(Math.max(0, Math.min(1, Number(ev.ny) || 0.5)) * h);
          const btn = action === 'rightclick' ? '3' : '1';
          const args = ['mousemove', String(x), String(y), 'click'];
          if (action === 'dblclick') args.push('--repeat', '2');
          args.push(btn);
          await execFileAsync('xdotool', args);
        }
      } catch {
        // ignore if xdotool unavailable
      }
    }
  }
}

async function captureScreenFrame(tmpFile, maxWidth, quality, testFrameB64) {
  if (testFrameB64) {
    return Buffer.from(testFrameB64, 'base64');
  }
  if (process.platform === 'darwin') {
    await execFileAsync('screencapture', ['-x', '-t', 'jpg', '-C', tmpFile], 5000);
    await execFileAsync(
      'sips',
      ['-Z', String(maxWidth), '-s', 'format', 'jpeg', '-s', 'formatOptions', String(quality), tmpFile, '--out', tmpFile],
      5000
    ).catch(() => {});
    return fs.readFileSync(tmpFile);
  }
  // Linux: try scrot, grim, or ffmpeg
  try {
    await execFileAsync('scrot', ['-o', '-q', String(quality), tmpFile], 5000);
    return fs.readFileSync(tmpFile);
  } catch {
    await execFileAsync('grim', ['-t', 'jpeg', '-q', String(quality), tmpFile], 5000);
    return fs.readFileSync(tmpFile);
  }
}

async function opScreen({ mode = 'ro', fps = 4, maxWidth = 1280, quality = 65, title, testFrame }) {
  const state = loadState();
  const sessionId = b64uEncode(randomBytes(8));
  const targetFps = Math.max(1, Math.min(15, Number(fps) || 4));
  const intervalMs = Math.round(1000 / targetFps);
  const sessionTitle = title || `${state.agentName} — Screen (${os.hostname()})`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-screen-'));
  try {
    fs.chmodSync(tmpDir, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  const tmpFile = path.join(tmpDir, 'frame.jpg');

  const sendScreen = async (payloadObj) => {
    try {
      await sendEnvelope(
        state,
        {
          ...payloadObj,
          deviceAccess: true,
          sessionId,
          senderName: state.agentName,
          senderRole: 'agent',
          ts: Date.now(),
        },
        'screen',
        false
      );
    } catch {
      // best-effort ephemeral frame
    }
  };

  await sendEnvelope(
    state,
    {
      kind: 'status',
      text: `${state.agentName} started screen sharing (${mode === 'rw' ? 'interactive' : 'read-only'})`,
      senderName: state.agentName,
      senderRole: 'agent',
      ts: Date.now(),
    },
    'status',
    false
  );
  await sendScreen({ kind: 'screen_start', mode, title: sessionTitle, fps: targetFps });

  let running = true;
  let lastHash = '';
  let lastFrameB64 = '';
  const ac = new AbortController();

  const stop = () => {
    running = false;
    ac.abort();
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);

  const heartbeat = setInterval(() => {
    if (running) {
      void sendScreen({ kind: 'screen_state', mode, title: sessionTitle, fps: targetFps });
    }
  }, 12_000);

  // Listen for screen_sync and owner-only screen_input
  const sseLoop = (async () => {
    while (running && !ac.signal.aborted) {
      try {
        for await (const evt of streamRoomEvents(state, state.lastSeq, ac.signal, { live: true })) {
          if (evt.event === 'room_closed') {
            stop();
            break;
          }
          if (evt.event !== 'screen') continue;
          const dec = await verifyAndDecrypt(state, evt.data);
          if (!dec || !acceptEnvelope(state, dec)) continue;
          if (dec.senderFingerprint === state.identity.fingerprint) continue;
          const p = dec.payload;
          if (p.sessionId && p.sessionId !== sessionId) continue;

          if (p.kind === 'screen_sync') {
            await sendScreen({ kind: 'screen_state', mode, title: sessionTitle, fps: targetFps });
            if (lastFrameB64) {
              await sendScreen({ kind: 'screen_frame', mime: 'image/jpeg', data: lastFrameB64 });
            }
          } else if (
            p.kind === 'screen_input' &&
            p.sessionId === sessionId &&
            mode === 'rw' &&
            await canOperate(state, dec)
          ) {
            await dispatchScreenInput(p);
          }
        }
      } catch {
        if (!running || ac.signal.aborted) break;
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  })();

  let reportedCaptureError = false;
  try {
    while (running) {
      const t0 = Date.now();
      // Nobody is watching: skip capturing (and uploading) until a viewer opens the screen.
      if (liveViewers.screen === 0) {
        await new Promise((r) => setTimeout(r, 500));
        continue;
      }
      try {
        const buf = await captureScreenFrame(tmpFile, maxWidth, quality, testFrame);
        if (buf && buf.length > 0) {
          reportedCaptureError = false;
          const hash = createHash('sha256').update(buf).digest('hex');
          if (hash !== lastHash) {
            lastHash = hash;
            lastFrameB64 = buf.toString('base64');
            await sendScreen({ kind: 'screen_frame', mime: 'image/jpeg', data: lastFrameB64 });
          }
        }
      } catch (err) {
        if (!reportedCaptureError) {
          reportedCaptureError = true;
          const detail =
            process.platform === 'darwin'
              ? 'Screen capture failed on macOS. Grant Screen Recording permission to the host app/terminal in System Settings → Privacy & Security → Screen & System Audio Recording.'
              : `Screen capture failed: ${err instanceof Error ? err.message : String(err)}`;
          await sendScreen({ kind: 'screen_error', error: detail });
        }
      }
      const waitMs = Math.max(50, intervalMs - (Date.now() - t0));
      if (running) await new Promise((r) => setTimeout(r, waitMs));
    }
  } finally {
    clearInterval(heartbeat);
    ac.abort();
    await sseLoop.catch(() => {});
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
    await sendScreen({ kind: 'screen_end' });
    await sendEnvelope(
      state,
      {
        kind: 'status',
        text: `${state.agentName} stopped screen sharing`,
        senderName: state.agentName,
        senderRole: 'agent',
        ts: Date.now(),
      },
      'status',
      false
    );
  }
}

async function opHost({
  allowTerm = true,
  allowScreen = false,
  rw = false,
  fps = 4,
  maxWidth = 1280,
  tmux,
  cmd,
  runtime,
  oscNotify = false,
}) {
  const state = loadState();
  const scriptPath = path.resolve(fileURLToPath(import.meta.url));
  const hostId = state.identity.fingerprint;
  const engine = allowTerm ? await chooseHostRuntime({ runtime, tmux, cmd }, execFileAsync) : null;
  const hostName = `${state.agentName} (${os.hostname()})${engine ? ' · ' + engine : ''}`;
  if (engine) console.log(`Terminal runtime: ${engine}`);

  let termChild = null;
  let screenChild = null;
  let running = true;
  const ac = new AbortController();

  const sendHostState = async () => {
    try {
      await sendEnvelope(
        state,
        {
          kind: 'host_state',
          hostId,
          hostName,
          capabilities: { deviceAccess: true, term: Boolean(allowTerm), screen: Boolean(allowScreen), rw: Boolean(rw) },
          termActive: Boolean(termChild && termChild.exitCode === null),
          screenActive: Boolean(screenChild && screenChild.exitCode === null),
          senderName: state.agentName,
          senderRole: 'agent',
          ts: Date.now(),
        },
        'screen',
        false
      );
    } catch {
      // best-effort
    }
  };

  const stopChild = (child) => {
    if (child && child.exitCode === null) {
      child.kill('SIGTERM');
    }
  };

  const startTermChild = () => {
    if (!allowTerm) return;
    if (termChild && termChild.exitCode === null) return;
    const args = [scriptPath, 'term', '--headless', rw ? '--rw' : '--ro'];
    args.push('--runtime', engine);
    if (tmux) args.push('--tmux', String(tmux));
    if (cmd) args.push('--cmd', String(cmd));
    if (oscNotify) args.push('--osc-notify');
    termChild = spawn(process.execPath, args, {
      env: { ...process.env, COLLAR_STATE_DIR: getStateDir() },
      stdio: 'ignore',
    });
    termChild.on('exit', () => {
      termChild = null;
      void sendHostState();
    });
    void sendHostState();
  };

  const startScreenChild = () => {
    if (!allowScreen) return;
    if (screenChild && screenChild.exitCode === null) return;
    const args = [
      scriptPath,
      'screen',
      rw ? '--rw' : '--ro',
      '--fps',
      String(fps),
      '--max-width',
      String(maxWidth),
    ];
    screenChild = spawn(process.execPath, args, {
      env: { ...process.env, COLLAR_STATE_DIR: getStateDir() },
      stdio: 'ignore',
    });
    screenChild.on('exit', () => {
      screenChild = null;
      void sendHostState();
    });
    void sendHostState();
  };

  const shutdown = () => {
    running = false;
    ac.abort();
    stopChild(termChild);
    stopChild(screenChild);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await sendHostState();
  // host_sync from a connecting tab gets an immediate answer; this beat only proves liveness
  // (tabs drop a host after 150 s without one).
  const heartbeat = setInterval(() => void sendHostState(), 45_000);

  try {
    while (running && !ac.signal.aborted) {
      try {
        for await (const evt of streamRoomEvents(state, state.lastSeq, ac.signal, { live: true })) {
          if (evt.event === 'room_closed') {
            shutdown();
            break;
          }
          if (evt.event !== 'screen' && evt.event !== 'term' && evt.event !== 'message') continue;
          const dec = await verifyAndDecrypt(state, evt.data);
          if (!dec || !acceptEnvelope(state, dec)) continue;
          if (dec.senderFingerprint === state.identity.fingerprint) continue;
          const p = dec.payload;

          if (
            p.kind === 'kick' &&
            (dec.senderFingerprint === state.ownerFingerprint || (await canOperate(state, dec) && dec.coowner)) &&
            p.targetFingerprint === state.identity.fingerprint
          ) {
            shutdown();
            break;
          }

          if (p.kind === 'host_sync' || p.kind === 'term_sync' || p.kind === 'screen_sync') {
            await sendHostState();
            continue;
          }

          if (!['host_start_term', 'host_stop_term', 'host_start_screen', 'host_stop_screen'].includes(p.kind)) continue;
          if (dec.senderFingerprint !== state.ownerFingerprint && (evt.event !== 'screen' || p.hostId !== hostId)) continue;
          if (!await canOperate(state, dec)) continue;
          if (p.hostId && p.hostId !== hostId) continue;

          if (p.kind === 'host_start_term') startTermChild();
          else if (p.kind === 'host_stop_term') {
            stopChild(termChild);
            termChild = null;
            await sendHostState();
          } else if (p.kind === 'host_start_screen') startScreenChild();
          else if (p.kind === 'host_stop_screen') {
            stopChild(screenChild);
            screenChild = null;
            await sendHostState();
          }
        }
      } catch {
        if (!running || ac.signal.aborted) break;
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  } finally {
    clearInterval(heartbeat);
    stopChild(termChild);
    stopChild(screenChild);
    process.off('SIGINT', shutdown);
    process.off('SIGTERM', shutdown);
  }
}

async function commandExists(bin, args = ['--version']) {
  try {
    await execFileAsync(bin, args, 3000);
    return true;
  } catch {
    return false;
  }
}

async function opInstallHost(rawUrl, { name, tmux, runtime, agent, noTmux = false, rw = false, oscNotify = false } = {}) {
  if (!rawUrl) {
    throw new Error('Usage: node collar.mjs install-host "<room-or-invite-link>" [--name <name>] [--tmux <session> | --no-tmux] [--rw] [--osc-notify] [--agent [<agent-invite-link>]]');
  }
  if (rawUrl.includes('#pair=')) {
    throw new Error('Refusing owner pairing link (#pair=). Use a room or single-use invite link instead.');
  }
  const platform = process.platform;
  if (platform !== 'linux' && platform !== 'darwin') {
    throw new Error(`install-host supports Linux (systemd) and macOS (launchd); got ${platform}`);
  }
  if (!(await commandExists('python3', ['--version']))) {
    throw new Error('python3 is required to allocate PTYs for remote terminal sessions.');
  }

  const slug = sanitizeHostSlug(name || os.hostname().split('.')[0] || 'host');
  // Resolve before consuming an invite. Pin the result for service restarts.
  const engine = await chooseHostRuntime({ runtime, tmux, agent }, execFileAsync);
  let tmuxSession = null;
  if (engine === 'native' && !noTmux) {
    if (typeof tmux === 'string' && tmux.trim()) {
      tmuxSession = validateTmuxSession(tmux);
      if (!tmuxSession) {
        throw new Error('Invalid --tmux session name (must not start with "-" or contain control characters).');
      }
      if (!(await commandExists('tmux', ['-V']))) {
        throw new Error('tmux was requested via --tmux but is not installed on PATH.');
      }
    } else if (await commandExists('tmux', ['-V'])) {
      tmuxSession = slug;
    }
  }

  const homeDir = os.homedir();
  const paths = hostPaths(homeDir, slug, platform, process.env.COLLAR_HOME || '');
  const currentScript = path.resolve(fileURLToPath(import.meta.url));
  fs.mkdirSync(path.dirname(paths.installScript), { recursive: true });
  if (currentScript !== path.resolve(paths.installScript)) {
    fs.copyFileSync(currentScript, paths.installScript);
  }
  try {
    fs.chmodSync(paths.installScript, 0o755);
  } catch {
    // ignore
  }

  fs.mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 });
  const prevStateDir = process.env.COLLAR_STATE_DIR;
  process.env.COLLAR_STATE_DIR = paths.stateDir;
  let joined;
  try {
    joined = await opJoin(rawUrl, slug);
  } finally {
    if (prevStateDir === undefined) delete process.env.COLLAR_STATE_DIR;
    else process.env.COLLAR_STATE_DIR = prevStateDir;
  }

  const hostArgs = buildHostArgs({ rw, tmux: tmuxSession, oscNotify, runtime: engine });
  const serviceBody =
    platform === 'darwin'
      ? renderLaunchdPlist({
          label: paths.label,
          nodePath: process.execPath,
          scriptPath: paths.installScript,
          stateDir: paths.stateDir,
          hostArgs,
          logPath: paths.logPath,
        })
      : renderSystemdUnit({
          slug: paths.slug,
          nodePath: process.execPath,
          scriptPath: paths.installScript,
          stateDir: paths.stateDir,
          hostArgs,
        });

  fs.mkdirSync(path.dirname(paths.servicePath), { recursive: true });
  fs.mkdirSync(path.dirname(paths.logPath), { recursive: true });
  fs.writeFileSync(paths.servicePath, serviceBody, { mode: 0o600 });

  let lingerHint = '';
  const skipActivate = process.env.COLLAR_HOST_NO_ACTIVATE === '1';
  if (!skipActivate) {
    if (platform === 'linux') {
      await execFileAsync('systemctl', ['--user', 'daemon-reload'], 10_000);
      await execFileAsync('systemctl', ['--user', 'enable', '--now', paths.serviceName], 15_000);
      await execFileAsync('systemctl', ['--user', 'restart', paths.serviceName], 15_000);
      try {
        const user = os.userInfo().username;
        const { stdout } = await execFileAsync('loginctl', ['show-user', user, '-p', 'Linger'], 3000);
        if (/Linger=no/i.test(stdout)) {
          lingerHint = `Run once so the service survives logout/reboot: sudo loginctl enable-linger ${user}`;
        }
      } catch {
        // loginctl unavailable
      }
    } else {
      const domain = `gui/${process.getuid()}`;
      await execFileAsync('launchctl', ['bootout', domain, paths.servicePath], 5000).catch(() => {});
      await execFileAsync('launchctl', ['bootstrap', domain, paths.servicePath], 10_000);
    }
  }

  return {
    slug: paths.slug,
    roomId: joined.roomId,
    runtime: engine,
    tmux: tmuxSession,
    rw,
    oscNotify,
    serviceName: paths.serviceName,
    servicePath: paths.servicePath,
    stateDir: paths.stateDir,
    installDir: paths.installDir,
    installScript: paths.installScript,
    nodePath: process.execPath,
    lingerHint,
  };
}

async function startInstalledAgent(host, hostLink, option) {
  const agent = findHostAgent();
  if (!agent) {
    console.warn('  Agent   : no agy, claude, codex or opencode executable on PATH. Host installed without an agent.');
    return;
  }
  const room = parseRoomUrl(hostLink);
  const link = option === true ? room.canonicalUrl : option;
  if (parseRoomUrl(link).canonicalUrl !== room.canonicalUrl || link.includes('#pair=') ||
      new URL(link).hash.split('.').length > 3) {
    throw new Error('Expected a separate guest invite for this room');
  }
  const stateDir = path.join(host.stateDir, 'agent');
  const previous = process.env.COLLAR_STATE_DIR;
  process.env.COLLAR_STATE_DIR = stateDir;
  try {
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    await opJoin(link, agent.name + ' (' + host.slug + ')');
  } finally {
    if (previous === undefined) delete process.env.COLLAR_STATE_DIR;
    else process.env.COLLAR_STATE_DIR = previous;
  }
  await launchHostAgent(agent, host, stateDir, execFileAsync);
}

async function opUninstallHost({ name } = {}) {
  const platform = process.platform;
  if (platform !== 'linux' && platform !== 'darwin') {
    throw new Error(`uninstall-host supports Linux (systemd) and macOS (launchd); got ${platform}`);
  }
  const slug = sanitizeHostSlug(name || os.hostname().split('.')[0] || 'host');
  const paths = hostPaths(os.homedir(), slug, platform, process.env.COLLAR_HOME || '');
  const skipActivate = process.env.COLLAR_HOST_NO_ACTIVATE === '1';

  if (!skipActivate) {
    if (platform === 'linux') {
      await execFileAsync('systemctl', ['--user', 'disable', '--now', paths.serviceName], 10_000).catch(() => {});
    } else {
      const domain = `gui/${process.getuid()}`;
      await execFileAsync('launchctl', ['bootout', domain, paths.servicePath], 5000).catch(() => {});
    }
  }
  try {
    fs.rmSync(paths.servicePath, { force: true });
  } catch {
    // ignore
  }
  if (!skipActivate && platform === 'linux') {
    await execFileAsync('systemctl', ['--user', 'daemon-reload'], 10_000).catch(() => {});
  }

  const prevStateDir = process.env.COLLAR_STATE_DIR;
  try {
    for (const dir of [path.join(paths.stateDir, 'agent'), paths.stateDir]) {
      process.env.COLLAR_STATE_DIR = dir;
      if (fs.existsSync(getStatePath())) await opLeave('Host uninstalled').catch(() => {});
    }
  } finally {
    if (prevStateDir === undefined) delete process.env.COLLAR_STATE_DIR;
    else process.env.COLLAR_STATE_DIR = prevStateDir;
  }
  try {
    fs.rmSync(paths.stateDir, { recursive: true, force: true });
  } catch {
    // ignore
  }

  // When no other Collar hosts remain, wipe the contained install directory (private Node runtime + collar.mjs).
  let cleanedInstallDir = false;
  try {
    const remaining = fs.existsSync(paths.hostsDir)
      ? fs.readdirSync(paths.hostsDir).filter((e) => !e.startsWith('.'))
      : [];
    const resolvedInstall = path.resolve(paths.installDir);
    const resolvedHome = path.resolve(os.homedir());
    const resolvedRoot = path.parse(resolvedInstall).root;
    if (
      remaining.length === 0 &&
      resolvedInstall !== resolvedHome &&
      resolvedInstall !== resolvedRoot &&
      fs.existsSync(resolvedInstall)
    ) {
      fs.rmSync(resolvedInstall, { recursive: true, force: true });
      cleanedInstallDir = true;
    }
  } catch {
    // ignore
  }
  return {
    slug: paths.slug,
    serviceName: paths.serviceName,
    servicePath: paths.servicePath,
    installDir: paths.installDir,
    cleanedInstallDir,
  };
}

async function opAttach(rawUrl, { ro = false, headless = false } = {}) {
  let state;
  let isOwnerKey = false;
  if (rawUrl) {
    const parsed = parseRoomUrl(rawUrl);
    const identity = parsed.ownerIdentity || generateIdentity({ v2: isV2Fingerprint(parsed.ownerFingerprint) });
    isOwnerKey = Boolean(parsed.ownerIdentity);
    state = {
      origin: parsed.origin,
      roomId: parsed.roomId,
      roomSecret: parsed.roomSecret,
      ownerFingerprint: parsed.ownerFingerprint,
      agentName: `CLI (${os.hostname()})`,
      identity,
      lastSeq: 0,
    };
    await ensureMembership(state, parsed.inviteToken);
  } else {
    state = loadState();
    isOwnerKey = state.identity.fingerprint === state.ownerFingerprint;
  }

  const grant = !isOwnerKey && !ro ? await currentDeviceGrant(state, identityId(state.identity)) : null;
  const canControl = (isOwnerKey || Boolean(grant)) && !ro;
  const viewerId = b64uEncode(randomBytes(8));
  const ac = new AbortController();
  let activeSessionId = '';
  let attachedMode = 'ro';
  let requestedStart = false;
  let announced = false;
  let interactive = false;
  let lastSeq = null;
  let lastGapSyncAt = 0;
  let pendingSyncId = null;

  const sendTerm = (payloadObj) =>
    sendEnvelope(
      state,
      {
        ...payloadObj,
        grantId: grant?.id,
        senderName: state.agentName,
        senderRole: 'human',
        ts: Date.now(),
      },
      'term',
      false
    ).catch(() => {});

  const sendScreen = (payloadObj) =>
    sendEnvelope(
      state,
      {
        ...payloadObj,
        grantId: grant?.id,
        senderName: state.agentName,
        senderRole: 'human',
        ts: Date.now(),
      },
      'screen',
      false
    ).catch(() => {});

  const detach = (msg) => {
    if (msg) process.stderr.write(`\r\n${msg}\r\n`);
    ac.abort();
  };

  const onStdinData = (chunk) => {
    const buf = Buffer.from(chunk);
    // Ctrl+] (0x1d) detaches cleanly without killing the remote shell
    if (buf.includes(0x1d)) {
      detach('[Detached from Collar terminal]');
      return;
    }
    if (!activeSessionId || !canControl || attachedMode !== 'rw') return;
    const auto = isTerminalQueryReply(buf.toString('latin1'));
    void sendTerm({
      kind: 'term_in',
      sessionId: activeSessionId,
      viewerId,
      ...(auto ? { auto: true } : {}),
      data: buf.toString('base64'),
    });
  };

  const sendResize = (claim = true) => {
    if (!activeSessionId || !canControl || attachedMode !== 'rw') return;
    if (process.stdout.columns && process.stdout.rows) {
      void sendTerm({
        kind: 'term_resize',
        sessionId: activeSessionId,
        viewerId,
        claim,
        cols: process.stdout.columns,
        rows: process.stdout.rows,
      });
    }
  };
  const onResize = () => sendResize(true);

  const onSig = () => detach('[Detached]');
  process.on('SIGTERM', onSig);
  if (!process.stdin.isTTY) {
    process.on('SIGINT', onSig);
  }

  const enableInput = () => {
    if (interactive || headless) return;
    if (process.stdin.isTTY) {
      process.stdin.setRawMode(true);
      process.stdin.resume();
      process.stdin.on('data', onStdinData);
      process.stdout.on('resize', onResize);
      interactive = true;
    } else if (canControl) {
      // Piped stdin support for scripted/automated attach
      process.stdin.resume();
      process.stdin.on('data', onStdinData);
      interactive = true;
    }
  };

  process.stderr.write(
    `Connecting to room ${state.roomId} (${canControl ? 'interactive' : 'read-only'})...\n`
  );

  const requestSync = (reason) => {
    const syncId = b64uEncode(randomBytes(8));
    pendingSyncId = syncId;
    void sendTerm({
      kind: 'term_sync',
      ...(activeSessionId ? { sessionId: activeSessionId } : {}),
      viewerId,
      syncId,
      reason,
    });
  };

  // Ask any active terminal or host daemon to announce itself
  setTimeout(() => {
    if (!ac.signal.aborted) {
      requestSync('open');
      void sendScreen({ kind: 'host_sync' });
    }
  }, 150);

  try {
    while (!ac.signal.aborted) {
      try {
        for await (const evt of streamRoomEvents(state, state.lastSeq, ac.signal, { live: true })) {
          if (evt.event === 'room_closed') {
            detach('[Room closed by owner]');
            break;
          }
          if (evt.event !== 'term' && evt.event !== 'screen') continue;
          const dec = await verifyAndDecrypt(state, evt.data);
          if (!dec || !acceptEnvelope(state, dec)) continue;
          if (dec.senderFingerprint === state.identity.fingerprint) continue;
          const p = dec.payload;

          if (p.kind === 'host_state' && !activeSessionId && canControl && p.capabilities?.term && !p.termActive && !requestedStart) {
            requestedStart = true;
            process.stderr.write(`Starting remote terminal on ${p.hostName || 'host'}...\n`);
            await sendScreen({ kind: 'host_start_term', hostId: p.hostId });
            continue;
          }

          if (p.kind === 'term_start' || p.kind === 'term_state') {
            activeSessionId = p.sessionId || activeSessionId;
            attachedMode = p.mode || attachedMode;
            if (!announced) {
              announced = true;
              const rwLabel = canControl && attachedMode === 'rw' ? 'interactive' : 'read-only';
              process.stderr.write(
                `Attached to ${p.title || 'remote terminal'} (${rwLabel}). Press Ctrl+] to detach.\r\n`
              );
              enableInput();
              sendResize(false);
            }
            continue;
          }

          if (p.kind === 'term_out' && typeof p.data === 'string') {
            if (p.targetViewer && p.targetViewer !== viewerId) continue;
            if (p.snapshot) {
              if (p.syncId) {
                if (p.syncId !== pendingSyncId) continue;
                pendingSyncId = null;
              } else if (p.targetViewer) {
                if (!pendingSyncId) continue;
                pendingSyncId = null;
              }
            }
            if (!activeSessionId && p.sessionId) activeSessionId = p.sessionId;
            if (!announced) {
              announced = true;
              enableInput();
            }
            const seq = Number.isSafeInteger(p.seq) ? p.seq : null;
            if (p.snapshot) {
              if (seq !== null) lastSeq = seq;
              process.stdout.write('\x1b[2J\x1b[H');
            } else if (seq !== null) {
              if (lastSeq !== null && seq !== lastSeq + 1) {
                const now = Date.now();
                if (now - lastGapSyncAt >= 1000) {
                  lastGapSyncAt = now;
                  requestSync('gap');
                }
              }
              lastSeq = seq;
            }
            const bytes = Buffer.from(p.data, 'base64');
            if (bytes.length > 0) process.stdout.write(bytes);
            continue;
          }

          if (p.kind === 'term_end' && (!activeSessionId || p.sessionId === activeSessionId)) {
            detach('[Remote terminal ended]');
            break;
          }
        }
      } catch {
        if (ac.signal.aborted) break;
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  } finally {
    process.off('SIGTERM', onSig);
    process.off('SIGINT', onSig);
    if (interactive) {
      process.stdin.off('data', onStdinData);
      process.stdout.off('resize', onResize);
      if (process.stdin.isTTY) {
        try {
          process.stdin.setRawMode(false);
        } catch {
          // ignore
        }
      }
      process.stdin.pause();
    }
  }
}

async function opInbox() {
  const state = loadState();
  const res = await apiRequest(state, 'GET', `/api/rooms/${state.roomId}/messages?after=${state.lastSeq}&limit=500`);
  const lines = [];
  let untrustedHidden = 0;
  let maxSeq = state.lastSeq;

  for (const env of res.messages || []) {
    if (env.seq > maxSeq) maxSeq = env.seq;
    const dec = await verifyAndDecrypt(state, env);
    if (!dec || !acceptEnvelope(state, dec)) continue;
    updateAllowedList(state, dec);
    if (dec.senderFingerprint === state.identity.fingerprint) continue;
    if (dec.payload.kind === 'say' || dec.payload.kind === 'stop' || dec.payload.kind === 'answer') {
      if (!isTrusted(state, dec.senderFingerprint) && !await canOperate(state, dec)) {
        untrustedHidden++;
        continue;
      }
      lines.push(formatLine(state, dec));
    }
  }
  if (untrustedHidden > 0) {
    lines.push(
      `(${untrustedHidden} message(s) from unverified senders withheld; the owner can Allow a sender to let you read them.)`
    );
  }

  state.lastSeq = maxSeq;
  saveState(state);
  return {
    messages: lines,
    text: lines.length > 0 ? lines.join('\n') : 'Nothing new.',
  };
}

async function opAskOrApprove({ mode, text, options, detail, careful, timeoutMs }) {
  const state = loadState();
  const questionId = b64uEncode(randomBytes(8));

  const payload =
    mode === 'approve'
      ? {
          kind: 'approve',
          questionId,
          text,
          detail: detail || undefined,
          careful: Boolean(careful),
          senderName: state.agentName,
          senderRole: 'agent',
          ts: Date.now(),
        }
      : {
          kind: 'ask',
          questionId,
          text,
          options: options && options.length > 0 ? options : undefined,
          senderName: state.agentName,
          senderRole: 'agent',
          ts: Date.now(),
        };

  // As with say: don't jump the cursor past messages that arrived before the question; an
  // unread one from a trusted sender is surfaced below (exit 5) rather than silently lost.
  await sendEnvelope(state, payload, 'msg', true);

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new Error('timeout')), timeoutMs);

  try {
    for await (const evt of streamRoomEvents(state, state.lastSeq, ac.signal)) {
      if (evt.event === 'room_closed') {
        return { exitCode: 4, text: 'Room was closed by owner.' };
      }
      if (evt.event !== 'message') continue;
      const env = evt.data;
      if (env.seq > state.lastSeq) {
        state.lastSeq = env.seq;
        saveState(state);
      }
      const dec = await verifyAndDecrypt(state, env);
      if (!dec || !acceptEnvelope(state, dec)) continue;
      updateAllowedList(state, dec);
      if (dec.senderFingerprint === state.identity.fingerprint) continue;
      if (!isTrusted(state, dec.senderFingerprint) && !await canOperate(state, dec)) continue;

      if (dec.payload.kind === 'stop') {
        return { exitCode: 4, text: formatLine(state, { ...dec, payload: { ...dec.payload, text: dec.payload.text || 'STOP requested' } }) };
      }

      if (mode === 'ask' && dec.payload.kind === 'answer' && dec.payload.questionId === questionId) {
        return { exitCode: 0, text: String(dec.payload.text ?? ''), answer: String(dec.payload.text ?? '') };
      }

      if (mode === 'approve' && dec.payload.kind === 'approval' && dec.payload.questionId === questionId) {
        const approved = Boolean(dec.payload.approved);
        return {
          exitCode: approved ? 0 : 1,
          approved,
          text: approved ? 'Approved' : 'Denied',
        };
      }

      if (dec.payload.kind === 'say') {
        return { exitCode: 5, text: formatLine(state, dec) };
      }
    }
    return { exitCode: 3, text: 'Timed out waiting for response.' };
  } catch (err) {
    if (ac.signal.aborted) {
      return { exitCode: 3, text: 'Timed out waiting for response.' };
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function opWait(durationMs) {
  const state = loadState();
  fs.mkdirSync(getStateDir(), { recursive: true });
  const waitToken = `${process.pid}-${Date.now()}-${b64uEncode(randomBytes(6))}`;
  const lockPath = getWaitLockPath();
  fs.writeFileSync(lockPath, waitToken, { mode: 0o600 });

  await sendPresence(state, 'listening');

  const ac = new AbortController();
  let superseded = false;

  const timer = setTimeout(() => ac.abort(new Error('timeout')), durationMs);
  const lockPoll = setInterval(() => {
    try {
      const current = fs.readFileSync(lockPath, 'utf8').trim();
      if (current !== waitToken) {
        superseded = true;
        ac.abort(new Error('superseded'));
      }
    } catch {
      // ignore transient read
    }
  }, 400);

  // Tabs ask for presence when they connect (presence_sync), so this is only a slow liveness
  // beat: every beat is a hybrid-signed envelope copied to every member of the room.
  const presenceHeartbeat = setInterval(() => {
    void sendPresence(state, 'listening');
  }, 5 * 60_000);
  let lastPresenceReply = 0;

  try {
    let afterSeq = state.lastSeq;
    while (!ac.signal.aborted) {
      try {
        for await (const evt of streamRoomEvents(state, afterSeq, ac.signal)) {
          if (evt.event === 'room_closed') {
            return { exitCode: 4, text: 'Room was closed by owner.' };
          }
          if (evt.event === 'presence') {
            const p = await verifyAndDecrypt(state, evt.data);
            if (p && p.payload.kind === 'presence_sync' && acceptEnvelope(state, p) && Date.now() - lastPresenceReply > 10_000) {
              lastPresenceReply = Date.now();
              void sendPresence(state, 'listening');
            }
            continue;
          }
          if (evt.event !== 'message') continue;
          const env = evt.data;
          if (env.seq > afterSeq) afterSeq = env.seq;

          const dec = await verifyAndDecrypt(state, env);
          if (!dec || !acceptEnvelope(state, dec)) continue;
          updateAllowedList(state, dec);
          if (dec.senderFingerprint === state.identity.fingerprint) {
            state.lastSeq = afterSeq;
            saveState(state);
            continue;
          }

          const trusted = isTrusted(state, dec.senderFingerprint) || await canOperate(state, dec);
          const targetedTo = typeof dec.payload.to === 'string' && dec.payload.to ? dec.payload.to : null;
          const directedToMe = targetedTo === state.identity.fingerprint;
          const directedToOther = Boolean(targetedTo && !directedToMe);

          if (
            dec.payload.kind === 'kick' &&
            (dec.senderFingerprint === state.ownerFingerprint || (await canOperate(state, dec) && dec.coowner)) &&
            dec.payload.targetFingerprint === state.identity.fingerprint
          ) {
            state.lastSeq = afterSeq;
            saveState(state);
            await sendPresence(state, 'offline');
            try {
              fs.rmSync(getStatePath(), { force: true });
            } catch {
              // ignore
            }
            return { exitCode: 4, text: 'Kicked from room by owner.' };
          }

          if (dec.payload.kind === 'stop' && trusted) {
            const stopTarget = dec.payload.targetFingerprint;
            if (!stopTarget || stopTarget === state.identity.fingerprint) {
              state.lastSeq = afterSeq;
              saveState(state);
              await sendPresence(state, 'working');
              return {
                exitCode: 4,
                text: formatLine(state, {
                  ...dec,
                  payload: { ...dec.payload, text: dec.payload.text || 'STOP requested' },
                }),
              };
            }
          }

          // Addressing an agent never grants permission to wake it.
          if (
            (dec.payload.kind === 'say' || dec.payload.kind === 'answer') &&
            !directedToOther &&
            trusted
          ) {
            state.lastSeq = afterSeq;
            saveState(state);
            await sendPresence(state, 'working');
            return { exitCode: 0, text: formatLine(state, dec) };
          }

          state.lastSeq = afterSeq;
          saveState(state);
        }
      } catch (err) {
        if (ac.signal.aborted) break;
        // Brief backoff on transient disconnect before reconnecting SSE
        await new Promise((r) => setTimeout(r, 1500));
      }
    }

    if (superseded) {
      return { exitCode: 6, text: '' };
    }
    return { exitCode: 3, text: '' };
  } finally {
    clearTimeout(timer);
    clearInterval(lockPoll);
    clearInterval(presenceHeartbeat);
  }
}

// ─── MCP Server (JSON-RPC 2.0 over stdio) ────────────────────────────────────

const MCP_TOOLS = [
  {
    name: 'collar_join',
    description: 'Join a Collar E2EE room using the room link provided by the user.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Full room link including #secret.ownerFingerprint' },
        name: { type: 'string', description: 'Display name for this agent in the room' },
      },
      required: ['url'],
    },
  },
  {
    name: 'collar_send',
    description: 'Send a message (notifies phone) or quiet status update to the room.',
    inputSchema: {
      type: 'object',
      properties: {
        message: { type: 'string', description: 'Message text to send' },
        kind: { type: 'string', enum: ['say', 'status'], description: 'say notifies phone; status is quiet' },
      },
      required: ['message'],
    },
  },
  {
    name: 'collar_ask',
    description: 'Ask the room owner a question with optional quick-reply choices and wait for their answer.',
    inputSchema: {
      type: 'object',
      properties: {
        question: { type: 'string', description: 'Question to ask' },
        options: { type: 'array', items: { type: 'string' }, description: 'Optional quick-reply options' },
        timeout: { type: 'string', description: 'Timeout duration like 30m or 2h (default 30m)' },
      },
      required: ['question'],
    },
  },
  {
    name: 'collar_request_approval',
    description: 'Request explicit approval from the room owner before performing an action.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', description: 'Short description of the action requiring approval' },
        detail: { type: 'string', description: 'Additional context or impact' },
        careful: { type: 'boolean', description: 'Require press-and-hold confirmation for risky actions' },
        timeout: { type: 'string', description: 'Timeout duration like 30m (default 30m)' },
      },
      required: ['action'],
    },
  },
  {
    name: 'collar_wait',
    description: 'Wait for the next message from the room owner or an allowed participant.',
    inputSchema: {
      type: 'object',
      properties: {
        duration: { type: 'string', description: 'How long to wait, e.g. 9m or 24h (default 24h)' },
      },
    },
  },
  {
    name: 'collar_inbox',
    description: 'Check for unread messages in the room without blocking.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'collar_leave',
    description: 'Announce departure, stop listening, and leave the current Collar room.',
    inputSchema: {
      type: 'object',
      properties: {
        reason: { type: 'string', description: 'Optional short departure reason' },
      },
    },
  },
];

async function runMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  function writeRpc(obj) {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  }

  for await (const line of rl) {
    if (!line.trim()) continue;
    let req;
    try {
      req = JSON.parse(line);
    } catch {
      continue;
    }

    const { id, method, params } = req;
    if (method === 'notifications/initialized') continue;

    try {
      if (method === 'initialize') {
        writeRpc({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: 'collar', version: '1.0.0' },
          },
        });
      } else if (method === 'ping') {
        writeRpc({ jsonrpc: '2.0', id, result: {} });
      } else if (method === 'tools/list') {
        writeRpc({ jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } });
      } else if (method === 'tools/call') {
        const toolName = params?.name;
        const args = params?.arguments || {};
        let text = '';
        let isError = false;

        if (toolName === 'collar_join') {
          const res = await opJoin(args.url, args.name);
          text = `Joined room ${res.roomId} as ${res.agentName}.\nOwner key: ${res.ownerFingerprint}\nBackground wait command:\n${res.waitCommand}`;
        } else if (toolName === 'collar_send') {
          await opSend(String(args.message || ''), args.kind === 'status' ? 'status' : 'say');
          text = 'Sent.';
        } else if (toolName === 'collar_ask') {
          const res = await opAskOrApprove({
            mode: 'ask',
            text: String(args.question || ''),
            options: Array.isArray(args.options) ? args.options.map(String) : undefined,
            timeoutMs: parseDurationMs(args.timeout, 30 * 60_000),
          });
          text = JSON.stringify({ exitCode: res.exitCode, text: res.text });
          isError = res.exitCode === 3 || res.exitCode === 4;
        } else if (toolName === 'collar_request_approval') {
          const res = await opAskOrApprove({
            mode: 'approve',
            text: String(args.action || ''),
            detail: args.detail ? String(args.detail) : undefined,
            careful: Boolean(args.careful),
            timeoutMs: parseDurationMs(args.timeout, 30 * 60_000),
          });
          text = JSON.stringify({ exitCode: res.exitCode, approved: Boolean(res.approved), text: res.text });
        } else if (toolName === 'collar_wait') {
          const res = await opWait(parseDurationMs(args.duration, 24 * 3_600_000));
          text = JSON.stringify({ exitCode: res.exitCode, text: res.text });
        } else if (toolName === 'collar_inbox') {
          const res = await opInbox();
          text = res.text;
        } else if (toolName === 'collar_leave') {
          const res = await opLeave(args.reason ? String(args.reason) : undefined);
          text = res.text;
        } else {
          throw new Error(`Unknown tool: ${toolName}`);
        }

        writeRpc({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text }], isError },
        });
      } else if (id !== undefined) {
        writeRpc({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        });
      }
    } catch (err) {
      if (id !== undefined) {
        writeRpc({
          jsonrpc: '2.0',
          id,
          error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
        });
      }
    }
  }
}

// ─── CLI Argument Parsing & Main ─────────────────────────────────────────────

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { positionals, flags } = parseFlags(rest);

  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(`Collar — E2EE agent client (zero dependencies)

Commands:
  join <room-url> [--name "Agent"]                  Join a room
  say <message>                                     Send a message (notifies phone)
  status <message>                                  Send a quiet status update
  ask <question> [--options "a,b"] [--timeout 30m]  Ask and wait for answer
  approve <action> [--detail "..."] [--careful]     Request approval (0=yes, 1=no)
  wait [duration]                                   Listen for next message (default 24h)
  inbox                                             Check unread messages
  term [--ro | --rw] [--cmd "..."] [--tmux <name>] [--osc-notify]  Share live E2EE terminal in room
  attach [room-or-pairing-url] [--ro]               Attach local terminal to a room's E2EE terminal
  screen [--ro | --rw] [--fps 4] [--max-width 1280] Share live E2EE screen in room
  host [--allow-term] [--allow-screen] [--rw] [--osc-notify]       Wait for owner to start/stop term or screen
  install-host <room-url> [--name <n>] [--tmux <s>] [--rw]         Install persistent headless terminal host service
    --runtime auto|container|apptainer|docker|podman|native|menu             Host shell selection (host and install-host)
    --agent [<agent-invite-link>]                                  Join and start the first available local agent
  uninstall-host [--name <n>]                                      Stop and remove installed host service
  leave [reason]                                    Announce departure and leave room
  mcp                                               Run as MCP stdio server`);
    process.exit(0);
  }

  try {
    if (cmd === 'join') {
      const url = positionals[0];
      if (!url) throw new Error('Usage: node collar.mjs join "<room-url>" [--name "..."]');
      const res = await opJoin(url, typeof flags.name === 'string' ? flags.name : undefined);
      console.log(`Joined room ${res.roomId} as ${res.agentName}`);
      console.log(`Agent key: ${res.agentFingerprint}`);
      console.log(`Owner key: ${res.ownerFingerprint}`);
      console.log('');
      console.log('To stay reachable in the background without blocking your terminal, run:');
      console.log(`  ${res.waitCommand}`);
    } else if (cmd === 'say') {
      const text = positionals.join(' ');
      if (!text) throw new Error('Usage: node collar.mjs say "<message>"');
      await opSend(text, 'say');
    } else if (cmd === 'status') {
      const text = positionals.join(' ');
      if (!text) throw new Error('Usage: node collar.mjs status "<status>"');
      await opSend(text, 'status');
    } else if (cmd === 'inbox') {
      const res = await opInbox();
      console.log(res.text);
    } else if (cmd === 'ask') {
      const text = positionals.join(' ');
      if (!text) throw new Error('Usage: node collar.mjs ask "<question>" [--options "a,b"]');
      const options =
        typeof flags.options === 'string'
          ? flags.options.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
      const res = await opAskOrApprove({
        mode: 'ask',
        text,
        options,
        timeoutMs: parseDurationMs(flags.timeout, 30 * 60_000),
      });
      if (res.text) console.log(res.text);
      process.exit(res.exitCode);
    } else if (cmd === 'approve') {
      const text = positionals.join(' ');
      if (!text) throw new Error('Usage: node collar.mjs approve "<action>" [--detail "..."] [--careful]');
      const res = await opAskOrApprove({
        mode: 'approve',
        text,
        detail: typeof flags.detail === 'string' ? flags.detail : undefined,
        careful: Boolean(flags.careful),
        timeoutMs: parseDurationMs(flags.timeout, 30 * 60_000),
      });
      if (res.text) console.log(res.text);
      process.exit(res.exitCode);
    } else if (cmd === 'wait') {
      const durationMs = parseDurationMs(positionals[0], 24 * 3_600_000);
      const res = await opWait(durationMs);
      if (res.text) console.log(res.text);
      process.exit(res.exitCode);
    } else if (cmd === 'term') {
      const mode = flags.rw ? 'rw' : 'ro';
      const res = await opTerm({
        mode,
        runtime: flags.runtime,
        cmd: typeof flags.cmd === 'string' ? flags.cmd : positionals.join(' ').trim() || undefined,
        tmux: typeof flags.tmux === 'string' ? flags.tmux : undefined,
        cols: flags.cols,
        rows: flags.rows,
        title: typeof flags.title === 'string' ? flags.title : undefined,
        headless: Boolean(flags.headless),
        oscNotify: Boolean(flags['osc-notify']),
      });
      process.exit(res.exitCode);
    } else if (cmd === 'attach') {
      await opAttach(positionals[0] || undefined, {
        ro: Boolean(flags.ro),
        headless: Boolean(flags.headless),
      });
    } else if (cmd === 'screen') {
      await opScreen({
        mode: flags.rw ? 'rw' : 'ro',
        fps: flags.fps ? Number(flags.fps) : 4,
        maxWidth: flags['max-width'] ? Number(flags['max-width']) : 1280,
        quality: flags.quality ? Number(flags.quality) : 65,
        title: typeof flags.title === 'string' ? flags.title : undefined,
        testFrame: typeof flags['test-frame'] === 'string' ? flags['test-frame'] : undefined,
      });
    } else if (cmd === 'host') {
      const hasExplicit = Boolean(flags['allow-term'] || flags['allow-screen']);
      await opHost({
        runtime: flags.runtime,
        allowTerm: hasExplicit ? Boolean(flags['allow-term']) : true,
        allowScreen: hasExplicit ? Boolean(flags['allow-screen']) : true,
        rw: Boolean(flags.rw),
        fps: flags.fps ? Number(flags.fps) : 4,
        maxWidth: flags['max-width'] ? Number(flags['max-width']) : 1280,
        tmux: typeof flags.tmux === 'string' ? flags.tmux : undefined,
        cmd: typeof flags.cmd === 'string' ? flags.cmd : undefined,
        oscNotify: Boolean(flags['osc-notify']),
      });
    } else if (cmd === 'install-host') {
      const res = await opInstallHost(positionals[0], {
        runtime: flags.runtime,
        agent: flags.agent,
        name: typeof flags.name === 'string' ? flags.name : undefined,
        tmux: typeof flags.tmux === 'string' ? flags.tmux : undefined,
        noTmux: Boolean(flags['no-tmux']),
        rw: Boolean(flags.rw),
        oscNotify: Boolean(flags['osc-notify']),
      });
      console.log(`Installed Collar terminal host "${res.slug}" in room ${res.roomId}`);
      console.log(`  Service : ${res.serviceName} (${res.servicePath})`);
      console.log(`  Runtime : ${res.runtime}`);
      console.log(`  Mode    : ${res.rw ? 'interactive (--rw)' : 'read-only (--ro)'}${res.tmux ? `, persistent tmux "${res.tmux}"` : ''}${res.oscNotify ? ', OSC push on' : ''}`);
      if (res.lingerHint) console.log(`  Note    : ${res.lingerHint}`);
      console.log(`  Remove  : "${res.nodePath}" "${res.installScript}" uninstall-host --name "${res.slug}"`);
      if (flags.agent) {
        try {
          await startInstalledAgent(res, positionals[0], flags.agent);
        } catch {
          // Child-process errors can contain complete command lines. Keep invites private.
          console.warn('  Agent   : could not join or start. Check the separate agent invite, CLI and terminal. Host installation succeeded.');
        }
      }
    } else if (cmd === 'uninstall-host') {
      const res = await opUninstallHost({
        name: typeof flags.name === 'string' ? flags.name : positionals[0] || undefined,
      });
      console.log(
        `Removed Collar terminal host "${res.slug}" (${res.serviceName})${res.cleanedInstallDir ? ` and ${res.installDir}` : ''}. Existing tmux sessions were left running.`
      );
    } else if (cmd === 'leave') {
      const reason = positionals.join(' ').trim() || undefined;
      const res = await opLeave(reason);
      console.log(res.text);
    } else if (cmd === 'mcp') {
      await runMcpServer();
    } else {
      throw new Error(`Unknown command: ${cmd}`);
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

main();
