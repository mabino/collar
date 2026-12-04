// Collar Service Worker — decrypts E2EE push envelopes locally on-device using IndexedDB keys
// Neither the relay server nor push services (APNs/FCM) ever see plaintext.

const IDB_NAME = 'collar-sw-keys';
const IDB_STORE = 'rooms';
const textEnc = new TextEncoder();
const textDec = new TextDecoder();

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

function b64uDecode(str) {
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (norm.length % 4)) % 4;
  const bin = atob(norm + '='.repeat(pad));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function getRoomKeyRecord(roomId) {
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(IDB_STORE)) {
          req.result.createObjectStore(IDB_STORE, { keyPath: 'roomId' });
        }
      };
      req.onerror = () => resolve(null);
      req.onsuccess = () => {
        try {
          const tx = req.result.transaction(IDB_STORE, 'readonly');
          const getReq = tx.objectStore(IDB_STORE).get(roomId);
          getReq.onsuccess = () => resolve(getReq.result || null);
          getReq.onerror = () => resolve(null);
        } catch {
          resolve(null);
        }
      };
    } catch {
      resolve(null);
    }
  });
}

function b64uEncode(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Verify the sender's Ed25519 signature over sha256(roomId \n iv \n ciphertext), mirroring the
// relay and web client, and return the sender fingerprint (first 12 bytes of sha256(pubkey)).
async function verifyEnvelope(roomId, envelope) {
  const rawPub = b64uDecode(envelope.senderPubKey || '');
  const sig = b64uDecode(envelope.signature || '');
  if (rawPub.length !== 32 || sig.length !== 64) throw new Error('bad key or signature');
  const pubKey = await crypto.subtle.importKey('raw', rawPub, { name: 'Ed25519' }, false, ['verify']);
  const digest = await crypto.subtle.digest(
    'SHA-256',
    textEnc.encode(`${roomId}\n${envelope.iv}\n${envelope.ciphertext}`)
  );
  const ok = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, sig, digest);
  if (!ok) throw new Error('invalid signature');
  const fpDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', rawPub));
  return b64uEncode(fpDigest.subarray(0, 12));
}

// Strip control characters, line separators, and bidi overrides from display strings.
// eslint-disable-next-line no-control-regex
const UNSAFE_CHARS_RE = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;
function cleanDisplay(str, max) {
  return String(str ?? '').replace(UNSAFE_CHARS_RE, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

async function decryptEnvelope(roomId, roomSecret, envelope) {
  const ikm = b64uDecode(roomSecret);
  const baseKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEnc.encode(`collar-room-v1:${roomId}`),
      info: textEnc.encode('aes-256-gcm'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const iv = b64uDecode(envelope.iv);
  const ciphertext = b64uDecode(envelope.ciphertext);
  const aad = textEnc.encode(`${roomId}:${envelope.senderPubKey}:${envelope.iv}`);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    aesKey,
    ciphertext
  );
  return JSON.parse(textDec.decode(plainBuf));
}

function summarizePayload(payload, isOwner) {
  const name = cleanDisplay(payload.senderName, 40) || (payload.senderRole === 'agent' ? 'Agent' : 'Member');
  // Label by verified key, like the room UI: only the pinned owner key is shown unlabeled.
  const sender = isOwner ? name : `${name} (${payload.senderRole === 'agent' ? 'agent' : 'unverified'})`;
  const rawText = cleanDisplay(payload.text, 400);
  const preview = rawText.length > 160 ? `${rawText.slice(0, 157)}…` : rawText;

  if (payload.kind === 'ask') {
    return { sender, body: `Question: ${preview}` };
  }
  if (payload.kind === 'approve') {
    return { sender, body: `${payload.careful ? 'Careful approval' : 'Approval'} needed: ${preview}` };
  }
  if (payload.kind === 'join') {
    return { sender, body: preview || `${sender} joined the room` };
  }
  return { sender, body: preview || 'New message' };
}

self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }

  const roomId = data.roomId || '';
  const iconUrl = new URL('icon-192.png', self.registration.scope).href;

  event.waitUntil(
    (async () => {
      let title = 'Collar';
      let body = 'New encrypted message';
      let targetUrl = self.registration.scope;

      if (roomId) {
        const rec = await getRoomKeyRecord(roomId);
        if (rec) {
          if (rec.roomName) title = rec.roomName;
          if (rec.roomSecret && rec.ownerFingerprint) {
            targetUrl = new URL(
              `r/${encodeURIComponent(roomId)}#${encodeURIComponent(rec.roomSecret)}.${encodeURIComponent(rec.ownerFingerprint)}`,
              self.registration.scope
            ).href;
          }
          // v2 (post-quantum) rooms send no preview: it could not carry the ML-DSA-65 signature.
          if (data.envelope && rec.roomSecret && String(rec.ownerFingerprint || '').length === 16) {
            try {
              const senderFingerprint = await verifyEnvelope(roomId, data.envelope);
              const payload = await decryptEnvelope(roomId, rec.roomSecret, data.envelope);
              const summary = summarizePayload(payload, senderFingerprint === rec.ownerFingerprint);
              title = rec.roomName ? `${rec.roomName} · ${summary.sender}` : summary.sender;
              body = summary.body;
            } catch {
              // Keep generic fallback if decryption fails
            }
          }
        }
      }

      await self.registration.showNotification(title, {
        body,
        icon: iconUrl,
        badge: iconUrl,
        tag: roomId ? `collar-${roomId}` : 'collar',
        renotify: true,
        data: { roomId, targetUrl },
      });
    })()
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const roomId = event.notification.data?.roomId;
  const targetUrl = event.notification.data?.targetUrl || self.registration.scope;
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (roomId && client.url.includes(`/r/${roomId}`)) {
          return client.focus();
        }
      }
      if (clients.length > 0 && !roomId) return clients[0].focus();
      return self.clients.openWindow(targetUrl);
    })
  );
});
