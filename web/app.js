import {
  b64uDecode,
  computeFingerprint,
  encryptAndSign,
  formatFingerprint,
  generateEd25519Identity,
  randomB64u,
  signAccessGrant, verifyDeviceAccess, pairingCode,
  verifyAndDecrypt,
  adminAction, authToken, createInviteRequest, redeemInviteRequest, ownerStatement, signStatement,
  generateIdentity, upgradeIdentity, identityId, isV2Fingerprint, kidFor, keyRegistrationBody, roomCloseBody,
  sealOwnerBundle, openOwnerBundle,
} from './crypto.js';
import { notificationRecord } from './notification-record.js';
import { watchFirstFrame } from './screen-start.js';
import { generateQrSvg } from './qr.js';
import { MAX_ROOM_NAME_LEN, normalizeRoomName, resolveRoomNameUpdate } from './room-name.js';

const STORAGE_KEY = 'collar.rooms.v1';
const DEVICE_KEY = 'collar.device.v1';
const CREATE_TOKEN_KEY = 'collar.createToken.v1';
const PROFILE_NAME_KEY = 'collar.profileName.v1';
// Download collar.mjs and refuse to continue unless it matches the SHA-256 this page was served with.
function clientDownloadCommand() {
  const fetchCmd = `curl -fsSO ${BASE_ORIGIN}/collar.mjs`;
  if (!CLIENT_SHA256) throw new Error('Client checksum unavailable');
  return `${fetchCmd} && node -e 'const h=require("crypto").createHash("sha256").update(require("fs").readFileSync("collar.mjs")).digest("hex");if(h!=="${CLIENT_SHA256}"){console.error("collar.mjs checksum mismatch: "+h);process.exit(1)}'`;
}

// ─── Replay & type-binding checks (the relay is untrusted) ───────────────────
const EPHEMERAL_MAX_AGE_MS = 2 * 60_000;
const STORED_MAX_SKEW_MS = 10 * 60_000;

// A host that has not announced itself for this long is shown offline. Hosts beat every 45 s and
// answer host_sync at once, so a connecting tab never waits for a beat.
const HOST_STALE_MS = 150_000;

// Matches automatic terminal query replies emitted by xterm.js (DA1/2/3, DSR/CPR, DECRPM,
// XTVERSION, OSC color replies, mode 2048) so hosts only accept them from the active leader.
const TERM_QUERY_REPLY_RE =
  /^(?:\x1b\[\?[0-9;]*c|\x1b\[>[0-9;]*c|\x1bP!\|[0-9A-Fa-f]*\x1b\\|\x1b\[[0-9]+;[0-9]+R|\x1b\[[0-9;]*n|\x1b\[\??[0-9;]+\$y|\x1bP>\|[^\x1b\x07]*(?:\x1b\\|\x07)|\x1b\](?:1[012]|4;[0-9]+);(?:rgb:)?[^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[48;[0-9;]+t)+$/;

function isTerminalQueryReply(str) {
  return typeof str === 'string' && str.length > 0 && TERM_QUERY_REPLY_RE.test(str);
}

// Screen formats this browser can show, sent with every screen_sync. Hosts stream H.264 only when
// every viewer lists it, and fall back to JPEG frames otherwise.
let screenFormats = ['jpeg'];
if (typeof VideoDecoder !== 'undefined') {
  VideoDecoder.isConfigSupported({ codec: 'avc1.4D401F', optimizeForLatency: true })
    .then((r) => { if (r.supported) screenFormats = ['h264', 'jpeg']; })
    .catch(() => {});
}

function isEphemeralKind(kind) {
  return kind === 'presence' || kind === 'presence_sync' || /^(term|screen|host)_/.test(String(kind || ''));
}

// Accept a decrypted envelope only if its payload kind matches the channel it arrived on,
// its signature has not been seen before, and its signed timestamp is plausible.
function acceptEnvelope(dec, seenSignatures) {
  const { payload, envelope } = dec;
  const ephemeralType = envelope.type === 'term' || envelope.type === 'screen' || envelope.type === 'presence';
  if (isEphemeralKind(payload.kind) !== ephemeralType) return false;
  if (seenSignatures.has(envelope.signature)) return false;
  const ts = Number(payload.ts);
  if (ephemeralType) {
    if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > EPHEMERAL_MAX_AGE_MS) return false;
  } else if (Number.isFinite(ts) && envelope.createdAt && envelope.createdAt - ts > STORED_MAX_SKEW_MS) {
    return false;
  }
  seenSignatures.add(envelope.signature);
  if (seenSignatures.size > 20000) seenSignatures.delete(seenSignatures.values().next().value);
  return true;
}

function readMeta(name) {
  const value = document.querySelector(`meta[name="${name}"]`)?.getAttribute('content') || '';
  return value.startsWith('{{') ? '' : value;
}
const BASE = readMeta('collar-base-path').replace(/\/+$/, '');
const CLIENT_SHA256 = /^[0-9a-f]{64}$/.test(readMeta('collar-client-sha256')) ? readMeta('collar-client-sha256') : '';
const INSTALL_HOST_SHA256 = /^[0-9a-f]{64}$/.test(readMeta('collar-install-host-sha256')) ? readMeta('collar-install-host-sha256') : '';
const BASE_ORIGIN = `${window.location.origin}${BASE}`;
const HOME_HREF = `${BASE}/`;

const appEl = document.getElementById('app');
const toastEl = document.getElementById('toast');

let toastTimer = null;
function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 2600);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ─── Dialogs ─────────────────────────────────────────────────────────────────
// In-page replacements for window.confirm/prompt, built on the shared modal styles.
function buildDialog(title, bodyHtml) {
  document.getElementById('active-modal')?.remove();
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.id = 'active-modal';
  backdrop.innerHTML = `
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="dialog-title">
      <div class="modal-header">
        <h3 id="dialog-title">${escapeHtml(title)}</h3>
        <button class="icon-btn" id="close-modal-btn" aria-label="Close">✕</button>
      </div>
      <div id="modal-body">${bodyHtml}</div>
    </div>`;
  document.body.appendChild(backdrop);
  return backdrop;
}

/** Ask a yes/no question. Resolves true only when the confirm button is pressed. */
function confirmDialog({ title, body, confirmLabel = 'Continue', cancelLabel = 'Cancel', danger = false }) {
  return new Promise((resolve) => {
    const backdrop = buildDialog(title, `
      <p class="dialog-text">${body}</p>
      <div class="dialog-actions">
        <button class="btn btn-secondary" data-dialog-cancel>${escapeHtml(cancelLabel)}</button>
        <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-dialog-confirm>${escapeHtml(confirmLabel)}</button>
      </div>`);
    const previousFocus = document.activeElement;
    const finish = (value) => {
      document.removeEventListener('keydown', onKey, true);
      backdrop.remove();
      previousFocus?.focus?.();
      resolve(value);
    };
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(false); }
    };
    document.addEventListener('keydown', onKey, true);
    backdrop.addEventListener('click', (e) => { if (e.target === backdrop) finish(false); });
    backdrop.querySelector('#close-modal-btn').addEventListener('click', () => finish(false));
    backdrop.querySelector('[data-dialog-cancel]').addEventListener('click', () => finish(false));
    backdrop.querySelector('[data-dialog-confirm]').addEventListener('click', () => finish(true));
    // Destructive questions default to Cancel so a stray Enter does nothing harmful.
    backdrop.querySelector(danger ? '[data-dialog-cancel]' : '[data-dialog-confirm]').focus();
  });
}

/** Show a link as a QR code with a Copy button (and optional extra actions). */
function showLinkDialog({ title, intro, url, copyLabel, copiedToast, extraHtml = '' }) {
  const backdrop = buildDialog(title, `
    <p class="dialog-text">${intro}</p>
    <div class="qr-wrap">${generateQrSvg(url)}</div>
    ${extraHtml}
    <button class="btn btn-secondary btn-full" data-copy-link>${escapeHtml(copyLabel)}</button>
    <input class="input dialog-link" readonly value="${escapeHtml(url)}" aria-label="Link" />`);
  const close = () => backdrop.remove();
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) close(); });
  backdrop.querySelector('#close-modal-btn').addEventListener('click', close);
  const field = backdrop.querySelector('.dialog-link');
  field.addEventListener('focus', () => field.select());
  backdrop.querySelector('[data-copy-link]').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(url);
      showToast(copiedToast);
    } catch {
      field.focus();
      showToast('Select the link below and copy it');
    }
  });
  return backdrop;
}

const GUEST_LINK_INTRO =
  'Anyone with this link can chat and watch shared Terminal and Screen sessions. They cannot start or control them until you approve their device in <strong>Devices &amp; Access</strong>.';

function showGuestLinkDialog(url) {
  showLinkDialog({
    title: 'Share guest link',
    intro: GUEST_LINK_INTRO,
    url,
    copyLabel: 'Copy guest link',
    copiedToast: 'Guest link copied (chat and watch only)',
  });
}

function getDeviceInfo() {
  let info = JSON.parse(localStorage.getItem(DEVICE_KEY) || 'null');
  if (!info) {
    const ua = navigator.userAgent;
    let label = 'Web Browser';
    if (/iPhone/i.test(ua)) label = 'iPhone';
    else if (/iPad/i.test(ua)) label = 'iPad';
    else if (/Android/i.test(ua)) label = 'Android';
    else if (/Macintosh/i.test(ua)) label = 'Mac Browser';
    else if (/Windows/i.test(ua)) label = 'Windows Browser';
    else if (/Linux/i.test(ua)) label = 'Linux Browser';
    info = { deviceId: randomB64u(8), label, createdAt: Date.now() };
    localStorage.setItem(DEVICE_KEY, JSON.stringify(info));
  }
  return info;
}

function loadRoomsMap() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
  } catch {
    return {};
  }
}

function updateNotificationStore(update) {
  try {
    const req = indexedDB.open('collar-sw-keys', 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore('rooms', { keyPath: 'roomId' });
    };
    req.onsuccess = () => {
      try {
        update(req.result.transaction('rooms', 'readwrite').objectStore('rooms'));
      } finally {
        req.result.close();
      }
    };
  } catch {
    // Private browsing may disable IndexedDB. Room access is independent of push.
  }
}

function syncNotificationRecord(roomId) {
  updateNotificationStore(store => {
    const record = notificationRecord(loadRoomsMap()[roomId], localStorage.getItem('collar.push.' + roomId));
    if (record) store.put(record);
    else store.delete(roomId);
  });
}

// Prune legacy copies on upgrade, including rooms no longer saved in this profile.
function pruneNotificationRecords() {
  updateNotificationStore(store => {
    const rooms = loadRoomsMap();
    const req = store.openCursor();
    req.onsuccess = () => {
      const cursor = req.result;
      if (!cursor) return;
      const id = cursor.primaryKey;
      const record = notificationRecord(rooms[id], localStorage.getItem('collar.push.' + id));
      if (record) cursor.update(record);
      else cursor.delete();
      cursor.continue();
    };
  });
}

function saveRoomRecord(room) {
  const all = loadRoomsMap();
  all[room.roomId] = room;
  localStorage.setItem(STORAGE_KEY, JSON.stringify(all));
  if (localStorage.getItem('collar.push.' + room.roomId)) syncNotificationRecord(room.roomId);
}

function deleteRoomRecord(roomId) {
  const all = loadRoomsMap();
  delete all[roomId];
  localStorage.setItem(STORAGE_KEY, JSON.stringify(all));
  localStorage.removeItem('collar.push.' + roomId);
  syncNotificationRecord(roomId);
}

function formatTime(ts) {
  const d = new Date(ts || Date.now());
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

// ─── Full-screen Terminal / Screen panels ─────────────────────────────────────
// Uses the Fullscreen API where the browser supports it on elements; otherwise (iPhone
// Safari) the panel is maximized to fill the window with CSS.

const ICON_EXPAND = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 3 21 3 21 9"></polyline><polyline points="9 21 3 21 3 15"></polyline><line x1="21" y1="3" x2="14" y2="10"></line><line x1="3" y1="21" x2="10" y2="14"></line></svg>';
const ICON_COLLAPSE = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 14 10 14 10 20"></polyline><polyline points="20 10 14 10 14 4"></polyline><line x1="14" y1="10" x2="21" y2="3"></line><line x1="3" y1="21" x2="10" y2="14"></line></svg>';
const FULLSCREEN_BTN_HTML = `<button class="icon-btn panel-fs-btn" data-panel-fullscreen aria-label="Full screen" title="Full screen">${ICON_EXPAND}</button>`;

function fullscreenElement() {
  return document.fullscreenElement || document.webkitFullscreenElement || null;
}

function setupPanelFullscreen(overlay, { lockEscape = false } = {}) {
  const panel = overlay.querySelector('.term-panel');
  const btn = overlay.querySelector('[data-panel-fullscreen]');
  if (!panel || !btn) return;

  const isOn = () => fullscreenElement() === panel || overlay.classList.contains('is-maximized');
  const render = () => {
    const on = isOn();
    btn.innerHTML = on ? ICON_COLLAPSE : ICON_EXPAND;
    btn.title = on ? 'Exit full screen' : 'Full screen';
    btn.setAttribute('aria-label', btn.title);
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
  };

  btn.addEventListener('click', async (e) => {
    e.stopPropagation();
    if (isOn()) {
      exitPanelFullscreen(overlay);
      render();
      return;
    }
    const request = panel.requestFullscreen || panel.webkitRequestFullscreen;
    let native = false;
    if (request) {
      try {
        await request.call(panel);
        native = true;
      } catch {
        // fall back to filling the window
      }
    }
    if (native) {
      // Chromium: keep Esc for the remote session (vim, etc.); hold Esc to leave full screen.
      if (lockEscape && navigator.keyboard?.lock) {
        navigator.keyboard.lock(['Escape']).catch(() => {});
      }
    } else {
      overlay.classList.add('is-maximized');
    }
    render();
  });

  const onChange = () => {
    if (!overlay.isConnected) {
      document.removeEventListener('fullscreenchange', onChange);
      document.removeEventListener('webkitfullscreenchange', onChange);
      return;
    }
    if (fullscreenElement() !== panel) navigator.keyboard?.unlock?.();
    render();
  };
  document.addEventListener('fullscreenchange', onChange);
  document.addEventListener('webkitfullscreenchange', onChange);

  // Esc leaves the CSS-maximized fallback (native full screen handles Esc itself).
  overlay.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && overlay.classList.contains('is-maximized') && !lockEscape) {
      overlay.classList.remove('is-maximized');
      render();
    }
  });
}

function exitPanelFullscreen(overlay) {
  overlay.classList.remove('is-maximized');
  const fs = fullscreenElement();
  if (fs && overlay.contains(fs)) {
    navigator.keyboard?.unlock?.();
    const exit = document.exitFullscreen || document.webkitExitFullscreen;
    exit?.call(document)?.catch?.(() => {});
  }
}

// ─── Landing View ────────────────────────────────────────────────────────────

async function renderLanding() {
  const localMap = loadRoomsMap();
  const cryptoOk = Boolean(window.crypto && window.crypto.subtle);
  let cfg = { roomCreationGated: false, tokenAccepted: false, emailAllowed: false, authEmail: null, canCreateRoom: true };
  try {
    const res = await fetch(`${BASE}/api/config`, { cache: 'no-store' });
    if (res.ok) cfg = await res.json();
  } catch {
    // Fallback to open UI if config endpoint is unreachable
  }

  let serverRooms = [];
  if (cfg.authEmail) {
    try {
      const res = await fetch(`${BASE}/api/my-rooms`, { cache: 'no-store' });
      if (res.ok) {
        const data = await res.json();
        serverRooms = Array.isArray(data.rooms) ? data.rooms : [];
      }
    } catch {
      // ignore
    }
  }

  // Merge server-side authenticated rooms with locally saved rooms
  const merged = new Map();
  for (const sr of serverRooms) {
    const loc = localMap[sr.id];
    merged.set(sr.id, {
      roomId: sr.id,
      roomName: loc?.roomName || `Room ${sr.id.slice(0, 8)}`,
      ownerFingerprint: sr.ownerFingerprint,
      lastActivityAt: sr.lastActivityAt || sr.createdAt,
      local: loc || null,
      fromServer: true,
    });
  }
  for (const loc of Object.values(localMap)) {
    if (!merged.has(loc.roomId)) {
      merged.set(loc.roomId, {
        roomId: loc.roomId,
        roomName: loc.roomName || loc.roomId,
        ownerFingerprint: loc.ownerFingerprint,
        lastActivityAt: loc.updatedAt || 0,
        local: loc,
        fromServer: false,
      });
    }
  }
  const allRooms = Array.from(merged.values()).sort(
    (a, b) => (b.lastActivityAt || 0) - (a.lastActivityAt || 0)
  );

  const savedToken = sessionStorage.getItem(CREATE_TOKEN_KEY) || '';
  const needsPasscode = cfg.roomCreationGated && !cfg.canCreateRoom && cfg.tokenAccepted;
  const blockedByEmailOnly = cfg.roomCreationGated && !cfg.canCreateRoom && !cfg.tokenAccepted;

  appEl.innerHTML = `
    <main class="landing">
      <div class="brand">
        <img src="${BASE}/icon-192.png" alt="Collar" />
        <h1>Collar</h1>
      </div>
      <p class="tagline">
        Self-hosted, encrypted messaging and remote access for people, machines, and agents.
      </p>

      ${
        !cryptoOk
          ? `<div class="card" style="border-color: var(--amber);">
               <strong>HTTPS required for Web Crypto</strong>
               <p style="color: var(--muted); font-size: 13px; margin: 6px 0 0;">
                 Open Collar over <code>https://</code> or <code>http://localhost</code> so your browser can generate Ed25519 and AES-GCM keys.
               </p>
             </div>`
          : ''
      }

      ${
        blockedByEmailOnly
          ? `<div class="card" style="border-color: var(--amber);">
               <strong>Room creation is restricted</strong>
               <p style="color: var(--muted); font-size: 13px; margin: 6px 0 0;">
                 Only authorized accounts can create new rooms on this server. If someone sent you a guest link or an owner pairing link, paste it below or open it directly.
               </p>
             </div>`
          : `<div class="card">
               ${
                 cfg.emailAllowed && cfg.authEmail
                   ? `<div style="margin-bottom: 12px; font-size: 12px; color: var(--muted);">
                        Signed in as <span class="badge badge-ok">${escapeHtml(cfg.authEmail)}</span>
                      </div>`
                   : ''
               }
               <form id="create-room-form">
                 <label class="field-label" for="room-name-input">Room name</label>
                 <input id="room-name-input" class="input" type="text" placeholder="great-experimental-room" required maxlength="64" autocomplete="off" />
                 <label class="field-label" for="owner-name-input" style="margin-top: 12px;">Your display name (optional)</label>
                 <input id="owner-name-input" class="input" type="text" value="${escapeHtml(localStorage.getItem(PROFILE_NAME_KEY) || '')}" placeholder="You" maxlength="40" autocomplete="off" />
                 ${
                   needsPasscode
                     ? `<label class="field-label" for="create-token-input" style="margin-top: 12px;">Creation passcode</label>
                        <input id="create-token-input" class="input" type="password" placeholder="Enter room creation passcode" required autocomplete="off" />
                        <label style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:12px;color:var(--muted);cursor:pointer;">
                          <input id="remember-token-check" type="checkbox" ${savedToken ? 'checked' : ''} />
                          Remember passcode for this tab
                        </label>`
                     : ''
                 }
                 <button type="submit" class="btn btn-primary btn-full" ${!cryptoOk ? 'disabled' : ''}>Create encrypted room</button>
               </form>
             </div>`
      }

      <div class="card">
        <form id="join-link-form">
          <label class="field-label" for="join-link-input">Open a guest link or owner pairing link</label>
          <div style="display:flex;gap:8px;">
            <input id="join-link-input" class="input" type="url" placeholder="Paste a guest link or owner pairing link..." required autocomplete="off" />
            <button type="submit" class="btn btn-secondary" style="flex-shrink:0;">Open</button>
          </div>
        </form>
      </div>

      ${
        allRooms.length > 0
          ? `<div class="card">
               <div class="field-label">${cfg.authEmail ? 'Your active rooms' : 'Rooms on this device'}</div>
               <div class="saved-rooms">
                 ${allRooms
                   .map((r) => {
                     const canOpen = Boolean(r.local);
                     const canClose = Boolean(r.fromServer || r.local?.isOwner);
                     const href = r.local
                       ? `${BASE}/r/${encodeURIComponent(r.roomId)}#${encodeURIComponent(r.local.roomSecret)}.${encodeURIComponent(r.local.ownerFingerprint)}`
                       : '';
                     const sub = `${r.local ? (r.local.isOwner ? 'Owner' : 'Guest') : 'Owner key on another device'} · ${formatFingerprint(r.ownerFingerprint)}${r.lastActivityAt ? ` · ${formatTime(r.lastActivityAt)}` : ''}`;
                     return `
                       <div class="saved-room-item" style="gap: 10px;">
                         ${
                           canOpen
                             ? `<a href="${href}" style="flex:1;min-width:0;color:inherit;">
                                  <strong style="display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(r.roomName)}</strong>
                                  <div style="font-size: 12px; color: var(--muted);">${escapeHtml(sub)}</div>
                                </a>`
                             : `<div style="flex:1;min-width:0;">
                                  <strong style="display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(r.roomName)}</strong>
                                  <div style="font-size: 12px; color: var(--muted);">${escapeHtml(sub)}</div>
                                  <div style="font-size: 12px; color: var(--muted); margin-top: 4px;">Open the guest link on this browser, then choose <strong>Request control</strong> in the room menu. Approve this browser from the device that created the room.</div>
                                </div>`
                         }
                         ${
                           canOpen
                             ? `<button class="btn btn-secondary" style="padding:6px 10px;font-size:12px;" data-copy-room-link="${escapeHtml(r.roomId)}" title="Guests can chat and watch shared sessions, but cannot start or control Terminal or Screen">Copy Guest Link</button>`
                             : ''
                         }
                         ${
                           canClose
                             ? `<button class="btn btn-danger" style="padding:6px 10px;font-size:12px;" data-close-room="${escapeHtml(r.roomId)}" data-from-server="${r.fromServer ? '1' : '0'}">Close</button>`
                             : ''
                         }
                       </div>`;
                   })
                   .join('')}
               </div>
             </div>`
          : ''
      }
    </main>
  `;

  appEl.querySelectorAll('[data-copy-room-link]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.dataset.copyRoomLink;
      const loc = localMap[targetId];
      if (!loc?.roomSecret || !loc?.ownerFingerprint) {
        showToast('Room key not available on this device');
        return;
      }
      const fullUrl = `${window.location.origin}${BASE}/r/${encodeURIComponent(targetId)}#${encodeURIComponent(loc.roomSecret)}.${encodeURIComponent(loc.ownerFingerprint)}`;
      const meta = await fetch(`${BASE}/api/rooms/${encodeURIComponent(targetId)}`, { cache: 'no-store' })
        .then((r) => (r.ok ? r.json() : {})).catch(() => ({}));
      if (meta.accessMode === 'invite') {
        const roomHref = `${BASE}/r/${encodeURIComponent(targetId)}#${encodeURIComponent(loc.roomSecret)}.${encodeURIComponent(loc.ownerFingerprint)}`;
        const dlg = buildDialog('Invite-only room', `
          <p class="dialog-text">This room has no shareable guest link. Open the room and choose <strong>Invite People</strong> to create a single-use invite.</p>
          <div class="dialog-actions"><a class="btn btn-primary" href="${escapeHtml(roomHref)}">Open room</a></div>`);
        dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.remove(); });
        dlg.querySelector('#close-modal-btn').addEventListener('click', () => dlg.remove());
        return;
      }
      showGuestLinkDialog(fullUrl);
    });
  });

  appEl.querySelectorAll('[data-close-room]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.dataset.closeRoom;
      const fromServer = btn.dataset.fromServer === '1';
      if (!(await confirmDialog({
        title: 'Close room for everyone?',
        body: 'Everyone is disconnected, and every encrypted message is erased from the relay. This cannot be undone.',
        confirmLabel: 'Close room',
        danger: true,
      }))) {
        return;
      }
      try {
        let res;
        if (fromServer) {
          res = await fetch(`${BASE}/api/my-rooms/close`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ roomId: targetId }),
          });
        } else {
          const loc = localMap[targetId];
          if (!loc?.identity) throw new Error('Missing owner key');
          const closeBody = await roomCloseBody(targetId, loc.identity);
          res = await fetch(`${BASE}/api/rooms/${encodeURIComponent(targetId)}/close`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(closeBody),
          });
        }
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.error || 'Could not close room');
        }
        deleteRoomRecord(targetId);
        showToast('Room closed');
        void renderLanding();
      } catch (err) {
        showToast(err.message || 'Could not close room');
      }
    });
  });

  const joinForm = document.getElementById('join-link-form');
  joinForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const raw = document.getElementById('join-link-input').value.trim();
    if (!raw) return;
    try {
      const u = new URL(raw, window.location.origin);
      const m = u.pathname.match(/\/r\/([A-Za-z0-9_-]{12,64})$/);
      if (!m || !u.hash) throw new Error('Invalid guest or owner pairing link');
      window.location.href = `${BASE}/r/${m[1]}${u.hash}`;
    } catch {
      showToast('Paste a full Collar guest or owner pairing link (including #...)');
    }
  });

  const passcodeInput = document.getElementById('create-token-input');
  if (passcodeInput) passcodeInput.value = savedToken;
  document.getElementById('remember-token-check')?.addEventListener('change', (event) => {
    if (!event.currentTarget.checked) sessionStorage.removeItem(CREATE_TOKEN_KEY);
  });
  const form = document.getElementById('create-room-form');
  form?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const roomName = document.getElementById('room-name-input').value.trim();
    const ownerName = document.getElementById('owner-name-input').value.trim() || 'Owner';
    const tokenInput = document.getElementById('create-token-input');
    const rememberCheck = document.getElementById('remember-token-check');
    const token = tokenInput ? tokenInput.value.trim() : '';
    if (!roomName) return;

    try {
      // Post-quantum hybrid owner key (Ed25519 + ML-DSA-65); the room pins its kid.
      const identity = await generateIdentity({ v2: true });
      // 256-bit room secret: keeps a 128-bit margin even against Grover-style quantum search.
      const roomSecret = randomB64u(32);
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers.Authorization = `Bearer ${token}`;

      const res = await fetch(`${BASE}/api/rooms`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ownerPubKey: identity.pubKey, ownerPqPub: identity.pqPub, accessMode: 'invite' }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to create room');
      if (data.ownerFingerprint !== identity.kid) throw new Error('The relay did not accept the post-quantum owner key. Reload and try again.');

      if (tokenInput) {
        if (rememberCheck?.checked && token) sessionStorage.setItem(CREATE_TOKEN_KEY, token);
        else sessionStorage.removeItem(CREATE_TOKEN_KEY);
      }

      const ownerNameInput = document.getElementById('owner-name-input').value.trim();
      if (ownerNameInput) localStorage.setItem(PROFILE_NAME_KEY, ownerNameInput);
      const device = getDeviceInfo();
      saveRoomRecord({
        roomId: data.id,
        roomName,
        displayName: ownerName,
        roomSecret,
        ownerFingerprint: data.ownerFingerprint,
        isOwner: true,
        identity,
        devices: { [device.deviceId]: { ...device, lastSeen: Date.now() } },
        updatedAt: Date.now(),
      });

      window.location.href = `${BASE}/r/${data.id}#${roomSecret}.${data.ownerFingerprint}`;
    } catch (err) {
      showToast(err.message || 'Error creating room');
    }
  });
}

// ─── Room View ───────────────────────────────────────────────────────────────

async function initRoomView(roomId) {
  let rawHash = window.location.hash.startsWith('#') ? window.location.hash.slice(1) : '';
  let roomSecret = '';
  let ownerFingerprint = '';
  let pairedIdentity = null;
  let pairedRoomName = '';
  let pairedRoomNameSeq = 0;
  let pairedOwnerName = '';
  let inviteToken = '';
  let ownerInvite = null;
  let state_inviteError = '';

  if (rawHash.startsWith('pair=')) {
    const params = new URLSearchParams(rawHash);
    const pairVal = params.get('pair') || '';
    pairedRoomName = params.get('name') || '';
    pairedOwnerName = params.get('owner') || '';
    const [sec, pub, seed, pqSeed] = pairVal.split('.');
    if (sec && pub && seed) {
      roomSecret = sec;
      if (pqSeed) {
        pairedIdentity = await upgradeIdentity({ pubKey: pub, privSeed: seed }, pqSeed);
        ownerFingerprint = pairedIdentity.kid;
      } else {
        ownerFingerprint = await computeFingerprint(pub);
        pairedIdentity = { pubKey: pub, privSeed: seed, fingerprint: ownerFingerprint };
      }
      // Clean sensitive private seed out of the address bar immediately
      history.replaceState(null, '', `${BASE}/r/${roomId}#${roomSecret}.${ownerFingerprint}`);
    }
  } else if (rawHash.includes('.')) {
    const [sec, fp, invite, ownerKey] = rawHash.split('.');
    roomSecret = sec;
    ownerFingerprint = fp;
    if (invite && ownerKey && /^[\w-]{22,64}$/.test(invite) && /^[\w-]{43}$/.test(ownerKey)) {
      ownerInvite = { token: invite, key: ownerKey };
    } else if (invite && /^[\w-]{22,64}$/.test(invite)) inviteToken = invite;
    // The invite works once: keep it out of the address bar and history.
    if (invite) history.replaceState(null, '', `${BASE}/r/${roomId}#${roomSecret}.${ownerFingerprint}`);
  }

  if (ownerInvite) {
    // Owner invite: claim the encrypted owner keys once, open them with the key from the link,
    // and check they are the owner pinned in the link before trusting them.
    const fail = (title, text) => {
      appEl.innerHTML = `<main class="landing"><div class="card no-access"><h2>${escapeHtml(title)}</h2><p style="color:var(--muted)">${escapeHtml(text)}</p><a class="btn btn-primary" href="${HOME_HREF}">Go home</a></div></main>`;
    };
    const res = await fetch(`${BASE}/api/rooms/${roomId}/invites/claim`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: ownerInvite.token }),
    }).catch(() => null);
    const data = res ? await res.json().catch(() => ({})) : {};
    if (!res?.ok) {
      fail('Owner invite not accepted', data.error || 'The relay could not be reached. Reload to try again.');
      return;
    }
    try {
      const b = await openOwnerBundle(roomId, data.inviteId, ownerInvite.key, data.bundle);
      const id = b.pqSeed
        ? await upgradeIdentity({ pubKey: b.pubKey, privSeed: b.privSeed }, b.pqSeed)
        : { pubKey: b.pubKey, privSeed: b.privSeed, fingerprint: await computeFingerprint(b.pubKey) };
      if (id.fingerprint !== ownerFingerprint) throw new Error('owner mismatch');
      pairedIdentity = id;
      pairedRoomName = normalizeRoomName(b.roomName);
      pairedRoomNameSeq = Number.isInteger(b.roomNameSeq) && b.roomNameSeq > 0 ? b.roomNameSeq : 0;
      pairedOwnerName = String(b.ownerName || '').slice(0, 40);
    } catch {
      fail('Owner invite could not be opened', 'The link is incomplete or does not match this room. Ask the owner for a new one.');
      return;
    }
  }

  const savedMap = loadRoomsMap();
  let room = savedMap[roomId];
  let shouldPromptName = false;
  const savedProfileName = localStorage.getItem(PROFILE_NAME_KEY) || '';

  if (pairedIdentity) {
    const device = getDeviceInfo();
    const resolvedName = pairedOwnerName || room?.displayName || savedProfileName || '';
    if (resolvedName) localStorage.setItem(PROFILE_NAME_KEY, resolvedName);
    else shouldPromptName = true;
    room = {
      roomId,
      roomName: pairedRoomName || room?.roomName || `room-${roomId.slice(0, 6)}`,
      roomNameSeq: Math.max(pairedRoomNameSeq, Number(room?.roomNameSeq) || 0),
      displayName: resolvedName || 'Owner',
      roomSecret,
      ownerFingerprint,
      isOwner: true,
      identity: pairedIdentity,
      devices: { ...(room?.devices || {}), [device.deviceId]: { ...device, lastSeen: Date.now() } },
      updatedAt: Date.now(),
    };
    saveRoomRecord(room);
    showToast('Paired as owner: this device can now start and control Terminal and Screen');
  } else if (!room) {
    if (!roomSecret || !ownerFingerprint) {
      appEl.innerHTML = `<main class="landing"><div class="card"><h2>Missing room key</h2><p style="color:var(--muted)">This link is missing the #key fragment needed to decrypt messages.</p><a class="btn btn-primary" href="${HOME_HREF}">Go home</a></div></main>`;
      return;
    }
    const guestIdentity = await generateIdentity({ v2: isV2Fingerprint(ownerFingerprint) });
    const device = getDeviceInfo();
    shouldPromptName = true;
    room = {
      roomId,
      roomName: `room-${roomId.slice(0, 6)}`,
      displayName: savedProfileName || 'Guest',
      roomSecret,
      ownerFingerprint,
      isOwner: false,
      identity: guestIdentity,
      devices: { [device.deviceId]: { ...device, lastSeen: Date.now() } },
      updatedAt: Date.now(),
    };
    saveRoomRecord(room);
  } else {
    roomSecret = room.roomSecret;
    ownerFingerprint = room.ownerFingerprint;
    if (room.displayName === 'Owner' || room.displayName === 'Guest') {
      if (savedProfileName) {
        room.displayName = savedProfileName;
      } else {
        shouldPromptName = true;
      }
    }
    room.updatedAt = Date.now();
    saveRoomRecord(room);
  }

  const roomV2 = isV2Fingerprint(ownerFingerprint);
  if (roomV2 && room?.identity?.version !== 2 && room?.identity && !room.isOwner) {
    // A guest key from before this room used v2 keys: add an ML-DSA-65 key to it.
    room.identity = await upgradeIdentity(room.identity);
    saveRoomRecord(room);
  }
  if (roomV2 && room?.identity && !room.isOwner) {
    // Register this device's public keys so others can verify its messages (idempotent).
    await fetch(`${BASE}/api/rooms/${roomId}/keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(await keyRegistrationBody(room.identity, roomId)),
    }).catch(() => {});
  }

  const renderNoAccess = (title, message) => {
    appEl.innerHTML = `<main class="landing"><div class="card no-access">
      <div class="no-access-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"></rect><path d="M8 11V7a4 4 0 0 1 8 0v4"></path></svg>
      </div>
      <h2>${escapeHtml(title)}</h2>
      <p style="color:var(--muted)">${message}</p>
      <div class="dialog-actions" style="justify-content:center">
        <button class="btn btn-secondary" id="no-access-forget">Remove from this browser</button>
        <a class="btn btn-primary" href="${HOME_HREF}">Go home</a>
      </div></div></main>`;
    document.getElementById('no-access-forget')?.addEventListener('click', () => {
      deleteRoomRecord(roomId);
      window.location.href = HOME_HREF;
    });
  };

  if (inviteToken && room?.identity) {
    const redeemRes = await fetch(`${BASE}/api/rooms/${roomId}/invites/redeem`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(await redeemInviteRequest(room.identity, roomId, inviteToken)),
    }).catch(() => null);
    if (!redeemRes?.ok && redeemRes?.status !== 404 && redeemRes?.status !== 410) {
      renderNoAccess('Could not use this invite', 'The relay could not be reached. Reload to try again.');
      return;
    }
    if (redeemRes && !redeemRes.ok) {
      const err = await redeemRes.json().catch(() => ({}));
      // A device that is already a member can still open the room below.
      state_inviteError = err.error || 'This invite cannot be used. Ask the room owner for a new one.';
    }
  }

  // Verify room exists on server
  const metaRes = await fetch(`${BASE}/api/rooms/${roomId}`, {
    headers: room?.identity ? { 'X-Collar-Auth': await authToken(room.identity, roomId) } : {},
  });
  if (!metaRes.ok) {
    appEl.innerHTML = `<main class="landing"><div class="card"><h2>Room not found</h2><p style="color:var(--muted)">This room does not exist or has been removed.</p><a class="btn btn-primary" href="${HOME_HREF}">Create a new room</a></div></main>`;
    return;
  }
  const meta = await metaRes.json();
  if (meta.closed) {
    appEl.innerHTML = `<main class="landing"><div class="card"><h2>Room closed</h2><p style="color:var(--muted)">The owner closed this room for everyone.</p><a class="btn btn-primary" href="${HOME_HREF}">Create a new room</a></div></main>`;
    return;
  }
  if (meta.accessMode === 'invite' && meta.member === false) {
    renderNoAccess(
      state_inviteError ? 'Invite not accepted' : 'This room needs an invite',
      escapeHtml(state_inviteError || 'The owner made this room invite-only, so guest links no longer work. Ask them for a single-use invite link.')
    );
    return;
  }
  let roomMode = meta.accessMode === 'invite' ? 'invite' : 'open';

  const canonicalUrl = `${BASE_ORIGIN}/r/${roomId}#${roomSecret}.${ownerFingerprint}`;
  const state = {
    room,
    canonicalUrl,
    messages: [],
    seenIds: new Set(),
    seenSignatures: new Set(),
    answeredIds: new Set(),
    allowed: new Set(),
    agents: new Map(), // fingerprint -> { name, state, lastSeen }
    devices: { ...(room.devices || {}) },
    lastSeq: 0,
    ws: null,
    menuOpen: false,
    modal: null,
    terminals: new Map(), // sessionId -> term session
    screens: new Map(),   // sessionId -> screen session
    hosts: new Map(),     // hostId -> { hostId, hostName, capabilities, termActive, screenActive, lastSeen }
    openTermId: null,
    openScreenId: null,
    pendingOpenTermHost: null,
    pendingOpenScreenHost: null,
    names: new Map(), // sender public key -> display name, from decrypted messages
  };

  const grants = new Map();
  let refreshSequence = 0;
  let accessReadAt = 0;
  // Access changes are pushed (device_access); the poll is only a fallback, so a grant read
  // within this window still counts. Hosts re-verify every grant themselves.
  const ACCESS_POLL_MS = 60000;
  const ACCESS_FRESH_MS = 75000;
  let displayedRole = '';
  const accessUrl = `${BASE}/api/rooms/${roomId}/device-access`;
  const liveRequests = new Map();

  // ── Identities: Ed25519 keys in v1 rooms, post-quantum kids in v2 rooms ──
  const myId = () => identityId(room.identity);
  const idOf = (dec) => dec?.senderId || dec?.envelope?.senderKid || dec?.envelope?.senderPubKey;
  /** Display fingerprint for a subject id. */
  const idFingerprint = async (subject) => (roomV2 ? subject : computeFingerprint(subject));
  const keyCache = new Map(); // kid -> Promise<{ ed, pq } | null>
  if (roomV2) {
    if (room.identity?.version === 2) keyCache.set(room.identity.kid, Promise.resolve({ ed: room.identity.pubKey, pq: room.identity.pqPub }));
    if (meta.ownerPqPub) {
      keyCache.set(ownerFingerprint, kidFor(meta.ownerPubKey, meta.ownerPqPub)
        .then((k) => (k === ownerFingerprint ? { ed: meta.ownerPubKey, pq: meta.ownerPqPub } : null)).catch(() => null));
    }
  }
  /** Public keys for a kid, from the relay, accepted only if they hash to that kid. */
  function resolveKeys(kid) {
    if (!keyCache.has(kid)) {
      keyCache.set(kid, fetch(`${BASE}/api/rooms/${roomId}/keys?kid=${encodeURIComponent(kid)}`, { cache: 'no-store' })
        .then((r) => (r.ok ? r.json() : { keys: [] }))
        .then(async ({ keys }) => {
          const k = keys?.find((x) => x.kid === kid);
          return k && (await kidFor(k.ed, k.pq)) === kid ? { ed: k.ed, pq: k.pq } : null;
        })
        .catch(() => { keyCache.delete(kid); return null; }));
    }
    return keyCache.get(kid);
  }
  // Live (session) keys hosts sign term/screen frames with; crypto.js re-verifies each binding.
  const liveKeyCache = new Map();
  function resolveLiveKey(pub) {
    if (!liveKeyCache.has(pub)) {
      liveKeyCache.set(pub, roomFetch(`/live-keys?pub=${encodeURIComponent(pub)}`)
        .then((r) => (r.ok ? r.json() : { keys: [] }))
        .then(({ keys }) => keys?.find((k) => k.livePub === pub) || null)
        .catch(() => null)
        .then((rec) => { if (!rec) liveKeyCache.delete(pub); return rec; }));
    }
    return liveKeyCache.get(pub);
  }
  const openEnvelope = (envelope) => verifyAndDecrypt({ roomId, roomSecret, envelope, v2Room: roomV2, resolveKeys, resolveLiveKey });

  // Live frames are opt-in: the relay only sends this tab terminal output / screen frames while
  // that drawer is open and the tab is visible, and hosts pause capture while nobody watches.
  let liveWatchSent = null;
  function updateLiveWatch(force = false) {
    const visible = document.visibilityState !== 'hidden';
    const types = [];
    if (visible && state.openTermId) types.push('term');
    if (visible && state.openScreenId) types.push('screen');
    const key = types.join(',');
    if (!force && key === liveWatchSent) return;
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ action: 'live', types }));
      liveWatchSent = key;
    }
  }
  document.addEventListener('visibilitychange', () => {
    const wasWatching = liveWatchSent;
    updateLiveWatch();
    // Back in view: frames were skipped while hidden, so ask the hosts for a fresh picture.
    if (document.visibilityState === 'visible' && liveWatchSent && liveWatchSent !== wasWatching) {
      if (state.openTermId) {
        const t = state.terminals.get(state.openTermId);
        if (t) sendTermSyncRequest(t, 'reconnect');
      }
      if (state.openScreenId) syncScreen(state.screens.get(state.openScreenId));
    } else if (document.visibilityState === 'hidden' && state.openTermId) {
      const t = state.terminals.get(state.openTermId);
      if (t && t.viewerId && canControlSession(t) && t.mode === 'rw') {
        void sendTermFrame({ kind: 'term_focus', sessionId: t.sessionId, viewerId: t.viewerId, focused: false });
      }
    }
    if (document.visibilityState === 'visible') void refreshAccess();
  });

  /** fetch() to this room's relay API, proving this device's key (needed in invite-only rooms). */
  async function roomFetch(path, init = {}) {
    const headers = { ...(init.headers || {}), 'X-Collar-Auth': await authToken(room.identity, roomId) };
    return fetch(`${BASE}/api/rooms/${roomId}${path}`, { ...init, headers });
  }

  const jsonPost = (path, body) => roomFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

  function activeGrant(key) {
    const record = grants.get(key);
    const now = Date.now();
    return now - accessReadAt < ACCESS_FRESH_MS && record && ['operator', 'coowner'].includes(record.role) &&
      record.issued <= now && (!record.expires || now < record.expires) ? record : null;
  }

  function canOperate() {
    return room.isOwner || Boolean(activeGrant(myId()));
  }

  function canManageRoom() {
    return room.isOwner || activeGrant(myId())?.role === 'coowner';
  }

  function myRole() {
    if (room.isOwner) return 'Owner';
    if (canManageRoom()) return 'Co-owner';
    return canOperate() ? 'Operator' : 'Guest';
  }

  function signAdmin(fields) {
    if (room.isOwner) return ownerStatement(room.identity, fields);
    const grant = activeGrant(myId());
    if (grant?.role !== 'coowner') throw Error('Co-owner access has ended');
    return adminAction(room.identity, roomId, grant.id, fields.join('|'));
  }

  function devicesMenuLabel() {
    if (canManageRoom()) return 'Devices & Access';
    return canOperate() ? 'Control access' : 'Request control';
  }

  function showAccessStatus() {
    const record = grants.get(myId());
    const badge = document.getElementById('access-role');
    const label = myRole();
    if (!badge) return;
    badge.title = label === 'Operator' ? (record.expires ? 'Access until ' + new Date(record.expires).toLocaleString() : 'Access until revoked') : label;
    if (displayedRole === label) return;
    if (displayedRole && !room.isOwner) {
      if (state.openTermId) openTerminalDrawer(state.openTermId);
      if (state.openScreenId) openScreenDrawer(state.openScreenId);
      showToast(`Your role is now ${label}`);
      closeModal();
      if (!canManageRoom()) { shownInvite = null; invitePrefs.owner = false; }
    }
    displayedRole = label;
    badge.textContent = label;
    renderMenuIfChanged();
    badge.classList.toggle('badge-ok', label !== 'Guest');
    badge.classList.toggle('badge-guest', label === 'Guest');
    if (label === 'Operator' && document.querySelector('#access-request-code')) closeModal();
    renderStream();
    updateTerminalButton();
    renderHeaderStatus();
  }

  async function refreshAccess() {
    const seq = ++refreshSequence;
    const started = Date.now();
    try {
      const res = await roomFetch('/device-access', { cache: 'no-store', signal: AbortSignal.timeout(4000) });
      if (!res.ok) throw Error('Device access unavailable');
      const data = await res.json();
      const ownerKeys = roomV2 ? { ed: data.owner, pq: data.ownerPq } : data.owner;
      const ownerCheck = roomV2 ? await kidFor(data.owner, data.ownerPq || '').catch(() => '') : await computeFingerprint(data.owner);
      if (ownerCheck !== ownerFingerprint) throw Error('Owner mismatch');
      const records = await Promise.all(data.records.map(r => verifyDeviceAccess(ownerKeys, r, roomId)));
      if (seq !== refreshSequence) return;
      grants.clear();
      for (const r of records) if (r) grants.set(r.subject, r);
      accessReadAt = started;
    } catch {
      if (seq === refreshSequence) accessReadAt = 0;
    }
    showAccessStatus();
  }

  async function setAccess(subject, duration, role = 'operator') {
    const issued = Date.now();
    const revision = (grants.get(subject)?.revision || 0) + 1;
    const fields = ['collar-access-v1', roomId, subject, revision, issued,
      duration > 0 ? issued + duration : 0, duration === -1 ? 'revoked' : role, randomB64u(16)];
    if (!room.isOwner) {
      const parent = activeGrant(myId());
      if (parent?.role !== 'coowner') throw Error('Co-owner access has ended');
      if (parent.expires && duration !== -1) fields[5] = Math.min(Number(fields[5]) || parent.expires, parent.expires);
      fields.push(myId(), parent.id);
    }
    const res = await fetch(accessUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(await signAccessGrant(room.identity, fields)) });
    await refreshAccess();
    if (!res.ok) throw Error('Access update failed. Reopen Devices and try again.');
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  async function sendEphemeralFrame(type, payload) {
    const env = await encryptAndSign({
      roomId,
      roomSecret,
      identity: room.identity,
      payload: {
        ...payload,
        grantId: activeGrant(myId())?.id,
        senderName: room.displayName || (room.isOwner ? 'Owner' : 'Guest'),
        senderRole: 'human',
        deviceId: getDeviceInfo().deviceId,
        ts: Date.now(),
      },
      type,
      notify: false,
    });
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ action: 'send', envelope: env }));
      return;
    }
    await roomFetch('/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(env),
    });
  }

  function sendTermFrame(payload) {
    return sendEphemeralFrame('term', payload);
  }

  function sendScreenFrame(payload) {
    return sendEphemeralFrame('screen', payload);
  }

  function getActiveTerminals() {
    return Array.from(state.terminals.values()).filter((t) => t.active);
  }

  function getActiveScreens() {
    return Array.from(state.screens.values()).filter((s) => s.active);
  }

  function canControlSession(session) {
    return room.isOwner || (canOperate() && (session.deviceAccess || state.hosts.get(session.hostId)?.capabilities?.deviceAccess));
  }

  function getLiveHosts(capability) {
    const now = Date.now();
    const out = [];
    for (const [id, h] of state.hosts.entries()) {
      if (now - (h.lastSeen || 0) > HOST_STALE_MS) {
        state.hosts.delete(id);
        continue;
      }
      if (!room.isOwner && !h.capabilities?.deviceAccess) continue;
      if (!capability || h.capabilities?.[capability]) out.push(h);
    }
    return out;
  }

  // Header button look follows what this device can do right now:
  //   start   - nothing live, this device may start a session
  //   control - a live session this device can type into or click
  //   view    - a live session this device can only watch
  function setSessionButton(btn, kind, active, hosts) {
    if (!btn) return;
    const noun = kind === 'term' ? 'terminal' : 'screen share';
    let look = '';
    let label = '';
    if (active.length > 0) {
      const controllable = active.filter((x) => x.mode === 'rw' && canControlSession(x));
      look = controllable.length > 0 ? 'control' : 'view';
      if (active.length > 1) {
        label = `${active.length} live ${noun}s` + (look === 'control' ? ` (you can control ${controllable.length})` : ' (view only)');
      } else if (look === 'control') {
        label = `Open ${noun} (you can control it)`;
      } else {
        label = `Watch ${noun} (view only${active[0].mode === 'rw' && !room.isOwner ? ': ask the owner for device access to control it' : ''})`;
      }
    } else if (hosts.length > 0) {
      look = 'start';
      label = hosts.length === 1 ? `Start remote ${noun}` : `Start ${noun} (${hosts.length} hosts)`;
    }
    btn.classList.toggle('hidden', !look);
    btn.classList.toggle('active', look === 'control');
    btn.classList.toggle('view-only', look === 'view');
    btn.dataset.look = look;
    if (look) {
      btn.title = label;
      btn.setAttribute('aria-label', label);
    }
  }

  function formatAgentStatus(st) {
    if (!st || typeof st !== 'object' || !st.state) return null;
    const stateName = String(st.state);
    const kind = st.kind ? String(st.kind) : '';
    const pct = Number.isInteger(st.progress) ? ` ${st.progress}%` : '';
    let label = stateName;
    if (stateName === 'working') label = `Working${pct}`;
    else if (stateName === 'blocked') label = kind ? `Blocked (${kind})` : 'Blocked';
    else if (stateName === 'error') label = 'Error';
    else if (stateName === 'done') label = 'Done';
    else if (stateName === 'idle') label = 'Idle';
    const detail = [st.app, st.title, st.msg].filter(Boolean).join(' — ');
    return { state: stateName, label, detail };
  }

  function updateTerminalButton() {
    try { renderMenuIfChanged(); } catch { /* menu not built yet */ }
    const activeTerms = getActiveTerminals();
    const termBtn = document.getElementById('open-term-btn');
    setSessionButton(termBtn, 'term',
      activeTerms, canOperate() ? getLiveHosts('term') : []);
    if (termBtn) {
      const priority = ['blocked', 'error', 'working', 'done', 'idle'];
      let picked = null;
      for (const p of priority) {
        const hit = activeTerms.find((x) => x.agentStatus?.state === p);
        if (hit) { picked = formatAgentStatus(hit.agentStatus); break; }
      }
      if (picked) {
        termBtn.dataset.agentStatus = picked.state;
        const suffix = picked.detail ? ` — ${picked.label}: ${picked.detail}` : ` — ${picked.label}`;
        termBtn.title = (termBtn.title || 'Terminal') + suffix;
      } else {
        delete termBtn.dataset.agentStatus;
      }
    }
    setSessionButton(document.getElementById('open-screen-btn'), 'screen',
      getActiveScreens(), canOperate() ? getLiveHosts('screen') : []);
  }

  function deactivateHostSessions(kind, hostId) {
    const map = kind === 'term' ? state.terminals : state.screens;
    let changed = false;
    for (const sess of map.values()) {
      if (sess.active && (!hostId || sess.hostId === hostId)) {
        if (kind === 'screen') {
          if (sess.open) closeScreenDrawer();
          else closeScreenVideo(sess);
        }
        sess.active = false;
        changed = true;
      }
    }
    const host = hostId ? state.hosts.get(hostId) : null;
    if (host) {
      if (kind === 'term' && host.termActive) { host.termActive = false; changed = true; }
      if (kind === 'screen' && host.screenActive) { host.screenActive = false; changed = true; }
    }
    if (changed) updateTerminalButton();
  }

  function updateOpenTermHeader(t) {
    if (!t || !t.open || state.openTermId !== t.sessionId) return;
    const statusEl = document.getElementById('term-agent-status');
    if (statusEl) {
      const fmt = formatAgentStatus(t.agentStatus);
      if (fmt) {
        statusEl.textContent = fmt.label;
        statusEl.title = fmt.detail || fmt.label;
        statusEl.dataset.state = fmt.state;
        statusEl.classList.remove('hidden');
      } else {
        statusEl.textContent = '';
        statusEl.title = '';
        delete statusEl.dataset.state;
        statusEl.classList.add('hidden');
      }
    }
    const gridEl = document.getElementById('term-grid-meta');
    if (gridEl) {
      gridEl.textContent = `${t.cols || 100}×${t.rows || 30}`;
    }
    const fitBtn = document.getElementById('term-claim-fit-btn');
    if (fitBtn) {
      const canControl = Boolean(canControlSession(t) && t.mode === 'rw' && t.active);
      const following = Boolean(canControl && t.leader && t.viewerId && t.leader !== t.viewerId);
      fitBtn.classList.toggle('hidden', !following);
    }
  }

  function sendTermSyncRequest(t, reason = 'open') {
    if (!t) return;
    const syncId = randomB64u(8);
    t.pendingSyncId = syncId;
    void sendTermFrame({
      kind: 'term_sync',
      sessionId: t.sessionId,
      ...(t.viewerId ? { viewerId: t.viewerId } : {}),
      syncId,
      reason,
    });
  }

  function closeTerminalDrawer() {
    const overlay = document.getElementById('term-overlay');
    if (overlay) {
      exitPanelFullscreen(overlay);
      overlay.remove();
    }
    const t = state.openTermId ? state.terminals.get(state.openTermId) : null;
    if (t) {
      if (t.viewerId && canControlSession(t) && t.mode === 'rw' && t.active) {
        void sendTermFrame({ kind: 'term_focus', sessionId: t.sessionId, viewerId: t.viewerId, focused: false });
      }
      t.open = false;
      t.viewerId = null;
      t.pendingSyncId = null;
      if (t.resizeTimer) {
        clearTimeout(t.resizeTimer);
        t.resizeTimer = null;
      }
      if (t.resizeObs) {
        t.resizeObs.disconnect();
        t.resizeObs = null;
      }
      if (t.xterm) {
        t.xterm.dispose();
        t.xterm = null;
        t.fitAddon = null;
      }
    }
    state.openTermId = null;
    updateLiveWatch();
  }

  function openTerminalDrawer(sessionId) {
    const t = sessionId ? state.terminals.get(sessionId) : getActiveTerminals()[0];
    if (!t) return;
    closeTerminalDrawer();
    state.openTermId = t.sessionId;
    // Output stops while the drawer is closed, so start clean and let term_sync repaint it.
    t.chunks = [];
    t.viewerId = randomB64u(8);
    t.lastSeq = null;
    t.lastGapSyncAt = 0;
    updateLiveWatch();
    const hostEntry = t.hostId ? state.hosts.get(t.hostId) : null;
    const canControl = Boolean(canControlSession(t) && t.mode === 'rw' && t.active);
    const hostManaged = Boolean((room.isOwner || (canOperate() && hostEntry?.capabilities?.deviceAccess)) && hostEntry?.capabilities?.term);

    const overlay = document.createElement('div');
    overlay.className = 'term-overlay';
    overlay.id = 'term-overlay';
    overlay.innerHTML = `
      <div class="term-panel">
        <div class="term-bar">
          <div class="term-bar-title">
            <span class="dot ${t.active ? 'listening' : ''}"></span>
            <span class="label">${escapeHtml(t.title || 'Shared Terminal')}</span>
            <span class="badge ${canControl ? 'badge-warn' : ''}">${canControl ? 'Interactive' : 'Read-only'}</span>
            <span class="badge term-agent-status hidden" id="term-agent-status"></span>
            <span class="term-grid-meta" id="term-grid-meta">${t.cols || 100}×${t.rows || 30}</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            ${canControl ? '<button class="btn btn-secondary hidden" id="term-claim-fit-btn" style="padding:4px 8px;font-size:11px;" title="Resize the shared terminal to fit this screen">Fit here</button>' : ''}
            ${hostManaged ? '<button class="btn btn-danger" id="stop-host-term-btn" style="padding:5px 10px;font-size:12px;">Stop Term</button>' : ''}
            ${FULLSCREEN_BTN_HTML}
            <button class="icon-btn" id="close-term-btn" aria-label="Close terminal">✕</button>
          </div>
        </div>
        <div class="term-viewport" id="term-viewport"></div>
        ${
          canControl
            ? `<div class="term-keys" id="term-keys">
                 <button class="term-key" data-seq="\\x1b">Esc</button>
                 <button class="term-key" data-seq="\\t">Tab</button>
                 <button class="term-key" data-seq="\\x03">Ctrl+C</button>
                 <button class="term-key" data-seq="\\x04">Ctrl+D</button>
                 <button class="term-key" data-seq="\\x1a">Ctrl+Z</button>
                 <button class="term-key" data-seq="\\x1b[A">↑</button>
                 <button class="term-key" data-seq="\\x1b[B">↓</button>
                 <button class="term-key" data-seq="\\x1b[D">←</button>
                 <button class="term-key" data-seq="\\x1b[C">→</button>
                 <button class="term-key" data-seq="\\r">Enter</button>
               </div>`
            : ''
        }
      </div>
    `;
    document.body.appendChild(overlay);
    setupPanelFullscreen(overlay, { lockEscape: canControl });
    document.getElementById('close-term-btn')?.addEventListener('click', closeTerminalDrawer);
    document.getElementById('stop-host-term-btn')?.addEventListener('click', async () => {
      await sendScreenFrame({ kind: 'host_stop_term', hostId: t.hostId });
      deactivateHostSessions('term', t.hostId);
      closeTerminalDrawer();
    });
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeTerminalDrawer();
    });

    const viewport = document.getElementById('term-viewport');
    const TermCtor = window.Terminal;
    const FitCtor = window.FitAddon?.FitAddon;
    t.open = true;
    updateOpenTermHeader(t);

    if (TermCtor && viewport) {
      const term = new TermCtor({
        cols: t.cols || 100,
        rows: t.rows || 30,
        cursorBlink: canControl,
        disableStdin: !canControl,
        convertEol: false,
        fontSize: 13,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        theme: {
          background: '#020617',
          foreground: '#e2e8f0',
          cursor: '#38bdf8',
        },
      });
      const fitAddon = FitCtor ? new FitCtor() : null;
      if (fitAddon) term.loadAddon(fitAddon);
      term.open(viewport);
      t.xterm = term;
      t.fitAddon = fitAddon;

      const proposeSize = () => {
        if (!fitAddon || !t.xterm) return null;
        try {
          const dims = fitAddon.proposeDimensions();
          if (dims && dims.cols >= 20 && dims.rows >= 5) return dims;
        } catch {
          // ignore
        }
        return null;
      };

      for (const chunk of t.chunks) {
        term.write(chunk);
      }

      if (canControl) {
        const encoder = new TextEncoder();
        term.onData((data) => {
          const auto = isTerminalQueryReply(data);
          void sendTermFrame({
            kind: 'term_in',
            sessionId: t.sessionId,
            viewerId: t.viewerId,
            ...(auto ? { auto: true } : {}),
            data: bytesToB64(encoder.encode(data)),
          });
        });

        const sendSize = (claim = false) => {
          const dims = proposeSize();
          if (!dims || !t.viewerId) return;
          if (claim && t.xterm && (t.xterm.cols !== dims.cols || t.xterm.rows !== dims.rows)) {
            try { t.xterm.resize(dims.cols, dims.rows); } catch { /* ignore */ }
          }
          void sendTermFrame({
            kind: 'term_resize',
            sessionId: t.sessionId,
            viewerId: t.viewerId,
            claim,
            cols: dims.cols,
            rows: dims.rows,
          });
        };

        const ro = new ResizeObserver(() => {
          if (t.resizeTimer) clearTimeout(t.resizeTimer);
          t.resizeTimer = setTimeout(() => {
            t.resizeTimer = null;
            const isLeader = !t.leader || t.leader === t.viewerId;
            sendSize(isLeader);
          }, 80);
        });
        ro.observe(viewport);
        t.resizeObs = ro;
        // Passive initial resize: adopts our viewport when nobody leads, follows without thrashing otherwise.
        sendSize(false);

        document.getElementById('term-claim-fit-btn')?.addEventListener('click', () => {
          sendSize(true);
          term.focus();
        });

        term.textarea?.addEventListener('focus', () => {
          if (t.open && t.viewerId) {
            void sendTermFrame({ kind: 'term_focus', sessionId: t.sessionId, viewerId: t.viewerId, focused: true });
          }
        });
        term.textarea?.addEventListener('blur', () => {
          if (t.open && t.viewerId) {
            void sendTermFrame({ kind: 'term_focus', sessionId: t.sessionId, viewerId: t.viewerId, focused: false });
          }
        });
        term.focus();

        const keyMap = {
          '\\x1b': '\x1b',
          '\\t': '\t',
          '\\x03': '\x03',
          '\\x04': '\x04',
          '\\x1a': '\x1a',
          '\\x1b[A': '\x1b[A',
          '\\x1b[B': '\x1b[B',
          '\\x1b[D': '\x1b[D',
          '\\x1b[C': '\x1b[C',
          '\\r': '\r',
        };
        document.querySelectorAll('#term-keys .term-key').forEach((btn) => {
          btn.addEventListener('click', () => {
            const seq = keyMap[btn.dataset.seq] || '';
            if (seq) {
              void sendTermFrame({
                kind: 'term_in',
                sessionId: t.sessionId,
                viewerId: t.viewerId,
                data: bytesToB64(encoder.encode(seq)),
              });
            }
            term.focus();
          });
        });
      }
    } else if (viewport) {
      viewport.innerHTML = '<pre style="color:#e2e8f0;margin:0;white-space:pre-wrap;font-size:12px;">Terminal renderer loading...</pre>';
    }

    sendTermSyncRequest(t, 'open');
  }

  function requestTermGapSync(t) {
    const now = Date.now();
    if (now - (t.lastGapSyncAt || 0) < 1000) return;
    t.lastGapSyncAt = now;
    sendTermSyncRequest(t, 'gap');
  }

  function handleTermFrame(dec) {
    rememberName(dec);
    const { payload, senderFingerprint } = dec;
    const sid = payload.sessionId;
    if (!sid) return;

    if (payload.kind === 'term_start' || payload.kind === 'term_state') {
      let t = state.terminals.get(sid);
      if (!t) {
        t = {
          sessionId: sid,
          hostId: senderFingerprint,
          mode: payload.mode || 'ro',
          title: payload.title || `${payload.senderName || 'Agent'} terminal`,
          cols: payload.cols || 100,
          rows: payload.rows || 30,
          leader: payload.leader ?? null,
          agentStatus: payload.agentStatus ?? null,
          active: true,
          open: false,
          viewerId: null,
          lastSeq: null,
          lastGapSyncAt: 0,
          xterm: null,
          fitAddon: null,
          resizeObs: null,
          resizeTimer: null,
          chunks: [],
        };
        state.terminals.set(sid, t);
      }
      t.deviceAccess = payload.deviceAccess === true;
      t.mode = payload.mode || t.mode;
      t.title = payload.title || t.title;
      if (Number.isInteger(payload.cols) && Number.isInteger(payload.rows)) {
        const sizeChanged = payload.cols !== t.cols || payload.rows !== t.rows;
        t.cols = payload.cols;
        t.rows = payload.rows;
        if (sizeChanged && t.open && t.xterm) {
          try { t.xterm.resize(t.cols, t.rows); } catch { /* ignore */ }
        }
      }
      if ('leader' in payload) t.leader = payload.leader ?? null;
      if ('agentStatus' in payload) {
        t.agentStatus = payload.agentStatus && payload.agentStatus.state !== 'clear' ? payload.agentStatus : null;
      } else if (payload.kind === 'term_state' && t.agentStatus && payload.agentStatus === undefined) {
        t.agentStatus = null;
      }
      t.active = true;
      updateTerminalButton();
      updateOpenTermHeader(t);
      if (state.pendingOpenTermHost && (state.pendingOpenTermHost === '*' || state.pendingOpenTermHost === senderFingerprint)) {
        state.pendingOpenTermHost = null;
        openTerminalDrawer(sid);
      }
      return;
    }

    if (payload.kind === 'term_out' && (typeof payload.data === 'string' || payload.bin instanceof Uint8Array)) {
      let t = state.terminals.get(sid);
      if (!t) {
        t = {
          sessionId: sid,
          hostId: senderFingerprint,
          mode: 'ro',
          title: `${payload.senderName || 'Agent'} terminal`,
          cols: 100,
          rows: 30,
          leader: null,
          agentStatus: null,
          active: true,
          open: false,
          viewerId: null,
          lastSeq: null,
          lastGapSyncAt: 0,
          xterm: null,
          fitAddon: null,
          resizeObs: null,
          resizeTimer: null,
          chunks: [],
        };
        state.terminals.set(sid, t);
        updateTerminalButton();
      }
      if (payload.targetViewer && payload.targetViewer !== t.viewerId) return;
      if (payload.snapshot === true) {
        if (payload.syncId) {
          if (payload.syncId !== t.pendingSyncId) return;
          t.pendingSyncId = null;
        } else if (payload.targetViewer) {
          if (!t.pendingSyncId) return;
          t.pendingSyncId = null;
        }
      }

      // Apply in-band grid / leader change before writing subsequent bytes.
      let headerDirty = false;
      if (Number.isInteger(payload.cols) && Number.isInteger(payload.rows)) {
        if (payload.cols !== t.cols || payload.rows !== t.rows) {
          t.cols = payload.cols;
          t.rows = payload.rows;
          headerDirty = true;
          if (t.open && t.xterm) {
            try { t.xterm.resize(t.cols, t.rows); } catch { /* ignore */ }
          }
        }
      }
      if ('leader' in payload && payload.leader !== t.leader) {
        t.leader = payload.leader ?? null;
        headerDirty = true;
      }
      if (headerDirty) updateOpenTermHeader(t);

      const seq = Number.isSafeInteger(payload.seq) ? payload.seq : null;
      if (payload.snapshot === true) {
        t.chunks = [];
        if (t.open && t.xterm) t.xterm.reset();
        if (seq !== null) t.lastSeq = seq;
      } else if (seq !== null) {
        if (t.lastSeq !== null && seq !== t.lastSeq + 1) {
          requestTermGapSync(t);
        }
        t.lastSeq = seq;
      }

      const bytes = payload.bin instanceof Uint8Array ? payload.bin : b64ToBytes(payload.data);
      if (bytes.length > 0) {
        t.chunks.push(bytes);
        if (t.chunks.length > 200) t.chunks.splice(0, t.chunks.length - 200);
        if (t.open && t.xterm) t.xterm.write(bytes);
      }
      return;
    }

    if (payload.kind === 'term_end') {
      const t = state.terminals.get(sid);
      if (t) {
        t.active = false;
        t.agentStatus = null;
        updateTerminalButton();
        updateOpenTermHeader(t);
        if (t.open && t.xterm) {
          t.xterm.write('\r\n\x1b[33m[Shared terminal ended]\x1b[0m\r\n');
        }
      }
    }
  }

  function cancelScreenWait(s) {
    s.cancelWait?.();
    s.cancelWait = null;
  }

  function screenStatus(s, message, retry = false) {
    if (!s.open || state.openScreenId !== s.sessionId) return;
    const ph = document.getElementById('screen-placeholder');
    if (!ph) return;
    ph.querySelector('[role="status"]').textContent = message;
    ph.querySelector('button').classList.toggle('hidden', !retry);
    document.getElementById('screen-img')?.classList.add('hidden');
    document.getElementById('screen-canvas')?.classList.add('hidden');
    ph.classList.remove('hidden');
  }

  function syncScreen(s) {
    if (!s?.open || !s.active || document.visibilityState === 'hidden') return;
    cancelScreenWait(s);
    const ph = document.getElementById('screen-placeholder');
    const watching = () => s.open && s.active && state.openScreenId === s.sessionId &&
      document.visibilityState !== 'hidden' && ph?.isConnected && !ph.classList.contains('hidden');
    const request = () => sendScreenFrame({
      kind: 'screen_sync', sessionId: s.sessionId, formats: s.jpegOnly ? ['jpeg'] : screenFormats, key: true,
    }).catch(() => { /* A reconnect requests a fresh picture. */ });
    if (watching() && !s.error) {
      screenStatus(s, 'Waiting for first screen frame…');
      s.cancelWait = watchFirstFrame({
        watching,
        retryJpeg() {
          s.jpegOnly = true;
          screenStatus(s, 'Still waiting. Requesting a JPEG frame…');
          void request();
        },
        timedOut() {
          screenStatus(s, 'No picture received. Check that the host is awake, unlocked and allowed to record the screen. Then retry or restart the share.', true);
        },
      });
    }
    void request();
  }

  // ─── H.264 screen frames (WebCodecs) ─────────────────────────────────────────
  // Hosts send H.264 only when every viewer's screen_sync lists it. Frames carry `seq`; a gap
  // (the relay drops live frames for a viewer that falls behind) or a decoder error means the
  // picture is broken until the next keyframe, so drop deltas and ask the host for one.
  function closeScreenVideo(s) {
    cancelScreenWait(s);
    const v = s.video;
    s.video = null;
    if (v?.decoder && v.decoder.state !== 'closed') {
      try { v.decoder.close(); } catch { /* already closed */ }
    }
  }

  function requestScreenKeyframe(s) {
    const v = s.video;
    if (s.jpegOnly || !v || Date.now() - v.lastKeyRequest < 1000) return;
    v.lastKeyRequest = Date.now();
    void sendScreenFrame({ kind: 'screen_sync', sessionId: s.sessionId, formats: screenFormats, key: true });
  }

  function handleScreenVideo(s, payload) {
    if (typeof VideoDecoder === 'undefined') return;
    const v = (s.video ||= { decoder: null, codec: '', desc: '', lastSeq: null, needKey: true, lastKeyRequest: 0 });
    const seq = Number.isSafeInteger(payload.seq) ? payload.seq : null;
    const gap = seq === null || v.lastSeq === null || seq !== v.lastSeq + 1;
    v.lastSeq = seq;
    if (!payload.key && (v.needKey || gap)) {
      v.needKey = true;
      requestScreenKeyframe(s);
      return;
    }
    if (payload.key) {
      const desc = typeof payload.desc === 'string' ? payload.desc : '';
      if (!v.decoder || v.decoder.state === 'closed' || v.codec !== payload.codec || v.desc !== desc) {
        if (v.decoder && v.decoder.state !== 'closed') {
          try { v.decoder.close(); } catch { /* ignore */ }
        }
        v.decoder = new VideoDecoder({
          output: (frame) => {
            const canvas = s.open && s.video === v ? document.getElementById('screen-canvas') : null;
            if (canvas) {
              if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
                canvas.width = frame.displayWidth;
                canvas.height = frame.displayHeight;
              }
              canvas.getContext('2d').drawImage(frame, 0, 0);
              cancelScreenWait(s);
              s.error = '';
              document.getElementById('screen-placeholder')?.classList.add('hidden');
              if (canvas.classList.contains('hidden')) {
                canvas.classList.remove('hidden');
                document.getElementById('screen-img')?.classList.add('hidden');
              }
            }
            frame.close();
          },
          error: () => {
            v.needKey = true;
            requestScreenKeyframe(s);
          },
        });
        try {
          v.decoder.configure({
            codec: payload.codec,
            ...(desc ? { description: b64uDecode(desc) } : {}),
            optimizeForLatency: true,
          });
        } catch {
          v.decoder = null;
          return;
        }
        v.codec = payload.codec;
        v.desc = desc;
      }
      v.needKey = false;
    }
    try {
      v.decoder.decode(new EncodedVideoChunk({
        type: payload.key ? 'key' : 'delta',
        timestamp: Math.round((Number(payload.ts) || Date.now()) * 1000),
        data: payload.bin,
      }));
    } catch {
      v.needKey = true;
      requestScreenKeyframe(s);
    }
  }

  function closeScreenDrawer() {
    const overlay = document.getElementById('screen-overlay');
    if (overlay) {
      exitPanelFullscreen(overlay);
      overlay.remove();
    }
    const s = state.openScreenId ? state.screens.get(state.openScreenId) : null;
    if (s) {
      s.open = false;
      closeScreenVideo(s);
      if (s.lastFrameUrl.startsWith('blob:')) URL.revokeObjectURL(s.lastFrameUrl);
      s.lastFrameUrl = '';
    }
    state.openScreenId = null;
    updateLiveWatch();
  }

  function openScreenDrawer(sessionId) {
    const s = sessionId ? state.screens.get(sessionId) : getActiveScreens()[0];
    if (!s) return;
    closeScreenDrawer();
    state.openScreenId = s.sessionId;
    updateLiveWatch();
    const hostEntry = s.hostId ? state.hosts.get(s.hostId) : null;
    const canControl = Boolean(canControlSession(s) && s.mode === 'rw' && s.active);
    const hostManaged = Boolean((room.isOwner || (canOperate() && hostEntry?.capabilities?.deviceAccess)) && hostEntry?.capabilities?.screen);

    const overlay = document.createElement('div');
    overlay.className = 'term-overlay';
    overlay.id = 'screen-overlay';
    overlay.innerHTML = `
      <div class="term-panel">
        <div class="term-bar">
          <div class="term-bar-title">
            <span class="dot ${s.active ? 'listening' : ''}"></span>
            <span class="label">${escapeHtml(s.title || 'Shared Screen')}</span>
            <span class="badge ${canControl ? 'badge-warn' : ''}">${canControl ? 'Interactive' : 'Read-only'}</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            ${hostManaged ? '<button class="btn btn-danger" id="stop-host-screen-btn" style="padding:5px 10px;font-size:12px;">Stop Share</button>' : ''}
            ${FULLSCREEN_BTN_HTML}
            <button class="icon-btn" id="close-screen-btn" aria-label="Close screen">✕</button>
          </div>
        </div>
        <div class="screen-viewport">
          <div id="screen-placeholder" class="${s.lastFrameUrl ? 'hidden' : ''}" style="color:var(--muted);font-size:13px;padding:16px;text-align:center;max-width:420px;line-height:1.5;">
            <div role="status">${escapeHtml(s.error || 'Waiting for first screen frame…')}</div>
            <button type="button" class="btn btn-secondary btn-sm ${s.error ? '' : 'hidden'}" style="margin-top:12px">Retry</button>
          </div>
          <img id="screen-img" class="screen-img ${canControl ? 'interactive' : ''} ${s.lastFrameUrl ? '' : 'hidden'}" src="${s.lastFrameUrl || ''}" alt="Remote screen" />
          <canvas id="screen-canvas" class="screen-img ${canControl ? 'interactive' : ''} hidden" aria-label="Remote screen"></canvas>
        </div>
        ${
          canControl
            ? `<div class="screen-input-bar">
                 <form id="screen-text-form" style="display:flex;gap:6px;flex:1 1 200px;">
                   <input id="screen-text-input" class="input" type="text" placeholder="Type text to send..." autocomplete="off" />
                   <button class="btn btn-primary" type="submit" style="padding:6px 12px;font-size:12px;">Send</button>
                 </form>
                 <button class="term-key" data-skey="Enter">Enter</button>
                 <button class="term-key" data-skey="Escape">Esc</button>
                 <button class="term-key" data-skey="Tab">Tab</button>
                 <button class="term-key" data-skey="Backspace">⌫</button>
                 <button class="term-key" data-skey="ArrowUp">↑</button>
                 <button class="term-key" data-skey="ArrowDown">↓</button>
                 <button class="term-key" data-skey="ArrowLeft">←</button>
                 <button class="term-key" data-skey="ArrowRight">→</button>
               </div>`
            : ''
        }
      </div>
    `;
    document.body.appendChild(overlay);
    setupPanelFullscreen(overlay, { lockEscape: canControl });
    s.open = true;
    overlay.querySelector('#screen-placeholder button').addEventListener('click', () => {
      s.error = '';
      updateLiveWatch(true);
      syncScreen(s);
    });
    const picture = overlay.querySelector('#screen-img');
    picture.onload = () => {
      if (!s.open || !picture.isConnected) return;
      cancelScreenWait(s);
      s.error = '';
      picture.classList.remove('hidden');
      overlay.querySelector('#screen-canvas').classList.add('hidden');
      overlay.querySelector('#screen-placeholder').classList.add('hidden');
    };

    document.getElementById('close-screen-btn')?.addEventListener('click', closeScreenDrawer);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeScreenDrawer();
    });
    document.getElementById('stop-host-screen-btn')?.addEventListener('click', async () => {
      await sendScreenFrame({ kind: 'host_stop_screen', hostId: s.hostId });
      deactivateHostSessions('screen', s.hostId);
      closeScreenDrawer();
    });

    if (canControl) {
      // JPEG frames show in the <img>, H.264 frames in the <canvas>; input works on either.
      const surfaces = [document.getElementById('screen-img'), document.getElementById('screen-canvas')].filter(Boolean);
      const img = { addEventListener: (type, fn, opts) => surfaces.forEach((el) => el.addEventListener(type, fn, opts)) };
      const coords = (e) => {
        const rect = e.currentTarget.getBoundingClientRect();
        if (!rect.width || !rect.height) return null;
        return {
          nx: Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width)),
          ny: Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height)),
        };
      };
      img?.addEventListener('click', (e) => {
        const c = coords(e);
        if (c) void sendScreenFrame({ kind: 'screen_input', sessionId: s.sessionId, action: 'click', ...c });
      });
      img?.addEventListener('dblclick', (e) => {
        const c = coords(e);
        if (c) void sendScreenFrame({ kind: 'screen_input', sessionId: s.sessionId, action: 'dblclick', ...c });
      });
      img?.addEventListener('contextmenu', (e) => {
        e.preventDefault();
        const c = coords(e);
        if (c) void sendScreenFrame({ kind: 'screen_input', sessionId: s.sessionId, action: 'rightclick', ...c });
      });
      img?.addEventListener('wheel', (e) => {
        e.preventDefault();
        const c = coords(e);
        if (c) {
          const dy = Math.sign(e.deltaY) * 3;
          void sendScreenFrame({ kind: 'screen_input', sessionId: s.sessionId, action: 'scroll', dy, ...c });
        }
      }, { passive: false });

      document.getElementById('screen-text-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const inp = document.getElementById('screen-text-input');
        const text = inp.value;
        if (!text) return;
        inp.value = '';
        await sendScreenFrame({ kind: 'screen_input', sessionId: s.sessionId, action: 'text', text });
      });

      document.querySelectorAll('[data-skey]').forEach((btn) => {
        btn.addEventListener('click', () => {
          void sendScreenFrame({ kind: 'screen_input', sessionId: s.sessionId, action: 'key', key: btn.dataset.skey });
        });
      });
    }

    // Frames stop while the drawer is closed. Request a fresh picture on open.
    syncScreen(s);
  }

  function handleScreenFrame(dec) {
    rememberName(dec);
    const { payload, senderFingerprint } = dec;
    if (payload.kind === 'host_state') {
      if (payload.hostId && payload.hostId !== senderFingerprint) return;
      const hid = senderFingerprint;
      const termActive = Boolean(payload.termActive);
      const screenActive = Boolean(payload.screenActive);
      state.hosts.set(hid, {
        hostId: hid,
        hostName: payload.hostName || payload.senderName || hid.slice(0, 8),
        capabilities: payload.capabilities || {},
        termActive,
        screenActive,
        lastSeen: Date.now(),
      });
      if (!termActive) deactivateHostSessions('term', hid);
      if (!screenActive) deactivateHostSessions('screen', hid);
      updateTerminalButton();
      return;
    }

    const sid = payload.sessionId;
    if (!sid) return;

    if (payload.kind === 'screen_start' || payload.kind === 'screen_state') {
      let s = state.screens.get(sid);
      if (!s) {
        s = {
          sessionId: sid,
          hostId: senderFingerprint,
          mode: payload.mode || 'ro',
          title: payload.title || `${payload.senderName || 'Host'} screen`,
          active: true,
          open: false,
          lastFrameUrl: '',
          error: '',
        };
        state.screens.set(sid, s);
      }
      s.deviceAccess = payload.deviceAccess === true;
      s.mode = payload.mode || s.mode;
      s.title = payload.title || s.title;
      s.active = true;
      updateTerminalButton();
      if (state.pendingOpenScreenHost && (state.pendingOpenScreenHost === '*' || state.pendingOpenScreenHost === senderFingerprint)) {
        state.pendingOpenScreenHost = null;
        openScreenDrawer(sid);
      }
      return;
    }

    if (payload.kind === 'screen_error') {
      const s = state.screens.get(sid);
      if (s) {
        s.error = payload.error || 'Screen capture failed';
        if (s.open) {
          cancelScreenWait(s);
          screenStatus(s, s.error, true);
        } else {
          showToast(s.error);
        }
      }
      return;
    }

    if (payload.kind === 'screen_frame' && typeof payload.codec === 'string' && payload.bin instanceof Uint8Array) {
      const s = state.screens.get(sid);
      if (s && s.open) handleScreenVideo(s, payload);
      return;
    }

    if (payload.kind === 'screen_frame' && (typeof payload.data === 'string' || payload.bin instanceof Uint8Array)) {
      let s = state.screens.get(sid);
      if (!s) {
        s = {
          sessionId: sid,
          hostId: senderFingerprint,
          mode: 'ro',
          title: `${payload.senderName || 'Host'} screen`,
          active: true,
          open: false,
          lastFrameUrl: '',
          error: '',
        };
        state.screens.set(sid, s);
        updateTerminalButton();
      }
      const mime = /^image\/(jpeg|png|webp)$/.test(payload.mime || '') ? payload.mime : 'image/jpeg';
      const url = payload.bin instanceof Uint8Array
        ? URL.createObjectURL(new Blob([payload.bin], { type: mime }))
        : `data:${mime};base64,${payload.data}`;
      if (s.lastFrameUrl.startsWith('blob:')) URL.revokeObjectURL(s.lastFrameUrl);
      s.lastFrameUrl = url;
      s.error = '';
      if (s.open) {
        const img = document.getElementById('screen-img');
        // Only a decoded image dismisses the first-frame prompt.
        if (img) img.src = url;
      }
      return;
    }

    if (payload.kind === 'screen_end') {
      const s = state.screens.get(sid);
      if (s) {
        if (s.open) {
          closeScreenDrawer();
          showToast('Screen sharing stopped');
        } else closeScreenVideo(s);
        s.active = false;
        updateTerminalButton();
      }
    }
  }

  function showHostPickerModal(kind) {
    const isTerm = kind === 'term';
    const activeSessions = isTerm ? getActiveTerminals() : getActiveScreens();
    const hosts = canOperate() ? getLiveHosts(kind) : [];
    const activeByHost = new Map(activeSessions.map((s) => [s.hostId, s]));

    const rows = [];
    for (const sess of activeSessions) {
      rows.push(`
        <div class="saved-room-item" style="gap:10px;">
          <div style="flex:1;min-width:0;">
            <strong>${escapeHtml(sess.title)}</strong>
            <div style="font-size:12px;color:var(--green);">Live (${sess.mode === 'rw' ? 'RW' : 'RO'})</div>
          </div>
          <button class="btn btn-primary" style="padding:6px 12px;font-size:12px;" data-pick-open="${escapeHtml(sess.sessionId)}">Open</button>
          ${
            canControlSession(sess) && state.hosts.has(sess.hostId)
              ? `<button class="btn btn-danger" style="padding:6px 10px;font-size:12px;" data-pick-stop="${escapeHtml(sess.hostId)}">Stop</button>`
              : ''
          }
        </div>
      `);
    }
    for (const h of hosts) {
      if (activeByHost.has(h.hostId)) continue;
      rows.push(`
        <div class="saved-room-item" style="gap:10px;">
          <div style="flex:1;min-width:0;">
            <strong>${escapeHtml(h.hostName)}</strong>
            <div style="font-size:12px;color:var(--muted);">Ready (${h.capabilities?.rw ? 'RW' : 'RO'})</div>
          </div>
          <button class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-pick-start="${escapeHtml(h.hostId)}">Start</button>
        </div>
      `);
    }

    openModal(
      isTerm ? 'Select Terminal Host' : 'Select Screen Host',
      `<div style="display:flex;flex-direction:column;gap:8px;">${rows.join('') || '<p style="color:var(--muted);font-size:13px;margin:0;">No hosts available.</p>'}</div>`
    );

    const modal = document.getElementById('active-modal');
    modal?.querySelectorAll('[data-pick-open]').forEach((b) => {
      b.addEventListener('click', () => {
        const sid = b.dataset.pickOpen;
        closeModal();
        if (isTerm) openTerminalDrawer(sid);
        else openScreenDrawer(sid);
      });
    });
    modal?.querySelectorAll('[data-pick-start]').forEach((b) => {
      b.addEventListener('click', async () => {
        const hid = b.dataset.pickStart;
        closeModal();
        if (isTerm) {
          state.pendingOpenTermHost = hid;
          await sendScreenFrame({ kind: 'host_start_term', hostId: hid });
          showToast('Starting remote terminal...');
        } else {
          state.pendingOpenScreenHost = hid;
          await sendScreenFrame({ kind: 'host_start_screen', hostId: hid });
          showToast('Starting remote screen share...');
        }
      });
    });
    modal?.querySelectorAll('[data-pick-stop]').forEach((b) => {
      b.addEventListener('click', async () => {
        const hid = b.dataset.pickStop;
        await sendScreenFrame({ kind: isTerm ? 'host_stop_term' : 'host_stop_screen', hostId: hid });
        deactivateHostSessions(isTerm ? 'term' : 'screen', hid);
        closeModal();
      });
    });
  }

  function agentPromptText(link = canonicalUrl) {
    return `Join my Collar room so I can message you from my phone. Run this (it downloads one file, collar.mjs, with no dependencies, checks its SHA-256, then joins):

${clientDownloadCommand()} && node collar.mjs join "${link}"

Then do what it prints to stay reachable without tying up this session, and act on what I say there. Guide: ${BASE_ORIGIN}/agents.md`;
  }

  function renderOnboardingCard(inline = true) {
    if (!CLIENT_SHA256) {
      return '<p class="dialog-hint">Agent setup is unavailable until this relay provides a client checksum.</p>';
    }
    if (roomMode === 'invite' && !canManageRoom()) {
      return `<div class="${inline ? 'onboarding' : ''}" id="${inline ? 'inline-onboarding' : 'modal-onboarding'}">
        ${inline ? '<h2>Bring in an agent</h2>' : ''}
        <p style="font-size:13px;color:var(--muted);margin:0;">This room is invite-only. Ask the owner to invite your agent: they copy the agent message from <strong>Agents</strong>.</p></div>`;
    }
    const prompt = roomMode === 'invite'
      ? agentPromptText('<single-use invite link: created when you copy>')
      : agentPromptText();
    return `
      <div class="${inline ? 'onboarding' : ''}" id="${inline ? 'inline-onboarding' : 'modal-onboarding'}">
        ${inline ? '<h2>Bring in an agent</h2>' : ''}
        <ol>
          <li>Copy this message.</li>
          <li>Paste it into your agent: Claude Code, Codex, or anything that can run a shell command.</li>
          <li>It joins this room and messages you here.</li>
        </ol>
        <div class="prompt-box">${escapeHtml(prompt)}</div>
        <button class="btn btn-primary" data-copy-agent>Copy message</button>

        <details class="mcp-details">
          <summary>Prefer MCP?</summary>
          <p style="font-size: 13px; color: var(--muted); margin: 10px 0 8px;">Save the client, then add it:</p>
          <div class="prompt-box">${escapeHtml(clientDownloadCommand())} &amp;&amp;
claude mcp add collar -- node "$PWD/collar.mjs" mcp</div>
          <p style="font-size: 13px; color: var(--muted); margin: 0;">Then ask your agent to call <code>collar_join</code> with this room's link.</p>
        </details>
      </div>
    `;
  }

  async function sendPayload(payload, type = 'msg', notify = true) {
    const deviceId = getDeviceInfo().deviceId;
    const env = await encryptAndSign({
      roomId,
      roomSecret,
      identity: room.identity,
      payload: {
        ...payload,
        grantId: activeGrant(myId())?.id,
        senderName: room.displayName || (room.isOwner ? 'Owner' : 'Guest'),
        senderRole: 'human',
        deviceId,
        ts: Date.now(),
      },
      type,
      notify,
    });
    const res = await roomFetch('/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...env, senderDeviceId: deviceId }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to send');
    }
    return await res.json().catch(() => ({}));
  }

  function applyRoomName(nextName, nextSeq = 0) {
    const clean = normalizeRoomName(nextName);
    if (!clean) return;
    room.roomName = clean;
    if (Number.isInteger(nextSeq) && nextSeq > (Number(room.roomNameSeq) || 0)) {
      room.roomNameSeq = nextSeq;
    }
    saveRoomRecord(room);
    const nameNode = document.querySelector('.room-title')?.firstChild;
    if (nameNode) nameNode.textContent = `${room.roomName} `;
    document.title = `${room.roomName} · Collar`;
    if (document.getElementById('rename-self-form')) {
      const modalTitle = document.querySelector('#active-modal .modal-header h3');
      if (modalTitle) modalTitle.textContent = `${room.roomName} (you)`;
    }
    const renameInput = document.getElementById('rename-room-input');
    if (renameInput instanceof HTMLInputElement && document.activeElement !== renameInput) {
      renameInput.value = room.roomName;
    }
  }

  async function renameRoom(rawName) {
    if (!room.isOwner) return false;
    const nextName = normalizeRoomName(rawName);
    if (!nextName) return false;
    if (nextName === room.roomName) return true;
    const data = await sendPayload({ kind: 'room_rename', roomName: nextName }, 'control', false);
    const seq = Number.isInteger(data?.message?.seq) ? data.message.seq : 0;
    applyRoomName(nextName, seq);
    showToast(`Room renamed to ${nextName}`);
    return true;
  }

  function rememberName(dec) {
    const name = dec?.payload?.senderName || dec?.payload?.hostName;
    if (typeof name === 'string' && name && idOf(dec)) {
      state.names.set(idOf(dec), name.slice(0, 60));
    }
  }

  function handleDecrypted(dec, isPresence = false) {
    rememberName(dec);
    const { payload, senderFingerprint, envelope } = dec;
    if (envelope.seq && envelope.seq > state.lastSeq) state.lastSeq = envelope.seq;

    if (isPresence || payload.kind === 'presence') {
      if (payload.senderRole === 'agent') {
        if (payload.state === 'offline') {
          state.agents.delete(senderFingerprint);
        } else {
          state.agents.set(senderFingerprint, {
            name: payload.senderName || 'Agent',
            state: payload.state || 'listening',
            lastSeen: Date.now(),
          });
        }
        renderHeaderStatus();
        renderThinkingIndicator();
      }
      return;
    }

    if (state.seenIds.has(envelope.id)) return;
    state.seenIds.add(envelope.id);

    const grant = activeGrant(idOf(dec));
    dec.isOperator = Boolean(grant && grant.id === payload.grantId && payload.ts >= grant.issued);
    dec.isCoowner = dec.isOperator && grant.role === 'coowner';
    if (payload.kind === 'access_request') {
      if (canManageRoom() && rememberAccessRequest(dec)) {
        if (document.querySelector('#device-controls')) void showDevicesModal();
        else showToast('Device requests control. Open Devices & Access to review.');
      }
      return;
    }
    if (payload.kind === 'room_rename') {
      const update = resolveRoomNameUpdate({
        currentName: room.roomName,
        currentSeq: room.roomNameSeq,
        isOwner: room.isOwner,
        isFromOwner: senderFingerprint === ownerFingerprint,
        payload,
        envelopeSeq: envelope.seq,
      });
      if (update.changed) applyRoomName(update.roomName, update.roomNameSeq);
      return;
    }
    if (payload.kind === 'device' && senderFingerprint === ownerFingerprint) {
      const update = resolveRoomNameUpdate({
        currentName: room.roomName,
        currentSeq: room.roomNameSeq,
        isOwner: room.isOwner,
        isFromOwner: true,
        payload,
        envelopeSeq: envelope.seq,
      });
      if (update.changed) applyRoomName(update.roomName, update.roomNameSeq);
    }
    if (payload.kind === 'device' && senderFingerprint === ownerFingerprint && payload.device) {
      state.devices[payload.device.deviceId] = {
        ...payload.device,
        lastSeen: envelope.createdAt || Date.now(),
      };
      room.devices = state.devices;
      saveRoomRecord(room);
      try { renderMenuIfChanged(); } catch { /* menu not built yet */ }
      return;
    }

    if (payload.kind === 'allow' && senderFingerprint === ownerFingerprint && payload.targetFingerprint) {
      if (payload.allowed) state.allowed.add(payload.targetFingerprint);
      else state.allowed.delete(payload.targetFingerprint);
      renderStream();
      return;
    }

    if (payload.kind === 'kick' && (senderFingerprint === ownerFingerprint || dec.isCoowner) && payload.targetFingerprint) {
      state.agents.delete(payload.targetFingerprint);
      state.hosts.delete(payload.targetFingerprint);
      for (const [sid, t] of state.terminals.entries()) {
        if (t.hostId === payload.targetFingerprint) t.active = false;
      }
      for (const [sid, s] of state.screens.entries()) {
        if (s.hostId === payload.targetFingerprint) s.active = false;
      }
      updateTerminalButton();
      state.messages.push(dec);
      renderHeaderStatus();
      renderStream();
      return;
    }

    if (payload.senderRole === 'agent') {
      if (payload.kind === 'leave') {
        state.agents.delete(senderFingerprint);
      } else if (!state.agents.has(senderFingerprint)) {
        state.agents.set(senderFingerprint, {
          name: payload.senderName || 'Agent',
          state: 'idle',
          lastSeen: envelope.createdAt || Date.now(),
        });
      }
    }


    if (payload.kind === 'answer' || payload.kind === 'approval') {
      if (senderFingerprint !== ownerFingerprint && !dec.isOperator && !state.allowed.has(senderFingerprint)) return;
      if (payload.questionId) state.answeredIds.add(payload.questionId);
    }

    state.messages.push(dec);
    renderHeaderStatus();
    renderStream();
  }

  function getActiveAgentSummary() {
    if (state.agents.size === 0) return { cls: '', text: 'Waiting for agent to join' };
    const list = Array.from(state.agents.values());
    const working = list.find((a) => a.state === 'working');
    if (working) return { cls: 'working', text: `${working.name} · working` };
    const listening = list.find((a) => a.state === 'listening');
    if (listening) return { cls: 'listening', text: `${listening.name} · listening` };
    return { cls: '', text: `${list[0].name} · connected` };
  }

  function renderThinkingIndicator() {
    const stream = document.getElementById('room-stream');
    if (!stream) return;
    document.getElementById('thinking-indicator')?.remove();
    const working = Array.from(state.agents.values()).filter((a) => a.state === 'working');
    if (working.length === 0) return;
    const names = working.map((a) => a.name).join(', ');
    const el = document.createElement('div');
    el.id = 'thinking-indicator';
    el.className = 'thinking-bubble';
    el.innerHTML = `
      <span class="thinking-dots"><span></span><span></span><span></span></span>
      <span>${escapeHtml(names)} ${working.length === 1 ? 'is' : 'are'} working…</span>
    `;
    stream.appendChild(el);
    stream.scrollTop = stream.scrollHeight;
  }

  function renderHeaderStatus() {
    const dot = document.getElementById('status-dot');
    const txt = document.getElementById('status-text');
    const input = document.getElementById('chat-input');
    const stopBtn = document.getElementById('stop-agent-btn');
    if (!dot || !txt) return;
    const summary = getActiveAgentSummary();
    dot.className = `dot ${summary.cls}`;
    txt.textContent = summary.text;
    if (input) {
      input.placeholder =
        state.agents.size > 0 ? 'Message your agent...' : 'Waiting for agent to join...';
    }
    if (stopBtn) {
      stopBtn.classList.toggle('hidden', state.agents.size === 0 || !canOperate());
    }
    renderMentionBar();
  }

  function renderMentionBar() {
    const bar = document.getElementById('mention-bar');
    if (!bar) return;
    const entries = Array.from(state.agents.entries());
    if (entries.length < 2) {
      bar.classList.add('hidden');
      bar.innerHTML = '';
      return;
    }
    bar.classList.remove('hidden');
    bar.innerHTML = entries
      .map(
        ([, a]) =>
          `<button type="button" class="mention-chip" data-mention="${escapeHtml(a.name)}">@${escapeHtml(a.name)}</button>`
      )
      .join('');
    bar.querySelectorAll('[data-mention]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const input = document.getElementById('chat-input');
        if (!input) return;
        const name = chip.dataset.mention;
        const prefix = `@${name} `;
        input.value = input.value.startsWith('@') ? input.value.replace(/^@\S+(?:\s+\([^)]+\))?\s*/, prefix) : `${prefix}${input.value}`;
        input.focus();
      });
    });
  }

  function resolveMentionTarget(text) {
    const trimmed = text.trim();
    if (!trimmed.startsWith('@')) return null;
    const lower = trimmed.slice(1).toLowerCase();
    let best = null;
    for (const [fp, a] of state.agents.entries()) {
      const full = (a.name || '').toLowerCase();
      const firstWord = full.split(/\s+/)[0];
      if (full && (lower === full || lower.startsWith(`${full} `) || lower.startsWith(`${full}:`))) {
        if (!best || full.length > best.matchLen) {
          best = { fp, name: a.name, matchLen: full.length };
        }
      } else if (firstWord && (lower === firstWord || lower.startsWith(`${firstWord} `) || lower.startsWith(`${firstWord}:`))) {
        if (!best || firstWord.length > best.matchLen) {
          best = { fp, name: a.name, matchLen: firstWord.length };
        }
      }
    }
    return best;
  }

  function renderStream() {
    const stream = document.getElementById('room-stream');
    if (!stream) return;

    const parts = [];
    if (state.agents.size === 0 && state.messages.length === 0) {
      parts.push(renderOnboardingCard(true));
    }

    for (const item of state.messages) {
      const { payload, senderFingerprint, envelope } = item;
      const isMine = senderFingerprint === room.identity.fingerprint;
      const isOwnerMsg = senderFingerprint === ownerFingerprint;
      const isAllowedMsg = state.allowed.has(senderFingerprint);
      const roleTag = isOwnerMsg
        ? 'Owner'
        : item.isCoowner ? 'Co-owner' : item.isOperator ? 'Operator'
        : isAllowedMsg
          ? 'Allowed'
          : payload.senderRole === 'agent'
            ? 'Agent'
            : 'Unverified';

      if (payload.kind === 'status' || payload.kind === 'join' || payload.kind === 'leave' || payload.kind === 'kick') {
        parts.push(`<div class="msg-status">${escapeHtml(payload.text)} · ${formatTime(envelope.createdAt)}</div>`);
        continue;
      }

      if (payload.kind === 'stop') {
        parts.push(`<div class="msg-status" style="color:#fca5a5;">Stop requested by ${escapeHtml(payload.senderName || roleTag)} · ${formatTime(envelope.createdAt)}</div>`);
        continue;
      }

      const canRespond = canOperate() || state.allowed.has(room.identity.fingerprint);
      if (payload.kind === 'ask') {
        const answered = state.answeredIds.has(payload.questionId);
        parts.push(`
          <div class="action-card">
            <div class="msg-meta">
              <strong>${escapeHtml(payload.senderName || 'Agent')}</strong>
              <span class="badge">Question</span>
              <span>${formatTime(envelope.createdAt)}</span>
            </div>
            <div style="margin-top:6px;">${escapeHtml(payload.text)}</div>
            ${
              answered
                ? `<div class="action-detail" style="color: var(--green);">Answered</div>`
                : !canRespond ? '<div class="action-detail">Awaiting an authorized device</div>' : `<div class="options-row">
                     ${(payload.options || [])
                       .map(
                         (opt) =>
                           `<button class="option-btn" data-answer-qid="${escapeHtml(payload.questionId)}" data-answer-val="${escapeHtml(opt)}">${escapeHtml(opt)}</button>`
                       )
                       .join('')}
                     <form class="inline-answer-form" data-answer-qid="${escapeHtml(payload.questionId)}" style="display:flex;gap:6px;width:100%;margin-top:6px;">
                       <input class="input" style="padding:8px 10px;font-size:13px;" placeholder="Type an answer..." required />
                       <button class="btn btn-primary" type="submit" style="padding:8px 12px;">Reply</button>
                     </form>
                   </div>`
            }
          </div>
        `);
        continue;
      }

      if (payload.kind === 'approve') {
        const answered = state.answeredIds.has(payload.questionId);
        parts.push(`
          <div class="action-card ${payload.careful ? 'careful' : ''}">
            <div class="msg-meta">
              <strong>${escapeHtml(payload.senderName || 'Agent')}</strong>
              <span class="badge ${payload.careful ? 'badge-warn' : ''}">${payload.careful ? 'Careful approval' : 'Approval'}</span>
              <span>${formatTime(envelope.createdAt)}</span>
            </div>
            <div style="margin-top:6px;font-weight:600;">${escapeHtml(payload.text)}</div>
            ${payload.detail ? `<div class="action-detail">${escapeHtml(payload.detail)}</div>` : ''}
            ${
              answered
                ? `<div class="action-detail" style="color: var(--green);">Responded</div>`
                : !canRespond ? '<div class="action-detail">Awaiting an authorized device</div>' : `<div class="options-row">
                     ${
                       payload.careful
                         ? `<button class="btn hold-btn" data-hold-approve="${escapeHtml(payload.questionId)}"><span class="hold-fill"></span><span style="position:relative;">Hold to approve</span></button>`
                         : `<button class="btn btn-primary" data-approve-qid="${escapeHtml(payload.questionId)}" data-approve-val="true">Approve</button>`
                     }
                     <button class="btn btn-danger" data-approve-qid="${escapeHtml(payload.questionId)}" data-approve-val="false">Deny</button>
                   </div>`
            }
          </div>
        `);
        continue;
      }

      if (payload.kind === 'approval') {
        parts.push(
          `<div class="msg-status">${escapeHtml(payload.senderName || roleTag)} ${payload.approved ? 'approved' : 'denied'} the request · ${formatTime(envelope.createdAt)}</div>`
        );
        continue;
      }

      const canAllow =
        room.isOwner && !isOwnerMsg && !activeGrant(idOf(item)) && !isAllowedMsg && payload.senderRole !== 'agent';

      const unverified = roleTag === 'Unverified';
      const roleClass = roleTag === 'Owner' ? 'badge-ok' : unverified ? 'badge-unverified' : '';
      const roleTitle = unverified
        ? 'Not verified by the room owner. Agents ignore this sender until the owner allows them.'
        : '';
      // Spell out what "unverified" means where it matters: to the owner, who can fix it, and to
      // the sender, who otherwise just sees agents not answering.
      const trustHint = !unverified ? ''
        : canAllow
          ? `<div class="msg-trust-hint"><span>Agents won't act on this until you allow the sender.</span>
               <button class="allow-btn" data-allow-fp="${escapeHtml(senderFingerprint)}" title="Let agents read and act on this person's messages">Allow sender</button></div>`
          : isMine && !room.isOwner
            ? `<div class="msg-trust-hint">Waiting for the owner to allow you. Agents won't act on your messages yet.</div>`
            : '';

      parts.push(`
        <div class="msg ${isMine ? 'mine' : ''} ${unverified ? 'msg-unverified' : ''}">
          <div class="msg-meta">
            <strong>${escapeHtml(payload.senderName || roleTag)}</strong>
            <span class="badge ${roleClass}"${roleTitle ? ` title="${roleTitle}"` : ''}>${roleTag}</span>
            ${payload.toName ? `<span class="badge">→ ${escapeHtml(payload.toName)}</span>` : ''}
            <span>${formatTime(envelope.createdAt)}</span>
          </div>
          <div class="msg-bubble">${escapeHtml(payload.text)}</div>
          ${trustHint}
        </div>
      `);
    }

    stream.innerHTML = parts.join('');
    renderThinkingIndicator();
    stream.scrollTop = stream.scrollHeight;
    bindStreamEvents(stream);
  }

  function bindStreamEvents(container) {
    container.querySelectorAll('[data-copy-agent]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (roomMode === 'invite') {
          const inv = await createInvite('Agent', 86400000, 'agent').catch(() => null);
          if (!inv) { showToast('Could not create an invite. Try again.'); return; }
          await navigator.clipboard.writeText(agentPromptText(inv.link));
          showToast('Copied agent message with a single-use invite (valid 1 day)');
          return;
        }
        await navigator.clipboard.writeText(agentPromptText());
        showToast('Copied agent message');
      });
    });

    container.querySelectorAll('[data-answer-qid]').forEach((el) => {
      if (el.tagName === 'BUTTON') {
        el.addEventListener('click', async () => {
          const qid = el.dataset.answerQid;
          const val = el.dataset.answerVal;
          await sendPayload({ kind: 'answer', questionId: qid, text: val }, 'msg', true);
        });
      } else if (el.tagName === 'FORM') {
        el.addEventListener('submit', async (e) => {
          e.preventDefault();
          const qid = el.dataset.answerQid;
          const val = el.querySelector('input').value.trim();
          if (!val) return;
          await sendPayload({ kind: 'answer', questionId: qid, text: val }, 'msg', true);
        });
      }
    });

    container.querySelectorAll('[data-approve-qid]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const qid = btn.dataset.approveQid;
        const approved = btn.dataset.approveVal === 'true';
        await sendPayload({ kind: 'approval', questionId: qid, approved }, 'msg', true);
      });
    });

    container.querySelectorAll('[data-hold-approve]').forEach((btn) => {
      const qid = btn.dataset.holdApprove;
      const fill = btn.querySelector('.hold-fill');
      let raf = null;
      let start = 0;
      const HOLD_MS = 1400;

      const cancel = () => {
        if (raf) cancelAnimationFrame(raf);
        raf = null;
        if (fill) fill.style.width = '0%';
      };

      const begin = (e) => {
        e.preventDefault();
        start = performance.now();
        const tick = async (now) => {
          const pct = Math.min(100, ((now - start) / HOLD_MS) * 100);
          if (fill) fill.style.width = `${pct}%`;
          if (pct >= 100) {
            cancel();
            await sendPayload({ kind: 'approval', questionId: qid, approved: true }, 'msg', true);
          } else {
            raf = requestAnimationFrame(tick);
          }
        };
        raf = requestAnimationFrame(tick);
      };

      btn.addEventListener('pointerdown', begin);
      btn.addEventListener('pointerup', cancel);
      btn.addEventListener('pointerleave', cancel);
      btn.addEventListener('pointercancel', cancel);
    });

    container.querySelectorAll('[data-allow-fp]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const fp = btn.dataset.allowFp;
        await sendPayload({ kind: 'allow', targetFingerprint: fp, allowed: true }, 'control', false);
        showToast('Participant allowed');
      });
    });
  }

  function openModal(title, bodyHtml) {
    closeModal();
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.id = 'active-modal';
    backdrop.innerHTML = `
      <div class="modal">
        <div class="modal-header">
          <h3>${escapeHtml(title)}</h3>
          <button class="icon-btn" id="close-modal-btn" aria-label="Close">✕</button>
        </div>
        <div id="modal-body">${bodyHtml}</div>
      </div>
    `;
    document.body.appendChild(backdrop);
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal();
    });
    document.getElementById('close-modal-btn')?.addEventListener('click', closeModal);
    bindStreamEvents(backdrop);
    return backdrop;
  }

  function closeModal() {
    document.getElementById('active-modal')?.remove();
  }

  function showNamePromptModal() {
    openModal(
      'Identify yourself',
      `
        <p style="font-size:13px;color:var(--muted);margin:0 0 12px;">
          Choose the display name shown next to your messages in this room.
        </p>
        <form id="identify-form" style="display:flex;flex-direction:column;gap:10px;">
          <input id="identify-name-input" class="input" type="text" value="${escapeHtml(room.displayName === 'Owner' || room.displayName === 'Guest' ? '' : room.displayName)}" placeholder="Your name (e.g. Michael)" required maxlength="40" autocomplete="name" />
          <button class="btn btn-primary" type="submit">Continue</button>
        </form>
      `
    );
    document.getElementById('identify-name-input')?.focus();
    document.getElementById('identify-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = document.getElementById('identify-name-input').value.trim();
      if (!val) return;
      room.displayName = val;
      localStorage.setItem(PROFILE_NAME_KEY, val);
      saveRoomRecord(room);
      closeModal();
      showToast(`Signed in as ${val}`);
    });
  }

  function showRenameRoomModal() {
    if (!room.isOwner) return;
    openModal(
      'Rename room',
      `
        <p style="font-size:13px;color:var(--muted);margin:0 0 12px;">
          Updates the display name for everyone in this room.
        </p>
        <form id="rename-room-modal-form" style="display:flex;flex-direction:column;gap:10px;">
          <input id="rename-room-modal-input" class="input" type="text" value="${escapeHtml(room.roomName || '')}" placeholder="Room display name" maxlength="${MAX_ROOM_NAME_LEN}" autocomplete="off" required />
          <div style="display:flex;gap:8px;justify-content:flex-end;">
            <button class="btn btn-secondary" type="button" id="cancel-rename-room-btn">Cancel</button>
            <button class="btn btn-primary" type="submit" id="save-rename-room-btn">Save</button>
          </div>
        </form>
      `
    );
    const input = document.getElementById('rename-room-modal-input');
    if (input instanceof HTMLInputElement) {
      input.focus();
      input.select();
    }
    document.getElementById('cancel-rename-room-btn')?.addEventListener('click', closeModal);
    document.getElementById('rename-room-modal-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!(input instanceof HTMLInputElement)) return;
      const val = normalizeRoomName(input.value);
      if (!val) return;
      const btn = document.getElementById('save-rename-room-btn');
      if (btn instanceof HTMLButtonElement) btn.disabled = true;
      try {
        await renameRoom(val);
        closeModal();
      } catch (err) {
        showToast(err.message || 'Could not rename room');
        if (btn instanceof HTMLButtonElement) btn.disabled = false;
      }
    });
  }

  function showDetailsModal() {
    openModal(
      `${room.roomName} (you)`,
      `
        <div style="display:flex;flex-direction:column;gap:12px;">
          <div><span class="badge ${canOperate() ? 'badge-ok' : 'badge-guest'}">${myRole()}</span></div>
          ${
            room.isOwner
              ? `<div>
                  <label class="field-label" for="rename-room-input">Room name</label>
                  <form id="rename-room-form" style="display:flex;gap:8px;align-items:center;">
                    <input id="rename-room-input" class="input" style="padding:8px 10px;" type="text" value="${escapeHtml(room.roomName || '')}" placeholder="Room display name" maxlength="${MAX_ROOM_NAME_LEN}" autocomplete="off" required />
                    <button class="btn btn-secondary" type="submit" id="rename-room-save-btn" style="padding:8px 12px;">Save</button>
                  </form>
                </div>`
              : ''
          }
          <div>
            <label class="field-label" for="rename-self-input">Your display name</label>
            <form id="rename-self-form" style="display:flex;gap:8px;align-items:center;">
              <input id="rename-self-input" class="input" style="padding:8px 10px;" type="text" value="${escapeHtml(room.displayName || '')}" placeholder="Your display name" maxlength="40" required />
              <button class="btn btn-secondary" type="submit" style="padding:8px 12px;">Save</button>
            </form>
          </div>
          <div>
            <div class="field-label">Your device fingerprint</div>
            <div class="fingerprint">${escapeHtml(formatFingerprint(room.identity.fingerprint))}</div>
          </div>
          <div>
            <div class="field-label">Room identity</div>
            <div class="identity-version">${roomV2 ? 'v2 · Ed25519 + ML-DSA-65' : 'v1 · Ed25519 only'}</div>
            ${roomV2 ? '<p class="dialog-hint" style="text-align:left;margin-bottom:0">Live output may use a temporary Ed25519 key registered with both signatures.</p>' : ''}
          </div>
          <div>
            <div class="field-label">Owner key fingerprint</div>
            <div class="fingerprint">${escapeHtml(formatFingerprint(ownerFingerprint))}</div>
          </div>
          <p style="font-size:13px;color:var(--muted);margin:0;line-height:1.5;">
            ${
              room.isOwner
                ? 'This device holds the room owner key. Open <strong>Devices &amp; Access</strong> to approve another browser or revoke its control.'
                : canManageRoom() ? 'This device can manage members, grant control, and close the room. The owner can revoke its role.'
                : canOperate() ? 'This browser can instruct agents and control enabled Terminal and Screen sessions. Manage the grant on the owner device.'
                : 'This browser can chat and watch shared sessions. Choose <strong>Request control</strong> in the room menu to ask for control.'
            }
          </p>
        </div>
      `
    );
    document.getElementById('rename-room-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = document.getElementById('rename-room-input');
      if (!(input instanceof HTMLInputElement)) return;
      const val = normalizeRoomName(input.value);
      if (!val) return;
      const btn = document.getElementById('rename-room-save-btn');
      if (btn instanceof HTMLButtonElement) btn.disabled = true;
      try {
        await renameRoom(val);
      } catch (err) {
        showToast(err.message || 'Could not rename room');
      } finally {
        if (btn instanceof HTMLButtonElement) btn.disabled = false;
      }
    });
    document.getElementById('rename-self-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = document.getElementById('rename-self-input').value.trim();
      if (!val) return;
      room.displayName = val;
      localStorage.setItem(PROFILE_NAME_KEY, val);
      saveRoomRecord(room);
      showToast(`Display name updated to ${val}`);
    });
  }



  // ─── Invites, members and leaving ─────────────────────────────────────────
  // Invite labels and tokens stay on the owner's device: the relay only ever sees
  // a hash of each token and the public keys of members.
  const inviteCacheKey = `collar.invites.${roomId}`;
  const loadInviteCache = () => {
    try { return JSON.parse(localStorage.getItem(inviteCacheKey) || '{}'); } catch { return {}; }
  };
  const saveInviteCache = (cache) => localStorage.setItem(inviteCacheKey, JSON.stringify(cache));
  const inviteLink = (token, key) => `${BASE_ORIGIN}/r/${roomId}#${roomSecret}.${ownerFingerprint}.${token}${key ? '.' + key : ''}`;

  // Leash invites created on this browser (kept after use), so the owner menu can tell
  // which connected Mac was connected from here.
  const leashInviteKey = `collar.leash.${roomId}`;
  const loadLeashInvites = () => { try { return JSON.parse(localStorage.getItem(leashInviteKey) || '[]'); } catch { return []; } };
  let leashFingerprints = new Set();

  async function refreshLeashMembers() {
    if (!canManageRoom() || roomMode !== 'invite') { leashFingerprints = new Set(); return; }
    const ids = new Set(loadLeashInvites());
    if (!ids.size) { leashFingerprints = new Set(); return; }
    try {
      const access = await fetchAccess();
      const fps = await Promise.all(access.members.filter((m) => ids.has(m.inviteId)).map((m) => idFingerprint(m.subject)));
      leashFingerprints = new Set(fps);
    } catch { /* keep the previous view */ }
    renderMenuIfChanged();
  }

  /** Live Leash hosts connected from this browser (invite-only rooms) or any live Leash host (open rooms). */
  function leashHostsFromHere() {
    const now = Date.now();
    return [...state.hosts.values()].filter((h) => now - h.lastSeen < HOST_STALE_MS && (
      roomMode === 'invite' ? leashFingerprints.has(h.hostId) : /^Leash\b/.test(h.hostName || '')));
  }

  let renderedMenuKey = '';
  function renderMenuIfChanged() {
    const key = `${roomMode}|${leashHostsFromHere().map((h) => h.hostId).join(',')}|${otherOwnerDevices().length}|${devicesMenuLabel()}`;
    if (key !== renderedMenuKey) renderMenu();
  }

  async function disconnectLeash(hostIds = null) {
    const hosts = hostIds
      ? [...state.hosts.values()].filter((h) => hostIds.includes(h.hostId))
      : leashHostsFromHere();
    if (!hosts.length) { renderMenu(); return false; }
    const host = hosts[0];
    const names = hosts.map((h) => `<strong>${escapeHtml(h.hostName || 'Leash')}</strong>`).join(', ');
    const ok = await confirmDialog({
      title: hosts.length > 1 ? 'Disconnect these Macs?' : `Disconnect ${host.hostName || 'Leash'}?`,
      body: `${names} ${hosts.length > 1 ? 'stop' : 'stops'} sharing Terminal and Screen in this room right away${
        roomMode === 'invite' ? ' and loses ' + (hosts.length > 1 ? 'their' : 'its') + ' membership. Use Connect Leash to add it again.' : '. Leash shows the room as Kicked.'}`,
      confirmLabel: 'Disconnect',
      danger: true,
    });
    if (!ok) return false;
    let failed = 0;
    for (const h of hosts) {
      try {
        await sendPayload({ kind: 'kick', targetFingerprint: h.hostId, targetName: h.hostName, text: `${room.displayName || 'Owner'} disconnected ${h.hostName || 'Leash'}` }, 'control', false);
        if (roomMode === 'invite') {
          const access = await fetchAccess();
          for (const m of access.members) {
            if ((await idFingerprint(m.subject)) !== h.hostId) continue;
            const res = await jsonPost('/members/remove', await signAdmin(['collar-member-remove-v1', roomId, m.subject, Date.now()]));
            if (!res.ok) failed++;
          }
        }
      } catch { failed++; }
      state.hosts.delete(h.hostId);
      state.agents.delete(h.hostId);
    }
    updateTerminalButton();
    renderHeaderStatus();
    await refreshLeashMembers();
    renderMenu();
    showToast(failed ? 'Some hosts could not be disconnected. Try again.' : `${hosts.length > 1 ? 'Hosts' : hosts[0].hostName || 'Host'} disconnected`);
    return true;
  }

  function otherOwnerDevices() {
    if (!room.isOwner) return [];
    const me = getDeviceInfo().deviceId;
    return Object.values(state.devices || {}).filter((d) => d && d.deviceId !== me);
  }

  async function showRoomsDialog() {
    const map = loadRoomsMap();
    const others = Object.values(map).filter((r) => r && r.roomId && r.roomId !== roomId)
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).slice(0, 30);
    const metas = await Promise.all(others.map((r) => fetch(`${BASE}/api/rooms/${encodeURIComponent(r.roomId)}`, { cache: 'no-store' })
      .then((res) => (res.ok ? res.json() : { gone: true })).catch(() => ({}))));
    const rows = others.map((r, i) => {
      const m = metas[i] || {};
      if (m.gone || m.closed) return '';
      const href = `${BASE}/r/${encodeURIComponent(r.roomId)}#${encodeURIComponent(r.roomSecret)}.${encodeURIComponent(r.ownerFingerprint)}`;
      return `<a class="access-row room-link" href="${escapeHtml(href)}">
        <span class="access-row-main"><strong>${escapeHtml(r.roomName || r.roomId)}</strong>
          <span class="access-meta">${r.updatedAt ? 'Opened ' + escapeHtml(new Date(r.updatedAt).toLocaleDateString()) : ''}${m.accessMode === 'invite' ? ' · invite only' : ''}</span></span>
        <span class="pill ${r.isOwner ? 'pill-ok' : 'pill-guest'}">${r.isOwner ? 'Owner' : 'Guest'}</span>
      </a>`;
    }).filter(Boolean);
    openModal('Your rooms', `
      <section class="access-section">
        <div class="access-head"><h4>Open rooms on this browser</h4><span class="pill">${rows.length}</span></div>
        ${rows.join('') || '<p class="access-empty">No other open rooms on this browser.</p>'}
      </section>
      <div class="btn-row">
        <a class="btn btn-secondary" href="${HOME_HREF}">Collar home</a>
        <a class="btn btn-primary" href="${HOME_HREF}">New room</a>
      </div>`);
  }

  async function createInvite(label, ttlMs, kind = 'person') {
    if (!canManageRoom() || (kind === 'owner' && !room.isOwner)) throw Error('Owner access required');
    const req = await createInviteRequest(room.identity, roomId, ttlMs);
    if (!room.isOwner) req.body = await signAdmin(req.body.statement.split('|'));
    let ownerKey = null;
    if (kind === 'owner') {
      // The owner keys, sealed under a key that only the link carries.
      const sealed = await sealOwnerBundle(roomId, req.id, {
        pubKey: room.identity.pubKey,
        privSeed: room.identity.privSeed,
        pqSeed: room.identity.pqSeed || null,
        roomName: room.roomName,
        roomNameSeq: room.roomNameSeq || 0,
        ownerName: room.displayName && room.displayName !== 'Owner' ? room.displayName : '',
      });
      req.body.ownerBundle = sealed.bundle;
      ownerKey = sealed.key;
    }
    const res = await jsonPost('/invites', req.body);
    if (!res.ok) throw new Error('Invite failed');
    if (kind === 'leash') {
      localStorage.setItem(leashInviteKey, JSON.stringify([...loadLeashInvites(), req.id].slice(-50)));
    }
    const cache = loadInviteCache();
    cache[req.id] = { label: String(label || '').slice(0, 40), token: req.token, kind, expires: req.expires, ...(ownerKey ? { key: ownerKey } : {}) };
    saveInviteCache(cache);
    return { ...req, link: inviteLink(req.token, ownerKey), owner: kind === 'owner' };
  }

  function relTime(ts) {
    const diff = ts - Date.now();
    const abs = Math.abs(diff);
    const unit = abs < 3600000 ? [Math.max(1, Math.round(abs / 60000)), 'min'] : abs < 86400000 ? [Math.round(abs / 3600000), 'h'] : [Math.round(abs / 86400000), 'd'];
    return diff >= 0 ? `in ${unit[0]} ${unit[1]}` : `${unit[0]} ${unit[1]} ago`;
  }

  async function keyLabel(subject, inviteId) {
    const fp = formatFingerprint(await idFingerprint(subject));
    const label = state.names.get(subject) || (inviteId && loadInviteCache()[inviteId]?.label) || '';
    return { fp, label };
  }

  async function relinquishAccess(scope) {
    const fields = ['collar-relinquish-v1', roomId, myId(), scope, Date.now()];
    const res = await jsonPost('/relinquish', await ownerStatement(room.identity, fields)).catch(() => null);
    if (!res?.ok) {
      showToast('Could not reach the relay. Try again.');
      return false;
    }
    return true;
  }

  async function leaveRoom() {
    const hasControl = Boolean(activeGrant(myId()));
    const ok = await confirmDialog({
      title: 'Leave this room?',
      body: `This device gives up its access${hasControl ? ', including control of hosts,' : ''} and the room and its keys are removed from this browser. ${
        roomMode === 'invite' ? 'To come back you will need a new invite from the owner.' : 'You can come back with the guest link while it still works.'}`,
      confirmLabel: 'Leave room',
      danger: true,
    });
    if (!ok) return;
    try { await sendPayload({ kind: 'leave', text: `${room.displayName || 'A guest'} left the room` }, 'status', false); } catch { /* best effort */ }
    if (!(await relinquishAccess('leave'))) return;
    deleteRoomRecord(roomId);
    window.location.href = HOME_HREF;
  }

  async function fetchAccess() {
    const res = await roomFetch('/access', { cache: 'no-store' });
    if (!res.ok) throw new Error('Could not load invites');
    return res.json();
  }

  // ── Invite panel ──
  // One live invite is on screen at a time. Its expiry and owner status are signed into the
  // invite, so changing either replaces it: the unused one is revoked and a new code drawn.
  // The name is only kept on this device, so editing it never changes the code.
  let shownInvite = null; // { id, link, expires, label, owner }
  const invitePrefs = { ttl: 3600000, owner: false, label: '' };
  const TTL_OPTIONS = [[3600000, '1 hour'], [86400000, '1 day'], [604800000, '7 days']];

  async function revokeQuietly(id) {
    await jsonPost('/invites/revoke', await signAdmin(['collar-invite-revoke-v1', roomId, id, Date.now()])).catch(() => null);
  }

  async function drawInvite() {
    const previous = shownInvite;
    const inv = await createInvite(invitePrefs.label, invitePrefs.ttl, invitePrefs.owner ? 'owner' : 'person');
    shownInvite = { id: inv.id, link: inv.link, expires: inv.expires, label: invitePrefs.label, owner: inv.owner };
    if (previous && !previous.used) await revokeQuietly(previous.id);
  }

  function inviteHeading(label, owner) {
    if (owner) return label ? `Owner device: ${label}` : 'Owner device invite';
    return label ? `Invite for ${label}` : 'New invite';
  }

  function newInviteHtml(inv) {
    return `<div class="new-invite${inv.owner ? ' owner-invite' : ''}">
      <div class="access-head"><h4 id="invite-heading">${escapeHtml(inviteHeading(inv.label, inv.owner))}</h4>
        <span class="pill ${inv.owner ? 'pill-danger' : 'pill-ok'}">${inv.owner ? 'Owner key' : 'Works once'} · expires ${escapeHtml(relTime(inv.expires))}</span></div>
      <p class="access-meta qr-hint">${inv.owner
        ? 'Scan with your own phone or computer only. It becomes an owner of this room.'
        : "Point the guest's phone camera at the code. It opens the room and joins them."}</p>
      <div class="qr-wrap qr-large">${generateQrSvg(inv.link)}</div>
      <button class="btn btn-primary btn-full" data-copy-invite>${inv.owner ? 'Copy owner invite link' : 'Copy invite link'}</button>
      <input class="input dialog-link" readonly value="${escapeHtml(inv.link)}" aria-label="Invite link" />
    </div>`;
  }

  async function inviteSlotHtml(access) {
    if (!shownInvite) return '';
    const rec = access.invites.find((i) => i.id === shownInvite.id);
    if (rec?.usedAt) {
      shownInvite.used = true;
      let title = 'Owner device added';
      let text = 'It now holds the owner key. The invite no longer works.';
      if (!shownInvite.owner) {
        const member = access.members.find((m) => m.inviteId === shownInvite.id);
        const who = member ? (state.names.get(member.subject) || shownInvite.label || formatFingerprint(await idFingerprint(member.subject))) : (shownInvite.label || 'Your guest');
        title = `${who} joined`;
        text = 'The invite has been used and no longer works.';
      }
      return `<div class="new-invite invite-done">
        <div class="invite-done-icon" aria-hidden="true">✓</div>
        <strong>${escapeHtml(title)}</strong>
        <span class="access-meta">${escapeHtml(text)}</span>
        <button class="btn btn-primary btn-full" id="quick-qr-again">Show another invite QR</button>
      </div>`;
    }
    if (!rec || rec.revokedAt || rec.expiresAt <= Date.now()) { shownInvite = null; return ''; }
    return newInviteHtml(shownInvite);
  }

  async function showInvitePeopleDialog() {
    if (!canManageRoom()) return;
    let access;
    try { access = await fetchAccess(); } catch { showToast('Could not load invites. Try again.'); return; }
    roomMode = access.accessMode === 'invite' ? 'invite' : 'open';
    renderMenu();
    const cache = loadInviteCache();
    const now = Date.now();
    const pending = access.invites.filter((i) => !i.usedAt && !i.revokedAt && i.expiresAt > now);
    // Forget cached tokens for invites that can no longer be used.
    for (const id of Object.keys(cache)) if (!pending.some((i) => i.id === id)) delete cache[id];
    saveInviteCache(cache);
    const slot = await inviteSlotHtml(access);

    const panel = `<section class="access-section" id="invite-panel">
      <div class="access-head"><h4>Invite a device</h4><span class="pill ${roomMode === 'invite' ? 'pill-ok' : ''}">${roomMode === 'invite' ? 'Invite only' : 'Open room'}</span></div>
      <p class="dialog-text">${roomMode === 'invite'
        ? 'Each invite lets one device in, once. Guest links do not work in this room.'
        : 'Each invite lets one device in, once. In this open room, guests can also use the guest link.'}</p>
      <div class="invite-form">
        <input class="input" id="invite-label" maxlength="40" placeholder="Who is it for? (kept on this device)" autocomplete="off" value="${escapeHtml(invitePrefs.label)}" />
        <select class="input" id="invite-ttl" aria-label="Invite expires">
          ${TTL_OPTIONS.map(([v, t]) => `<option value="${v}"${v === invitePrefs.ttl ? ' selected' : ''}>Expires in ${t}</option>`).join('')}
        </select>
      </div>
      ${room.isOwner ? `<label class="owner-toggle${invitePrefs.owner ? ' on' : ''}">
        <input type="checkbox" id="invite-owner"${invitePrefs.owner ? ' checked' : ''} />
        <span><strong>Owner device</strong>
          <span class="access-meta">For your own phone or computer. It gets the owner key: it can invite, grant control and close the room, and it cannot be revoked.</span></span>
      </label>` : ''}
      <div id="new-invite-slot">${slot || `<button class="btn btn-primary btn-full btn-qr" id="quick-qr">
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"></rect><rect x="14" y="3" width="7" height="7" rx="1"></rect><rect x="3" y="14" width="7" height="7" rx="1"></rect><path d="M14 14h3v3h-3zM20 14v.01M14 20h.01M17 20h3v-3"></path></svg>
        ${invitePrefs.owner ? 'Show owner invite QR' : 'Show invite QR'}</button>`}</div>
      ${shownInvite && !shownInvite.used ? '<p class="access-meta qr-hint">Changing the expiry or the owner option makes a new code. The previous one stops working.</p>' : ''}
    </section>`;

    const sections = [];
    if (roomMode === 'open') {
      sections.push(`<section class="access-section">
        <div class="access-head"><h4>Guest link</h4><span class="pill pill-warn">Anyone with the link</span></div>
        <p class="dialog-text">Anyone who has this link can join, chat and watch shared sessions, and pass it on. Switch to single-use invites to decide exactly who gets in.</p>
        <div class="qr-wrap">${generateQrSvg(canonicalUrl)}</div>
        <div class="btn-row">
          <button class="btn btn-secondary" data-copy-guest>Copy guest link</button>
          <button class="btn btn-danger-outline" data-expire-guest>Expire guest link…</button>
        </div>
      </section>`);
    }
    sections.push(panel);

    const pendingRows = pending.map((i) => {
      const c = cache[i.id];
      const owner = i.kind === 'owner';
      const name = c?.label || (owner ? 'Owner device' : c?.kind === 'agent' ? 'Agent' : c?.kind === 'leash' ? 'Leash' : 'Invite');
      return `<div class="access-row">
        <div class="access-row-main"><strong>${escapeHtml(name)}${owner ? ' <span class="pill pill-danger">Owner key</span>' : ''}</strong>
          <span class="access-meta">Expires ${escapeHtml(relTime(i.expiresAt))}${c ? '' : ' · created on another device'}</span></div>
        <div class="access-row-actions">
          ${c ? `<button class="btn btn-secondary btn-sm" data-show-invite="${escapeHtml(i.id)}">Show</button>` : ''}
          <button class="btn btn-danger-outline btn-sm" data-revoke-invite="${escapeHtml(i.id)}">Revoke</button>
        </div></div>`;
    });
    sections.push(`<section class="access-section">
      <div class="access-head"><h4>Pending invites</h4><span class="pill">${pending.length}</span></div>
      ${pendingRows.join('') || '<p class="access-empty">No unused invites.</p>'}
    </section>`);

    const inviteOnly = roomMode === 'invite';
    const people = inviteOnly ? access.members : access.seen;
    const memberRows = await Promise.all(people.map(async (m) => {
      const { fp, label } = await keyLabel(m.subject, m.inviteId);
      const role = activeGrant(m.subject)?.role;
      const badge = role === 'coowner' ? 'Co-owner' : role === 'operator' ? 'Operator' : '';
      const canPromote = room.isOwner && role !== 'coowner' && m.subject !== myId();
      const canDemote = room.isOwner && role === 'coowner' && m.subject !== myId();
      const canRemove = inviteOnly && (room.isOwner || role !== 'coowner') && m.subject !== myId();
      return `<div class="access-row">
        <div class="access-row-main"><strong>${escapeHtml(label || 'Unnamed device')}${badge ? ` <span class="pill pill-accent">${badge}</span>` : ''}</strong>
          <span class="access-meta">${escapeHtml(fp)} · ${inviteOnly ? 'joined' : 'seen'} ${escapeHtml(relTime(m.admittedAt ?? m.lastSeen))}</span></div>
        <div class="access-row-actions">
          ${canPromote ? `<button class="btn btn-secondary btn-sm" data-promote="${escapeHtml(m.subject)}">Make co-owner</button>` : ''}
          ${canDemote ? `<button class="btn btn-danger-outline btn-sm" data-demote="${escapeHtml(m.subject)}">Remove co-owner</button>` : ''}
          ${canRemove ? `<button class="btn btn-danger-outline btn-sm" data-remove-member="${escapeHtml(m.subject)}" data-member-label="${escapeHtml(label || fp)}">Remove</button>` : ''}
        </div></div>`;
    }));
    sections.push(`<section class="access-section">
      <div class="access-head"><h4>${inviteOnly ? 'Members' : 'Recently seen devices'}</h4><span class="pill">${people.length}</span></div>
      ${memberRows.join('') || '<p class="access-empty">Only you so far.</p>'}
    </section>`);
    if (inviteOnly) {
      sections.push(`<section class="access-section access-footer">
        <button class="btn-link" data-reopen-guest>Turn the guest link back on…</button>
      </section>`);
    }

    openModal('Invite People', `<div id="invite-people">${sections.join('')}</div>`);
    const modal = document.getElementById('active-modal');
    modal.querySelector('.modal')?.classList.add('modal-wide');

    const redraw = async (btn) => {
      if (btn) btn.disabled = true;
      try {
        await drawInvite();
      } catch {
        showToast('Could not create the invite. Try again.');
      }
      await showInvitePeopleDialog();
    };
    modal.querySelector('#quick-qr')?.addEventListener('click', (e) => redraw(e.currentTarget));
    modal.querySelector('#quick-qr-again')?.addEventListener('click', (e) => { shownInvite = null; return redraw(e.currentTarget); });
    modal.querySelector('#invite-ttl')?.addEventListener('change', (e) => {
      invitePrefs.ttl = Number(e.currentTarget.value);
      if (shownInvite && !shownInvite.used) void redraw(); else void showInvitePeopleDialog();
    });
    modal.querySelector('#invite-owner')?.addEventListener('change', (e) => {
      invitePrefs.owner = e.currentTarget.checked;
      if (shownInvite && !shownInvite.used) void redraw(); else void showInvitePeopleDialog();
    });
    let labelTimer = null;
    modal.querySelector('#invite-label')?.addEventListener('input', (e) => {
      invitePrefs.label = e.currentTarget.value.trim().slice(0, 40);
      const heading = modal.querySelector('#invite-heading');
      if (shownInvite && !shownInvite.used && heading) {
        shownInvite.label = invitePrefs.label;
        heading.textContent = inviteHeading(invitePrefs.label, shownInvite.owner);
        clearTimeout(labelTimer);
        labelTimer = setTimeout(() => {
          const c = loadInviteCache();
          if (c[shownInvite?.id]) { c[shownInvite.id].label = invitePrefs.label; saveInviteCache(c); }
        }, 300);
      }
    });

    modal.querySelector('[data-copy-guest]')?.addEventListener('click', async () => {
      await navigator.clipboard.writeText(canonicalUrl).catch(() => {});
      showToast('Guest link copied (chat and watch only)');
    });
    modal.querySelector('[data-expire-guest]')?.addEventListener('click', () => expireGuestLink());
    modal.querySelector('[data-reopen-guest]')?.addEventListener('click', reopenGuestLink);
    modal.querySelector('[data-copy-invite]')?.addEventListener('click', async () => {
      await navigator.clipboard.writeText(shownInvite?.link || '').catch(() => {});
      showToast(shownInvite?.owner ? 'Owner invite copied: keep it private' : 'Invite link copied: it works once');
    });
    modal.querySelectorAll('.dialog-link').forEach((f) => f.addEventListener('focus', () => f.select()));
    modal.querySelectorAll('[data-show-invite]').forEach((b) => b.addEventListener('click', async () => {
      const c = loadInviteCache()[b.dataset.showInvite];
      const inv = access.invites.find((i) => i.id === b.dataset.showInvite);
      if (!c || !inv) return;
      shownInvite = { id: inv.id, link: inviteLink(c.token, c.key), expires: inv.expiresAt, label: c.label, owner: inv.kind === 'owner' };
      invitePrefs.owner = shownInvite.owner;
      invitePrefs.label = c.label || '';
      await showInvitePeopleDialog();
    }));
    modal.querySelectorAll('[data-revoke-invite]').forEach((b) => b.addEventListener('click', async () => {
      b.disabled = true;
      const res = await jsonPost('/invites/revoke', await signAdmin(['collar-invite-revoke-v1', roomId, b.dataset.revokeInvite, Date.now()])).catch(() => null);
      if (!res?.ok) { showToast('Could not revoke the invite'); b.disabled = false; return; }
      if (shownInvite?.id === b.dataset.revokeInvite) shownInvite = null;
      showToast('Invite revoked. The shared room key stays the same.');
      await showInvitePeopleDialog();
    }));
    modal.querySelectorAll('[data-promote]').forEach((button) => button.onclick = async () => {
      const subject = button.dataset.promote;
      const member = people.find((m) => m.subject === subject);
      const { fp, label } = await keyLabel(subject, member?.inviteId);
      const ok = await confirmDialog({
        title: `Make ${label || 'this device'} a co-owner?`,
        body: `Compare <strong>${escapeHtml(fp)}</strong> with the device fingerprint in the guest’s room details. This device can control hosts, manage members, grant control, and close the room for everyone. You can remove its co-owner role anytime here or in Devices &amp; Access.`,
        confirmLabel: 'Make co-owner', danger: true,
      });
      if (ok) {
        try { await setAccess(subject, 0, 'coowner'); showToast('Co-owner access granted'); }
        catch (error) { showToast(error.message); }
      }
      await showInvitePeopleDialog();
    });
    modal.querySelectorAll('[data-demote]').forEach((button) => button.onclick = async () => {
      const subject = button.dataset.demote;
      const member = people.find((m) => m.subject === subject);
      const { fp, label } = await keyLabel(subject, member?.inviteId);
      const ok = await confirmDialog({
        title: `Remove co-owner from ${label || 'this device'}?`,
        body: `<strong>${escapeHtml(label || fp)}</strong> will return to Guest (chat and watch only) and lose host control and room management.`,
        confirmLabel: 'Remove co-owner', danger: true,
      });
      if (ok) {
        try { await setAccess(subject, -1); showToast('Co-owner access removed'); }
        catch (error) { showToast(error.message); }
      }
      await showInvitePeopleDialog();
    });
    modal.querySelectorAll('[data-remove-member]').forEach((b) => b.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: `Remove ${b.dataset.memberLabel}?`,
        body: 'This device is disconnected right away and loses any control grant. To come back it needs a new invite. It keeps the shared key and can decrypt any room messages it obtains. Start a new room for a fresh key.',
        confirmLabel: 'Remove',
        danger: true,
      });
      if (!ok) { await showInvitePeopleDialog(); return; }
      const res = await jsonPost('/members/remove', await signAdmin(['collar-member-remove-v1', roomId, b.dataset.removeMember, Date.now()])).catch(() => null);
      showToast(res?.ok ? 'Member removed' : 'Could not remove the member');
      await showInvitePeopleDialog();
    }));
  }

  async function expireGuestLink() {
    // Load the list fresh: people may have joined since the dialog opened.
    let access;
    try { access = await fetchAccess(); } catch { showToast('Could not load the room. Try again.'); return; }
    const candidates = [...new Set([
      ...access.members.map((m) => m.subject),
      ...access.operators,
      ...access.seen.map((x) => x.subject),
    ])].filter((k) => k !== myId());
    const rows = await Promise.all(candidates.map(async (subject) => {
      const { fp, label } = await keyLabel(subject);
      const seen = access.seen.find((x) => x.subject === subject);
      return `<label class="keep-row"><input type="checkbox" value="${escapeHtml(subject)}" checked${!room.isOwner && activeGrant(subject)?.role === 'coowner' ? ' disabled' : ''} />
        <span class="access-row-main"><strong>${escapeHtml(label || 'Unnamed device')}${activeGrant(subject) ? ` <span class="pill pill-accent">${activeGrant(subject).role === 'coowner' ? 'Co-owner' : 'Operator'}</span>` : ''}</strong>
        <span class="access-meta">${escapeHtml(fp)}${seen ? ' · seen ' + escapeHtml(relTime(seen.lastSeen)) : ''}</span></span></label>`;
    }));
    const dlg = buildDialog('Expire guest link?', `
      <p class="dialog-text">The guest link stops working right away and the room switches to single-use invites. Devices you keep below stay in. Everyone else is disconnected and needs a new invite.</p>
      ${rows.length ? `<div class="keep-list">${rows.join('')}</div>` : '<p class="access-empty">No other devices have been seen in this room.</p>'}
      <p class="dialog-hint" style="text-align:left">The link contains the shared key. Anyone who saved it can still decrypt room messages they obtain. Start a new room for a fresh key.</p>
      <div class="dialog-actions">
        <button class="btn btn-secondary" data-dialog-cancel>Cancel</button>
        <button class="btn btn-danger" data-dialog-confirm>Expire guest link</button>
      </div>`);
    dlg.querySelector('.modal')?.classList.add('modal-wide');
    const close = () => dlg.remove();
    dlg.querySelector('#close-modal-btn').addEventListener('click', close);
    dlg.querySelector('[data-dialog-cancel]').addEventListener('click', close);
    dlg.addEventListener('click', (e) => { if (e.target === dlg) close(); });
    dlg.querySelector('[data-dialog-cancel]').focus();
    dlg.querySelector('[data-dialog-confirm]').addEventListener('click', async (e) => {
      e.currentTarget.disabled = true;
      const keep = [...dlg.querySelectorAll('.keep-list input:checked')].map((c) => c.value);
      const res = await jsonPost('/access-mode', await signAdmin(['collar-mode-v1', roomId, 'invite', Date.now(), keep.join(',')])).catch(() => null);
      close();
      if (!res?.ok) { showToast('Could not expire the guest link. Try again.'); return; }
      roomMode = 'invite';
      renderMenu();
      showToast('Guest link expired: this room is now invite-only');
      await showInvitePeopleDialog();
    });
  }

  async function reopenGuestLink() {
    const ok = await confirmDialog({
      title: 'Turn the guest link back on?',
      body: 'Anyone with the old guest link can join again, and pending invites stop mattering. Current members keep their access.',
      confirmLabel: 'Turn guest link on',
      danger: true,
    });
    if (!ok) { await showInvitePeopleDialog(); return; }
    const res = await jsonPost('/access-mode', await signAdmin(['collar-mode-v1', roomId, 'open', Date.now(), ''])).catch(() => null);
    showToast(res?.ok ? 'Guest link is on again' : 'Could not change the room');
    await showInvitePeopleDialog();
  }

  async function showConnectLeashDialog() {
    // Leash only needs the room secret and owner fingerprint (the guest link), plus a
    // single-use invite in invite-only rooms. It must never receive the owner private key.
    let link = canonicalUrl;
    if (roomMode === 'invite') {
      const inv = await createInvite('Leash', 86400000, 'leash').catch(() => null);
      if (!inv) { showToast('Could not create an invite for Leash. Try again.'); return; }
      link = inv.link;
    }
    const leashUrl = `leash://join?room=${encodeURIComponent(link)}&name=${encodeURIComponent(room.roomName || '')}`;
    const dialog = showLinkDialog({
      title: 'Connect Leash',
      intro:
        'Make a Mac’s Terminal and Screen available in this room. On the Mac, click <strong>Open in Leash</strong>. Leash shows the room and asks before joining. Terminal, Screen and control stay off until you turn them on there.',
      url: link,
      copyLabel: 'Copy room link for Leash',
      copiedToast: 'Room link copied: paste it in Leash → Join Room',
      extraHtml: `
        <a class="btn btn-primary btn-full" id="open-in-leash" href="${escapeHtml(leashUrl)}">Open in Leash</a>
        <p class="dialog-hint">${roomMode === 'invite' ? 'This link is a single-use invite, valid for 1 day. Needs Leash 1.2.4 or later.' : 'Needs Leash 1.2.3 or later.'} <a href="https://github.com/binoio/leash/releases/latest" target="_blank" rel="noopener noreferrer">Get Leash</a>. Scan the code or copy the link to connect a different Mac.</p>`,
    });
    dialog.querySelector('#open-in-leash').addEventListener('click', () => {
      setTimeout(() => dialog.remove(), 300);
    });
  }

  async function showConnectTerminalHostDialog() {
    if (!INSTALL_HOST_SHA256 || !CLIENT_SHA256) {
      showToast('The terminal host installer is unavailable on this relay.');
      return;
    }
    let link = canonicalUrl;
    if (roomMode === 'invite') {
      const inv = await createInvite('Terminal host', 86400000, 'host').catch(() => null);
      if (!inv) { showToast('Could not create an invite for this host. Try again.'); return; }
      link = inv.link;
    }
    let agentLink = '';
    const buildCmd = (rw, tmux, oscNotify, agent, runtime) => {
      if (!['auto', 'container', 'apptainer', 'docker', 'podman', 'native', 'menu'].includes(runtime)) return '';
      const safeTmux = String(tmux || '').trim().replace(/[^A-Za-z0-9._:@/-]+/g, '').replace(/^-+/, '');
      const args =
        `'${link}' --runtime ${runtime}` +
        (rw ? ' --rw' : '') +
        (safeTmux ? ` --tmux '${safeTmux}'` : '') +
        (oscNotify ? ' --osc-notify' : '') +
        (agent ? ' --agent' + (agentLink ? ` '${agentLink}'` : '') : '');
      const verifyStep = ` && ((command -v sha256sum >/dev/null && sha256sum "$f" || shasum -a 256 "$f") | grep -q '^${INSTALL_HOST_SHA256} ' || { echo 'install-host.sh checksum mismatch' >&2; exit 1; })`;
      return `(f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -fsSL ${BASE_ORIGIN}/install-host.sh -o "$f"${verifyStep} && sh "$f" ${args})`;
    };

    const modal = openModal(
      'Connect Terminal Host',
      `<p class="dialog-text">Run the setup command on the Mac or Linux machine you want to join. It installs a local user service with a private Node client. Python 3 is required.</p>
       <label class="field-label" for="host-runtime">Terminal shell</label>
       <select class="input" id="host-runtime" aria-describedby="host-runtime-hint">
         <option value="auto">Automatic</option>
         <option value="container">Containers only</option>
         <option value="apptainer">Apptainer only</option>
         <option value="docker">Docker only</option>
         <option value="podman">Podman only</option>
         <option value="native">Native account shell</option>
         <option value="menu">Choose on the host during setup</option>
       </select>
       <p class="dialog-hint" id="host-runtime-hint" aria-live="polite"></p>
       <div style="display:flex;flex-direction:column;gap:8px;margin:10px 0;">
         <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;">
           <input type="checkbox" id="host-opt-rw" />
           <span>Allow interactive control (<code>--rw</code>)</span>
         </label>
         <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;">
           <input type="checkbox" id="host-opt-osc" />
           <span>Push OSC terminal alerts (<code>--osc-notify</code>)</span>
         </label>
         <label style="display:flex;align-items:center;gap:8px;font-size:13px;">
           <input type="checkbox" id="host-opt-agent" />
           <span>Start an agent on this host and join it to the room</span>
         </label>
         <p class="dialog-hint" id="host-agent-hint" style="margin:0 0 0 24px">Uses the first CLI on PATH in this order: agy, claude, codex, opencode. Starts in the current directory in tmux or this terminal. Check the CLI for sign-in and approval prompts.${roomMode === 'invite' ? ' Creates a separate one-day agent invite.' : ''}</p>
         <label style="display:flex;align-items:center;gap:8px;font-size:13px;">
           <span style="white-space:nowrap;">tmux session (optional):</span>
           <input class="input" id="host-opt-tmux" type="text" placeholder="defaults to hostname" style="flex:1;padding:6px 8px;font-size:13px;" />
         </label>
       </div>
       <pre class="onboarding-cmd" id="host-install-cmd" style="white-space:pre-wrap;word-break:break-all;margin:8px 0;"></pre>
       <div style="display:flex;gap:8px;margin-top:10px;">
         <button class="btn btn-primary btn-full" id="host-copy-cmd">Copy setup command</button>
       </div>
       <p class="dialog-hint" style="margin-top:10px;">${roomMode === 'invite' ? 'Includes a single-use invite valid for 1 day. ' : ''}To uninstall the host, run <code>~/.local/share/collar/node/bin/node ~/.local/share/collar/collar.mjs uninstall-host</code>.</p>`
    );

    const runtimeEl = modal.querySelector('#host-runtime');
    const runtimeHint = modal.querySelector('#host-runtime-hint');
    const rwEl = modal.querySelector('#host-opt-rw');
    const oscEl = modal.querySelector('#host-opt-osc');
    const tmuxEl = modal.querySelector('#host-opt-tmux');
    const agentEl = modal.querySelector('#host-opt-agent');
    const copyBtn = modal.querySelector('#host-copy-cmd');
    const cmdEl = modal.querySelector('#host-install-cmd');
    const updateCmd = () => {
      const runtime = runtimeEl.value;
      const native = runtime === 'native';
      const pending = agentEl.checked && roomMode === 'invite' && !agentLink;
      runtimeEl.disabled = pending;
      tmuxEl.closest('label').style.display = native ? 'flex' : 'none';
      agentEl.closest('label').style.display = native ? 'flex' : 'none';
      modal.querySelector('#host-agent-hint').hidden = !native;
      runtimeHint.textContent = runtime === 'auto'
        ? 'Tries a temporary Alpine shell with Apptainer, Docker, then Podman. If all fail, setup uses your native account and its files.'
        : runtime === 'container' ? 'Tries Apptainer, Docker, then Podman. Setup stops if none can start the shell.'
        : native ? 'Uses this account and its files. Uses tmux when available.'
        : runtime === 'menu' ? 'Select a runtime in an interactive terminal during installation.'
        : 'Temporary Alpine shell without a shared home directory. Setup stops if this engine is unavailable.';
      const command = buildCmd(rwEl.checked, native ? tmuxEl.value : '', oscEl.checked, native && agentEl.checked, runtime);
      copyBtn.disabled = pending || !command;
      cmdEl.textContent = pending ? 'Creating agent invite…' : command;
    };
    runtimeEl.addEventListener('change', () => {
      agentEl.checked = false;
      updateCmd();
    });
    updateCmd();
    rwEl.addEventListener('change', updateCmd);
    oscEl.addEventListener('change', updateCmd);
    tmuxEl.addEventListener('input', updateCmd);
    agentEl.addEventListener('change', async () => {
      updateCmd();
      if (!agentEl.checked || roomMode !== 'invite' || agentLink) return;
      agentEl.disabled = true;
      const invite = await createInvite('Terminal agent', 86400000, 'agent').catch(() => null);
      agentEl.disabled = false;
      if (invite) agentLink = invite.link;
      else {
        agentEl.checked = false;
        showToast('Could not create an agent invite. The command installs the host only.');
      }
      updateCmd();
    });
    copyBtn.addEventListener('click', async () => {
      const text = cmdEl.textContent || '';
      let copied = false;
      try {
        await navigator.clipboard.writeText(text);
        copied = true;
      } catch {
        try {
          const ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          copied = document.execCommand('copy');
          ta.remove();
        } catch {
          copied = false;
        }
      }
      if (copied) {
        showToast('Setup command copied');
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = 'Copy setup command'; }, 1500);
      } else {
        showToast('Could not copy automatically — select the command above');
      }
    });
  }

  function showAgentsModal() {
    const entries = Array.from(state.agents.entries());
    const onboarding = `
      <div class="agents-section">
        <h4 class="agents-heading">${entries.length === 0 ? 'Bring in an agent' : 'Add another agent'}</h4>
        ${renderOnboardingCard(false)}
      </div>`;
    openModal(
      entries.length === 0 ? 'Agents' : `Agents (${entries.length} connected)`,
      entries.length === 0
        ? `<p style="font-size:13px;color:var(--muted);margin:0 0 12px;">No agents are connected to this room yet.</p>${onboarding}`
        : `<div style="display:flex;flex-direction:column;gap:8px;">
             ${entries
               .map(([fp, a]) => {
                 const statusLabel = a.state === 'listening' ? 'listening' : a.state === 'working' ? 'working' : 'connected';
                 const dotCls = a.state === 'listening' ? 'listening' : a.state === 'working' ? 'working' : '';
                 return `
                   <div class="saved-room-item" style="gap:10px;">
                     <div style="flex:1;min-width:0;">
                       <div style="display:flex;align-items:center;gap:6px;">
                         <span class="dot ${dotCls}"></span>
                         <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(a.name)}</strong>
                       </div>
                       <div style="font-size:12px;color:var(--muted);margin-top:2px;">${statusLabel} · ${escapeHtml(formatFingerprint(fp))}</div>
                     </div>
                     ${
                       canManageRoom()
                         ? `<button class="btn btn-danger" style="padding:6px 10px;font-size:12px;" data-kick-fp="${escapeHtml(fp)}" data-kick-name="${escapeHtml(a.name)}">Kick</button>`
                         : ''
                     }
                   </div>`;
               })
               .join('')}
           </div>${onboarding}`
    );
    document.getElementById('active-modal')?.querySelectorAll('[data-kick-fp]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const fp = btn.dataset.kickFp;
        const name = btn.dataset.kickName || 'Agent';
        const kick = await confirmDialog({
          title: `Kick ${name}?`,
          body: `${escapeHtml(name)} is removed from this room and stops receiving messages.`,
          confirmLabel: 'Kick',
          danger: true,
        });
        if (!kick) return;
        await sendPayload(
          {
            kind: 'kick',
            targetFingerprint: fp,
            targetName: name,
            text: `${room.displayName || 'Owner'} kicked ${name} from the room`,
          },
          'control',
          false
        );
        state.agents.delete(fp);
        state.hosts.delete(fp);
        renderHeaderStatus();
        updateTerminalButton();
        showAgentsModal();
        showToast(`Kicked ${name}`);
      });
    });
  }

  function rememberAccessRequest(decoded) {
    const { payload, envelope } = decoded;
    const sender = idOf(decoded);
    const previous = liveRequests.get(sender);
    if (envelope.type !== 'control' || payload.kind !== 'access_request' ||
        typeof payload.request !== 'string' || !/^[\w-]{22}$/.test(payload.request) ||
        !Number.isFinite(payload.ts) || Math.abs(Date.now() - payload.ts) >= 600000 ||
        (previous && previous.ts >= payload.ts)) return false;
    liveRequests.set(sender, { name: String(payload.senderName || 'Browser').slice(0, 60), request: payload.request, ts: payload.ts });
    return true;
  }

  async function loadRecentRequests() {
    // A busy room's initial WebSocket history may end before the request.
    const response = await roomFetch('/messages?recentControl=1&limit=100', {
      cache: 'no-store', signal: AbortSignal.timeout(4000),
    });
    if (!response.ok) return;
    const { messages } = await response.json();
    for (const envelope of messages) {
      const dec = await openEnvelope(envelope);
      if (dec) rememberAccessRequest(dec);
    }
  }

  /** Leash Macs and CLI hosts sharing Terminal or Screen in this room. */
  async function hostsSectionHtml() {
    const now = Date.now();
    const leashHere = new Set(leashHostsFromHere().map((h) => h.hostId));
    const hosts = [...state.hosts.values()].filter((h) => now - h.lastSeen < 10 * 60000)
      .sort((a, b) => b.lastSeen - a.lastSeen);
    const rows = hosts.map((h) => {
      const online = now - h.lastSeen < HOST_STALE_MS;
      const caps = [h.capabilities?.term && 'Terminal', h.capabilities?.screen && 'Screen', h.capabilities?.rw && 'Control'].filter(Boolean);
      const isLeash = /^Leash\b/.test(h.hostName || '') || leashHere.has(h.hostId);
      return `<div class="access-row">
        <div class="access-row-main"><strong>${escapeHtml(h.hostName || 'Host')} <span class="pill ${online ? 'pill-ok' : ''}">${online ? 'Online' : 'Offline'}</span>${leashHere.has(h.hostId) ? ' <span class="pill pill-accent">Connected from here</span>' : ''}</strong>
          <span class="access-meta">${isLeash ? 'Leash' : 'Collar CLI'} · ${escapeHtml(caps.join(', ') || 'No sessions shared')} · ${online ? 'seen just now' : 'seen ' + escapeHtml(relTime(h.lastSeen))}</span></div>
        ${canManageRoom() && online ? `<div class="access-row-actions"><button class="btn btn-danger-outline btn-sm" data-disconnect-host="${escapeHtml(h.hostId)}">Disconnect</button></div>` : ''}
      </div>`;
    });
    return `<section class="access-section">
      <div class="access-head"><h4>Hosts</h4><span class="pill">${hosts.length}</span></div>
      <p class="dialog-text" style="margin-bottom:4px">Macs and machines sharing Terminal or Screen in this room.${canManageRoom() ? ' Add a Mac with <strong>Connect Leash</strong> or a server with <strong>Connect Terminal Host</strong>.' : ''}</p>
      ${rows.join('') || '<p class="access-empty">No hosts connected.</p>'}
    </section>`;
  }

  async function showDevicesModal() {
    await Promise.all([refreshAccess(), canManageRoom() && loadRecentRequests().catch(() => {})]);
    const me = getDeviceInfo();
    const nameFor = (key) => liveRequests.get(key)?.name || state.names.get(key) || '';
    const untilText = (expires) => (expires ? 'Until ' + new Date(expires).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'Until revoked');
    const sections = [];

    if (canManageRoom()) {
      const requests = [];
      for (const [key, req] of liveRequests) {
        if (Date.now() - req.ts >= 600000) { liveRequests.delete(key); continue; }
        if (activeGrant(key) || grants.get(key)?.issued >= req.ts) continue;
        const code = await pairingCode(roomId, key, req.request);
        const fp = formatFingerprint(await idFingerprint(key));
        requests.push(`<div class="request-card" data-device-request>
          <div class="access-row-main"><strong>${escapeHtml(req.name)}</strong>
            <span class="access-meta">${escapeHtml(fp)} · asked ${escapeHtml(relTime(req.ts))}</span></div>
          <label class="field-label" style="margin-top:10px">Code shown on that device</label>
          <input class="input code-input" data-confirm-code autocomplete="off" maxlength="10" placeholder="e.g. 1A2B3C4D5E" spellcheck="false" />
          <div class="request-actions">
            <select class="input" aria-label="Access duration"><option value="3600000">For 1 hour</option><option value="86400000">For 1 day</option><option value="0">Until revoked</option></select>
            <button class="btn btn-primary" data-grant="${escapeHtml(key)}" data-request="${req.request}" data-code="${code}" disabled>Grant control</button>
          </div></div>`);
      }
      sections.push(`<section class="access-section">
        <div class="access-head"><h4>Requests</h4><span class="pill ${requests.length ? 'pill-warn' : ''}">${requests.length}</span></div>
        ${requests.join('') || '<p class="access-empty">No pending requests. On another device, open an invite and choose <strong>Request control</strong> in the room menu.</p>'}
      </section>`);

      const operators = [];
      for (const record of grants.values()) {
        if (!activeGrant(record.subject)) continue;
        const fp = formatFingerprint(await idFingerprint(record.subject));
        const name = nameFor(record.subject);
        operators.push(`<div class="access-row">
          <div class="access-row-main"><strong>${escapeHtml(name || 'Unnamed device')} · ${record.role === 'coowner' ? 'Co-owner' : 'Operator'}</strong>
            <span class="access-meta">${escapeHtml(fp)} · ${escapeHtml(untilText(record.expires))}</span></div>
          ${room.isOwner || record.role !== 'coowner' ? `<div class="access-row-actions"><button class="btn btn-danger-outline btn-sm" data-revoke="${escapeHtml(record.subject)}">Revoke</button></div>` : ''}
        </div>`);
      }
      sections.push(`<section class="access-section">
        <div class="access-head"><h4>Device permissions</h4><span class="pill">${operators.length}</span></div>
        <p class="dialog-text" style="margin-bottom:4px">Devices that can start and control Terminal and Screen on hosts in this room.</p>
        ${operators.join('') || '<p class="access-empty">No devices have control right now.</p>'}
      </section>`);

      const owners = Object.values(state.devices || {}).sort((a, b) => (a.deviceId === me.deviceId ? -1 : b.deviceId === me.deviceId ? 1 : (b.lastSeen || 0) - (a.lastSeen || 0)));
      if (room.isOwner) sections.push(`<section class="access-section">
        <div class="access-head"><h4>Owner devices</h4><span class="pill">${owners.length}</span></div>
        <p class="dialog-text" style="margin-bottom:4px">Devices holding this room's owner key. Add one from <strong>Invite People</strong> with <strong>Owner device</strong> checked.</p>
        ${owners.map((d) => `<div class="access-row">
          <div class="access-row-main"><strong>${escapeHtml(d.label)}${d.deviceId === me.deviceId ? ' <span class="pill pill-accent">This browser</span>' : ''}</strong>
            <span class="access-meta">Last active ${escapeHtml(formatTime(d.lastSeen))}</span></div></div>`).join('')}
      </section>`);
    } else if (!canOperate()) {
      sections.push(`<section class="access-section">
        <div class="access-head"><h4>Control</h4><span class="pill">Chat &amp; watch</span></div>
        <p class="dialog-text">This browser can chat and watch shared sessions. To start or control Terminal and Screen, ask the owner to approve it. You will get a code to read to them.</p>
        <button class="btn btn-primary btn-full" id="request-control">Request control</button>
      </section>`);
    } else {
      const grant = activeGrant(myId());
      sections.push(`<section class="access-section">
        <div class="access-head"><h4>Control</h4><span class="pill pill-accent">Operator</span></div>
        <div class="access-row">
          <div class="access-row-main"><strong>This browser can control hosts</strong>
            <span class="access-meta">${escapeHtml(untilText(grant?.expires))}</span></div>
          <div class="access-row-actions"><button class="btn btn-danger-outline btn-sm" id="give-up-control">Give up control</button></div>
        </div>
        ${[...state.hosts.values()].some((h) => Date.now() - h.lastSeen < HOST_STALE_MS && !h.capabilities?.deviceAccess)
          ? '<p class="access-empty">Some hosts run an older Collar CLI or Leash. Update them to control them from this device.</p>' : ''}
      </section>`);
    }

    sections.push(await hostsSectionHtml());
    openModal(devicesMenuLabel(), `<div id="device-controls">${sections.join('')}</div>`);
    document.getElementById('active-modal')?.querySelector('.modal')?.classList.add('modal-wide');
    document.querySelectorAll('[data-disconnect-host]').forEach((b) => b.addEventListener('click', async () => {
      if (await disconnectLeash([b.dataset.disconnectHost])) await showDevicesModal();
    }));
    document.querySelector('#give-up-control')?.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: 'Give up control?',
        body: 'This browser goes back to chatting and watching. To control hosts again, request access and have the owner approve it.',
        confirmLabel: 'Give up control',
        danger: true,
      });
      if (!ok) return;
      if (await relinquishAccess('control')) {
        showToast('Control given up');
        await refreshAccess();
      }
    });
    document.querySelector('#request-control')?.addEventListener('click', async () => {
      try {
        const request = randomB64u(16);
        const code = await pairingCode(roomId, myId(), request);
        await sendPayload({ kind: 'access_request', request }, 'control', false);
        openModal('Request sent', `<p class="dialog-text">Read this code to the owner. They enter it in <strong>Devices &amp; Access</strong> to approve this browser.</p>
          <div class="code-display" id="access-request-code">${code}</div>
          <p class="dialog-hint">The request lasts 10 minutes. This browser switches to <strong>Operator</strong> as soon as it is approved.</p>`);
      } catch { showToast('Could not send request'); }
    });
    document.querySelectorAll('[data-grant]').forEach(btn => {
      const input = btn.closest('[data-device-request]').querySelector('input');
      input.oninput = () => { btn.disabled = input.value.trim().toUpperCase() !== btn.dataset.code; };
    });
    document.querySelectorAll('[data-grant], [data-revoke]').forEach(btn => btn.onclick = async () => {
      btn.disabled = true;
      try {
        const subject = btn.dataset.grant || btn.dataset.revoke;
        const req = liveRequests.get(subject);
        if (btn.dataset.grant && (req?.request !== btn.dataset.request || Date.now() - req.ts >= 600000)) throw Error('Request expired');
        await setAccess(subject, btn.dataset.grant ? Number(btn.closest('[data-device-request]').querySelector('select').value) : -1);
        await showDevicesModal();
      } catch (error) { showToast(error.message); btn.disabled = false; }
    });
  }

  // Per-room push state: the browser has one push subscription shared by all
  // rooms, so whether this room is subscribed is remembered locally.
  const pushFlagKey = `collar.push.${roomId}`;
  const pushSupported = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;

  async function currentPushSubscription() {
    if (!pushSupported()) return null;
    const reg = await navigator.serviceWorker.getRegistration(`${BASE}/`).catch(() => null);
    return reg ? reg.pushManager.getSubscription().catch(() => null) : null;
  }

  async function isPushOn() {
    const endpoint = localStorage.getItem(pushFlagKey);
    if (!endpoint || !pushSupported() || Notification.permission !== 'granted') return false;
    const sub = await currentPushSubscription();
    return Boolean(sub && sub.endpoint === endpoint);
  }

  async function renderNotifyButton() {
    const btn = document.getElementById('notify-btn');
    if (!btn) return;
    const on = await isPushOn();
    btn.classList.toggle('bell-on', on);
    btn.setAttribute('aria-pressed', String(on));
    const label = on ? 'Notifications on for this room (click to turn off)' : 'Turn on notifications for this room';
    btn.title = label;
    btn.setAttribute('aria-label', label);
  }

  async function togglePushNotifications() {
    const btn = document.getElementById('notify-btn');
    if (btn) btn.disabled = true;
    try {
      if (await isPushOn()) {
        const endpoint = localStorage.getItem(pushFlagKey);
        const res = await fetch(`${BASE}/api/rooms/${roomId}/push/unsubscribe`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ endpoint }),
        }).catch(() => null);
        if (!res?.ok) {
          showToast('Could not turn off notifications. Try again.');
          return;
        }
        localStorage.removeItem(pushFlagKey);
        syncNotificationRecord(roomId);
        showToast('Notifications off for this room');
      } else {
        await enablePushNotifications();
      }
    } finally {
      if (btn) btn.disabled = false;
      await renderNotifyButton();
    }
  }

  async function enablePushNotifications() {
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      const isIos = /iPad|iPhone|iPod/.test(navigator.userAgent);
      showToast(
        isIos
          ? 'On iOS, tap Share → Add to Home Screen and open Collar from your Home Screen to enable push notifications'
          : 'Push notifications are not supported in this browser'
      );
      return;
    }
    const perm = await Notification.requestPermission();
    if (perm !== 'granted') {
      showToast('Notification permission denied');
      return;
    }
    const reg = await navigator.serviceWorker.register(`${BASE}/sw.js`, { scope: `${BASE}/` });
    await reg.update().catch(() => {});
    await navigator.serviceWorker.ready;
    const keyRes = await fetch(`${BASE}/api/push/vapid-public-key`);
    const { publicKey } = await keyRes.json();
    const sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: b64uDecode(publicKey),
    });
    const res = await roomFetch('/push/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: getDeviceInfo().deviceId, subscription: sub.toJSON() }),
    });
    if (res.ok) {
      localStorage.setItem(pushFlagKey, sub.endpoint);
      syncNotificationRecord(roomId);
      showToast('Notifications on for this room');
    } else showToast('Failed to register push subscription');
  }

  async function closeRoomForEveryone() {
    if (!canManageRoom()) {
      showToast('Only the room owner can close this room');
      return;
    }
    if (!(await confirmDialog({
        title: 'Close room for everyone?',
        body: 'Everyone is disconnected, and every encrypted message is erased from the relay. This cannot be undone.',
        confirmLabel: 'Close room',
        danger: true,
      }))) {
      return;
    }
    const ts = Date.now();
    const closeBody = room.isOwner ? await roomCloseBody(roomId, room.identity) :
      { ...await signAdmin([`CLOSE:${roomId}:${ts}`]), ts };
    const res = await fetch(`${BASE}/api/rooms/${roomId}/close`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(closeBody),
    });
    if (res.ok) {
      deleteRoomRecord(roomId);
      showToast('Room closed');
      window.location.href = HOME_HREF;
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(err.error || 'Could not close room');
    }
  }

  // Render Room Shell
  appEl.innerHTML = `
    <div class="room-shell">
      <header class="room-header">
        <button class="icon-btn rooms-btn" id="rooms-btn" title="Your rooms" aria-label="Your rooms">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"></rect><rect x="14" y="3" width="7" height="7" rx="1.5"></rect><rect x="3" y="14" width="7" height="7" rx="1.5"></rect><rect x="14" y="14" width="7" height="7" rx="1.5"></rect></svg>
        </button>
        <div class="room-title-wrap" id="room-details-trigger" title="Room details">
          <div class="room-title-row">
            <h1 class="room-title">${escapeHtml(room.roomName)} <span style="font-weight:400;color:var(--muted);">(you)</span></h1>
            <span id="access-role" class="badge ${room.isOwner ? 'badge-ok' : 'badge-guest'}" title="${room.isOwner ? 'This device holds the owner key' : 'Joined with a guest link: chat and watch only'}">${room.isOwner ? 'Owner' : 'Guest'}</span>
          </div>
          <div class="room-sub">
            <span class="dot" id="status-dot"></span>
            <span id="status-text">Connecting...</span>
          </div>
        </div>
        <div class="header-actions">
          <button class="icon-btn hidden" id="open-term-btn" title="Terminal" aria-label="Terminal">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <rect x="2" y="4" width="20" height="16" rx="2"></rect>
              <polyline points="7 10 10 13 7 16"></polyline>
              <line x1="12" y1="16" x2="17" y2="16"></line>
            </svg>
          </button>
          <button class="icon-btn hidden" id="open-screen-btn" title="Screen" aria-label="Screen">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <rect x="2" y="3" width="20" height="14" rx="2"></rect>
              <line x1="8" y1="21" x2="16" y2="21"></line>
              <line x1="12" y1="17" x2="12" y2="21"></line>
            </svg>
          </button>
          <button class="icon-btn danger hidden" id="stop-agent-btn" title="Stop agent" aria-label="Stop agent">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="3 6 5 6 21 6"></polyline>
              <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path>
              <path d="M10 11v6"></path>
              <path d="M14 11v6"></path>
              <path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"></path>
            </svg>
          </button>
          <button class="icon-btn" id="notify-btn" aria-pressed="false" title="Turn on notifications for this room" aria-label="Turn on notifications for this room">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"></path>
              <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
            </svg>
          </button>
          <button class="icon-btn" id="menu-toggle-btn" aria-label="Room menu" style="font-size:20px;">⋮</button>
        </div>
        <div class="menu-dropdown hidden" id="room-menu"></div>
      </header>

      <section class="room-body" id="room-stream"></section>

      <div class="mention-bar hidden" id="mention-bar"></div>
      <div class="composer-wrap">
        <div class="mention-popover hidden" id="mention-popover"></div>
        <form class="composer" id="chat-form">
          <input id="chat-input" class="input" type="text" placeholder="Waiting for agent to join..." autocomplete="off" />
          <button class="btn btn-primary" type="submit">Send</button>
        </form>
      </div>
    </div>
  `;

  const menuEl = document.getElementById('room-menu');
  const toggleMenu = (force) => {
    state.menuOpen = typeof force === 'boolean' ? force : !state.menuOpen;
    menuEl.classList.toggle('hidden', !state.menuOpen);
  };

  document.getElementById('room-details-trigger').addEventListener('click', showDetailsModal);
  document.getElementById('rooms-btn').addEventListener('click', () => void showRoomsDialog());
  document.getElementById('menu-toggle-btn').addEventListener('click', (e) => {
    e.stopPropagation();
    toggleMenu();
  });
  document.addEventListener('click', (e) => { if (!menuEl.contains(e.target)) toggleMenu(false); });

  document.getElementById('notify-btn').addEventListener('click', () => void togglePushNotifications());
  void renderNotifyButton();

  function renderMenu() {
    const items = ['<button class="menu-item" data-menu="agents">Agents</button>'];
    if (canManageRoom()) {
      items.push('<button class="menu-item" data-menu="invite-people">Invite People</button>');
      items.push(leashHostsFromHere().length
        ? '<button class="menu-item" data-menu="leash-disconnect" title="Stop sharing the Mac connected from this browser">Disconnect Leash</button>'
        : '<button class="menu-item" data-menu="leash" title="Make a Mac’s Terminal and Screen available in this room">Connect Leash</button>');
      items.push('<button class="menu-item" data-menu="terminal-host" title="Install a persistent headless terminal host on Linux or macOS">Connect Terminal Host</button>');
    } else if (roomMode === 'open') {
      items.push('<button class="menu-item" data-menu="invite" title="Anyone with this link can chat and watch shared sessions, but cannot start or control Terminal or Screen">Share guest link</button>');
    }
    items.push(`<button class="menu-item" data-menu="devices">${devicesMenuLabel()}</button>`);
    if (room.isOwner) {
      items.push('<button class="menu-item" data-menu="rename-room">Rename room</button>');
    }
    items.push('<div class="menu-sep"></div>');
    if (canManageRoom()) {
      // Removing the owner key from the only browser that holds it would orphan the room,
      // so this is offered only when another owner device has been seen.
      if (otherOwnerDevices().length) items.push('<button class="menu-item" data-menu="forget">Remove from this browser</button>');
      items.push('<button class="menu-item danger" data-menu="close">Close room for everyone</button>');
    }
    if (!room.isOwner) {
      items.push('<button class="menu-item danger" data-menu="leave">Leave room</button>');
    }
    menuEl.innerHTML = items.join('');
    renderedMenuKey = `${roomMode}|${leashHostsFromHere().map((h) => h.hostId).join(',')}|${otherOwnerDevices().length}|${devicesMenuLabel()}`;
  }
  renderMenu();
  void refreshLeashMembers();

  menuEl.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-menu]');
    if (!btn) return;
    {
      const action = btn.dataset.menu;
      toggleMenu(false);
      if (action === 'agents') {
        showAgentsModal();
      } else if (action === 'invite-people') {
        await showInvitePeopleDialog();
      } else if (action === 'leave') {
        await leaveRoom();
      } else if (action === 'leash-disconnect') {
        await disconnectLeash();
      } else if (action === 'invite') {
        showGuestLinkDialog(canonicalUrl);
      } else if (action === 'leash') {
        showConnectLeashDialog();
      } else if (action === 'terminal-host') {
        await showConnectTerminalHostDialog();
      } else if (action === 'devices') {
        showDevicesModal();
      } else if (action === 'rename-room') {
        showRenameRoomModal();
      } else if (action === 'forget') {
        const forget = await confirmDialog({
          title: 'Remove this room from this browser?',
          body: `The room and its owner key are removed from this browser. You can still manage it from ${
            otherOwnerDevices().map((d) => `<strong>${escapeHtml(d.label)}</strong>`).join(', ')}. The room stays open for everyone else.`,
          confirmLabel: 'Remove from this browser',
          danger: true,
        });
        if (forget) {
          deleteRoomRecord(roomId);
          window.location.href = HOME_HREF;
        }
      } else if (action === 'close') {
        await closeRoomForEveryone();
      }
    }
  });

  document.getElementById('open-term-btn').addEventListener('click', async () => {
    const active = getActiveTerminals();
    const hosts = canOperate() ? getLiveHosts('term') : [];
    const totalChoices = new Set([...active.map((t) => t.hostId), ...hosts.map((h) => h.hostId)]).size;

    if (totalChoices > 1 || active.length > 1) {
      showHostPickerModal('term');
    } else if (active.length === 1) {
      openTerminalDrawer(active[0].sessionId);
    } else if (hosts.length === 1) {
      state.pendingOpenTermHost = hosts[0].hostId;
      await sendScreenFrame({ kind: 'host_start_term', hostId: hosts[0].hostId });
      showToast('Starting remote terminal...');
    }
  });

  document.getElementById('open-screen-btn').addEventListener('click', async () => {
    const active = getActiveScreens();
    const hosts = canOperate() ? getLiveHosts('screen') : [];
    const totalChoices = new Set([...active.map((s) => s.hostId), ...hosts.map((h) => h.hostId)]).size;

    if (totalChoices > 1 || active.length > 1) {
      showHostPickerModal('screen');
    } else if (active.length === 1) {
      openScreenDrawer(active[0].sessionId);
    } else if (hosts.length === 1) {
      state.pendingOpenScreenHost = hosts[0].hostId;
      await sendScreenFrame({ kind: 'host_start_screen', hostId: hosts[0].hostId });
      showToast('Starting remote screen share...');
    }
  });

  document.getElementById('stop-agent-btn').addEventListener('click', async () => {
    await sendPayload({ kind: 'stop', text: 'Stop requested' }, 'control', true);
    showToast('Stop signal sent');
  });

  // Live @mention autocomplete popover
  const chatInputEl = document.getElementById('chat-input');
  const mentionPopEl = document.getElementById('mention-popover');
  let mentionMatches = [];
  let mentionIdx = 0;

  function hideMentionPopover() {
    mentionMatches = [];
    mentionIdx = 0;
    mentionPopEl?.classList.add('hidden');
  }

  function applyMentionChoice(agentName) {
    if (!chatInputEl) return;
    chatInputEl.value = `@${agentName} `;
    hideMentionPopover();
    chatInputEl.focus();
  }

  function updateMentionPopover() {
    if (!chatInputEl || !mentionPopEl) return;
    const val = chatInputEl.value;
    if (!val.startsWith('@') || val.includes('  ')) {
      hideMentionPopover();
      return;
    }
    const query = val.slice(1).toLowerCase();
    // If already matched a full name followed by a space, close popover
    for (const a of state.agents.values()) {
      if (query.startsWith(`${(a.name || '').toLowerCase()} `)) {
        hideMentionPopover();
        return;
      }
    }
    mentionMatches = Array.from(state.agents.entries()).filter(([, a]) =>
      (a.name || '').toLowerCase().includes(query)
    );
    if (mentionMatches.length === 0) {
      hideMentionPopover();
      return;
    }
    if (mentionIdx >= mentionMatches.length) mentionIdx = 0;
    mentionPopEl.innerHTML = mentionMatches
      .map(
        ([fp, a], i) => `
          <button type="button" class="mention-opt ${i === mentionIdx ? 'selected' : ''}" data-pick-mention="${escapeHtml(a.name)}">
            <span>@${escapeHtml(a.name)}</span>
            <span style="font-size:11px;color:var(--muted);">${escapeHtml(a.state || 'connected')} · ${escapeHtml(fp.slice(0, 6))}</span>
          </button>`
      )
      .join('');
    mentionPopEl.classList.remove('hidden');
    mentionPopEl.querySelectorAll('[data-pick-mention]').forEach((btn) => {
      btn.addEventListener('pointerdown', (e) => {
        e.preventDefault();
        applyMentionChoice(btn.dataset.pickMention);
      });
    });
  }

  chatInputEl?.addEventListener('input', updateMentionPopover);
  chatInputEl?.addEventListener('keydown', (e) => {
    if (mentionMatches.length === 0 || mentionPopEl?.classList.contains('hidden')) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      mentionIdx = (mentionIdx + 1) % mentionMatches.length;
      updateMentionPopover();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      mentionIdx = (mentionIdx - 1 + mentionMatches.length) % mentionMatches.length;
      updateMentionPopover();
    } else if (e.key === 'Tab' || e.key === 'Enter') {
      e.preventDefault();
      applyMentionChoice(mentionMatches[mentionIdx][1].name);
    } else if (e.key === 'Escape') {
      hideMentionPopover();
    }
  });
  chatInputEl?.addEventListener('blur', () => setTimeout(hideMentionPopover, 150));

  document.getElementById('chat-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = document.getElementById('chat-input');
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    try {
      const target = resolveMentionTarget(text);
      const payload = target
        ? { kind: 'say', text, to: target.fp, toName: target.name }
        : { kind: 'say', text };
      await sendPayload(payload, 'msg', true);
    } catch (err) {
      showToast(err.message || 'Failed to send');
    }
  });

  // Connect WebSocket with automatic reconnect
  async function connectWs() {
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const auth = encodeURIComponent(await authToken(room.identity, roomId));
    const ws = new WebSocket(`${wsProto}//${window.location.host}${BASE}/ws?room=${encodeURIComponent(roomId)}&after=${state.lastSeq}&auth=${auth}&livesub=1`);
    state.ws = ws;

    ws.addEventListener('open', async () => {
      // Re-declare open drawers before any *_sync below, so their replies are delivered here.
      updateLiveWatch(true);
      if (state.openScreenId) syncScreen(state.screens.get(state.openScreenId));
      void refreshAccess();
      renderHeaderStatus();
      if (room.isOwner) {
        // Announce this device in encrypted roster
        try {
          // The room name rides along (encrypted) so guests who joined by invite see it.
          await sendPayload({
            kind: 'device',
            device: getDeviceInfo(),
            roomName: room.roomName,
            roomNameSeq: room.roomNameSeq || 0,
          }, 'control', false);
        } catch {
          // ignore
        }
      }
      // Ask any active shared terminal, screen, or host daemon to announce its state
      try {
        const openT = state.openTermId ? state.terminals.get(state.openTermId) : null;
        if (openT) {
          sendTermSyncRequest(openT, 'reconnect');
        } else {
          await sendTermFrame({ kind: 'term_sync' });
        }
        await sendScreenFrame({ kind: 'host_sync' });
        // Agents answer with their presence, so they no longer need a frequent heartbeat.
        await sendEphemeralFrame('presence', { kind: 'presence_sync' });
      } catch {
        // ignore
      }
    });

    ws.addEventListener('message', async (evt) => {
      try {
        const frame = JSON.parse(evt.data);
        if (frame.event === 'device_access') {
          await refreshAccess();
          if (document.querySelector('#invite-people')) await showInvitePeopleDialog();
          if (document.querySelector('#device-controls')) await showDevicesModal();
          return;
        }
        if (frame.event === 'live_viewers' || frame.event === 'live_idle') return;
        if (frame.event === 'access_changed') {
          roomMode = frame.data?.accessMode === 'invite' ? 'invite' : 'open';
          renderMenu();
          void refreshLeashMembers();
          if (document.querySelector('#invite-people')) void showInvitePeopleDialog();
          return;
        }
        if (frame.event === 'room_closed') {
          showToast('Room was closed by the owner');
          deleteRoomRecord(roomId);
          setTimeout(() => (window.location.href = HOME_HREF), 1200);
          return;
        }
        if (frame.event === 'term') {
          const dec = await openEnvelope(frame.data);
          if (dec && acceptEnvelope(dec, state.seenSignatures)) handleTermFrame(dec);
          return;
        }
        if (frame.event === 'screen') {
          const dec = await openEnvelope(frame.data);
          if (dec && acceptEnvelope(dec, state.seenSignatures)) handleScreenFrame(dec);
          return;
        }
        if (frame.event === 'message' || frame.event === 'presence') {
          const dec = await openEnvelope(frame.data);
          if (dec && acceptEnvelope(dec, state.seenSignatures)) handleDecrypted(dec, frame.event === 'presence');
        }
      } catch {
        // ignore malformed frames
      }
    });

    ws.addEventListener('close', (ev) => {
      if (ev.code === 4000) return; // Room closed
      if (ev.code === 4003) {
        // Invite-only room and this key is no longer a member.
        closeModal();
        renderNoAccess('You no longer have access',
          'The owner removed this device or switched the room to single-use invites. Ask them for a new invite to come back.');
        return;
      }
      setTimeout(connectWs, 2000);
    });
  }

  renderStream();
  setInterval(() => { if (document.visibilityState !== 'hidden') void refreshAccess(); }, ACCESS_POLL_MS);
  setInterval(showAccessStatus, 1000);
  await refreshAccess();
  connectWs();
  if (shouldPromptName) {
    // Check if the user is already authenticated via SSO before prompting for a name
    try {
      const cfgRes = await fetch(`${BASE}/api/config`, { cache: 'no-store' });
      if (cfgRes.ok) {
        const cfg = await cfgRes.json();
        if (cfg.authEmail) {
          const derived = cfg.authEmail.split('@')[0];
          room.displayName = derived;
          localStorage.setItem(PROFILE_NAME_KEY, derived);
          saveRoomRecord(room);
          shouldPromptName = false;
        }
      }
    } catch {
      // Not SSO-authenticated; fall through to name prompt
    }
    if (shouldPromptName) {
      showNamePromptModal();
    }
  }
}

// ─── Room import (one-time migration from a previous origin) ────────────────
// A previous deployment's page hands its saved rooms over in the URL fragment (never sent to
// any server). Records are validated, never overwrite existing rooms, and need confirmation.

const B64U_RE = /^[A-Za-z0-9_-]+$/;

async function validateImportedRoom(r) {
  if (!r || typeof r !== 'object') return null;
  if (typeof r.roomId !== 'string' || !/^[A-Za-z0-9_-]{12,64}$/.test(r.roomId)) return null;
  if (typeof r.roomSecret !== 'string' || !B64U_RE.test(r.roomSecret) || r.roomSecret.length > 64) return null;
  if (typeof r.ownerFingerprint !== 'string' || !/^[A-Za-z0-9_-]{16}$/.test(r.ownerFingerprint)) return null;
  const id = r.identity;
  if (!id || typeof id.pubKey !== 'string' || typeof id.privSeed !== 'string') return null;
  if (!B64U_RE.test(id.pubKey) || !B64U_RE.test(id.privSeed) || id.pubKey.length > 64 || id.privSeed.length > 64) return null;
  const fingerprint = await computeFingerprint(id.pubKey);
  // Prove the private seed matches the public key before trusting the identity.
  const probe = await encryptAndSign({
    roomId: r.roomId,
    roomSecret: r.roomSecret,
    identity: { pubKey: id.pubKey, privSeed: id.privSeed, fingerprint },
    payload: { kind: 'probe', ts: Date.now() },
  });
  const check = await verifyAndDecrypt({ roomId: r.roomId, roomSecret: r.roomSecret, envelope: probe });
  if (!check || check.senderFingerprint !== fingerprint) return null;
  return {
    roomId: r.roomId,
    roomName: typeof r.roomName === 'string' ? r.roomName.slice(0, 80) : '',
    displayName: typeof r.displayName === 'string' ? r.displayName.slice(0, 40) : '',
    roomSecret: r.roomSecret,
    ownerFingerprint: r.ownerFingerprint,
    isOwner: fingerprint === r.ownerFingerprint,
    identity: { pubKey: id.pubKey, privSeed: id.privSeed, fingerprint },
    devices: {},
    updatedAt: Date.now(),
  };
}

async function importRoomsFromHash() {
  const raw = window.location.hash.slice('#import='.length);
  history.replaceState(null, '', `${BASE}/`);
  try {
    const json = new TextDecoder().decode(b64uDecode(raw));
    const data = JSON.parse(json);
    if (!data || data.v !== 1 || !Array.isArray(data.rooms)) throw new Error('Unrecognized import format');
    const existing = loadRoomsMap();
    const fresh = [];
    for (const r of data.rooms.slice(0, 200)) {
      if (!r || existing[r.roomId]) continue;
      const rec = await validateImportedRoom(r).catch(() => null);
      if (rec) fresh.push(rec);
    }
    if (fresh.length === 0) {
      showToast('No new rooms to import');
      return;
    }
    const owned = fresh.filter((r) => r.isOwner).length;
    const ok = await confirmDialog({
      title: 'Import saved rooms?',
      body: `Import ${fresh.length} saved room(s) (${owned} you own) from your previous Collar address?<br><br>Only continue if you just came from your own Collar migration page.`,
      confirmLabel: 'Import',
    });
    if (!ok) return;
    for (const rec of fresh) saveRoomRecord(rec);
    if (typeof data.profileName === 'string' && data.profileName && !localStorage.getItem(PROFILE_NAME_KEY)) {
      localStorage.setItem(PROFILE_NAME_KEY, data.profileName.slice(0, 40));
    }
    showToast(`Imported ${fresh.length} room(s)`);
  } catch {
    showToast('Room import failed');
  }
}

// ─── Router ──────────────────────────────────────────────────────────────────

// Discard any passcode remembered by older builds, even on direct room visits.
localStorage.removeItem(CREATE_TOKEN_KEY);
pruneNotificationRecords();

const relPath = BASE && window.location.pathname.startsWith(BASE)
  ? window.location.pathname.slice(BASE.length)
  : window.location.pathname;
const roomMatch = relPath.match(/^\/r\/([A-Za-z0-9_-]{12,64})$/);
if (roomMatch) {
  initRoomView(roomMatch[1]);
  // Pasting a room, invite or owner pairing link into a tab already showing this room only
  // changes the fragment, which does not reload the page: reload so the new key is used.
  // (The app itself rewrites the fragment with history.replaceState, which fires no event.)
  window.addEventListener('hashchange', () => {
    const hash = window.location.hash.slice(1);
    if (hash.startsWith('pair=') || hash.includes('.')) window.location.reload();
  });
} else if (window.location.hash.startsWith('#import=')) {
  importRoomsFromHash().finally(() => renderLanding());
} else {
  renderLanding();
}
