import {
  b64uDecode,
  computeFingerprint,
  encryptAndSign,
  formatFingerprint,
  generateEd25519Identity,
  randomB64u,
  signRoomClose,
  verifyAndDecrypt,
} from './crypto.js';
import { generateQrSvg } from './qr.js';

const STORAGE_KEY = 'collar.rooms.v1';
const DEVICE_KEY = 'collar.device.v1';
const CREATE_TOKEN_KEY = 'collar.createToken.v1';
const BASE = (window.__COLLAR_BASE_PATH__ || '').replace(/\/+$/, '');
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

function saveRoomRecord(room) {
  const all = loadRoomsMap();
  all[room.roomId] = room;
  localStorage.setItem(STORAGE_KEY, JSON.stringify(all));
}

function deleteRoomRecord(roomId) {
  const all = loadRoomsMap();
  delete all[roomId];
  localStorage.setItem(STORAGE_KEY, JSON.stringify(all));
}

function formatTime(ts) {
  const d = new Date(ts || Date.now());
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

// ─── Landing View ────────────────────────────────────────────────────────────

async function renderLanding() {
  const rooms = Object.values(loadRoomsMap()).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  const cryptoOk = Boolean(window.crypto && window.crypto.subtle);
  let cfg = { roomCreationGated: false, tokenAccepted: false, emailAllowed: false, authEmail: null, canCreateRoom: true };
  try {
    const res = await fetch(`${BASE}/api/config`, { cache: 'no-store' });
    if (res.ok) cfg = await res.json();
  } catch {
    // Fallback to open UI if config endpoint is unreachable
  }

  const savedToken = localStorage.getItem(CREATE_TOKEN_KEY) || '';
  const needsPasscode = cfg.roomCreationGated && !cfg.canCreateRoom && cfg.tokenAccepted;
  const blockedByEmailOnly = cfg.roomCreationGated && !cfg.canCreateRoom && !cfg.tokenAccepted;

  appEl.innerHTML = `
    <main class="landing">
      <div class="brand">
        <img src="${BASE}/icon.svg" alt="Collar" />
        <h1>Collar</h1>
      </div>
      <p class="tagline">
        Self-hosted, end-to-end encrypted messaging for your AI agents.
        No accounts. Room keys stay in your URL fragment and never touch the server.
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
                 Only authorized accounts can create new rooms on this server. If someone invited you to a room, open their room link directly.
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
                 <input id="owner-name-input" class="input" type="text" placeholder="You" maxlength="40" autocomplete="off" />
                 ${
                   needsPasscode
                     ? `<label class="field-label" for="create-token-input" style="margin-top: 12px;">Creation passcode</label>
                        <input id="create-token-input" class="input" type="password" value="${escapeHtml(savedToken)}" placeholder="Enter room creation passcode" required autocomplete="current-password" />
                        <label style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:12px;color:var(--muted);cursor:pointer;">
                          <input id="remember-token-check" type="checkbox" ${savedToken ? 'checked' : ''} />
                          Remember passcode on this device
                        </label>`
                     : ''
                 }
                 <button type="submit" class="btn btn-primary btn-full" ${!cryptoOk ? 'disabled' : ''}>Create encrypted room</button>
               </form>
             </div>`
      }

      ${
        rooms.length > 0
          ? `<div class="card">
               <div class="field-label">Rooms on this device</div>
               <div class="saved-rooms">
                 ${rooms
                   .map(
                     (r) => `
                   <a class="saved-room-item" href="${BASE}/r/${encodeURIComponent(r.roomId)}#${encodeURIComponent(r.roomSecret)}.${encodeURIComponent(r.ownerFingerprint)}">
                     <div>
                       <strong>${escapeHtml(r.roomName || r.roomId)}</strong>
                       <div style="font-size: 12px; color: var(--muted);">${r.isOwner ? 'Owner' : 'Guest'} · ${escapeHtml(formatFingerprint(r.ownerFingerprint))}</div>
                     </div>
                     <span style="color: var(--muted);">→</span>
                   </a>`
                   )
                   .join('')}
               </div>
             </div>`
          : ''
      }
    </main>
  `;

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
      const identity = await generateEd25519Identity();
      const roomSecret = randomB64u(16);
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers.Authorization = `Bearer ${token}`;

      const res = await fetch(`${BASE}/api/rooms`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ownerPubKey: identity.pubKey }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to create room');

      if (tokenInput) {
        if (rememberCheck?.checked && token) localStorage.setItem(CREATE_TOKEN_KEY, token);
        else localStorage.removeItem(CREATE_TOKEN_KEY);
      }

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

  if (rawHash.startsWith('pair=')) {
    const params = new URLSearchParams(rawHash);
    const pairVal = params.get('pair') || '';
    pairedRoomName = params.get('name') || '';
    const [sec, pub, seed] = pairVal.split('.');
    if (sec && pub && seed) {
      roomSecret = sec;
      ownerFingerprint = await computeFingerprint(pub);
      pairedIdentity = { pubKey: pub, privSeed: seed, fingerprint: ownerFingerprint };
      // Clean sensitive private seed out of the address bar immediately
      history.replaceState(null, '', `${BASE}/r/${roomId}#${roomSecret}.${ownerFingerprint}`);
    }
  } else if (rawHash.includes('.')) {
    const [sec, fp] = rawHash.split('.');
    roomSecret = sec;
    ownerFingerprint = fp;
  }

  const savedMap = loadRoomsMap();
  let room = savedMap[roomId];

  if (pairedIdentity) {
    const device = getDeviceInfo();
    room = {
      roomId,
      roomName: pairedRoomName || room?.roomName || `room-${roomId.slice(0, 6)}`,
      displayName: room?.displayName || 'Owner',
      roomSecret,
      ownerFingerprint,
      isOwner: true,
      identity: pairedIdentity,
      devices: { ...(room?.devices || {}), [device.deviceId]: { ...device, lastSeen: Date.now() } },
      updatedAt: Date.now(),
    };
    saveRoomRecord(room);
    showToast('Paired as room owner on this device');
  } else if (!room) {
    if (!roomSecret || !ownerFingerprint) {
      appEl.innerHTML = `<main class="landing"><div class="card"><h2>Missing room key</h2><p style="color:var(--muted)">This link is missing the #key fragment needed to decrypt messages.</p><a class="btn btn-primary" href="${HOME_HREF}">Go home</a></div></main>`;
      return;
    }
    const guestIdentity = await generateEd25519Identity();
    const device = getDeviceInfo();
    room = {
      roomId,
      roomName: `room-${roomId.slice(0, 6)}`,
      displayName: 'Guest',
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
    room.updatedAt = Date.now();
    saveRoomRecord(room);
  }

  // Verify room exists on server
  const metaRes = await fetch(`${BASE}/api/rooms/${roomId}`);
  if (!metaRes.ok) {
    appEl.innerHTML = `<main class="landing"><div class="card"><h2>Room not found</h2><p style="color:var(--muted)">This room does not exist or has been removed.</p><a class="btn btn-primary" href="${HOME_HREF}">Create a new room</a></div></main>`;
    return;
  }
  const meta = await metaRes.json();
  if (meta.closed) {
    appEl.innerHTML = `<main class="landing"><div class="card"><h2>Room closed</h2><p style="color:var(--muted)">The owner closed this room for everyone.</p><a class="btn btn-primary" href="${HOME_HREF}">Create a new room</a></div></main>`;
    return;
  }

  const canonicalUrl = `${BASE_ORIGIN}/r/${roomId}#${roomSecret}.${ownerFingerprint}`;
  const state = {
    room,
    canonicalUrl,
    messages: [],
    seenIds: new Set(),
    answeredIds: new Set(),
    allowed: new Set(),
    agents: new Map(), // fingerprint -> { name, state, lastSeen }
    devices: { ...(room.devices || {}) },
    lastSeq: 0,
    ws: null,
    menuOpen: false,
    modal: null,
  };

  function agentPromptText() {
    return `Join my Collar room so I can message you from my phone. Run this (it downloads one file, collar.mjs, with no dependencies, then joins):

curl -fsSO ${BASE_ORIGIN}/collar.mjs && node collar.mjs join "${canonicalUrl}"

Then do what it prints to stay reachable without tying up this session, and act on what I say there. Guide: ${BASE_ORIGIN}/agents.md`;
  }

  function renderOnboardingCard(inline = true) {
    const prompt = agentPromptText();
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
          <div class="prompt-box">curl -fsSO ${BASE_ORIGIN}/collar.mjs
claude mcp add collar -- node "$PWD/collar.mjs" mcp</div>
          <p style="font-size: 13px; color: var(--muted); margin: 0;">Then ask your agent to call <code>collar_join</code> with this room's link.</p>
        </details>
      </div>
    `;
  }

  async function sendPayload(payload, type = 'msg', notify = true) {
    const env = await encryptAndSign({
      roomId,
      roomSecret,
      identity: room.identity,
      payload: {
        ...payload,
        senderName: room.displayName || (room.isOwner ? 'Owner' : 'Guest'),
        senderRole: 'human',
        deviceId: getDeviceInfo().deviceId,
        ts: Date.now(),
      },
      type,
      notify,
    });
    const res = await fetch(`${BASE}/api/rooms/${roomId}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(env),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to send');
    }
  }

  function handleDecrypted(dec, isPresence = false) {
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
      }
      return;
    }

    if (state.seenIds.has(envelope.id)) return;
    state.seenIds.add(envelope.id);

    if (payload.kind === 'device' && senderFingerprint === ownerFingerprint && payload.device) {
      state.devices[payload.device.deviceId] = {
        ...payload.device,
        lastSeen: envelope.createdAt || Date.now(),
      };
      room.devices = state.devices;
      saveRoomRecord(room);
      return;
    }

    if (payload.kind === 'allow' && senderFingerprint === ownerFingerprint && payload.targetFingerprint) {
      if (payload.allowed) state.allowed.add(payload.targetFingerprint);
      else state.allowed.delete(payload.targetFingerprint);
      renderStream();
      return;
    }

    if (payload.senderRole === 'agent') {
      if (payload.kind === 'leave') {
        state.agents.delete(senderFingerprint);
      } else if (!state.agents.has(senderFingerprint)) {
        state.agents.set(senderFingerprint, {
          name: payload.senderName || 'Agent',
          state: 'working',
          lastSeen: envelope.createdAt || Date.now(),
        });
      }
    }

    if (payload.kind === 'answer' || payload.kind === 'approval') {
      if (payload.questionId) state.answeredIds.add(payload.questionId);
    }

    state.messages.push(dec);
    renderHeaderStatus();
    renderStream();
  }

  function getActiveAgentSummary() {
    if (state.agents.size === 0) return { cls: '', text: 'Waiting for agent to join' };
    const list = Array.from(state.agents.values());
    const listening = list.find((a) => a.state === 'listening');
    if (listening) return { cls: 'listening', text: `${listening.name} · listening` };
    return { cls: 'working', text: `${list[0].name} · working` };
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
      stopBtn.classList.toggle('hidden', state.agents.size === 0 || !room.isOwner);
    }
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
        : isAllowedMsg
          ? 'Allowed'
          : payload.senderRole === 'agent'
            ? 'Agent'
            : 'Unverified';

      if (payload.kind === 'status' || payload.kind === 'join' || payload.kind === 'leave') {
        parts.push(`<div class="msg-status">${escapeHtml(payload.text)} · ${formatTime(envelope.createdAt)}</div>`);
        continue;
      }

      if (payload.kind === 'stop') {
        parts.push(`<div class="msg-status" style="color:#fca5a5;">Stop requested by ${escapeHtml(payload.senderName || roleTag)} · ${formatTime(envelope.createdAt)}</div>`);
        continue;
      }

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
                : `<div class="options-row">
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
                : `<div class="options-row">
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
        room.isOwner && !isOwnerMsg && !isAllowedMsg && payload.senderRole !== 'agent';

      parts.push(`
        <div class="msg ${isMine ? 'mine' : ''}">
          <div class="msg-meta">
            <strong>${escapeHtml(payload.senderName || roleTag)}</strong>
            <span class="badge ${roleTag === 'Owner' ? 'badge-ok' : ''}">${roleTag}</span>
            <span>${formatTime(envelope.createdAt)}</span>
            ${
              canAllow
                ? `<button class="option-btn" style="padding:2px 8px;font-size:11px;" data-allow-fp="${escapeHtml(senderFingerprint)}">Allow</button>`
                : ''
            }
          </div>
          <div class="msg-bubble">${escapeHtml(payload.text)}</div>
        </div>
      `);
    }

    stream.innerHTML = parts.join('');
    stream.scrollTop = stream.scrollHeight;
    bindStreamEvents(stream);
  }

  function bindStreamEvents(container) {
    container.querySelectorAll('[data-copy-agent]').forEach((btn) => {
      btn.addEventListener('click', async () => {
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
  }

  function closeModal() {
    document.getElementById('active-modal')?.remove();
  }

  function showDetailsModal() {
    openModal(
      `${room.roomName} (you)`,
      `
        <div style="display:flex;flex-direction:column;gap:12px;">
          <div><span class="badge ${room.isOwner ? 'badge-ok' : ''}">${room.isOwner ? 'Owner' : 'Guest'}</span></div>
          <div>
            <div class="field-label">Key fingerprint</div>
            <div class="fingerprint">${escapeHtml(formatFingerprint(ownerFingerprint))}</div>
          </div>
          <p style="font-size:13px;color:var(--muted);margin:0;line-height:1.5;">
            The room link names this key as the owner. Agents always listen to it.
          </p>
        </div>
      `
    );
  }

  function showPhoneQrModal() {
    if (!room.isOwner) {
      showToast('Only the room owner can pair phone devices');
      return;
    }
    const pairUrl = `${BASE_ORIGIN}/r/${roomId}#pair=${encodeURIComponent(
      `${roomSecret}.${room.identity.pubKey}.${room.identity.privSeed}`
    )}&name=${encodeURIComponent(room.roomName)}`;
    const svg = generateQrSvg(pairUrl);
    openModal(
      'Use on your phone',
      `
        <p style="font-size:13px;color:var(--muted);margin:0;">
          Scan this QR code with your phone or tablet camera. It transfers your encrypted room key and owner identity locally without touching the server.
        </p>
        <div class="qr-wrap">${svg}</div>
        <button class="btn btn-secondary btn-full" id="copy-pair-link-btn">Copy pairing link</button>
      `
    );
    document.getElementById('copy-pair-link-btn')?.addEventListener('click', async () => {
      await navigator.clipboard.writeText(pairUrl);
      showToast('Pairing link copied');
    });
  }

  function showDevicesModal() {
    const me = getDeviceInfo();
    const list = Object.values(state.devices);
    openModal(
      'Your devices',
      `
        <div style="display:flex;flex-direction:column;gap:10px;">
          ${list
            .map(
              (d) => `
            <div class="saved-room-item">
              <div>
                <strong>${escapeHtml(d.label)} ${d.deviceId === me.deviceId ? '(this device)' : ''}</strong>
                <div style="font-size:12px;color:var(--muted);">Last active ${formatTime(d.lastSeen)}</div>
              </div>
            </div>`
            )
            .join('')}
        </div>
      `
    );
  }

  async function enablePushNotifications() {
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      showToast('Push notifications are not supported in this browser');
      return;
    }
    const perm = await Notification.requestPermission();
    if (perm !== 'granted') {
      showToast('Notification permission denied');
      return;
    }
    const reg = await navigator.serviceWorker.register(`${BASE}/sw.js`, { scope: `${BASE}/` });
    await navigator.serviceWorker.ready;
    const keyRes = await fetch(`${BASE}/api/push/vapid-public-key`);
    const { publicKey } = await keyRes.json();
    const sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: b64uDecode(publicKey),
    });
    const res = await fetch(`${BASE}/api/rooms/${roomId}/push/subscribe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: getDeviceInfo().deviceId, subscription: sub.toJSON() }),
    });
    if (res.ok) showToast('Notifications enabled for this room');
    else showToast('Failed to register push subscription');
  }

  async function closeRoomForEveryone() {
    if (!room.isOwner) {
      showToast('Only the room owner can close this room');
      return;
    }
    if (!confirm('Close this room for everyone and erase all encrypted messages from the relay?')) {
      return;
    }
    const signature = await signRoomClose(roomId, room.identity);
    const res = await fetch(`${BASE}/api/rooms/${roomId}/close`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ signature }),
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
        <div class="room-title-wrap" id="room-details-trigger" title="Room details">
          <div class="room-title-row">
            <h1 class="room-title">${escapeHtml(room.roomName)} <span style="font-weight:400;color:var(--muted);">(you)</span></h1>
            <span class="badge ${room.isOwner ? 'badge-ok' : ''}">${room.isOwner ? 'Owner' : 'Guest'}</span>
          </div>
          <div class="room-sub">
            <span class="dot" id="status-dot"></span>
            <span id="status-text">Connecting...</span>
          </div>
        </div>
        <div class="header-actions">
          <button class="btn btn-danger hidden" id="stop-agent-btn" style="padding:6px 10px;font-size:12px;">Stop</button>
          <button class="icon-btn" id="menu-toggle-btn" aria-label="Room menu" style="font-size:20px;">⋮</button>
        </div>
        <div class="menu-dropdown hidden" id="room-menu">
          <button class="menu-item" data-menu="invite">Invite a friend</button>
          <button class="menu-item" data-menu="phone">Use on your phone</button>
          <button class="menu-item" data-menu="devices">Your devices</button>
          <button class="menu-item" data-menu="agent">Bring in an agent</button>
          <button class="menu-item" data-menu="notify">Turn on notifications</button>
          <div class="menu-sep"></div>
          <button class="menu-item" data-menu="forget">Forget on this device</button>
          ${room.isOwner ? '<button class="menu-item danger" data-menu="close">Close room for everyone</button>' : ''}
        </div>
      </header>

      <section class="room-body" id="room-stream"></section>

      <form class="composer" id="chat-form">
        <input id="chat-input" class="input" type="text" placeholder="Waiting for agent to join..." autocomplete="off" />
        <button class="btn btn-primary" type="submit">Send</button>
      </form>
    </div>
  `;

  const menuEl = document.getElementById('room-menu');
  const toggleMenu = (force) => {
    state.menuOpen = typeof force === 'boolean' ? force : !state.menuOpen;
    menuEl.classList.toggle('hidden', !state.menuOpen);
  };

  document.getElementById('room-details-trigger').addEventListener('click', showDetailsModal);
  document.getElementById('menu-toggle-btn').addEventListener('click', (e) => {
    e.stopPropagation();
    toggleMenu();
  });
  document.addEventListener('click', () => toggleMenu(false));

  menuEl.querySelectorAll('[data-menu]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const action = btn.dataset.menu;
      toggleMenu(false);
      if (action === 'invite') {
        await navigator.clipboard.writeText(canonicalUrl);
        showToast('Invite link copied');
      } else if (action === 'phone') {
        showPhoneQrModal();
      } else if (action === 'devices') {
        showDevicesModal();
      } else if (action === 'agent') {
        openModal('Bring in an agent', renderOnboardingCard(false));
      } else if (action === 'notify') {
        await enablePushNotifications();
      } else if (action === 'forget') {
        if (confirm('Remove this room and its keys from this device?')) {
          deleteRoomRecord(roomId);
          window.location.href = HOME_HREF;
        }
      } else if (action === 'close') {
        await closeRoomForEveryone();
      }
    });
  });

  document.getElementById('stop-agent-btn').addEventListener('click', async () => {
    await sendPayload({ kind: 'stop', text: 'Stop requested by owner' }, 'control', true);
    showToast('Stop signal sent');
  });

  document.getElementById('chat-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = document.getElementById('chat-input');
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    try {
      await sendPayload({ kind: 'say', text }, 'msg', true);
    } catch (err) {
      showToast(err.message || 'Failed to send');
    }
  });

  // Connect WebSocket with automatic reconnect
  function connectWs() {
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}${BASE}/ws?room=${encodeURIComponent(roomId)}&after=${state.lastSeq}`);
    state.ws = ws;

    ws.addEventListener('open', async () => {
      renderHeaderStatus();
      if (room.isOwner) {
        // Announce this device in encrypted roster
        try {
          await sendPayload({ kind: 'device', device: getDeviceInfo() }, 'control', false);
        } catch {
          // ignore
        }
      }
    });

    ws.addEventListener('message', async (evt) => {
      try {
        const frame = JSON.parse(evt.data);
        if (frame.event === 'room_closed') {
          showToast('Room was closed by the owner');
          deleteRoomRecord(roomId);
          setTimeout(() => (window.location.href = HOME_HREF), 1200);
          return;
        }
        if (frame.event === 'message' || frame.event === 'presence') {
          const dec = await verifyAndDecrypt({ roomId, roomSecret, envelope: frame.data });
          if (dec) handleDecrypted(dec, frame.event === 'presence');
        }
      } catch {
        // ignore malformed frames
      }
    });

    ws.addEventListener('close', (ev) => {
      if (ev.code === 4000) return; // Room closed
      setTimeout(connectWs, 2000);
    });
  }

  renderStream();
  connectWs();
}

// ─── Router ──────────────────────────────────────────────────────────────────

const relPath = BASE && window.location.pathname.startsWith(BASE)
  ? window.location.pathname.slice(BASE.length)
  : window.location.pathname;
const roomMatch = relPath.match(/^\/r\/([A-Za-z0-9_-]{12,64})$/);
if (roomMatch) {
  initRoomView(roomMatch[1]);
} else {
  renderLanding();
}
