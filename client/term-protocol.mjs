// Pure terminal protocol helpers shared by collar.src.mjs (bundled into collar.mjs)
// and unit tests: scrollback boundary trimming, size/input leader election, automatic
// terminal query classification, headless stateless query replies, and streaming OSC
// 7501 / 9 / 777 status & notification scanning.

const DEFAULT_MAX_SCROLLBACK = 32 * 1024;
const DEFAULT_MAX_OSC_BYTES = 8 * 1024;
const VALID_7501_STATES = new Set(['idle', 'working', 'done', 'blocked', 'error', 'clear']);
const VALID_7501_KINDS = new Set(['permission', 'question', 'auth']);

export function sanitizeOscText(raw, maxLen = 200) {
  return String(raw ?? '')
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
    .trim()
    .slice(0, maxLen);
}

/**
 * Trim a raw PTY scrollback buffer to at most `maxBytes` without splitting a UTF-8
 * code point or leaving an orphaned partial CSI/OSC escape sequence at the start.
 */
export function trimScrollback(buf, maxBytes = DEFAULT_MAX_SCROLLBACK) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf || '');
  if (buf.length <= maxBytes) return buf;

  let start = buf.length - maxBytes;

  // Check if an ESC sequence started just before `start` and crossed the boundary.
  const lookbackStart = Math.max(0, start - 64);
  let lastEsc = -1;
  for (let i = start - 1; i >= lookbackStart; i--) {
    if (buf[i] === 0x1b) {
      lastEsc = i;
      break;
    }
  }
  if (lastEsc !== -1) {
    const next = lastEsc + 1 < buf.length ? buf[lastEsc + 1] : -1;
    if (next === 0x5b) {
      // CSI: ESC [ ... final byte 0x40..0x7e
      let terminatedBeforeStart = false;
      for (let i = lastEsc + 2; i < start; i++) {
        if (buf[i] >= 0x40 && buf[i] <= 0x7e) {
          terminatedBeforeStart = true;
          break;
        }
      }
      if (!terminatedBeforeStart) {
        const limit = Math.min(buf.length, start + 64);
        for (let i = start; i < limit; i++) {
          if (buf[i] >= 0x40 && buf[i] <= 0x7e) {
            start = i + 1;
            break;
          }
        }
      }
    } else if (next === 0x5d) {
      // OSC: ESC ] ... BEL (0x07) or ST (ESC \)
      let terminatedBeforeStart = false;
      for (let i = lastEsc + 2; i < start; i++) {
        if (buf[i] === 0x07 || (buf[i] === 0x1b && i + 1 < start && buf[i + 1] === 0x5c)) {
          terminatedBeforeStart = true;
          break;
        }
      }
      if (!terminatedBeforeStart) {
        const limit = Math.min(buf.length, start + 256);
        for (let i = start; i < limit; i++) {
          if (buf[i] === 0x07) {
            start = i + 1;
            break;
          }
          if (buf[i] === 0x1b && i + 1 < buf.length && buf[i + 1] === 0x5c) {
            start = i + 2;
            break;
          }
        }
      }
    } else if (lastEsc === start - 1 && next >= 0x20 && next <= 0x7e) {
      // Single-byte ESC sequence split right after ESC
      start += 1;
    }
  }

  // Advance past any UTF-8 continuation bytes (10xxxxxx).
  let cont = 0;
  while (start < buf.length && (buf[start] & 0xc0) === 0x80 && cont < 3) {
    start++;
    cont++;
  }

  return buf.subarray(start);
}

// Matches a payload composed solely of one or more automatic terminal query responses
// emitted by xterm.js or native terminals (DA1/2/3, DSR/CPR, DECRPM, XTVERSION, OSC colors, mode 2048).
const QUERY_REPLY_RE =
  /^(?:\x1b\[\?[0-9;]*c|\x1b\[>[0-9;]*c|\x1bP!\|[0-9A-Fa-f]*\x1b\\|\x1b\[[0-9]+;[0-9]+R|\x1b\[[0-9;]*n|\x1b\[\??[0-9;]+\$y|\x1bP>\|[^\x1b\x07]*(?:\x1b\\|\x07)|\x1b\](?:1[012]|4;[0-9]+);(?:rgb:)?[^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[48;[0-9;]+t)+$/;

export function isTerminalQueryReply(str) {
  return typeof str === 'string' && str.length > 0 && QUERY_REPLY_RE.test(str);
}

/**
 * Detect stateless terminal queries in PTY output (DA1, DA2, DSR operating status)
 * so headless hosts without an attached leader can answer once and avoid shell stalls.
 */
export function detectStatelessQueries(buf) {
  const text = Buffer.isBuffer(buf) ? buf.toString('latin1') : String(buf || '');
  const replies = [];
  const re = /\x1b\[(?:0?c|>0?c|5n)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const seq = m[0];
    if (seq === '\x1b[c' || seq === '\x1b[0c') {
      replies.push(Buffer.from('\x1b[?62;22c', 'ascii'));
    } else if (seq === '\x1b[>c' || seq === '\x1b[>0c') {
      replies.push(Buffer.from('\x1b[>0;10;1c', 'ascii'));
    } else if (seq === '\x1b[5n') {
      replies.push(Buffer.from('\x1b[0n', 'ascii'));
    }
  }
  return replies;
}

export function clampGrid(cols, rows, fallbackCols = 100, fallbackRows = 30) {
  const c = Math.max(20, Math.min(400, Math.trunc(Number(cols)) || fallbackCols));
  const r = Math.max(5, Math.min(200, Math.trunc(Number(rows)) || fallbackRows));
  return { cols: c, rows: r };
}

/**
 * Tracks active terminal size/control leader across local TTY and remote viewers.
 * Leadership is bound to `(senderId, viewerId)` internally so one operator cannot spoof
 * another operator's `viewerId` observed in `term_state.leader`.
 */
export function createLeaderTracker({
  initialCols = 100,
  initialRows = 30,
  hasLocalTty = false,
  idleTimeoutMs = 30_000,
} = {}) {
  const init = clampGrid(initialCols, initialRows);
  let cols = init.cols;
  let rows = init.rows;
  let leaderKey = hasLocalTty ? 'local:local' : null;
  let leaderViewerId = hasLocalTty ? 'local' : null;
  let leaderFocused = Boolean(hasLocalTty);
  let leaderActiveAt = hasLocalTty ? Date.now() : 0;
  const preferredSizes = new Map();
  if (hasLocalTty) preferredSizes.set('local:local', { cols, rows });

  function compositeKey(senderId, viewerId) {
    const vid = typeof viewerId === 'string' && viewerId.length > 0 ? viewerId : null;
    if (!vid) return null;
    const sid = typeof senderId === 'string' && senderId.length > 0 ? senderId : '';
    return `${sid}:${vid}`;
  }

  function applyGrid(nextCols, nextRows) {
    if (nextCols === cols && nextRows === rows) return false;
    cols = nextCols;
    rows = nextRows;
    return true;
  }

  function leaderIsStale(now) {
    if (!leaderKey) return true;
    if (!leaderFocused) return true;
    return now - leaderActiveAt > idleTimeoutMs;
  }

  return {
    state() {
      return { cols, rows, leader: leaderViewerId };
    },

    hasActiveLeader(now = Date.now()) {
      return Boolean(leaderKey && !leaderIsStale(now));
    },

    onResize({ senderId = null, viewerId = null, cols: rawCols, rows: rawRows, claim = true, now = Date.now() }) {
      const next = clampGrid(rawCols, rawRows, cols, rows);
      const vid = typeof viewerId === 'string' && viewerId.length > 0 ? viewerId : null;
      const key = compositeKey(senderId, vid);
      if (key) preferredSizes.set(key, next);

      const prevKey = leaderKey;
      let changed = false;

      if (claim || (key && key === leaderKey) || leaderIsStale(now)) {
        if (key) {
          leaderKey = key;
          leaderViewerId = vid;
          leaderFocused = true;
          leaderActiveAt = now;
        } else if (claim) {
          leaderKey = null;
          leaderViewerId = null;
          leaderFocused = false;
        }
        changed = applyGrid(next.cols, next.rows);
      }

      return {
        changed,
        leaderChanged: leaderKey !== prevKey,
        cols,
        rows,
        leader: leaderViewerId,
      };
    },

    onFocus({ senderId = null, viewerId = null, focused = false, now = Date.now() }) {
      const vid = typeof viewerId === 'string' && viewerId.length > 0 ? viewerId : null;
      const key = compositeKey(senderId, vid);
      const prevKey = leaderKey;
      let changed = false;

      if (focused && key) {
        leaderKey = key;
        leaderViewerId = vid;
        leaderFocused = true;
        leaderActiveAt = now;
        const pref = preferredSizes.get(key);
        if (pref) changed = applyGrid(pref.cols, pref.rows);
      } else if (!focused && key && key === leaderKey) {
        leaderFocused = false;
      }

      return {
        changed,
        leaderChanged: leaderKey !== prevKey,
        cols,
        rows,
        leader: leaderViewerId,
      };
    },

    onInput({ senderId = null, viewerId = null, auto = false, now = Date.now() }) {
      const vid = typeof viewerId === 'string' && viewerId.length > 0 ? viewerId : null;
      const key = compositeKey(senderId, vid);
      if (auto) {
        // Automatic terminal query replies only pass through from the active leader
        // (matching both senderId and viewerId) and never transfer leadership.
        const accept = !leaderKey || (key !== null && key === leaderKey);
        return { accept, changed: false, leaderChanged: false, cols, rows, leader: leaderViewerId };
      }

      const prevKey = leaderKey;
      let changed = false;
      if (key) {
        leaderKey = key;
        leaderViewerId = vid;
        leaderFocused = true;
        leaderActiveAt = now;
        const pref = preferredSizes.get(key);
        if (pref) changed = applyGrid(pref.cols, pref.rows);
      }
      return {
        accept: true,
        changed,
        leaderChanged: leaderKey !== prevKey,
        cols,
        rows,
        leader: leaderViewerId,
      };
    },

    onLocalInput(now = Date.now()) {
      return this.onInput({ senderId: 'local', viewerId: 'local', auto: false, now });
    },

    onLocalResize(rawCols, rawRows, now = Date.now()) {
      return this.onResize({ senderId: 'local', viewerId: 'local', cols: rawCols, rows: rawRows, claim: true, now });
    },
  };
}

/**
 * Per-sender and global rate limiter for `term_sync` snapshot requests so a noisy or
 * read-only member cannot flood snapshot uploads or `tmux` subprocesses.
 */
export function createSyncRateLimiter({ perSenderMs = 1000, globalWindowMs = 1000, maxGlobal = 2 } = {}) {
  const lastBySender = new Map();
  let recentGlobal = [];

  return {
    allow(senderId, now = Date.now()) {
      const key = typeof senderId === 'string' && senderId ? senderId : '_anon';
      const prev = lastBySender.get(key);
      if (prev !== undefined && now - prev < perSenderMs) return false;
      recentGlobal = recentGlobal.filter((t) => now - t < globalWindowMs);
      if (recentGlobal.length >= maxGlobal) return false;
      lastBySender.set(key, now);
      if (lastBySender.size > 256) {
        const oldest = lastBySender.keys().next().value;
        if (oldest !== undefined) lastBySender.delete(oldest);
      }
      recentGlobal.push(now);
      return true;
    },
  };
}

function decodeBase64Utf8(val, maxLen) {
  if (!val) return '';
  try {
    // Accept both standard base64 and base64url
    const norm = val.replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
    const decoded = Buffer.from(norm + pad, 'base64').toString('utf8');
    return sanitizeOscText(decoded, maxLen);
  } catch {
    return '';
  }
}

function parseOscPayload(rawStr) {
  const semi = rawStr.indexOf(';');
  if (semi <= 0) return null;
  const code = rawStr.slice(0, semi);
  const body = rawStr.slice(semi + 1);

  if (code === '7501') {
    const rec = {
      type: 'status',
      id: '',
      state: '',
      kind: undefined,
      progress: undefined,
      app: '',
      title: '',
      msg: '',
    };
    for (const part of body.split(':')) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const k = part.slice(0, eq);
      const v = part.slice(eq + 1);
      if (k === 'state' && VALID_7501_STATES.has(v)) rec.state = v;
      else if (k === 'id') rec.id = sanitizeOscText(v, 80);
      else if (k === 'kind' && VALID_7501_KINDS.has(v)) rec.kind = v;
      else if (k === 'progress') {
        const n = Number(v);
        if (Number.isInteger(n) && n >= 0 && n <= 100) rec.progress = n;
      } else if (k === 'app') rec.app = sanitizeOscText(v, 40);
      else if (k === 'title') rec.title = decodeBase64Utf8(v, 120);
      else if (k === 'msg') rec.msg = decodeBase64Utf8(v, 240);
    }
    if (!rec.state) return null;
    return rec;
  }

  if (code === '9') {
    // Ignore ConEmu/Windows Terminal progress codes: OSC 9;4;...
    if (body.startsWith('4;')) return null;
    const msg = sanitizeOscText(body, 240);
    if (!msg) return null;
    return { type: 'notify', title: '', msg };
  }

  if (code === '777') {
    if (!body.startsWith('notify;')) return null;
    const rest = body.slice('notify;'.length);
    const sep = rest.indexOf(';');
    const title = sanitizeOscText(sep === -1 ? rest : rest.slice(0, sep), 120);
    const msg = sanitizeOscText(sep === -1 ? '' : rest.slice(sep + 1), 240);
    if (!title && !msg) return null;
    return { type: 'notify', title, msg };
  }

  return null;
}

/**
 * Stateful streaming scanner for OSC 7501 (Program Status Protocol), OSC 9, and OSC 777
 * across arbitrary PTY read chunk boundaries.
 */
export function createOscScanner({ maxSeqBytes = DEFAULT_MAX_OSC_BYTES } = {}) {
  // States: 0 = ground, 1 = saw ESC, 2 = in OSC body, 3 = saw ESC inside OSC body (expect '\')
  let mode = 0;
  let chunks = [];
  let len = 0;

  function reset() {
    mode = 0;
    chunks = [];
    len = 0;
  }

  return {
    feed(buf) {
      const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || '');
      const events = [];

      for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        if (mode === 0) {
          if (b === 0x1b) mode = 1;
        } else if (mode === 1) {
          if (b === 0x5d) {
            mode = 2;
            chunks = [];
            len = 0;
          } else if (b === 0x1b) {
            mode = 1;
          } else {
            mode = 0;
          }
        } else if (mode === 2) {
          if (b === 0x07) {
            const evt = parseOscPayload(Buffer.from(chunks).toString('utf8'));
            if (evt) events.push(evt);
            reset();
          } else if (b === 0x1b) {
            mode = 3;
          } else if (b === 0x00 || b === 0x18 || b === 0x1a) {
            reset();
          } else {
            if (len < maxSeqBytes) {
              chunks.push(b);
              len++;
            } else {
              reset();
            }
          }
        } else if (mode === 3) {
          if (b === 0x5c) {
            const evt = parseOscPayload(Buffer.from(chunks).toString('utf8'));
            if (evt) events.push(evt);
            reset();
          } else if (b === 0x5d) {
            // New OSC started immediately
            mode = 2;
            chunks = [];
            len = 0;
          } else if (b === 0x1b) {
            mode = 1;
            chunks = [];
            len = 0;
          } else {
            reset();
          }
        }
      }

      return events;
    },
  };
}

/**
 * Tracks root OSC 7501 status and deduplicates/rate-limits opt-in alert notifications
 * with both per-key deduplication and a global push cooldown so untrusted PTY output
 * cannot bypass throttling by varying message text.
 */
export function createOscAlertTracker({ cooldownMs = 5000, globalCooldownMs = 15_000 } = {}) {
  let agentStatus = null;
  let lastAlertKey = '';
  let lastAlertAt = 0;
  let lastGlobalAlertAt = -Infinity;

  function formatAlert(prefix, title, msg) {
    const parts = [title, msg].filter(Boolean).join(': ');
    return parts ? `${prefix} — ${parts}` : prefix;
  }

  function tryEmitAlert(alertKey, candidate, now) {
    if (now - lastGlobalAlertAt < globalCooldownMs) return null;
    if (alertKey === lastAlertKey && now - lastAlertAt < cooldownMs) return null;
    lastAlertKey = alertKey;
    lastAlertAt = now;
    lastGlobalAlertAt = now;
    return candidate;
  }

  return {
    current() {
      return agentStatus;
    },

    apply(event, now = Date.now()) {
      let statusChanged = false;
      let presenceState = null;
      let alertText = null;

      if (event.type === 'status') {
        // Track root records only for the session badge; ignore child records (non-empty id).
        if (event.id) {
          return { statusChanged: false, agentStatus, presenceState: null, alertText: null };
        }
        const prevState = agentStatus?.state || null;
        if (event.state === 'clear') {
          if (agentStatus !== null) {
            agentStatus = null;
            statusChanged = true;
            presenceState = 'listening';
          }
        } else {
          const next = {
            state: event.state,
            ...(event.kind ? { kind: event.kind } : {}),
            ...(typeof event.progress === 'number' ? { progress: event.progress } : {}),
            ...(event.app ? { app: event.app } : {}),
            ...(event.title ? { title: event.title } : {}),
            ...(event.msg ? { msg: event.msg } : {}),
            ts: now,
          };
          const same =
            agentStatus &&
            agentStatus.state === next.state &&
            agentStatus.kind === next.kind &&
            agentStatus.progress === next.progress &&
            agentStatus.app === next.app &&
            agentStatus.title === next.title &&
            agentStatus.msg === next.msg;
          agentStatus = next;
          statusChanged = !same;
          if (next.state === 'working') presenceState = 'working';
          else if (next.state === 'idle' || next.state === 'done' || next.state === 'blocked' || next.state === 'error') {
            presenceState = 'listening';
          }
          if ((next.state === 'blocked' || next.state === 'error') && (prevState !== next.state || statusChanged)) {
            const label = next.state === 'blocked'
              ? `[terminal] Needs attention${next.kind ? ` (${next.kind})` : ''}`
              : '[terminal] Reported an error';
            const candidate = formatAlert(label, next.title || next.app, next.msg);
            const alertKey = `7501:${next.state}:${next.kind || ''}:${next.title || ''}:${next.msg || ''}`;
            alertText = tryEmitAlert(alertKey, candidate, now);
          }
        }
      } else if (event.type === 'notify') {
        const candidate = formatAlert('[terminal] Alert', event.title, event.msg);
        const alertKey = `osc:${event.title}:${event.msg}`;
        alertText = tryEmitAlert(alertKey, candidate, now);
      }

      return { statusChanged, agentStatus, presenceState, alertText };
    },
  };
}
