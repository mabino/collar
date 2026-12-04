// Server-side abuse controls: replay rejection, per-room rate limits, and push endpoint validation.

/**
 * Remembers recently seen envelope signatures per room so a captured envelope
 * cannot be re-posted (Ed25519 signatures are deterministic, so a replay carries
 * an identical signature). Stored messages are additionally protected by a
 * UNIQUE(room_id, signature) index; this guard covers ephemeral frames
 * (presence/term/screen) that are never persisted.
 */
export class ReplayGuard {
  private readonly rooms = new Map<string, Map<string, number>>();

  constructor(
    private readonly ttlMs = 10 * 60_000,
    private readonly maxPerRoom = 20_000
  ) {}

  /** Returns true if the signature is new (and records it), false if it is a replay. */
  checkAndRemember(roomId: string, signature: string, now = Date.now()): boolean {
    let seen = this.rooms.get(roomId);
    if (!seen) {
      seen = new Map();
      this.rooms.set(roomId, seen);
    }
    const expiry = seen.get(signature);
    if (expiry !== undefined && expiry > now) return false;
    seen.set(signature, now + this.ttlMs);
    // Map preserves insertion order, so the first keys are the oldest.
    for (const sig of seen.keys()) {
      if (seen.size <= this.maxPerRoom) break;
      seen.delete(sig);
    }
    return true;
  }

  forgetRoom(roomId: string): void {
    this.rooms.delete(roomId);
  }

  sweep(now = Date.now()): void {
    for (const [roomId, seen] of this.rooms) {
      for (const [sig, exp] of seen) {
        if (exp <= now) seen.delete(sig);
      }
      if (seen.size === 0) this.rooms.delete(roomId);
    }
  }
}

/** Token bucket keyed by an arbitrary string (room id + class); `cost` lets it meter bytes. */
export class RateLimiter {
  private readonly buckets = new Map<string, { tokens: number; updated: number }>();

  constructor(
    private readonly ratePerSec: number,
    private readonly burst: number
  ) {}

  take(key: string, now = Date.now(), cost = 1): boolean {
    if (this.ratePerSec <= 0) return true;
    let b = this.buckets.get(key);
    if (!b) {
      b = { tokens: this.burst, updated: now };
      this.buckets.set(key, b);
    }
    const elapsed = Math.max(0, now - b.updated) / 1000;
    b.tokens = Math.min(this.burst, b.tokens + elapsed * this.ratePerSec);
    b.updated = now;
    if (b.tokens < cost) return false;
    b.tokens -= cost;
    return true;
  }

  sweep(now = Date.now()): void {
    for (const [key, b] of this.buckets) {
      if (now - b.updated > 10 * 60_000) this.buckets.delete(key);
    }
  }
}

/**
 * Known Web Push service hosts. Restricting subscriptions to these prevents the
 * relay from being used to send requests to arbitrary (e.g. internal) hosts.
 */
export const DEFAULT_PUSH_HOST_PATTERNS = [
  'fcm.googleapis.com',
  'android.googleapis.com',
  'updates.push.services.mozilla.com',
  'push.services.mozilla.com',
  'web.push.apple.com',
  '*.push.apple.com',
  '*.notify.windows.com',
];

export function parsePushHostPatterns(extra?: string): string[] {
  const added = (extra || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return [...DEFAULT_PUSH_HOST_PATTERNS, ...added];
}

function hostMatches(host: string, pattern: string): boolean {
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1); // ".push.apple.com"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === pattern;
}

export function isAllowedPushEndpoint(endpoint: unknown, patterns: string[]): boolean {
  if (typeof endpoint !== 'string' || endpoint.length > 2048) return false;
  let u: URL;
  try {
    u = new URL(endpoint);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== '443') return false;
  const host = u.hostname.toLowerCase();
  return patterns.some((p) => hostMatches(host, p));
}
