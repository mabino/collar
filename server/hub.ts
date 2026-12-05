import type { ServerResponse } from 'node:http';
import { WebSocket } from 'ws';
import type { MessageEnvelope } from './db.js';

export type HubEvent =
  | { event: 'message'; data: MessageEnvelope }
  | { event: 'device_access'; data: { roomId: string } }
  | { event: 'access_changed'; data: { roomId: string; accessMode: string } }
  | { event: 'presence'; data: MessageEnvelope }
  | { event: 'term'; data: MessageEnvelope }
  | { event: 'screen'; data: MessageEnvelope }
  | { event: 'room_closed'; data: { roomId: string; closedAt: number } }
  | { event: 'live_viewers'; data: LiveViewers };

export type LiveType = 'term' | 'screen';
export const LIVE_TYPES: readonly LiveType[] = ['term', 'screen'];
/** How many other connections would receive each kind of bulk live frame. */
export type LiveViewers = Record<LiveType, number>;

/** Live terminal/screen frames: high-volume, ephemeral, and safe to drop. */
export function isLiveEvent(event: HubEvent['event']): boolean {
  return event === 'term' || event === 'screen';
}

/**
 * Flood gate for live frames. Chat messages and control events are never dropped;
 * live frames are dropped for a connection that is backed up, that did not opt in,
 * that sent the frame, or once the relay-wide egress budget is spent.
 */
export interface LiveFrameGate {
  /** Max bytes queued on one connection before its live frames are dropped. */
  maxBufferedBytes: number;
  /** Spends `bytes` from the relay-wide live-frame egress budget; false when exhausted. */
  takeEgress(bytes: number): boolean;
}

export interface BroadcastOptions {
  /** The connection the frame arrived on; it never gets its own live frames back. */
  exclude?: object;
  /**
   * The sender's key. SSE listeners with this key skip its live frames too (a CLI host posts
   * over HTTP but listens over SSE). WebSockets are matched by connection only, because owner
   * devices share one key and must still see each other's shares.
   */
  senderSubject?: string;
  /**
   * A bulk live frame (term_out / screen_frame, flagged by the sender). It only goes to
   * connections watching that type; session frames (start/state/end) still reach everyone so
   * viewers can offer to open a share.
   */
  bulk?: boolean;
}

const UNGATED: LiveFrameGate = { maxBufferedBytes: Infinity, takeEgress: () => true };

interface RoomSubscribers {
  ws: Set<WebSocket>;
  sse: Set<ServerResponse>;
}

export class RoomHub {
  private readonly rooms = new Map<string, RoomSubscribers>();
  /** Verified key of each connection, or null for legacy unauthenticated clients. */
  private readonly subjects = new WeakMap<object, string | null>();
  /** SSE connections that opted in to live frames (`?live=1`): they watch every live type. */
  private readonly liveSSE = new WeakSet<object>();
  /**
   * WebSockets that connected with `livesub=1` and declare what they watch (`{action:'live'}`).
   * Older WebSockets are absent here and keep receiving every live frame, as before.
   */
  private readonly wsWatching = new WeakMap<WebSocket, Set<LiveType>>();
  /** Last viewer counts sent to each connection, so unchanged counts are not resent. */
  private readonly lastViewers = new WeakMap<object, string>();
  /** Live frames dropped by the gate since start (observability). */
  droppedLiveFrames = 0;

  constructor(private readonly gate: LiveFrameGate = UNGATED) {}

  private getOrCreate(roomId: string): RoomSubscribers {
    let subs = this.rooms.get(roomId);
    if (!subs) {
      subs = { ws: new Set(), sse: new Set() };
      this.rooms.set(roomId, subs);
    }
    return subs;
  }

  addWebSocket(roomId: string, ws: WebSocket, subject: string | null = null, optIn = false): void {
    this.subjects.set(ws, subject);
    if (optIn) this.wsWatching.set(ws, new Set());
    const subs = this.getOrCreate(roomId);
    subs.ws.add(ws);
    ws.on('close', () => {
      subs.ws.delete(ws);
      this.cleanup(roomId);
      this.announceViewers(roomId);
    });
    this.announceViewers(roomId);
  }

  addSSE(roomId: string, res: ServerResponse, subject: string | null = null, live = false): void {
    this.subjects.set(res, subject);
    if (live) this.liveSSE.add(res);
    const subs = this.getOrCreate(roomId);
    subs.sse.add(res);
    res.on('close', () => {
      subs.sse.delete(res);
      this.cleanup(roomId);
      this.announceViewers(roomId);
    });
    this.announceViewers(roomId);
  }

  /** Sets which live types an opted-in WebSocket is watching (ignored for older clients). */
  setWatching(roomId: string, ws: WebSocket, types: unknown): void {
    const watching = this.wsWatching.get(ws);
    if (!watching) return;
    const next = new Set(Array.isArray(types) ? types.filter((t): t is LiveType => LIVE_TYPES.includes(t)) : []);
    if (next.size === watching.size && [...next].every((t) => watching.has(t))) return;
    this.wsWatching.set(ws, next);
    this.announceViewers(roomId);
  }

  private watches(conn: WebSocket | ServerResponse, type: LiveType): boolean {
    if (conn instanceof WebSocket) {
      const watching = this.wsWatching.get(conn);
      return watching ? watching.has(type) : true;
    }
    return this.liveSSE.has(conn);
  }

  /** Viewers of each live type, not counting `self` (or, for SSE, listeners sharing its key). */
  viewersFor(roomId: string, self?: object, selfSubject?: string | null): LiveViewers {
    const counts: LiveViewers = { term: 0, screen: 0 };
    const subs = this.rooms.get(roomId);
    if (!subs) return counts;
    for (const type of LIVE_TYPES) {
      for (const ws of subs.ws) {
        if (ws !== self && ws.readyState === WebSocket.OPEN && this.watches(ws, type)) counts[type]++;
      }
      for (const res of subs.sse) {
        if (res === self || res.writableEnded || !this.watches(res, type)) continue;
        if (selfSubject != null && this.subjects.get(res) === selfSubject) continue;
        counts[type]++;
      }
    }
    return counts;
  }

  /**
   * Tells each connection that could host a share (every WebSocket, and SSE listeners with
   * `?live=1`) how many others watch each live type, whenever that changes, so a host can stop
   * capturing while nobody is looking.
   */
  private announceViewers(roomId: string): void {
    const subs = this.rooms.get(roomId);
    if (!subs) return;
    const tell = (conn: WebSocket | ServerResponse) => {
      const ws = conn instanceof WebSocket;
      if (ws ? conn.readyState !== WebSocket.OPEN : conn.writableEnded || !this.liveSSE.has(conn)) return;
      const counts = this.viewersFor(roomId, conn, ws ? undefined : this.subjects.get(conn));
      const key = `${counts.term},${counts.screen}`;
      if (this.lastViewers.get(conn) === key) return;
      this.lastViewers.set(conn, key);
      if (ws) conn.send(JSON.stringify({ event: 'live_viewers', data: counts }));
      else conn.write(`event: live_viewers\ndata: ${JSON.stringify(counts)}\n\n`);
    };
    for (const ws of subs.ws) tell(ws);
    for (const res of subs.sse) tell(res);
  }

  broadcast(roomId: string, evt: HubEvent, opts: BroadcastOptions = {}): void {
    const subs = this.rooms.get(roomId);
    if (!subs) return;
    const live = isLiveEvent(evt.event);

    const bulkType = live && opts.bulk ? (evt.event as LiveType) : null;
    const wsPayload = JSON.stringify(evt);
    for (const client of subs.ws) {
      if (client.readyState !== WebSocket.OPEN) continue;
      if (bulkType && !this.watches(client, bulkType)) continue;
      if (live && !this.admitLive(client, client.bufferedAmount, wsPayload.length, opts)) continue;
      client.send(wsPayload);
    }

    const ssePayload = `event: ${evt.event}\ndata: ${JSON.stringify(evt.data)}\n\n`;
    for (const res of subs.sse) {
      if (res.writableEnded) continue;
      if (
        live &&
        (!this.liveSSE.has(res) ||
          (opts.senderSubject !== undefined && this.subjects.get(res) === opts.senderSubject) ||
          !this.admitLive(res, res.writableLength, ssePayload.length, opts))
      ) {
        continue;
      }
      res.write(ssePayload);
    }
  }

  private admitLive(conn: object, buffered: number, bytes: number, opts: BroadcastOptions): boolean {
    if (conn === opts.exclude) return false;
    if (buffered + bytes > this.gate.maxBufferedBytes || !this.gate.takeEgress(bytes)) {
      this.droppedLiveFrames++;
      return false;
    }
    return true;
  }

  /** Disconnects every connection whose key is no longer allowed (4003: invite required). */
  disconnectWhere(roomId: string, shouldDrop: (subject: string | null) => boolean): number {
    const subs = this.rooms.get(roomId);
    if (!subs) return 0;
    let dropped = 0;
    for (const client of [...subs.ws]) {
      if (shouldDrop(this.subjects.get(client) ?? null)) {
        dropped++;
        if (client.readyState === WebSocket.OPEN) client.close(4003, 'Invite required');
        else client.terminate();
      }
    }
    for (const res of [...subs.sse]) {
      if (shouldDrop(this.subjects.get(res) ?? null)) {
        dropped++;
        if (!res.writableEnded) {
          res.write(`event: access_revoked\ndata: {}\n\n`);
          res.end();
        }
      }
    }
    return dropped;
  }

  closeRoomConnections(roomId: string): void {
    const subs = this.rooms.get(roomId);
    if (!subs) return;
    for (const client of subs.ws) {
      if (client.readyState === WebSocket.OPEN) {
        client.close(4000, 'Room closed');
      }
    }
    for (const res of subs.sse) {
      if (!res.writableEnded) {
        res.end();
      }
    }
    this.rooms.delete(roomId);
  }

  private cleanup(roomId: string): void {
    const subs = this.rooms.get(roomId);
    if (subs && subs.ws.size === 0 && subs.sse.size === 0) {
      this.rooms.delete(roomId);
    }
  }
}
