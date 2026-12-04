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
  | { event: 'room_closed'; data: { roomId: string; closedAt: number } };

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
  /** SSE connections that opted in to live frames (`?live=1`). WebSockets always get them. */
  private readonly liveSSE = new WeakSet<object>();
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

  addWebSocket(roomId: string, ws: WebSocket, subject: string | null = null): void {
    this.subjects.set(ws, subject);
    const subs = this.getOrCreate(roomId);
    subs.ws.add(ws);
    ws.on('close', () => {
      subs.ws.delete(ws);
      this.cleanup(roomId);
    });
  }

  addSSE(roomId: string, res: ServerResponse, subject: string | null = null, live = false): void {
    this.subjects.set(res, subject);
    if (live) this.liveSSE.add(res);
    const subs = this.getOrCreate(roomId);
    subs.sse.add(res);
    res.on('close', () => {
      subs.sse.delete(res);
      this.cleanup(roomId);
    });
  }

  broadcast(roomId: string, evt: HubEvent, opts: BroadcastOptions = {}): void {
    const subs = this.rooms.get(roomId);
    if (!subs) return;
    const live = isLiveEvent(evt.event);

    const wsPayload = JSON.stringify(evt);
    for (const client of subs.ws) {
      if (client.readyState !== WebSocket.OPEN) continue;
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
