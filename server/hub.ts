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

interface RoomSubscribers {
  ws: Set<WebSocket>;
  sse: Set<ServerResponse>;
}

export class RoomHub {
  private readonly rooms = new Map<string, RoomSubscribers>();
  /** Verified key of each connection, or null for legacy unauthenticated clients. */
  private readonly subjects = new WeakMap<object, string | null>();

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

  addSSE(roomId: string, res: ServerResponse, subject: string | null = null): void {
    this.subjects.set(res, subject);
    const subs = this.getOrCreate(roomId);
    subs.sse.add(res);
    res.on('close', () => {
      subs.sse.delete(res);
      this.cleanup(roomId);
    });
  }

  broadcast(roomId: string, evt: HubEvent): void {
    const subs = this.rooms.get(roomId);
    if (!subs) return;

    const wsPayload = JSON.stringify(evt);
    for (const client of subs.ws) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(wsPayload);
      }
    }

    const ssePayload = `event: ${evt.event}\ndata: ${JSON.stringify(evt.data)}\n\n`;
    for (const res of subs.sse) {
      if (!res.writableEnded) {
        res.write(ssePayload);
      }
    }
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
