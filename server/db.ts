import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface RoomRecord {
  id: string;
  owner_pub_key: string;
  owner_fingerprint: string;
  created_at: number;
  closed_at: number | null;
  last_activity_at: number | null;
  creator_email: string | null;
  access_mode?: 'open' | 'invite';
  access_mode_changed_at?: number;
  key_version?: number;
  owner_pq_pub?: string | null;
}

export interface MessageEnvelope {
  seq: number;
  id: string;
  roomId: string;
  type: 'msg' | 'status' | 'presence' | 'control' | 'term' | 'screen';
  ciphertext: string;
  iv: string;
  senderPubKey: string;
  signature: string;
  /** Version-2 rooms: the sender's kid and the ML-DSA-65 half of the hybrid signature. */
  senderKid?: string;
  pqSignature?: string;
  notify: boolean;
  createdAt: number;
}

export interface PushSubscriptionRecord {
  id: number;
  room_id: string;
  device_id: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  created_at: number;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveMigrationsDir(): string {
  // Works both in tsx (server/migrations) and compiled dist/server -> ../../server/migrations
  const local = path.join(__dirname, 'migrations');
  if (fs.existsSync(local)) return local;
  return path.resolve(__dirname, '../../server/migrations');
}

export class CollarDB {
  public readonly db: Database.Database;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new Database(dbPath);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this.runMigrations();
  }

  private runMigrations(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name TEXT PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
    `);

    const migrationsDir = resolveMigrationsDir();
    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const applied = new Set(
      (this.db.prepare('SELECT name FROM schema_migrations').all() as { name: string }[]).map(
        (r) => r.name
      )
    );

    const insertMigration = this.db.prepare(
      'INSERT INTO schema_migrations (name, applied_at) VALUES (?, ?)'
    );

    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      const tx = this.db.transaction(() => {
        this.db.exec(sql);
        insertMigration.run(file, Date.now());
      });
      tx();
    }
  }

  createRoom(
    id: string,
    ownerPubKey: string,
    ownerFingerprint: string,
    creatorEmail: string | null = null,
    accessMode: 'open' | 'invite' = 'open',
    ownerPqPub: string | null = null
  ): RoomRecord {
    const now = Date.now();
    const keyVersion = ownerPqPub ? 2 : 1;
    this.db
      .prepare(
        'INSERT INTO rooms (id, owner_pub_key, owner_fingerprint, created_at, last_activity_at, creator_email, access_mode, key_version, owner_pq_pub) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .run(id, ownerPubKey, ownerFingerprint, now, now, creatorEmail, accessMode, keyVersion, ownerPqPub);
    return {
      id,
      owner_pub_key: ownerPubKey,
      owner_fingerprint: ownerFingerprint,
      created_at: now,
      closed_at: null,
      last_activity_at: now,
      creator_email: creatorEmail,
      access_mode: accessMode,
      access_mode_changed_at: 0,
      key_version: keyVersion,
      owner_pq_pub: ownerPqPub,
    };
  }

  getRoom(id: string): RoomRecord | undefined {
    return this.db.prepare('SELECT * FROM rooms WHERE id = ?').get(id) as RoomRecord | undefined;
  }

  getRoomsByCreator(creatorEmail: string): RoomRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM rooms
         WHERE creator_email = ? AND closed_at IS NULL
         ORDER BY COALESCE(last_activity_at, created_at) DESC
         LIMIT 100`
      )
      .all(creatorEmail) as RoomRecord[];
  }

  closeRoom(id: string): boolean {
    const now = Date.now();
    const tx = this.db.transaction(() => {
      this.db.prepare('DELETE FROM messages WHERE room_id = ?').run(id);
      this.db.prepare('DELETE FROM push_subscriptions WHERE room_id = ?').run(id);
      const res = this.db
        .prepare('UPDATE rooms SET closed_at = ? WHERE id = ? AND closed_at IS NULL')
        .run(now, id);
      return res.changes > 0;
    });
    return tx();
  }

  insertMessage(input: {
    id: string;
    roomId: string;
    type: 'msg' | 'status' | 'presence' | 'control';
    ciphertext: string;
    iv: string;
    senderPubKey: string;
    signature: string;
    senderKid?: string;
    pqSignature?: string;
    notify: boolean;
  }): MessageEnvelope {
    const now = Date.now();
    const tx = this.db.transaction(() => {
      const info = this.db
        .prepare(
          `INSERT INTO messages (id, room_id, type, ciphertext, iv, sender_pub_key, signature, notify, created_at, sender_kid, pq_signature)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          input.id,
          input.roomId,
          input.type,
          input.ciphertext,
          input.iv,
          input.senderPubKey,
          input.signature,
          input.notify ? 1 : 0,
          now,
          input.senderKid ?? null,
          input.pqSignature ?? null
        );
      this.db
        .prepare('UPDATE rooms SET last_activity_at = ? WHERE id = ?')
        .run(now, input.roomId);
      return Number(info.lastInsertRowid);
    });
    const seq = tx();

    return {
      seq,
      id: input.id,
      roomId: input.roomId,
      type: input.type,
      ciphertext: input.ciphertext,
      iv: input.iv,
      senderPubKey: input.senderPubKey,
      signature: input.signature,
      ...(input.senderKid ? { senderKid: input.senderKid, pqSignature: input.pqSignature } : {}),
      notify: input.notify,
      createdAt: now,
    };
  }

  hasSignature(roomId: string, signature: string): boolean {
    return Boolean(
      this.db
        .prepare('SELECT 1 FROM messages WHERE room_id = ? AND signature = ? LIMIT 1')
        .get(roomId, signature)
    );
  }

  /**
   * Keeps a room within its storage quota by deleting its oldest messages.
   * Returns the number of messages removed.
   */
  enforceRoomQuota(roomId: string, maxMessages: number, maxBytes: number): number {
    let removed = 0;
    const tx = this.db.transaction(() => {
      if (maxMessages > 0) {
        removed += this.db
          .prepare(
            `DELETE FROM messages WHERE room_id = ? AND seq <= (
               SELECT seq FROM messages WHERE room_id = ? ORDER BY seq DESC LIMIT 1 OFFSET ?
             )`
          )
          .run(roomId, roomId, maxMessages).changes;
      }
      if (maxBytes > 0) {
        const row = this.db
          .prepare('SELECT COALESCE(SUM(LENGTH(ciphertext)), 0) AS bytes FROM messages WHERE room_id = ?')
          .get(roomId) as { bytes: number };
        let excess = row.bytes - maxBytes;
        if (excess > 0) {
          const oldest = this.db
            .prepare('SELECT seq, LENGTH(ciphertext) AS len FROM messages WHERE room_id = ? ORDER BY seq ASC')
            .all(roomId) as Array<{ seq: number; len: number }>;
          let cutoff = 0;
          for (const r of oldest) {
            cutoff = r.seq;
            excess -= r.len;
            if (excess <= 0) break;
          }
          removed += this.db
            .prepare('DELETE FROM messages WHERE room_id = ? AND seq <= ?')
            .run(roomId, cutoff).changes;
        }
      }
    });
    tx();
    return removed;
  }

  deletePushSubscriptionsWhere(predicate: (endpoint: string) => boolean): number {
    const rows = this.db.prepare('SELECT id, endpoint FROM push_subscriptions').all() as Array<{
      id: number;
      endpoint: string;
    }>;
    const del = this.db.prepare('DELETE FROM push_subscriptions WHERE id = ?');
    let n = 0;
    const tx = this.db.transaction(() => {
      for (const r of rows) {
        if (predicate(r.endpoint)) {
          del.run(r.id);
          n++;
        }
      }
    });
    tx();
    return n;
  }

  pruneExpiredRooms(ttlMs: number, now = Date.now()): string[] {
    if (ttlMs <= 0) return [];
    const cutoff = now - ttlMs;
    const expired = this.db
      .prepare(
        `SELECT id FROM rooms
         WHERE (closed_at IS NOT NULL AND closed_at < ?)
            OR COALESCE(last_activity_at, created_at) < ?`
      )
      .all(cutoff, cutoff) as Array<{ id: string }>;
    if (expired.length === 0) return [];

    const del = this.db.prepare('DELETE FROM rooms WHERE id = ?');
    const tx = this.db.transaction((ids: string[]) => {
      for (const id of ids) del.run(id);
    });
    const ids = expired.map((r) => r.id);
    tx(ids);
    return ids;
  }

  getMessages(roomId: string, afterSeq = 0, limit = 200, recentControl = false): MessageEnvelope[] {
    const rows = this.db
      .prepare(
        `SELECT seq, id, room_id, type, ciphertext, iv, sender_pub_key, signature, notify, created_at, sender_kid, pq_signature
         FROM messages
         WHERE room_id = ? AND seq > ? ${recentControl ? "AND type = 'control' AND created_at >= ?" : ''}
         ORDER BY seq ${recentControl ? 'DESC' : 'ASC'}
         LIMIT ?`
      )
      .all(roomId, afterSeq, ...(recentControl ? [Date.now() - 600000] : []), Math.min(Math.max(limit, 1), 500)) as Array<{
      seq: number;
      id: string;
      room_id: string;
      type: 'msg' | 'status' | 'presence' | 'control';
      ciphertext: string;
      iv: string;
      sender_pub_key: string;
      signature: string;
      notify: number;
      created_at: number;
      sender_kid: string | null;
      pq_signature: string | null;
    }>;

    return rows.map((r) => ({
      seq: r.seq,
      id: r.id,
      roomId: r.room_id,
      type: r.type,
      ciphertext: r.ciphertext,
      iv: r.iv,
      senderPubKey: r.sender_pub_key,
      signature: r.signature,
      ...(r.sender_kid ? { senderKid: r.sender_kid, pqSignature: r.pq_signature ?? '' } : {}),
      notify: r.notify === 1,
      createdAt: r.created_at,
    }));
  }

  savePushSubscription(input: {
    roomId: string;
    deviceId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    subject?: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO push_subscriptions (room_id, device_id, endpoint, p256dh, auth, created_at, subject)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(room_id, endpoint) DO UPDATE SET
           device_id = excluded.device_id,
           p256dh = excluded.p256dh,
           auth = excluded.auth,
           subject = excluded.subject`
      )
      .run(input.roomId, input.deviceId, input.endpoint, input.p256dh, input.auth, Date.now(), input.subject ?? null);
  }

  deletePushSubscription(roomId: string, endpoint: string): void {
    this.db
      .prepare('DELETE FROM push_subscriptions WHERE room_id = ? AND endpoint = ?')
      .run(roomId, endpoint);
  }

  getPushSubscriptions(roomId: string): PushSubscriptionRecord[] {
    return this.db
      .prepare('SELECT * FROM push_subscriptions WHERE room_id = ?')
      .all(roomId) as PushSubscriptionRecord[];
  }

  getConfig(key: string): string | undefined {
    const row = this.db.prepare('SELECT value FROM app_config WHERE key = ?').get(key) as
      | { value: string }
      | undefined;
    return row?.value;
  }

  setConfig(key: string, value: string): void {
    this.db
      .prepare(
        'INSERT INTO app_config (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
      )
      .run(key, value);
  }

  close(): void {
    this.db.close();
  }
}
