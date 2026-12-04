import type { CollarDB, RoomRecord } from './db.js';
import { verifyEd25519Signature } from './crypto.js';

export function readDeviceAccess(db: CollarDB, room: RoomRecord, subject: string | null) {
  const query = 'SELECT statement, signature FROM device_access WHERE room_id = ?';
  const records = subject === null
    ? db.db.prepare(query).all(room.id)
    : db.db.prepare(query + ' AND subject = ?').all(room.id, subject);
  return { owner: room.owner_pub_key, records };
}

export function updateDeviceAccess(db: CollarDB, room: RoomRecord, body: Record<string, unknown>) {
  const { statement, signature } = body;
  if (typeof statement !== 'string' || statement.length > 350 || typeof signature !== 'string' ||
      !/^[\w-]{86}$/.test(signature) ||
      !verifyEd25519Signature(room.owner_pub_key, Buffer.from(statement), signature)) return 403;
  const fields = statement.split('|');
  const [version, roomId, subject, revision, issued, expires, role, id] = fields;
  if (fields.length !== 8 || version !== 'collar-access-v1' || roomId !== room.id ||
      !/^[\w-]{43}$/.test(subject) || Buffer.from(subject, 'base64url').toString('base64url') !== subject ||
      subject === room.owner_pub_key || !/^[1-9]\d{0,8}$/.test(revision) ||
      !/^\d{13}$/.test(issued) || !/^(0|\d{13})$/.test(expires) ||
      !['operator', 'revoked'].includes(role) || !/^[\w-]{22}$/.test(id) ||
      (expires !== '0' && Number(expires) <= Number(issued))) return 400;

  // Compare and advance atomically. Keep revocations as tombstones.
  return db.db.transaction(() => {
    const current = db.db.prepare('SELECT revision, statement FROM device_access WHERE room_id=? AND subject=?')
      .get(room.id, subject) as { revision: number; statement: string } | undefined;
    if (current?.statement === statement) return 200;
    if (Number(revision) !== (current?.revision ?? 0) + 1) return 409;
    if (Math.abs(Date.now() - Number(issued)) > 120000) return 400;
    db.db.prepare('INSERT OR REPLACE INTO device_access (room_id, subject, revision, statement, signature) VALUES (?,?,?,?,?)')
      .run(room.id, subject, Number(revision), statement, signature);
    return 201;
  })();
}
