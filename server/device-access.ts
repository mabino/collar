import type { CollarDB, RoomRecord } from './db.js';
import { getKeys, isV2, ownerId, verifyOwnerStatement, verifySubjectStatement } from './pq.js';

interface SignedGrant {
  statement: string;
  signature: string;
  pqSignature: string | null;
  issuer: string | null;
  controlSignature: string | null;
  controlPqSignature: string | null;
}
const selectGrant = `SELECT statement, signature, pq_signature AS pqSignature, issuer,
  control_signature AS controlSignature, control_pq_signature AS controlPqSignature
  FROM device_access WHERE room_id = ?`;

function signedFields({ statement, signature, pqSignature }: SignedGrant) {
  return { statement, signature, pqSignature };
}

function getGrant(db: CollarDB, room: RoomRecord, subject: string) {
  return db.db.prepare(selectGrant + ' AND subject = ?').get(room.id, subject) as SignedGrant | undefined;
}

// Only the pinned owner can issue a co-owner grant. The relay checked its signature on insertion.
export function coownerGrant(db: CollarDB, room: RoomRecord, subject: unknown) {
  if (typeof subject !== 'string') return null;
  const record = getGrant(db, room, subject);
  if (!record || record.issuer) return null;
  const [, , , , issued, expires, role, id] = record.statement.split('|');
  const now = Date.now();
  return role === 'coowner' && Number(issued) <= now && (!Number(expires) || now < Number(expires)) ? { id, expires: Number(expires) } : null;
}

export function verifyAdminAction(db: CollarDB, room: RoomRecord, body: Record<string, unknown>, statement: string) {
  if (body.actor === undefined) return verifyOwnerStatement(room, statement, body.signature, body.pqSignature);
  if (typeof body.actor !== 'string') return false;
  const grant = coownerGrant(db, room, body.actor);
  return !!grant && verifySubjectStatement(db, room, body.actor,
    `collar-admin-v1|${room.id}|${grant.id}|${statement}`, body.signature, body.pqSignature);
}

export function readDeviceAccess(db: CollarDB, room: RoomRecord, subject: string | null) {
  const rows = subject === null ? db.db.prepare(selectGrant).all(room.id) as SignedGrant[] : [getGrant(db, room, subject)];
  const records = rows.filter((r): r is SignedGrant => !!r).map((r) => {
    // Existing Leash and CLI hosts consume the ordinary owner-signed operator record.
    // Updated clients also verify the matching, separately signed management permission.
    if (r.controlSignature) {
      return { statement: r.statement.replace('|coowner|', '|operator|'), signature: r.controlSignature,
        pqSignature: r.controlPqSignature, management: signedFields(r) };
    }
    if (!r.issuer) return signedFields(r);
    const parent = getGrant(db, room, r.issuer);
    const keys = isV2(room) ? getKeys(db, room, r.issuer) : null;
    return { ...signedFields(r), parent: parent && signedFields(parent), keys };
  });
  return isV2(room)
    ? { owner: room.owner_pub_key, ownerPq: room.owner_pq_pub, ownerKid: room.owner_fingerprint, keyVersion: 2, records }
    : { owner: room.owner_pub_key, records };
}

export function updateDeviceAccess(db: CollarDB, room: RoomRecord, body: Record<string, unknown>) {
  const { statement, signature, pqSignature } = body;
  if (typeof statement !== 'string' || statement.length > 450) return 403;
  const fields = statement.split('|');
  const [version, roomId, subject, revision, issued, expires, role, id, issuer, parentId] = fields;
  if (issuer !== undefined) {
    const authority = coownerGrant(db, room, issuer);
    if (!authority || parentId !== authority.id || role === 'coowner' || issuer === subject ||
        !verifySubjectStatement(db, room, issuer, statement, signature, pqSignature)) return 403;
    if (authority.expires && role !== 'revoked' && (!Number(expires) || Number(expires) > authority.expires)) return 400;
  } else if (!verifyOwnerStatement(room, statement, signature, pqSignature)) return 403;

  if (fields.length !== (issuer === undefined ? 8 : 10) || version !== 'collar-access-v1' || roomId !== room.id ||
      !/^[\w-]{43}$/.test(subject) || Buffer.from(subject, 'base64url').toString('base64url') !== subject ||
      subject === ownerId(room) || !/^[1-9]\d{0,8}$/.test(revision) ||
      !/^\d{13}$/.test(issued) || !/^(0|\d{13})$/.test(expires) ||
      !['operator', 'coowner', 'revoked'].includes(role) || !/^[\w-]{22}$/.test(id) ||
      (expires !== '0' && Number(expires) <= Number(issued))) return 400;

  return db.db.transaction(() => {
    const current = getGrant(db, room, subject);
    const previous = current?.statement.split('|');
    if (issuer && previous?.[6] === 'coowner') return 403;
    if (current?.statement === statement) return 200;
    if (Number(revision) !== Number(previous?.[3] ?? 0) + 1) return 409;
    const now = Date.now();
    if (Math.abs(now - Number(issued)) > 120000) return 400;
    if (role === 'coowner') {
      if (!verifyOwnerStatement(room, statement.replace('|coowner|', '|operator|'), body.controlSignature, body.controlPqSignature)) return 403;
      const table = room.access_mode === 'invite' ? 'room_members' : 'room_seen';
      if (!db.db.prepare(`SELECT 1 FROM ${table} WHERE room_id = ? AND subject = ?`).get(room.id, subject)) return 403;
    }
    db.db.prepare('DELETE FROM access_receipts WHERE valid_until < ?').run(now);
    const receipt = db.db.prepare('INSERT OR IGNORE INTO access_receipts VALUES (?,?,?)');
    if (!receipt.run(room.id, statement, Number(issued) + 120000).changes) return 409;
    if (role === 'coowner') receipt.run(room.id, statement.replace('|coowner|', '|operator|'), Number(issued) + 120000);
    if (previous?.[6] === 'coowner') db.db.prepare('DELETE FROM device_access WHERE room_id = ? AND issuer = ?').run(room.id, subject);
    db.db.prepare(`INSERT OR REPLACE INTO device_access (room_id, subject, revision, statement, signature,
      pq_signature, issuer, control_signature, control_pq_signature) VALUES (?,?,?,?,?,?,?,?,?)`)
      .run(room.id, subject, Number(revision), statement, signature, isV2(room) ? pqSignature : null, issuer ?? null,
        role === 'coowner' ? body.controlSignature : null, role === 'coowner' && isV2(room) ? body.controlPqSignature : null);
    return 201;
  })();
}
