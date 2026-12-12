export const MAX_ROOM_NAME_LEN = 64;

// Strip ASCII control characters, Unicode line/paragraph separators, and bidi overrides.
// eslint-disable-next-line no-control-regex
const UNSAFE_NAME_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

/**
 * Normalize a room display name for storage, UI rendering, and E2EE sync.
 * @param {unknown} raw
 * @returns {string}
 */
export function normalizeRoomName(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(UNSAFE_NAME_CHARS_RE, '').trim().slice(0, MAX_ROOM_NAME_LEN).trim();
}

/**
 * Decide whether an incoming decrypted control payload should update the local room display name.
 * Only payloads signed by the pinned owner key are trusted. A `room_rename` control message
 * establishes an authoritative sequence number (`roomNameSeq`) so stale `device` announcements
 * from previously offline owner devices cannot revert a newer rename.
 *
 * @param {{
 *   currentName: string,
 *   currentSeq?: number,
 *   isOwner: boolean,
 *   isFromOwner: boolean,
 *   payload: Record<string, unknown> | null | undefined,
 *   envelopeSeq?: number,
 * }} params
 * @returns {{ changed: boolean, roomName: string, roomNameSeq: number }}
 */
export function resolveRoomNameUpdate({
  currentName,
  currentSeq = 0,
  isOwner,
  isFromOwner,
  payload,
  envelopeSeq = 0,
}) {
  const curName = typeof currentName === 'string' ? currentName : '';
  const curSeq = Number.isInteger(currentSeq) && currentSeq > 0 ? currentSeq : 0;
  if (!isFromOwner || !payload || typeof payload !== 'object') {
    return { changed: false, roomName: curName, roomNameSeq: curSeq };
  }

  if (payload.kind === 'room_rename') {
    const nextName = normalizeRoomName(payload.roomName);
    if (!nextName) return { changed: false, roomName: curName, roomNameSeq: curSeq };
    const seq = Number.isInteger(envelopeSeq) && envelopeSeq > 0 ? envelopeSeq : 0;
    if (seq > 0 && curSeq > 0 && seq < curSeq) {
      return { changed: false, roomName: curName, roomNameSeq: curSeq };
    }
    const nextSeq = Math.max(curSeq, seq);
    return {
      changed: nextName !== curName || nextSeq !== curSeq,
      roomName: nextName,
      roomNameSeq: nextSeq,
    };
  }

  if (payload.kind === 'device') {
    const nextName = normalizeRoomName(payload.roomName);
    if (!nextName) return { changed: false, roomName: curName, roomNameSeq: curSeq };
    const advertisedSeq = Number.isInteger(payload.roomNameSeq) && payload.roomNameSeq > 0 ? payload.roomNameSeq : 0;
    if (advertisedSeq > curSeq) {
      return {
        changed: nextName !== curName || advertisedSeq !== curSeq,
        roomName: nextName,
        roomNameSeq: advertisedSeq,
      };
    }
    // Legacy rooms created before `room_rename` carry `roomName` on owner `device` messages
    // without a sequence number; allow non-owners to initialize from that until a rename occurs.
    if (!isOwner && curSeq === 0 && advertisedSeq === 0 && nextName !== curName) {
      return { changed: true, roomName: nextName, roomNameSeq: 0 };
    }
  }

  return { changed: false, roomName: curName, roomNameSeq: curSeq };
}
