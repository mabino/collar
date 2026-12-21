// The app restores saved rooms locally. Only v1 message previews need a key here.
export function notificationRecord(room, subscribed) {
  if (!room || !subscribed) return null;
  const { roomId, roomName = '', ownerFingerprint, roomSecret } = room;
  const record = { roomId, roomName };
  if (/^[A-Za-z0-9_-]{16}$/.test(ownerFingerprint)) {
    return { ...record, ownerFingerprint, roomSecret };
  }
  return record;
}
