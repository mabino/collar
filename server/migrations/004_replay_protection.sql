-- 004_replay_protection.sql
-- Reject replayed envelopes: Ed25519 signatures are deterministic, so a re-posted
-- envelope carries an identical signature. Drop any replays already stored
-- (keeping the first occurrence) and enforce uniqueness per room from now on.

DELETE FROM messages
WHERE seq NOT IN (
  SELECT MIN(seq) FROM messages GROUP BY room_id, signature
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_room_signature ON messages(room_id, signature);
