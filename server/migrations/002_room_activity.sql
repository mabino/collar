-- 002_room_activity.sql
-- Track last activity timestamp on rooms for inactivity-based TTL expiration.

ALTER TABLE rooms ADD COLUMN last_activity_at INTEGER;

UPDATE rooms
SET last_activity_at = COALESCE(
  (SELECT MAX(created_at) FROM messages WHERE messages.room_id = rooms.id),
  created_at
);

CREATE INDEX IF NOT EXISTS idx_rooms_last_activity ON rooms(last_activity_at);
