-- 003_room_creator.sql
-- Track optional authenticated creator email so SSO users can list & close their rooms.

ALTER TABLE rooms ADD COLUMN creator_email TEXT;

CREATE INDEX IF NOT EXISTS idx_rooms_creator_email ON rooms(creator_email);
