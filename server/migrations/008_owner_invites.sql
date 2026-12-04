-- Owner invites: a single-use, expiring invite that hands a new device the room's owner keys.
-- The keys travel as owner_bundle, AES-256-GCM ciphertext under a key that exists only in the
-- invite link's fragment; the relay deletes the bundle when the invite is claimed.
ALTER TABLE room_invites ADD COLUMN kind TEXT NOT NULL DEFAULT 'member' CHECK(kind IN ('member', 'owner'));
ALTER TABLE room_invites ADD COLUMN owner_bundle TEXT;
