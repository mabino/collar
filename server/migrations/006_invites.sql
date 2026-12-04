-- Single-use invites and room membership.
-- access_mode 'open': the guest link (room secret) is enough, as before.
-- access_mode 'invite': only the owner and admitted members may read or post.
ALTER TABLE rooms ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'open' CHECK(access_mode IN ('open', 'invite'));
ALTER TABLE rooms ADD COLUMN access_mode_changed_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE room_members (
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  invite_id TEXT,
  admitted_at INTEGER NOT NULL,
  PRIMARY KEY(room_id, subject)
);

-- Only a SHA-256 hash of each invite token is stored; the token lives in the invite link.
CREATE TABLE room_invites (
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  used_by TEXT,
  revoked_at INTEGER,
  PRIMARY KEY(room_id, id)
);

-- Keys recently seen in a room (authenticated connections and accepted envelopes),
-- offered to the owner as "keep" candidates when the guest link is expired.
CREATE TABLE room_seen (
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY(room_id, subject)
);

ALTER TABLE push_subscriptions ADD COLUMN subject TEXT;
