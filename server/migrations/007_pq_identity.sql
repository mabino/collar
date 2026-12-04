-- Post-quantum identities (key version 2): every key is a pair of Ed25519 + ML-DSA-65
-- public keys, identified by kid = SHA-256("collar-kid-v2" || ed25519 || ml-dsa-65).
-- Version-2 rooms pin the owner's kid (rooms.owner_fingerprint) instead of a 96-bit fingerprint.
ALTER TABLE rooms ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1 CHECK(key_version IN (1, 2));
ALTER TABLE rooms ADD COLUMN owner_pq_pub TEXT;

-- Public keys of version-2 identities, registered by their holders (hash-bound to the kid).
CREATE TABLE room_keys (
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  kid TEXT NOT NULL,
  ed_pub TEXT NOT NULL,
  pq_pub TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(room_id, kid)
);

-- Version-2 envelopes and grants carry the sender's kid and the ML-DSA-65 half of the signature.
ALTER TABLE messages ADD COLUMN sender_kid TEXT;
ALTER TABLE messages ADD COLUMN pq_signature TEXT;
ALTER TABLE device_access ADD COLUMN pq_signature TEXT;
