-- A delegated operator grant names the co-owner who signed it.
ALTER TABLE device_access ADD COLUMN issuer TEXT;
ALTER TABLE device_access ADD COLUMN control_signature TEXT;
ALTER TABLE device_access ADD COLUMN control_pq_signature TEXT;
CREATE INDEX idx_device_access_issuer ON device_access(room_id, issuer);

-- Keep a receipt through the signature freshness window, even after a member leaves.
CREATE TABLE access_receipts (
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  statement TEXT NOT NULL,
  valid_until INTEGER NOT NULL,
  PRIMARY KEY(room_id, statement)
);

-- A co-owner's operator grants end with their authority, including on leave/removal.
CREATE TRIGGER delete_delegated_grants AFTER DELETE ON device_access
BEGIN
  DELETE FROM device_access WHERE room_id = OLD.room_id AND issuer = OLD.subject;
END;
