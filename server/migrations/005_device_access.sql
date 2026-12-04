CREATE TABLE device_access (
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  revision INTEGER NOT NULL,
  statement TEXT NOT NULL,
  signature TEXT NOT NULL,
  PRIMARY KEY(room_id, subject)
);
