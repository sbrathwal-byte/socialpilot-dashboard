CREATE TABLE IF NOT EXISTS sp_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sp_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sp_sessions_user_id_idx ON sp_sessions(user_id);
CREATE INDEX IF NOT EXISTS sp_sessions_expires_at_idx ON sp_sessions(expires_at);
CREATE TABLE IF NOT EXISTS sp_owner_guard (
  id INTEGER PRIMARY KEY CHECK (id = 1)
);
