CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Optional but handy: track who invited whom
ALTER TABLE users ADD COLUMN invited_by_user_id TEXT;
