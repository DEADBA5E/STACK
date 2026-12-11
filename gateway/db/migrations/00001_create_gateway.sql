-- +goose Up
CREATE TABLE encryption_keys (
  created_at DATETIME NOT NULL,
  version INTEGER PRIMARY KEY,
  wrapped_key BLOB NOT NULL
);

CREATE TABLE clients (
  created_at DATETIME NOT NULL,
  id TEXT PRIMARY KEY,
  scopes TEXT NOT NULL,
  secret_hash BLOB NOT NULL,
  updated_at DATETIME NOT NULL
);

CREATE TABLE secrets (
  ciphertext BLOB NOT NULL,
  created_at DATETIME NOT NULL,
  inject_format TEXT,
  inject_header TEXT,
  inject_host TEXT UNIQUE,
  key_version INTEGER NOT NULL REFERENCES encryption_keys (version),
  name TEXT PRIMARY KEY,
  updated_at DATETIME NOT NULL,
  CHECK ((inject_host IS NULL) = (inject_header IS NULL) AND (inject_host IS NULL) = (inject_format IS NULL))
);

CREATE TABLE secret_clients (
  client_id TEXT NOT NULL,
  secret_name TEXT NOT NULL REFERENCES secrets (name) ON DELETE CASCADE,
  PRIMARY KEY (secret_name, client_id)
);

CREATE TABLE signing_keys (
  ciphertext BLOB NOT NULL,
  created_at DATETIME NOT NULL,
  id TEXT PRIMARY KEY,
  key_version INTEGER NOT NULL REFERENCES encryption_keys (version)
);

-- +goose Down
DROP TABLE signing_keys;
DROP TABLE secret_clients;
DROP TABLE secrets;
DROP TABLE clients;
DROP TABLE encryption_keys;
