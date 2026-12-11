-- name: PutClient :exec
INSERT INTO clients (id, scopes, secret_hash, created_at, updated_at)
VALUES (sqlc.arg('id'), sqlc.arg('scopes'), sqlc.arg('secret_hash'), sqlc.arg('now'), sqlc.arg('now'))
ON CONFLICT (id) DO UPDATE SET
  scopes = excluded.scopes,
  secret_hash = excluded.secret_hash,
  updated_at = excluded.updated_at;

-- name: GetClient :one
SELECT * FROM clients
WHERE id = ?;

-- name: PutSecret :exec
INSERT INTO secrets (name, ciphertext, key_version, inject_host, inject_header, inject_format, created_at, updated_at)
VALUES (sqlc.arg('name'), sqlc.arg('ciphertext'), sqlc.arg('key_version'), sqlc.narg('inject_host'), sqlc.narg('inject_header'), sqlc.narg('inject_format'), sqlc.arg('now'), sqlc.arg('now'))
ON CONFLICT (name) DO UPDATE SET
  ciphertext = excluded.ciphertext,
  key_version = excluded.key_version,
  inject_host = excluded.inject_host,
  inject_header = excluded.inject_header,
  inject_format = excluded.inject_format,
  updated_at = excluded.updated_at;

-- name: GetSecret :one
SELECT * FROM secrets
WHERE name = ?;

-- name: DeleteSecret :execrows
DELETE FROM secrets
WHERE name = ?;

-- name: AddSecretClient :exec
INSERT INTO secret_clients (secret_name, client_id)
VALUES (?, ?);

-- name: DeleteSecretClients :exec
DELETE FROM secret_clients
WHERE secret_name = ?;

-- name: ListSecretClients :many
SELECT client_id FROM secret_clients
WHERE secret_name = ?
ORDER BY client_id;

-- name: FindInjection :one
SELECT secrets.* FROM secrets
JOIN secret_clients ON secret_clients.secret_name = secrets.name
WHERE secrets.inject_host = ? AND secret_clients.client_id = ?;

-- name: CreateSigningKey :exec
INSERT INTO signing_keys (id, ciphertext, key_version, created_at)
VALUES (?, ?, ?, ?);

-- name: LatestSigningKey :one
SELECT * FROM signing_keys
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: CreateEncryptionKey :exec
INSERT INTO encryption_keys (version, wrapped_key, created_at)
VALUES (?, ?, ?);

-- name: ListEncryptionKeys :many
SELECT * FROM encryption_keys
ORDER BY version;

-- name: EncryptionKeyUsage :many
SELECT key_version, count(*) AS uses FROM (
  SELECT key_version FROM secrets
  UNION ALL
  SELECT key_version FROM signing_keys
)
GROUP BY key_version;

-- name: DeleteEncryptionKey :execrows
DELETE FROM encryption_keys
WHERE version = ?;

-- name: ListStaleSecrets :many
SELECT name, ciphertext, key_version FROM secrets
WHERE key_version < sqlc.arg('primary');

-- name: UpdateSecretCiphertext :exec
UPDATE secrets
SET ciphertext = ?, key_version = ?
WHERE name = ?;

-- name: ListStaleSigningKeys :many
SELECT id, ciphertext, key_version FROM signing_keys
WHERE key_version < sqlc.arg('primary');

-- name: UpdateSigningKeyCiphertext :exec
UPDATE signing_keys
SET ciphertext = ?, key_version = ?
WHERE id = ?;

-- name: SecretNameForInjectHost :one
SELECT name FROM secrets
WHERE inject_host = ?;
