package kms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"strconv"
	"sync"
	"time"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/cockroachdb/errors"
)

const KeySize = 32

var (
	ErrDecrypt   = errors.New("kms: decrypt failed")
	ErrInUse     = errors.New("kms: key version is in use")
	ErrMasterKey = errors.New("kms: master key does not match the stored keys")
	ErrNotFound  = errors.New("kms: key version not found")
	ErrPrimary   = errors.New("kms: key version is primary")
)

type Key struct {
	CreatedAt time.Time `json:"created_at"`
	Primary   bool      `json:"primary"`
	Uses      int64     `doc:"secrets and signing keys encrypted with this version" json:"uses"`
	Version   int64     `json:"version"`
}

type Keyring struct {
	admin   sync.Mutex
	conn    *sql.DB
	keys    map[int64]cipher.AEAD
	master  cipher.AEAD
	mu      sync.RWMutex
	primary int64
}

func NewMasterKey() (string, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return "", errors.Wrap(err, "kms: generate master key")
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func Open(ctx context.Context, conn *sql.DB, masterKey string) (*Keyring, error) {
	raw, err := base64.StdEncoding.DecodeString(masterKey)
	if err != nil || len(raw) != KeySize {
		return nil, errors.Newf("kms: master key must be %d base64 encoded bytes", KeySize)
	}
	master, err := newAEAD(raw)
	if err != nil {
		return nil, err
	}
	k := &Keyring{conn: conn, keys: map[int64]cipher.AEAD{}, master: master}
	rows, err := db.New(conn).ListEncryptionKeys(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "kms: list keys")
	}
	for _, row := range rows {
		if len(row.WrappedKey) < master.NonceSize() {
			return nil, ErrMasterKey
		}
		raw, err := master.Open(nil, row.WrappedKey[:master.NonceSize()], row.WrappedKey[master.NonceSize():], versionAAD(row.Version))
		if err != nil {
			return nil, ErrMasterKey
		}
		if k.keys[row.Version], err = newAEAD(raw); err != nil {
			return nil, err
		}
		k.primary = max(k.primary, row.Version)
	}
	if k.primary == 0 {
		if _, err := k.Rotate(ctx); err != nil {
			return nil, err
		}
	}
	return k, nil
}

func (k *Keyring) Primary() int64 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.primary
}

func (k *Keyring) Encrypt(plaintext, aad []byte) (int64, []byte, error) {
	k.mu.RLock()
	version, aead := k.primary, k.keys[k.primary]
	k.mu.RUnlock()
	ciphertext, err := seal(aead, plaintext, aad)
	return version, ciphertext, err
}

func (k *Keyring) Decrypt(version int64, ciphertext, aad []byte) ([]byte, error) {
	k.mu.RLock()
	aead, ok := k.keys[version]
	k.mu.RUnlock()
	if !ok || len(ciphertext) < aead.NonceSize() {
		return nil, errors.Wrapf(ErrDecrypt, "version %d", version)
	}
	plaintext, err := aead.Open(nil, ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():], aad)
	if err != nil {
		return nil, errors.Wrapf(ErrDecrypt, "version %d", version)
	}
	return plaintext, nil
}

func (k *Keyring) Rotate(ctx context.Context) (Key, error) {
	k.admin.Lock()
	defer k.admin.Unlock()
	raw := make([]byte, KeySize)
	if _, err := rand.Read(raw); err != nil {
		return Key{}, errors.Wrap(err, "kms: generate key")
	}
	aead, err := newAEAD(raw)
	if err != nil {
		return Key{}, err
	}
	version := k.Primary() + 1
	wrapped, err := seal(k.master, raw, versionAAD(version))
	if err != nil {
		return Key{}, err
	}
	now := db.Now()
	if err := db.New(k.conn).CreateEncryptionKey(ctx, db.CreateEncryptionKeyParams{CreatedAt: now, Version: version, WrappedKey: wrapped}); err != nil {
		return Key{}, errors.Wrap(err, "kms: store key")
	}
	k.mu.Lock()
	k.keys[version], k.primary = aead, version
	k.mu.Unlock()
	return Key{CreatedAt: now.Time, Primary: true, Version: version}, nil
}

func (k *Keyring) Keys(ctx context.Context) ([]Key, error) {
	q := db.New(k.conn)
	rows, err := q.ListEncryptionKeys(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "kms: list keys")
	}
	usage, err := q.EncryptionKeyUsage(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "kms: key usage")
	}
	uses := map[int64]int64{}
	for _, u := range usage {
		uses[u.KeyVersion] = u.Uses
	}
	primary := k.Primary()
	keys := make([]Key, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, Key{CreatedAt: row.CreatedAt.Time, Primary: row.Version == primary, Uses: uses[row.Version], Version: row.Version})
	}
	return keys, nil
}

func (k *Keyring) Rewrap(ctx context.Context) (int, error) {
	tx, err := k.conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, errors.Wrap(err, "kms: begin")
	}
	n, err := k.rewrap(ctx, db.New(tx), k.Primary())
	if err != nil {
		return 0, errors.CombineErrors(err, tx.Rollback())
	}
	return n, errors.Wrap(tx.Commit(), "kms: commit")
}

func (k *Keyring) rewrap(ctx context.Context, q *db.Queries, primary int64) (int, error) {
	secrets, err := q.ListStaleSecrets(ctx, primary)
	if err != nil {
		return 0, errors.Wrap(err, "kms: list stale secrets")
	}
	for _, row := range secrets {
		version, ciphertext, err := k.reencrypt(row.KeyVersion, row.Ciphertext, SecretAAD(row.Name))
		if err != nil {
			return 0, err
		}
		if err := q.UpdateSecretCiphertext(ctx, db.UpdateSecretCiphertextParams{Ciphertext: ciphertext, KeyVersion: version, Name: row.Name}); err != nil {
			return 0, errors.Wrap(err, "kms: update secret")
		}
	}
	signingKeys, err := q.ListStaleSigningKeys(ctx, primary)
	if err != nil {
		return 0, errors.Wrap(err, "kms: list stale signing keys")
	}
	for _, row := range signingKeys {
		version, ciphertext, err := k.reencrypt(row.KeyVersion, row.Ciphertext, SigningKeyAAD(row.ID))
		if err != nil {
			return 0, err
		}
		if err := q.UpdateSigningKeyCiphertext(ctx, db.UpdateSigningKeyCiphertextParams{Ciphertext: ciphertext, ID: row.ID, KeyVersion: version}); err != nil {
			return 0, errors.Wrap(err, "kms: update signing key")
		}
	}
	return len(secrets) + len(signingKeys), nil
}

func (k *Keyring) reencrypt(version int64, ciphertext, aad []byte) (int64, []byte, error) {
	plaintext, err := k.Decrypt(version, ciphertext, aad)
	if err != nil {
		return 0, nil, err
	}
	return k.Encrypt(plaintext, aad)
}

func (k *Keyring) Destroy(ctx context.Context, version int64) error {
	k.admin.Lock()
	defer k.admin.Unlock()
	if version == k.Primary() {
		return ErrPrimary
	}
	keys, err := k.Keys(ctx)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key.Version == version && key.Uses > 0 {
			return errors.Wrapf(ErrInUse, "%d uses; rewrap first", key.Uses)
		}
	}
	n, err := db.New(k.conn).DeleteEncryptionKey(ctx, version)
	switch {
	case err != nil:
		return errors.Wrap(err, "kms: delete key")
	case n == 0:
		return ErrNotFound
	}
	k.mu.Lock()
	delete(k.keys, version)
	k.mu.Unlock()
	return nil
}

func SecretAAD(name string) []byte {
	return []byte("secret:" + name)
}

func SigningKeyAAD(id string) []byte {
	return []byte("signing_key:" + id)
}

func versionAAD(version int64) []byte {
	return []byte("encryption_key:" + strconv.FormatInt(version, 10))
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.Wrap(err, "kms: cipher")
	}
	aead, err := cipher.NewGCM(block)
	return aead, errors.Wrap(err, "kms: gcm")
}

func seal(aead cipher.AEAD, plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.Wrap(err, "kms: nonce")
	}
	return aead.Seal(nonce, nonce, plaintext, aad), nil
}
