package secrets

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"net"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/cockroachdb/errors"
)

const (
	ClientSecretBytes     = 32
	MinClientSecretLength = 32
	ScopeClients          = "clients"
	ScopeKeys             = "keys"
	ScopeProxy            = "proxy"
	ScopeSecrets          = "secrets"
)

var (
	ErrConflict     = errors.New("secrets: conflict")
	ErrInvalid      = errors.New("secrets: invalid")
	ErrNotFound     = errors.New("secrets: not found")
	ErrUnauthorized = errors.New("secrets: unauthorized")
	Scopes          = []string{ScopeClients, ScopeKeys, ScopeProxy, ScopeSecrets}
)

type Inject struct {
	Clients []string `doc:"client ids the proxy injects this secret for" json:"clients" minItems:"1"`
	Format  string   `default:"Bearer %s" doc:"header value, with %s replaced by the secret" json:"format,omitempty"`
	Header  string   `default:"Authorization" doc:"request header the proxy sets" json:"header,omitempty"`
	Host    string   `doc:"upstream host[:port] the proxy injects this secret for" json:"host" minLength:"1"`
}

type PutSecretIn struct {
	Inject *Inject `doc:"optional proxy injection rule" json:"inject,omitempty"`
	Value  string  `json:"value" minLength:"1"`
}

type Secret struct {
	CreatedAt time.Time `json:"created_at"`
	Inject    *Inject   `json:"inject,omitempty"`
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
	Value     string    `json:"value"`
}

type PutClientIn struct {
	Scopes []string `enum:"clients,keys,proxy,secrets" json:"scopes" minItems:"1"`
}

type Client struct {
	CreatedAt time.Time `json:"created_at"`
	ID        string    `json:"id"`
	Scopes    []string  `json:"scopes"`
	Secret    string    `doc:"new client secret, returned only when issued" json:"secret,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Injection struct {
	Header string
	Value  string
}

type Service struct {
	conn *sql.DB
	keys *kms.Keyring
}

func New(conn *sql.DB, keys *kms.Keyring) *Service {
	return &Service{conn: conn, keys: keys}
}

func (s *Service) PutSecret(ctx context.Context, name string, in PutSecretIn) (Secret, error) {
	version, ciphertext, err := s.keys.Encrypt([]byte(in.Value), kms.SecretAAD(name))
	if err != nil {
		return Secret{}, err
	}
	params := db.PutSecretParams{Ciphertext: ciphertext, KeyVersion: version, Name: name, Now: db.Now()}
	if in.Inject != nil {
		if err := validInject(in.Inject); err != nil {
			return Secret{}, err
		}
		params.InjectFormat = sql.NullString{String: in.Inject.Format, Valid: true}
		params.InjectHeader = sql.NullString{String: textproto.CanonicalMIMEHeaderKey(in.Inject.Header), Valid: true}
		host, err := NormalizeHost(in.Inject.Host)
		if err != nil {
			return Secret{}, err
		}
		params.InjectHost = sql.NullString{String: host, Valid: true}
	}
	err = s.tx(ctx, func(q *db.Queries) error {
		if in.Inject != nil {
			owner, err := q.SecretNameForInjectHost(ctx, params.InjectHost)
			switch {
			case err == nil && owner != name:
				return errors.Wrapf(ErrConflict, "secret %q already injects for host %s", owner, params.InjectHost.String)
			case err != nil && !errors.Is(err, sql.ErrNoRows):
				return errors.Wrap(err, "secrets: check inject host")
			}
		}
		if err := q.PutSecret(ctx, params); err != nil {
			return errors.Wrap(err, "secrets: put secret")
		}
		if err := q.DeleteSecretClients(ctx, name); err != nil {
			return errors.Wrap(err, "secrets: clear clients")
		}
		if in.Inject == nil {
			return nil
		}
		for _, client := range slices.Compact(slices.Sorted(slices.Values(in.Inject.Clients))) {
			if err := q.AddSecretClient(ctx, db.AddSecretClientParams{ClientID: client, SecretName: name}); err != nil {
				return errors.Wrap(err, "secrets: add client")
			}
		}
		return nil
	})
	if err != nil {
		return Secret{}, err
	}
	return s.GetSecret(ctx, name)
}

func validInject(in *Inject) error {
	switch {
	case strings.Count(in.Format, "%s") != 1:
		return errors.Wrap(ErrInvalid, "format must contain %s exactly once")
	case in.Header == "" || strings.ContainsAny(in.Header, " :\r\n"):
		return errors.Wrap(ErrInvalid, "header must be a header name")
	case len(in.Clients) == 0:
		return errors.Wrap(ErrInvalid, "clients must not be empty")
	}
	return nil
}

func NormalizeHost(host string) (string, error) {
	u, err := url.Parse("http://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || u.User != nil {
		return "", errors.Wrapf(ErrInvalid, "host %q must be host[:port]", host)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.Wrapf(ErrInvalid, "host %q has an invalid port", host)
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}

func (s *Service) GetSecret(ctx context.Context, name string) (Secret, error) {
	q := db.New(s.conn)
	row, err := q.GetSecret(ctx, name)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Secret{}, ErrNotFound
	case err != nil:
		return Secret{}, errors.Wrap(err, "secrets: get secret")
	}
	value, err := s.keys.Decrypt(row.KeyVersion, row.Ciphertext, kms.SecretAAD(row.Name))
	if err != nil {
		return Secret{}, err
	}
	secret := Secret{CreatedAt: row.CreatedAt.Time, Name: row.Name, UpdatedAt: row.UpdatedAt.Time, Value: string(value)}
	if row.InjectHost.Valid {
		clients, err := q.ListSecretClients(ctx, name)
		if err != nil {
			return Secret{}, errors.Wrap(err, "secrets: list clients")
		}
		secret.Inject = &Inject{Clients: clients, Format: row.InjectFormat.String, Header: row.InjectHeader.String, Host: row.InjectHost.String}
	}
	return secret, nil
}

func (s *Service) DeleteSecret(ctx context.Context, name string) error {
	n, err := db.New(s.conn).DeleteSecret(ctx, name)
	switch {
	case err != nil:
		return errors.Wrap(err, "secrets: delete secret")
	case n == 0:
		return ErrNotFound
	}
	return nil
}

func (s *Service) Injection(ctx context.Context, host, clientID string) (Injection, error) {
	host, err := NormalizeHost(host)
	if err != nil {
		return Injection{}, ErrNotFound
	}
	row, err := db.New(s.conn).FindInjection(ctx, db.FindInjectionParams{ClientID: clientID, InjectHost: sql.NullString{String: host, Valid: true}})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Injection{}, ErrNotFound
	case err != nil:
		return Injection{}, errors.Wrap(err, "secrets: find injection")
	}
	value, err := s.keys.Decrypt(row.KeyVersion, row.Ciphertext, kms.SecretAAD(row.Name))
	if err != nil {
		return Injection{}, err
	}
	return Injection{Header: row.InjectHeader.String, Value: strings.Replace(row.InjectFormat.String, "%s", string(value), 1)}, nil
}

func (s *Service) PutClient(ctx context.Context, id string, in PutClientIn) (Client, error) {
	raw := make([]byte, ClientSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return Client{}, errors.Wrap(err, "secrets: generate client secret")
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	client, err := s.PutClientWithSecret(ctx, id, in.Scopes, secret)
	client.Secret = secret
	return client, err
}

func (s *Service) PutClientWithSecret(ctx context.Context, id string, scopes []string, secret string) (Client, error) {
	if len(secret) < MinClientSecretLength {
		return Client{}, errors.Wrapf(ErrInvalid, "client secret must be at least %d characters", MinClientSecretLength)
	}
	for _, scope := range scopes {
		if !slices.Contains(Scopes, scope) {
			return Client{}, errors.Wrapf(ErrInvalid, "unknown scope %q", scope)
		}
	}
	in := PutClientIn{Scopes: scopes}
	hash := sha256.Sum256([]byte(secret))
	q := db.New(s.conn)
	if err := q.PutClient(ctx, db.PutClientParams{ID: id, Now: db.Now(), Scopes: strings.Join(in.Scopes, " "), SecretHash: hash[:]}); err != nil {
		return Client{}, errors.Wrap(err, "secrets: put client")
	}
	row, err := q.GetClient(ctx, id)
	if err != nil {
		return Client{}, errors.Wrap(err, "secrets: get client")
	}
	return client(row), nil
}

func (s *Service) Authenticate(ctx context.Context, id, secret string) (Client, error) {
	row, err := db.New(s.conn).GetClient(ctx, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Client{}, ErrUnauthorized
	case err != nil:
		return Client{}, errors.Wrap(err, "secrets: get client")
	}
	hash := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(hash[:], row.SecretHash) != 1 {
		return Client{}, ErrUnauthorized
	}
	return client(row), nil
}

func client(row db.Client) Client {
	return Client{CreatedAt: row.CreatedAt.Time, ID: row.ID, Scopes: strings.Fields(row.Scopes), UpdatedAt: row.UpdatedAt.Time}
}

func (s *Service) tx(ctx context.Context, fn func(*db.Queries) error) error {
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return errors.Wrap(err, "secrets: begin")
	}
	if err := fn(db.New(tx)); err != nil {
		return errors.CombineErrors(err, tx.Rollback())
	}
	return errors.Wrap(tx.Commit(), "secrets: commit")
}
