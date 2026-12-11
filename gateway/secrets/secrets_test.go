package secrets_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
)

func newService(t *testing.T) *secrets.Service {
	t.Helper()
	service, _ := newServiceAt(t, filepath.Join(t.TempDir(), "gateway.db"))
	return service
}

func newServiceAt(t *testing.T, path string) (*secrets.Service, *kms.Keyring) {
	t.Helper()
	conn, err := db.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	master, err := kms.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kms.Open(context.Background(), conn, master)
	if err != nil {
		t.Fatal(err)
	}
	return secrets.New(conn, keys), keys
}

func inject(host string, clients ...string) *secrets.Inject {
	return &secrets.Inject{Clients: clients, Format: "Bearer %s", Header: "authorization", Host: host}
}

func TestSecrets(t *testing.T) {
	t.Run("put", func(t *testing.T) {
		tests := []struct {
			name    string
			puts    []secrets.PutSecretIn
			want    *secrets.Inject
			wantErr error
		}{
			{name: "plain", puts: []secrets.PutSecretIn{{Value: "v"}}},
			{name: "with inject", puts: []secrets.PutSecretIn{{Inject: inject("SaaS:8080", "b", "app", "b"), Value: "v"}}, want: &secrets.Inject{Clients: []string{"app", "b"}, Format: "Bearer %s", Header: "Authorization", Host: "saas:8080"}},
			{name: "host gets default port", puts: []secrets.PutSecretIn{{Inject: inject("saas", "app"), Value: "v"}}, want: &secrets.Inject{Clients: []string{"app"}, Format: "Bearer %s", Header: "Authorization", Host: "saas:80"}},
			{name: "replace drops inject", puts: []secrets.PutSecretIn{{Inject: inject("saas:8080", "app"), Value: "v1"}, {Value: "v"}}},
			{name: "format without placeholder", puts: []secrets.PutSecretIn{{Inject: &secrets.Inject{Clients: []string{"app"}, Format: "Bearer", Header: "Authorization", Host: "saas"}, Value: "v"}}, wantErr: secrets.ErrInvalid},
			{name: "header with colon", puts: []secrets.PutSecretIn{{Inject: &secrets.Inject{Clients: []string{"app"}, Format: "%s", Header: "X: y", Host: "saas"}, Value: "v"}}, wantErr: secrets.ErrInvalid},
			{name: "host with path", puts: []secrets.PutSecretIn{{Inject: inject("saas/v1", "app"), Value: "v"}}, wantErr: secrets.ErrInvalid},
			{name: "no clients", puts: []secrets.PutSecretIn{{Inject: inject("saas"), Value: "v"}}, wantErr: secrets.ErrInvalid},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				s := newService(t)
				var got secrets.Secret
				var err error
				for _, in := range tc.puts {
					got, err = s.PutSecret(context.Background(), "key", in)
				}
				switch {
				case !errors.Is(err, tc.wantErr):
					t.Fatalf("PutSecret error = %v; want %v", err, tc.wantErr)
				case err != nil:
					return
				case got.Name != "key" || got.Value != "v" || !reflect.DeepEqual(got.Inject, tc.want):
					t.Fatalf("PutSecret = %+v (inject %+v); want value v, inject %+v", got, got.Inject, tc.want)
				}
			})
		}
	})

	t.Run("encrypted at rest", func(t *testing.T) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "gateway.db")
		s, keys := newServiceAt(t, path)
		if _, err := s.PutSecret(ctx, "saas", secrets.PutSecretIn{Value: "plaintext-canary"}); err != nil {
			t.Fatal(err)
		}
		if _, err := keys.Rotate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := keys.Rewrap(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetSecret(ctx, "saas")
		if err != nil || got.Value != "plaintext-canary" {
			t.Fatalf("GetSecret after rewrap = %q, %v", got.Value, err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("plaintext-canary")) {
			t.Fatal("database file contains the plaintext secret")
		}
	})

	t.Run("inject host taken", func(t *testing.T) {
		ctx := context.Background()
		s := newService(t)
		if _, err := s.PutSecret(ctx, "first", secrets.PutSecretIn{Inject: inject("saas:8080", "app"), Value: "v"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutSecret(ctx, "first", secrets.PutSecretIn{Inject: inject("saas:8080", "app"), Value: "v2"}); err != nil {
			t.Fatalf("replacing the owner = %v; want nil", err)
		}
		if _, err := s.PutSecret(ctx, "second", secrets.PutSecretIn{Inject: inject("SAAS:8080", "app"), Value: "v"}); !errors.Is(err, secrets.ErrConflict) {
			t.Fatalf("PutSecret second = %v; want ErrConflict", err)
		}
	})

	t.Run("delete", func(t *testing.T) {
		ctx := context.Background()
		s := newService(t)
		if _, err := s.PutSecret(ctx, "key", secrets.PutSecretIn{Inject: inject("saas", "app"), Value: "v"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteSecret(ctx, "key"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetSecret(ctx, "key"); !errors.Is(err, secrets.ErrNotFound) {
			t.Fatalf("GetSecret after delete = %v; want ErrNotFound", err)
		}
		if _, err := s.Injection(ctx, "saas", "app"); !errors.Is(err, secrets.ErrNotFound) {
			t.Fatalf("Injection after delete = %v; want ErrNotFound", err)
		}
		if err := s.DeleteSecret(ctx, "key"); !errors.Is(err, secrets.ErrNotFound) {
			t.Fatalf("second delete = %v; want ErrNotFound", err)
		}
	})

	t.Run("injection", func(t *testing.T) {
		ctx := context.Background()
		s := newService(t)
		if _, err := s.PutSecret(ctx, "saas", secrets.PutSecretIn{Inject: &secrets.Inject{Clients: []string{"app"}, Format: "token=%s", Header: "x-api-key", Host: "saas:8080"}, Value: "k%s"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutSecret(ctx, "web", secrets.PutSecretIn{Inject: inject("web", "app"), Value: "w"}); err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			client  string
			host    string
			name    string
			want    secrets.Injection
			wantErr error
		}{
			{client: "app", host: "saas:8080", name: "match", want: secrets.Injection{Header: "X-Api-Key", Value: "token=k%s"}},
			{client: "app", host: "SAAS:8080", name: "host case", want: secrets.Injection{Header: "X-Api-Key", Value: "token=k%s"}},
			{client: "other", host: "saas:8080", name: "other client", wantErr: secrets.ErrNotFound},
			{client: "app", host: "saas:9090", name: "other port", wantErr: secrets.ErrNotFound},
			{client: "app", host: "web", name: "default port matches 80", want: secrets.Injection{Header: "Authorization", Value: "Bearer w"}},
			{client: "app", host: "web:80", name: "explicit port matches default", want: secrets.Injection{Header: "Authorization", Value: "Bearer w"}},
			{client: "app", host: "gateway:8080", name: "unrouted host", wantErr: secrets.ErrNotFound},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := s.Injection(ctx, tc.host, tc.client)
				if !errors.Is(err, tc.wantErr) || got != tc.want {
					t.Fatalf("Injection(%q, %q) = %+v, %v; want %+v, %v", tc.host, tc.client, got, err, tc.want, tc.wantErr)
				}
			})
		}
	})
}

func TestNormalizeHost(t *testing.T) {
	t.Run("hosts", func(t *testing.T) {
		tests := []struct {
			host    string
			name    string
			want    string
			wantErr bool
		}{
			{host: "saas", name: "default port", want: "saas:80"},
			{host: "saas:80", name: "explicit default port", want: "saas:80"},
			{host: "SaaS:8080", name: "case", want: "saas:8080"},
			{host: "[::1]:8080", name: "ipv6", want: "[::1]:8080"},
			{host: "[::1]", name: "ipv6 default port", want: "[::1]:80"},
			{host: "saas/v1", name: "path", wantErr: true},
			{host: "user@saas", name: "userinfo", wantErr: true},
			{host: "saas:0", name: "port zero", wantErr: true},
			{host: "saas:99999", name: "port too large", wantErr: true},
			{host: ":8080", name: "no hostname", wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := secrets.NormalizeHost(tc.host)
				if (err != nil) != tc.wantErr || got != tc.want {
					t.Fatalf("NormalizeHost(%q) = %q, %v; want %q, error %v", tc.host, got, err, tc.want, tc.wantErr)
				}
			})
		}
	})
}

func TestClients(t *testing.T) {
	t.Run("authenticate", func(t *testing.T) {
		ctx := context.Background()
		s := newService(t)
		first, err := s.PutClient(ctx, "app", secrets.PutClientIn{Scopes: []string{"proxy"}})
		if err != nil {
			t.Fatal(err)
		}
		rotated, err := s.PutClient(ctx, "app", secrets.PutClientIn{Scopes: []string{"proxy"}})
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			id      string
			name    string
			secret  string
			wantErr error
		}{
			{id: "app", name: "current secret", secret: rotated.Secret},
			{id: "app", name: "rotated out secret", secret: first.Secret, wantErr: secrets.ErrUnauthorized},
			{id: "nobody", name: "unknown client", secret: rotated.Secret, wantErr: secrets.ErrUnauthorized},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				client, err := s.Authenticate(ctx, tc.id, tc.secret)
				switch {
				case !errors.Is(err, tc.wantErr):
					t.Fatalf("Authenticate = %v; want %v", err, tc.wantErr)
				case err == nil && !reflect.DeepEqual(client.Scopes, []string{"proxy"}):
					t.Fatalf("scopes = %q; want [proxy]", client.Scopes)
				case client.Secret != "":
					t.Fatal("Authenticate returned a client secret")
				}
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		tests := []struct {
			name   string
			scopes []string
			secret string
		}{
			{name: "unknown scope", scopes: []string{"root"}, secret: strings.Repeat("x", secrets.MinClientSecretLength)},
			{name: "short secret", scopes: []string{"proxy"}, secret: "short-secret"},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := newService(t).PutClientWithSecret(context.Background(), "app", tc.scopes, tc.secret); !errors.Is(err, secrets.ErrInvalid) {
					t.Fatalf("PutClientWithSecret = %v; want ErrInvalid", err)
				}
			})
		}
	})
}
