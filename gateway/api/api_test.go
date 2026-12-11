package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DEADBA5E/stack/gateway/api"
	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/oidc"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

var clientScopes = map[string][]string{"admin": {secrets.ScopeClients, secrets.ScopeSecrets}, "app": {secrets.ScopeProxy}, "operator": {secrets.ScopeKeys}, "writer": {secrets.ScopeSecrets}}

type gateway struct {
	issuer *oidc.Issuer
	server *httptest.Server
}

func newGateway(t *testing.T) gateway {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Open(ctx, filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	master, err := kms.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kms.Open(ctx, conn, master)
	if err != nil {
		t.Fatal(err)
	}
	service := secrets.New(conn, keys)
	for id, scopes := range clientScopes {
		if _, err := service.PutClientWithSecret(ctx, id, scopes, id+"-secret-0123456789-0123456789-0123"); err != nil {
			t.Fatal(err)
		}
	}
	issuer, err := oidc.Open(ctx, "http://gateway:8080", db.New(conn), keys)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	api.New(mux, service, issuer, keys)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return gateway{issuer: issuer, server: server}
}

func (g gateway) do(t *testing.T, method, path, token, contentType, body string, out any) int {
	t.Helper()
	req, err := http.NewRequest(method, g.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func (g gateway) token(t *testing.T, id string) string {
	t.Helper()
	token, err := g.issuer.Issue(id, clientScopes[id])
	if err != nil {
		t.Fatal(err)
	}
	return "Bearer " + token
}

const appSecret = "app-secret-0123456789-0123456789-0123"

func basic(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
}

func TestToken(t *testing.T) {
	t.Run("client credentials", func(t *testing.T) {
		g := newGateway(t)
		form := "application/x-www-form-urlencoded"
		tests := []struct {
			auth      string
			body      string
			name      string
			wantCode  int
			wantScope string
		}{
			{auth: basic("app", appSecret), body: "grant_type=client_credentials", name: "basic auth", wantCode: http.StatusOK, wantScope: "proxy"},
			{body: "grant_type=client_credentials&client_id=app&client_secret=app-secret-0123456789-0123456789-0123", name: "post auth", wantCode: http.StatusOK, wantScope: "proxy"},
			{auth: basic("app", appSecret), body: "grant_type=client_credentials&scope=proxy", name: "requested scope", wantCode: http.StatusOK, wantScope: "proxy"},
			{auth: basic("app", appSecret), body: "grant_type=client_credentials&scope=secrets", name: "scope not granted", wantCode: http.StatusBadRequest},
			{auth: basic("app", "wrong"), body: "grant_type=client_credentials", name: "wrong secret", wantCode: http.StatusUnauthorized},
			{auth: basic("nobody", "app-secret-0123456789"), body: "grant_type=client_credentials", name: "unknown client", wantCode: http.StatusUnauthorized},
			{body: "grant_type=client_credentials", name: "no credentials", wantCode: http.StatusUnauthorized},
			{auth: basic("app", appSecret), body: "grant_type=password", name: "other grant", wantCode: http.StatusUnprocessableEntity},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				var token api.Token
				code := g.do(t, http.MethodPost, "/oauth/token", tc.auth, form, tc.body, &token)
				if code != tc.wantCode {
					t.Fatalf("status = %d; want %d", code, tc.wantCode)
				}
				if code != http.StatusOK {
					return
				}
				claims, err := g.issuer.Verify(token.AccessToken)
				if err != nil || token.Scope != tc.wantScope || claims.Scope != tc.wantScope || token.TokenType != "Bearer" {
					t.Fatalf("token = %+v, claims %+v, %v; want scope %q", token, claims, err, tc.wantScope)
				}
			})
		}
	})

	t.Run("issued client secret", func(t *testing.T) {
		g := newGateway(t)
		var client secrets.Client
		if code := g.do(t, http.MethodPut, "/v1/clients/worker", g.token(t, "admin"), "application/json", `{"scopes":["proxy"]}`, &client); code != http.StatusOK || len(client.Secret) < secrets.MinClientSecretLength {
			t.Fatalf("put client = %d, secret length %d", code, len(client.Secret))
		}
		var token api.Token
		if code := g.do(t, http.MethodPost, "/oauth/token", basic("worker", client.Secret), "application/x-www-form-urlencoded", "grant_type=client_credentials", &token); code != http.StatusOK || token.Scope != "proxy" {
			t.Fatalf("token with issued secret = %d %+v", code, token)
		}
		var rotated secrets.Client
		if code := g.do(t, http.MethodPut, "/v1/clients/worker", g.token(t, "admin"), "application/json", `{"scopes":["proxy"]}`, &rotated); code != http.StatusOK || rotated.Secret == client.Secret {
			t.Fatalf("second put = %d; want a new secret", code)
		}
		if code := g.do(t, http.MethodPost, "/oauth/token", basic("worker", client.Secret), "application/x-www-form-urlencoded", "grant_type=client_credentials", nil); code != http.StatusUnauthorized {
			t.Fatalf("token with replaced secret = %d; want 401", code)
		}
	})

	t.Run("jwks verifies tokens", func(t *testing.T) {
		g := newGateway(t)
		var discovery api.Discovery
		if code := g.do(t, http.MethodGet, "/.well-known/openid-configuration", "", "", "", &discovery); code != http.StatusOK || discovery.Issuer != "http://gateway:8080" {
			t.Fatalf("discovery = %d %+v", code, discovery)
		}
		var keys oidc.JWKS
		if code := g.do(t, http.MethodGet, "/jwks.json", "", "", "", &keys); code != http.StatusOK || len(keys.Keys) != 1 {
			t.Fatalf("jwks = %d %+v", code, keys)
		}
		key := keys.Keys[0]
		coord := func(s string) *big.Int {
			b, err := base64.RawURLEncoding.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return new(big.Int).SetBytes(b)
		}
		public := &ecdsa.PublicKey{Curve: elliptic.P256(), X: coord(key.X), Y: coord(key.Y)}
		token := strings.TrimPrefix(g.token(t, "app"), "Bearer ")
		parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		var claims oidc.Claims
		if err := parsed.Claims(public, &claims); err != nil || parsed.Headers[0].KeyID != key.Kid || claims.ClientID != "app" {
			t.Fatalf("claims = %+v, kid %q, %v; want app signed by %q", claims, parsed.Headers[0].KeyID, err, key.Kid)
		}
	})
}

func TestSecretsAPI(t *testing.T) {
	t.Run("authorization", func(t *testing.T) {
		g := newGateway(t)
		tests := []struct {
			name     string
			token    string
			wantCode int
		}{
			{name: "no token", wantCode: http.StatusUnauthorized},
			{name: "invalid token", token: "Bearer nope", wantCode: http.StatusUnauthorized},
			{name: "proxy scope", token: g.token(t, "app"), wantCode: http.StatusForbidden},
			{name: "secrets scope", token: g.token(t, "writer"), wantCode: http.StatusNotFound},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if code := g.do(t, http.MethodGet, "/v1/secrets/saas", tc.token, "", "", nil); code != tc.wantCode {
					t.Fatalf("status = %d; want %d", code, tc.wantCode)
				}
			})
		}
	})

	t.Run("client management", func(t *testing.T) {
		g := newGateway(t)
		tests := []struct {
			name     string
			token    string
			wantCode int
		}{
			{name: "secrets scope cannot grant keys", token: g.token(t, "writer"), wantCode: http.StatusForbidden},
			{name: "keys scope", token: g.token(t, "operator"), wantCode: http.StatusForbidden},
			{name: "clients scope", token: g.token(t, "admin"), wantCode: http.StatusOK},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if code := g.do(t, http.MethodPut, "/v1/clients/escalate", tc.token, "application/json", `{"scopes":["keys"]}`, nil); code != tc.wantCode {
					t.Fatalf("status = %d; want %d", code, tc.wantCode)
				}
			})
		}
	})

	t.Run("lifecycle", func(t *testing.T) {
		g := newGateway(t)
		admin := g.token(t, "admin")
		steps := []struct {
			body     string
			method   string
			name     string
			path     string
			wantCode int
		}{
			{body: `{"value":"k","inject":{"host":"saas:8080","clients":["app"]}}`, method: http.MethodPut, name: "put with default injection", path: "/v1/secrets/saas", wantCode: http.StatusOK},
			{method: http.MethodGet, name: "get", path: "/v1/secrets/saas", wantCode: http.StatusOK},
			{body: `{"value":"k","inject":{"host":"saas:8080","clients":["app"],"format":"Bearer"}}`, method: http.MethodPut, name: "put invalid format", path: "/v1/secrets/saas", wantCode: http.StatusUnprocessableEntity},
			{body: `{"value":"k"}`, method: http.MethodPut, name: "put invalid name", path: "/v1/secrets/Bad%20Name", wantCode: http.StatusUnprocessableEntity},
			{body: `{"value":"k2","inject":{"host":"saas:8080","clients":["app"]}}`, method: http.MethodPut, name: "put taken inject host", path: "/v1/secrets/other", wantCode: http.StatusConflict},
			{body: `{"scopes":["proxy"]}`, method: http.MethodPut, name: "put client", path: "/v1/clients/worker", wantCode: http.StatusOK},
			{body: `{"scopes":["root"]}`, method: http.MethodPut, name: "put client unknown scope", path: "/v1/clients/worker", wantCode: http.StatusUnprocessableEntity},
			{method: http.MethodDelete, name: "delete", path: "/v1/secrets/saas", wantCode: http.StatusNoContent},
			{method: http.MethodGet, name: "get deleted", path: "/v1/secrets/saas", wantCode: http.StatusNotFound},
		}
		for _, step := range steps {
			t.Run(step.name, func(t *testing.T) {
				var secret secrets.Secret
				code := g.do(t, step.method, step.path, admin, "application/json", step.body, &secret)
				if code != step.wantCode {
					t.Fatalf("status = %d; want %d", code, step.wantCode)
				}
				if step.method == http.MethodGet && code == http.StatusOK && (secret.Value != "k" || secret.Inject == nil || secret.Inject.Header != "Authorization" || secret.Inject.Format != "Bearer %s") {
					t.Fatalf("secret = %+v (inject %+v); want defaults applied", secret, secret.Inject)
				}
			})
		}
	})
}

func TestKeysAPI(t *testing.T) {
	t.Run("authorization", func(t *testing.T) {
		g := newGateway(t)
		tests := []struct {
			name     string
			token    string
			wantCode int
		}{
			{name: "no token", wantCode: http.StatusUnauthorized},
			{name: "secrets scope", token: g.token(t, "admin"), wantCode: http.StatusForbidden},
			{name: "keys scope", token: g.token(t, "operator"), wantCode: http.StatusOK},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if code := g.do(t, http.MethodGet, "/v1/keys", tc.token, "", "", nil); code != tc.wantCode {
					t.Fatalf("status = %d; want %d", code, tc.wantCode)
				}
			})
		}
	})

	t.Run("rotation", func(t *testing.T) {
		g := newGateway(t)
		operator := g.token(t, "operator")
		if code := g.do(t, http.MethodPut, "/v1/secrets/saas", g.token(t, "admin"), "application/json", `{"value":"k"}`, nil); code != http.StatusOK {
			t.Fatalf("put secret = %d", code)
		}
		steps := []struct {
			method   string
			name     string
			path     string
			wantCode int
		}{
			{method: http.MethodDelete, name: "destroy primary", path: "/v1/keys/1", wantCode: http.StatusConflict},
			{method: http.MethodPost, name: "rotate", path: "/v1/keys/rotate", wantCode: http.StatusCreated},
			{method: http.MethodDelete, name: "destroy in use", path: "/v1/keys/1", wantCode: http.StatusConflict},
			{method: http.MethodPost, name: "rewrap", path: "/v1/keys/rewrap", wantCode: http.StatusOK},
			{method: http.MethodDelete, name: "destroy unused", path: "/v1/keys/1", wantCode: http.StatusNoContent},
			{method: http.MethodDelete, name: "destroy missing", path: "/v1/keys/1", wantCode: http.StatusNotFound},
		}
		for _, step := range steps {
			t.Run(step.name, func(t *testing.T) {
				if code := g.do(t, step.method, step.path, operator, "", "", nil); code != step.wantCode {
					t.Fatalf("%s %s = %d; want %d", step.method, step.path, code, step.wantCode)
				}
			})
		}
		var list api.KeyList
		if code := g.do(t, http.MethodGet, "/v1/keys", operator, "", "", &list); code != http.StatusOK || len(list.Keys) != 1 || list.Keys[0].Version != 2 || !list.Keys[0].Primary || list.Keys[0].Uses != 2 {
			t.Fatalf("keys = %d %+v; want only primary version 2 used by the secret and signing key", code, list.Keys)
		}
		var secret secrets.Secret
		if code := g.do(t, http.MethodGet, "/v1/secrets/saas", g.token(t, "admin"), "", "", &secret); code != http.StatusOK || secret.Value != "k" {
			t.Fatalf("secret after rotation = %d %q", code, secret.Value)
		}
	})
}
