package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/oidc"
	"github.com/DEADBA5E/stack/gateway/proxy"
	"github.com/DEADBA5E/stack/gateway/secrets"
)

func TestProxy(t *testing.T) {
	t.Run("requests", func(t *testing.T) {
		ctx := context.Background()
		conn, err := db.Open(ctx, filepath.Join(t.TempDir(), "gateway.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		master, err := kms.NewMasterKey()
		if err != nil {
			t.Fatal(err)
		}
		keys, err := kms.Open(ctx, conn, master)
		if err != nil {
			t.Fatal(err)
		}
		service := secrets.New(conn, keys)
		issuer, err := oidc.Open(ctx, "http://gateway:8080", db.New(conn), keys)
		if err != nil {
			t.Fatal(err)
		}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "auth="+r.Header.Get("Authorization")+" proxy-auth="+r.Header.Get("Proxy-Authorization"))
		}))
		defer upstream.Close()
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer other.Close()
		host := strings.TrimPrefix(upstream.URL, "http://")
		if _, err := service.PutSecret(ctx, "saas", secrets.PutSecretIn{Inject: &secrets.Inject{Clients: []string{"app"}, Format: "Bearer %s", Header: "Authorization", Host: host}, Value: "sk-live"}); err != nil {
			t.Fatal(err)
		}
		gateway := httptest.NewServer(&proxy.Proxy{Issuer: issuer, Secrets: service})
		defer gateway.Close()
		gatewayURL, err := url.Parse(gateway.URL)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(gatewayURL)}}
		token := func(id string, scopes ...string) string {
			tok, err := issuer.Issue(id, scopes)
			if err != nil {
				t.Fatal(err)
			}
			return "Bearer " + tok
		}
		tests := []struct {
			auth      string
			method    string
			name      string
			proxyAuth string
			target    string
			wantBody  string
			wantCode  int
		}{
			{name: "injects key", proxyAuth: token("app", "proxy"), target: upstream.URL + "/v1/widgets", wantBody: "auth=Bearer sk-live proxy-auth=", wantCode: http.StatusOK},
			{auth: "Bearer stolen", name: "overwrites client header", proxyAuth: token("app", "proxy"), target: upstream.URL, wantBody: "auth=Bearer sk-live proxy-auth=", wantCode: http.StatusOK},
			{name: "no token", target: upstream.URL, wantCode: http.StatusProxyAuthRequired},
			{name: "invalid token", proxyAuth: "Bearer nope", target: upstream.URL, wantCode: http.StatusProxyAuthRequired},
			{name: "token without proxy scope", proxyAuth: token("app", "secrets"), target: upstream.URL, wantCode: http.StatusForbidden},
			{name: "client not allowed", proxyAuth: token("other", "proxy"), target: upstream.URL, wantCode: http.StatusForbidden},
			{name: "host without secret", proxyAuth: token("app", "proxy"), target: other.URL, wantCode: http.StatusForbidden},
			{method: http.MethodConnect, name: "connect", proxyAuth: token("app", "proxy"), target: upstream.URL, wantCode: http.StatusMethodNotAllowed},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				method := tc.method
				if method == "" {
					method = http.MethodGet
				}
				req, err := http.NewRequest(method, tc.target, nil)
				if err != nil {
					t.Fatal(err)
				}
				if tc.auth != "" {
					req.Header.Set("Authorization", tc.auth)
				}
				if tc.proxyAuth != "" {
					req.Header.Set("Proxy-Authorization", tc.proxyAuth)
				}
				var resp *http.Response
				if method == http.MethodConnect {
					req.URL, req.Host = gatewayURL, host
					resp, err = http.DefaultClient.Do(req)
				} else {
					resp, err = client.Do(req)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != tc.wantCode || (tc.wantBody != "" && string(body) != tc.wantBody) {
					t.Fatalf("%s %s = %d %q; want %d %q", method, tc.target, resp.StatusCode, body, tc.wantCode, tc.wantBody)
				}
			})
		}
	})
}
