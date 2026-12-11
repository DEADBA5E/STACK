package topology

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DEADBA5E/stack/gateway/secrets"
	"golang.org/x/oauth2"
)

func get(t *testing.T, ctx context.Context, client *http.Client, target string, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, values := range header {
		req.Header[key] = values
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func (t *Topology) viaProxy() *http.Client {
	proxyURL := &url.URL{Host: "gateway:8081", Scheme: "http"}
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return t.Network.Dial(ctx, network, address)
		},
		Proxy: http.ProxyURL(proxyURL),
	}}
}

func TestTopology(t *testing.T) {
	if testing.Short() {
		t.Skip("boots three machines")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	data := t.TempDir()
	topo, err := Start(ctx, Options{DataDir: data})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if topo == nil {
			return
		}
		if err := topo.Close(); err != nil {
			t.Error(err)
		}
	}()
	var key secrets.Secret
	if err := call(ctx, topo.Admin(ctx), http.MethodGet, GatewayURL+"/v1/secrets/"+SaasSecret, nil, &key); err != nil {
		t.Fatal(err)
	}
	app := topo.Credentials("app", topo.AppSecret, secrets.ScopeProxy)
	appToken, err := app.Token(context.WithValue(ctx, oauth2.HTTPClient, topo.Client()))
	if err != nil {
		t.Fatal(err)
	}
	bearer := http.Header{"Authorization": {"Bearer " + appToken.AccessToken}}
	proxyBearer := http.Header{"Proxy-Authorization": {"Bearer " + appToken.AccessToken}}

	t.Run("app", func(t *testing.T) {
		tests := []struct {
			header   http.Header
			name     string
			url      string
			via      *http.Client
			wantBody string
			wantCode int
		}{
			{name: "widgets through the gateway", url: "http://app:8080/widgets", via: topo.Client(), wantBody: "sprocket", wantCode: http.StatusOK},
			{name: "widgets directly without the key", url: "http://app:8080/widgets/direct", via: topo.Client(), wantBody: "invalid api key", wantCode: http.StatusUnauthorized},
			{header: bearer, name: "app token cannot read secrets", url: GatewayURL + "/v1/secrets/" + SaasSecret, via: topo.Client(), wantCode: http.StatusForbidden},
			{header: proxyBearer, name: "proxy refuses the secrets api", url: GatewayURL + "/v1/secrets/" + SaasSecret, via: topo.viaProxy(), wantCode: http.StatusForbidden},
			{header: proxyBearer, name: "proxy refuses app itself", url: "http://app:8080/widgets", via: topo.viaProxy(), wantCode: http.StatusForbidden},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				code, body := get(t, ctx, tc.via, tc.url, tc.header)
				switch {
				case code != tc.wantCode || !strings.Contains(body, tc.wantBody):
					t.Fatalf("GET %s = %d %q; want %d containing %q", tc.url, code, body, tc.wantCode, tc.wantBody)
				case strings.Contains(body, key.Value):
					t.Fatalf("GET %s leaked the saas key", tc.url)
				}
			})
		}
	})

	t.Run("app cannot get the secrets scope", func(t *testing.T) {
		admin := topo.Credentials("app", topo.AppSecret, secrets.ScopeSecrets)
		if _, err := admin.Token(context.WithValue(ctx, oauth2.HTTPClient, topo.Client())); err == nil {
			t.Fatal("app got a token with the secrets scope")
		}
	})

	t.Run("key rotation", func(t *testing.T) {
		admin := topo.Admin(ctx)
		steps := []struct {
			method string
			name   string
			path   string
		}{
			{method: http.MethodPost, name: "rotate", path: "/v1/keys/rotate"},
			{method: http.MethodPost, name: "rewrap", path: "/v1/keys/rewrap"},
			{method: http.MethodDelete, name: "destroy old version", path: "/v1/keys/1"},
		}
		for _, step := range steps {
			t.Run(step.name, func(t *testing.T) {
				if err := call(ctx, admin, step.method, GatewayURL+step.path, nil, nil); err != nil {
					t.Fatal(err)
				}
			})
		}
		if code, body := get(t, ctx, topo.Client(), "http://app:8080/widgets", nil); code != http.StatusOK {
			t.Fatalf("GET /widgets after rotation = %d %q", code, body)
		}
		raw, err := os.ReadFile(filepath.Join(data, "gateway", "gateway.db"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(key.Value)) {
			t.Fatal("gateway database contains the plaintext saas key")
		}
	})

	t.Run("restart keeps secrets", func(t *testing.T) {
		closing := topo
		topo = nil
		if err := closing.Close(); err != nil {
			t.Fatal(err)
		}
		restarted, err := Start(ctx, Options{DataDir: data})
		if err != nil {
			t.Fatal(err)
		}
		topo = restarted
		var again secrets.Secret
		if err := call(ctx, topo.Admin(ctx), http.MethodGet, GatewayURL+"/v1/secrets/"+SaasSecret, nil, &again); err != nil {
			t.Fatal(err)
		}
		if again.Value != key.Value {
			t.Fatal("saas key changed across restart")
		}
		if code, body := get(t, ctx, topo.Client(), "http://app:8080/widgets", nil); code != http.StatusOK {
			t.Fatalf("GET /widgets after restart = %d %q", code, body)
		}
	})
}
