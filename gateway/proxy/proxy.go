package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/DEADBA5E/stack/gateway/oidc"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
)

var directTransport = func() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return transport
}()

type Proxy struct {
	Issuer    *oidc.Issuer
	Secrets   *secrets.Service
	Transport http.RoundTripper
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || !r.URL.IsAbs() || r.URL.Scheme != "http" {
		http.Error(w, "send plain http requests with absolute http:// URLs", http.StatusMethodNotAllowed)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Proxy-Authorization"), "Bearer ")
	if !ok {
		proxyAuthRequired(w, "bearer token required")
		return
	}
	claims, err := p.Issuer.Verify(token)
	switch {
	case err != nil:
		proxyAuthRequired(w, "invalid token")
		return
	case !claims.HasScope(secrets.ScopeProxy):
		http.Error(w, "token lacks scope proxy", http.StatusForbidden)
		return
	}
	injection, err := p.Secrets.Injection(r.Context(), r.URL.Host, claims.ClientID)
	switch {
	case errors.Is(err, secrets.ErrNotFound):
		http.Error(w, "no secret for "+r.URL.Host, http.StatusForbidden)
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "proxy: injection", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	transport := p.Transport
	if transport == nil {
		transport = directTransport
	}
	reverse := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Host = ""
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Set(injection.Header, injection.Value)
		},
		Transport: transport,
	}
	reverse.ServeHTTP(w, r)
}

func proxyAuthRequired(w http.ResponseWriter, msg string) {
	w.Header().Set("Proxy-Authenticate", "Bearer")
	http.Error(w, msg, http.StatusProxyAuthRequired)
}
