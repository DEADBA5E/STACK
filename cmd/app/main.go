package main

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

type proxyAuth struct {
	base   http.RoundTripper
	tokens oauth2.TokenSource
}

func (t proxyAuth) RoundTrip(r *http.Request) (*http.Response, error) {
	token, err := t.tokens.Token()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Set("Proxy-Authorization", "Bearer "+token.AccessToken)
	return t.base.RoundTrip(r)
}

func main() {
	proxyURL, err := url.Parse(env("PROXY_URL", "http://gateway:8081"))
	if err != nil {
		log.Fatal(err)
	}
	credentials := clientcredentials.Config{
		ClientID:     env("CLIENT_ID", "app"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		Scopes:       []string{"proxy"},
		TokenURL:     env("TOKEN_URL", "http://gateway:8080/oauth/token"),
	}
	saas := env("SAAS_URL", "http://saas:8080") + "/v1/widgets"
	viaGateway := &http.Client{Transport: proxyAuth{
		base:   &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		tokens: credentials.TokenSource(context.Background()),
	}}
	http.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	http.HandleFunc("GET /widgets", forward(viaGateway, saas))
	http.HandleFunc("GET /widgets/direct", forward(http.DefaultClient, saas))
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func forward(client *http.Client, target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
