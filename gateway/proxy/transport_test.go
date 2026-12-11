package proxy

import (
	"net/http"
	"testing"
)

func TestTransport(t *testing.T) {
	t.Run("default ignores proxy environment", func(t *testing.T) {
		if directTransport.Proxy != nil {
			t.Fatal("default transport uses a proxy; injected secrets could leave through HTTP_PROXY")
		}
		if http.DefaultTransport.(*http.Transport).Proxy == nil {
			t.Fatal("cloning changed http.DefaultTransport")
		}
	})
}
