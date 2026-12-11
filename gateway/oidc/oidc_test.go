package oidc

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/go-jose/go-jose/v4/jwt"
)

const testMasterKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func openIssuer(t *testing.T, path, url string) *Issuer {
	t.Helper()
	conn, err := db.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	keys, err := kms.Open(context.Background(), conn, testMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := Open(context.Background(), url, db.New(conn), keys)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func TestIssuer(t *testing.T) {
	t.Run("verify", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "gateway.db")
		issuer := openIssuer(t, path, "http://gateway:8080")
		token, err := issuer.Issue("app", []string{"proxy"})
		if err != nil {
			t.Fatal(err)
		}
		expired, err := jwt.Signed(issuer.signer).Claims(Claims{Claims: jwt.Claims{Expiry: jwt.NewNumericDate(time.Now().Add(-time.Minute)), Issuer: issuer.URL}, ClientID: "app"}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			issuer  *Issuer
			name    string
			token   string
			wantErr bool
		}{
			{issuer: issuer, name: "valid", token: token},
			{issuer: openIssuer(t, path, "http://gateway:8080"), name: "reopened issuer", token: token},
			{issuer: openIssuer(t, path, "http://other:8080"), name: "other issuer url", token: token, wantErr: true},
			{issuer: openIssuer(t, filepath.Join(t.TempDir(), "other.db"), "http://gateway:8080"), name: "other key", token: token, wantErr: true},
			{issuer: issuer, name: "expired", token: expired, wantErr: true},
			{issuer: issuer, name: "tampered", token: token[:len(token)-4] + "AAAA", wantErr: true},
			{issuer: issuer, name: "garbage", token: "not.a.token", wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				claims, err := tc.issuer.Verify(tc.token)
				switch {
				case tc.wantErr && err == nil:
					t.Fatal("Verify succeeded; want error")
				case !tc.wantErr && err != nil:
					t.Fatal(err)
				case !tc.wantErr && (claims.ClientID != "app" || !claims.HasScope("proxy") || claims.HasScope("secrets")):
					t.Fatalf("claims = %+v; want client app with scope proxy", claims)
				}
			})
		}
	})
}
