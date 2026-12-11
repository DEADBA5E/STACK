package kms_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/cockroachdb/errors"
	"golang.org/x/sync/errgroup"
)

func openKeyring(t *testing.T, path, master string) (*kms.Keyring, error) {
	t.Helper()
	conn, err := db.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return kms.Open(context.Background(), conn, master)
}

func newMaster(t *testing.T) string {
	t.Helper()
	master, err := kms.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	return master
}

func TestKeyring(t *testing.T) {
	t.Run("decrypt", func(t *testing.T) {
		ctx := context.Background()
		k, err := openKeyring(t, filepath.Join(t.TempDir(), "gateway.db"), newMaster(t))
		if err != nil {
			t.Fatal(err)
		}
		v1, c1, err := k.Encrypt([]byte("one"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Rotate(ctx); err != nil {
			t.Fatal(err)
		}
		v2, c2, err := k.Encrypt([]byte("two"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			aad        string
			ciphertext []byte
			name       string
			version    int64
			want       string
			wantErr    bool
		}{
			{aad: "aad", ciphertext: c1, name: "old version", version: v1, want: "one"},
			{aad: "aad", ciphertext: c2, name: "primary version", version: v2, want: "two"},
			{aad: "other", ciphertext: c2, name: "other aad", version: v2, wantErr: true},
			{aad: "aad", ciphertext: c1, name: "wrong version", version: v2, wantErr: true},
			{aad: "aad", ciphertext: c1, name: "unknown version", version: 9, wantErr: true},
			{aad: "aad", ciphertext: c2[:4], name: "truncated", version: v2, wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := k.Decrypt(tc.version, tc.ciphertext, []byte(tc.aad))
				switch {
				case tc.wantErr && !errors.Is(err, kms.ErrDecrypt):
					t.Fatalf("Decrypt = %q, %v; want ErrDecrypt", got, err)
				case !tc.wantErr && (err != nil || string(got) != tc.want):
					t.Fatalf("Decrypt = %q, %v; want %q", got, err, tc.want)
				}
			})
		}
	})

	t.Run("reopen", func(t *testing.T) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "gateway.db")
		master := newMaster(t)
		k, err := openKeyring(t, path, master)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Rotate(ctx); err != nil {
			t.Fatal(err)
		}
		version, ciphertext, err := k.Encrypt([]byte("kept"), nil)
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			master  string
			name    string
			wantErr error
		}{
			{master: master, name: "same master key"},
			{master: newMaster(t), name: "other master key", wantErr: kms.ErrMasterKey},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				reopened, err := openKeyring(t, path, tc.master)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Open = %v; want %v", err, tc.wantErr)
				}
				if err != nil {
					return
				}
				got, err := reopened.Decrypt(version, ciphertext, nil)
				if err != nil || string(got) != "kept" || reopened.Primary() != 2 {
					t.Fatalf("Decrypt = %q, %v, primary %d; want kept, 2", got, err, reopened.Primary())
				}
			})
		}
	})

	t.Run("concurrent rotate and rewrap", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		k, err := openKeyring(t, filepath.Join(t.TempDir(), "gateway.db"), newMaster(t))
		if err != nil {
			t.Fatal(err)
		}
		var group errgroup.Group
		for i := range 20 {
			group.Go(func() error {
				if i%2 == 0 {
					_, err := k.Rotate(ctx)
					return err
				}
				_, err := k.Rewrap(ctx)
				return err
			})
		}
		if err := group.Wait(); err != nil {
			t.Fatal(err)
		}
		if k.Primary() != 11 {
			t.Fatalf("primary = %d; want 11", k.Primary())
		}
	})

	t.Run("invalid master key", func(t *testing.T) {
		for name, master := range map[string]string{"empty": "", "not base64": "!!!", "short": "AAAA"} {
			t.Run(name, func(t *testing.T) {
				if _, err := openKeyring(t, filepath.Join(t.TempDir(), "gateway.db"), master); err == nil {
					t.Fatal("Open succeeded; want error")
				}
			})
		}
	})
}
