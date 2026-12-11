package db_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/DEADBA5E/stack/gateway/db"
)

func TestOpen(t *testing.T) {
	t.Run("settings", func(t *testing.T) {
		conn, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "gateway.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var journal string
		var foreignKeys int
		if err := conn.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil {
			t.Fatal(err)
		}
		if err := conn.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
			t.Fatal(err)
		}
		if journal != "delete" || foreignKeys != 1 {
			t.Fatalf("journal_mode = %q, foreign_keys = %d; want delete, 1", journal, foreignKeys)
		}
	})

	t.Run("reopen", func(t *testing.T) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "gateway.db")
		for i := range 2 {
			conn, err := db.Open(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			q := db.New(conn)
			if i == 0 {
				err = q.CreateEncryptionKey(ctx, db.CreateEncryptionKeyParams{CreatedAt: db.Now(), Version: 1, WrappedKey: []byte("key")})
			} else {
				var keys []db.EncryptionKey
				keys, err = q.ListEncryptionKeys(ctx)
				if err == nil && len(keys) != 1 {
					t.Fatalf("keys after reopen = %d; want 1", len(keys))
				}
			}
			if err != nil {
				t.Fatalf("open %d: %v", i, err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
		}
	})
}
