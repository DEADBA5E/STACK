package db

import (
	"context"
	"database/sql"
	"embed"
	"io/fs"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

var pragmas = []string{"busy_timeout(5000)", "foreign_keys(1)", "journal_mode(DELETE)"}

func Connect(dsn string) (*sql.DB, error) {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	conn, err := sql.Open("sqlite", dsn+sep+"_pragma="+strings.Join(pragmas, "&_pragma="))
	if err != nil {
		return nil, errors.Wrap(err, "db: open")
	}
	conn.SetMaxOpenConns(1)
	return conn, nil
}

func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	conn, err := Connect(dsn)
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func Migrate(ctx context.Context, conn *sql.DB) error {
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return errors.Wrap(err, "db: migrations")
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, conn, dir)
	if err != nil {
		return errors.Wrap(err, "db: migrations")
	}
	_, err = provider.Up(ctx)
	return errors.Wrap(err, "db: migrate")
}

func Dump(ctx context.Context) ([]byte, error) {
	conn, err := Open(ctx, ":memory:")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	rows, err := conn.QueryContext(ctx, "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL AND name != 'goose_db_version' AND name NOT LIKE 'sqlite_%' ORDER BY type, name")
	if err != nil {
		return nil, errors.Wrap(err, "db: dump schema")
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var stmt string
		if err := rows.Scan(&stmt); err != nil {
			return nil, errors.Wrap(err, "db: dump schema")
		}
		b.WriteString(stmt + ";\n")
	}
	return []byte(b.String()), errors.Wrap(rows.Err(), "db: dump schema")
}
