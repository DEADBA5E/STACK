package main

import (
	"context"
	"fmt"
	"os"

	"github.com/DEADBA5E/stack/gateway/api"
	"github.com/DEADBA5E/stack/gateway/db"
	"golang.org/x/tools/txtar"
)

func main() {
	archive, err := contracts(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract:", err)
		os.Exit(1)
	}
	os.Stdout.Write(txtar.Format(archive))
}

func contracts(ctx context.Context) (*txtar.Archive, error) {
	spec, err := api.Spec()
	if err != nil {
		return nil, err
	}
	schema, err := db.Dump(ctx)
	if err != nil {
		return nil, err
	}
	return &txtar.Archive{Files: []txtar.File{{Data: spec, Name: "api.yaml"}, {Data: schema, Name: "db.sql"}}}, nil
}
