package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DEADBA5E/stack/gateway/api"
	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/oidc"
	"github.com/DEADBA5E/stack/gateway/proxy"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
	"golang.org/x/sync/errgroup"
)

func main() {
	apiAddr := flag.String("api", ":8080", "listen address for the OIDC and secrets API")
	dsn := flag.String("db", "gateway.db", "SQLite database path")
	issuer := flag.String("issuer", "http://gateway:8080", "OIDC issuer URL")
	proxyAddr := flag.String("proxy", ":8081", "listen address for the credential injecting proxy")
	flag.Parse()
	if err := run(*apiAddr, *proxyAddr, *dsn, *issuer, os.Getenv("GATEWAY_ADMIN_SECRET"), os.Getenv("GATEWAY_MASTER_KEY")); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func run(apiAddr, proxyAddr, dsn, issuerURL, adminSecret, masterKey string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	conn, err := db.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close()
	keys, err := kms.Open(ctx, conn, masterKey)
	if err != nil {
		return err
	}
	service := secrets.New(conn, keys)
	if adminSecret != "" {
		if _, err := service.PutClient(ctx, "admin", secrets.PutClientIn{Scopes: []string{secrets.ScopeClients, secrets.ScopeKeys, secrets.ScopeSecrets}, Secret: adminSecret}); err != nil {
			return err
		}
	}
	issuer, err := oidc.Open(ctx, issuerURL, db.New(conn), keys)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	api.New(mux, service, issuer, keys)
	servers := []*http.Server{
		{Addr: apiAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second},
		{Addr: proxyAddr, Handler: &proxy.Proxy{Issuer: issuer, Secrets: service}, ReadHeaderTimeout: 10 * time.Second},
	}
	group, ctx := errgroup.WithContext(ctx)
	for _, server := range servers {
		group.Go(func() error {
			slog.Info("serving", "addr", server.Addr)
			if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
	}
	group.Go(func() error {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var err error
		for _, server := range servers {
			err = errors.CombineErrors(err, server.Shutdown(shutdown))
		}
		return err
	})
	return group.Wait()
}
