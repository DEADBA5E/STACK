package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"

	"github.com/DEADBA5E/stack/topology"
)

func main() {
	appAddr := flag.String("app", "127.0.0.1:0", "host address for the app service")
	data := flag.String("data", "", "directory for the gateway database; empty uses a temporary one")
	gatewayAddr := flag.String("gateway", "127.0.0.1:0", "host address for the gateway API")
	verbose := flag.Bool("v", false, "print service logs")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *appAddr, *gatewayAddr, *data, *verbose); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, appAddr, gatewayAddr, data string, verbose bool) error {
	opts := topology.Options{DataDir: data}
	if verbose {
		opts.Logs = os.Stderr
	}
	t, err := topology.Start(ctx, opts)
	if err != nil {
		return err
	}
	defer t.Close()
	app, err := t.Machine("app").Publish("tcp", appAddr, "127.0.0.1:8080")
	if err != nil {
		return err
	}
	defer app.Close()
	gateway, err := t.Machine("gateway").Publish("tcp", gatewayAddr, "127.0.0.1:8080")
	if err != nil {
		return err
	}
	defer gateway.Close()
	fmt.Printf("app      http://%s/widgets (through the gateway proxy)\n", app.Addr())
	fmt.Printf("app      http://%s/widgets/direct (no key: 401)\n", app.Addr())
	fmt.Printf("gateway  http://%s/docs\n", gateway.Addr())
	fmt.Printf("admin    client_id=admin client_secret=%s\n", t.AdminSecret)
	<-ctx.Done()
	return nil
}
