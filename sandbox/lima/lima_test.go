package lima

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/DEADBA5E/stack/sandbox"
	"github.com/cockroachdb/errors"
)

func TestConfig(t *testing.T) {
	t.Run("ingress", func(t *testing.T) {
		for name, spec := range map[string]sandbox.Spec{
			"private":   sandbox.DefaultSpec(),
			"published": {DiskGB: 20, MemoryGB: 4, Network: sandbox.Network{Publish: []sandbox.Port{{Guest: 80, Host: 8080}, {Guest: 443, Host: 8443, HostIP: "100.64.0.5"}}}, OS: "ubuntu-24.04", VCPUs: 2},
		} {
			t.Run(name, func(t *testing.T) {
				data, err := render(spec)
				if err != nil {
					t.Fatal(err)
				}
				var config struct {
					Containerd struct {
						System bool
						User   bool
					}
					Cpus         uint16
					Disk         string
					Images       []struct{ Digest string }
					Memory       string
					Mounts       []any
					PortForwards []struct {
						GuestIP           string
						GuestIPMustBeZero bool
						GuestPort         uint16
						HostIP            string
						HostPort          uint16
						Ignore            bool
						Proto             string
						Static            bool
					}
					SSH struct {
						ForwardAgent      bool
						LoadDotSSHPubKeys bool
					}
				}
				if err := json.Unmarshal(data, &config); err != nil {
					t.Fatal(err)
				}
				if config.Cpus != 2 || config.Memory != "3815MiB" || config.Disk != "20000000000B" {
					t.Fatalf("incorrect resources: %s", data)
				}
				if len(config.Images) != 1 || len(config.Images[0].Digest) != 71 {
					t.Fatal("image digest missing")
				}
				if len(config.Mounts) != 0 || config.SSH.ForwardAgent || config.SSH.LoadDotSSHPubKeys || config.Containerd.System || config.Containerd.User {
					t.Fatal("implicit sharing or containerd enabled")
				}
				if len(config.PortForwards) != len(spec.Network.Publish)+1 {
					t.Fatal("unexpected forwarding rules")
				}
				deny := config.PortForwards[len(config.PortForwards)-1]
				if !deny.Ignore || deny.Proto != "any" || deny.GuestIP != "0.0.0.0" || deny.GuestIPMustBeZero {
					t.Fatal("catch-all must deny automatic forwarding from any guest bind address")
				}
				for i, p := range normalize(spec).Network.Publish {
					got := config.PortForwards[i]
					if got.GuestPort != p.Guest || got.HostPort != p.Host || got.HostIP != p.HostIP || got.Proto != "tcp" || !got.Static || got.Ignore {
						t.Fatalf("forward rule %+v does not match %+v", got, p)
					}
				}
			})
		}
	})
	t.Run("unsupported_os", func(t *testing.T) {
		spec := sandbox.DefaultSpec()
		spec.OS = "unknown-1"
		if _, err := render(spec); !errors.Is(err, sandbox.ErrUnsupported) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("canonical_spec", func(t *testing.T) {
		a := sandbox.DefaultSpec()
		b := a
		a.Network.Publish = []sandbox.Port{{Guest: 443, Host: 8443}, {Guest: 80, Host: 8080}}
		b.Network.Publish = []sandbox.Port{{Guest: 80, Host: 8080, HostIP: "127.0.0.1"}, {Guest: 443, Host: 8443, HostIP: "127.0.0.1"}}
		if !reflect.DeepEqual(normalize(a), normalize(b)) {
			t.Fatal("equivalent configurations differ")
		}
		if a.Network.Publish[0].Guest != 443 || a.Network.Publish[0].HostIP != "" {
			t.Fatal("normalization modified caller's slice")
		}
	})
}

func TestOwnership(t *testing.T) {
	t.Run("lock_cancellation", func(t *testing.T) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, "_stack"), 0700); err != nil {
			t.Fatal(err)
		}
		first := &Backend{home: home}
		second := &Backend{home: home}
		release, err := first.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		_, err = second.lock(ctx)
		release()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second lock: %v", err)
		}
		release, err = second.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		release()
	})
}
