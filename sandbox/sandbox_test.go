package sandbox

import (
	"encoding/json"
	"testing"

	"github.com/cockroachdb/errors"
)

func TestNetwork(t *testing.T) {
	t.Run("policy", func(t *testing.T) {
		for name, network := range map[string]Network{
			"local_service": {Publish: []Port{{Guest: 80, Host: 8080}}},
			"private":       {},
			"vpn_service":   {Publish: []Port{{Guest: 80, Host: 8080, HostIP: "100.64.0.5"}}},
		} {
			t.Run(name, func(t *testing.T) {
				if err := network.Validate(); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
	t.Run("invalid", func(t *testing.T) {
		for name, network := range map[string]Network{
			"duplicate_guest_port": {Publish: []Port{{Guest: 80, Host: 8080}, {Guest: 80, Host: 8081}}},
			"duplicate_host_port":  {Publish: []Port{{Guest: 80, Host: 8080}, {Guest: 90, Host: 8080}}},
			"invalid_ip":           {Publish: []Port{{Guest: 80, Host: 8080, HostIP: "invalid"}}},
			"mapped_wildcard":      {Publish: []Port{{Guest: 80, Host: 8080, HostIP: "::ffff:0.0.0.0"}}},
			"wildcard_ip":          {Publish: []Port{{Guest: 80, Host: 8080, HostIP: "0.0.0.0"}}},
			"zero_guest_port":      {Publish: []Port{{Host: 8080}}},
			"zero_host_port":       {Publish: []Port{{Guest: 80}}},
		} {
			t.Run(name, func(t *testing.T) {
				if err := network.Validate(); !errors.Is(err, ErrInvalid) {
					t.Fatalf("got %v; want ErrInvalid", err)
				}
			})
		}
	})
	t.Run("omitted_network", func(t *testing.T) {
		var spec Spec
		if err := json.Unmarshal([]byte(`{"os":"ubuntu-24.04","vcpus":2,"memory_gb":4,"disk_gb":20}`), &spec); err != nil {
			t.Fatal(err)
		}
		if len(spec.Network.Publish) != 0 {
			t.Fatal("ports published implicitly")
		}
	})
}

func TestSpec(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		spec := DefaultSpec()
		if err := spec.Validate(); err != nil {
			t.Fatal(err)
		}
		if len(spec.Network.Publish) != 0 {
			t.Fatalf("default publishes a port: %+v", spec.Network)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		for name, change := range map[string]func(*Spec){
			"cpu":     func(s *Spec) { s.VCPUs = 0 },
			"disk":    func(s *Spec) { s.DiskGB = 0 },
			"memory":  func(s *Spec) { s.MemoryGB = 0 },
			"network": func(s *Spec) { s.Network.Publish = []Port{{}} },
			"os":      func(s *Spec) { s.OS = "" },
			"os_url":  func(s *Spec) { s.OS = "https://example.com/image" },
		} {
			t.Run(name, func(t *testing.T) {
				spec := DefaultSpec()
				change(&spec)
				if err := spec.Validate(); !errors.Is(err, ErrInvalid) {
					t.Fatalf("got %v; want ErrInvalid", err)
				}
			})
		}
	})
}
