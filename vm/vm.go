package vm

import (
	"context"
	"net/netip"
	"regexp"

	"github.com/cockroachdb/errors"
)

var (
	ErrConflict    = errors.New("VM conflict")
	ErrInvalid     = errors.New("invalid VM configuration")
	ErrNotFound    = errors.New("VM not found")
	ErrUnsupported = errors.New("unsupported VM configuration")
	identifier     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	osIdentifier   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
)

type VM interface {
	Create(context.Context, string, Spec) (Instance, error)
	Delete(context.Context, string) error
	Exec(context.Context, string, ...string) (string, error)
	Inspect(context.Context, string) (Instance, error)
	List(context.Context) ([]Instance, error)
	Start(context.Context, string) error
	Stop(context.Context, string) error
}

type Instance struct {
	Name  string `json:"name"`
	Spec  Spec   `json:"spec"`
	State State  `json:"state"`
}

type Network struct {
	Publish []Port `json:"publish,omitempty"`
}

// ! TCP listeners default to host loopback. HostIP can select an existing host VPN address.
type Port struct {
	Guest  uint16 `json:"guest"`
	Host   uint16 `json:"host"`
	HostIP string `json:"host_ip,omitempty"`
}

// ! GB is decimal (1,000,000,000 bytes); disk is virtual capacity, not reserved host space.
type Spec struct {
	DiskGB   uint32  `json:"disk_gb"`
	MemoryGB uint32  `json:"memory_gb"`
	Network  Network `json:"network"`
	OS       string  `json:"os"`
	VCPUs    uint16  `json:"vcpus"`
}

type State string

const (
	Running State = "running"
	Stopped State = "stopped"
	Unknown State = "unknown"
)

func DefaultSpec() Spec {
	return Spec{
		DiskGB:   20,
		MemoryGB: 4,
		OS:       "ubuntu-24.04",
		VCPUs:    2,
	}
}

func ValidateName(name string) error {
	if !identifier.MatchString(name) {
		return errors.Wrap(ErrInvalid, "name must be 1–63 lowercase letters, digits or hyphens, starting with a letter or digit")
	}
	return nil
}

func (n Network) Validate() error {
	seen := make(map[uint16]bool, len(n.Publish))
	guestPorts := make(map[uint16]bool)
	for _, port := range n.Publish {
		if port.HostIP != "" {
			if ip, err := netip.ParseAddr(port.HostIP); err != nil || ip.Zone() != "" || (!ip.Unmap().IsLoopback() && !ip.Unmap().IsGlobalUnicast()) {
				return errors.Wrap(ErrInvalid, "host_ip must be a specific unicast IP address")
			}
		}
		if guestPorts[port.Guest] {
			return errors.Wrap(ErrInvalid, "each guest port may be published once")
		}
		guestPorts[port.Guest] = true
		if port.Guest == 0 || port.Host == 0 {
			return errors.Wrap(ErrInvalid, "network.publish ports must be between 1 and 65535")
		}
		if seen[port.Host] {
			return errors.Wrapf(ErrInvalid, "network.publish repeats host port %d", port.Host)
		}
		seen[port.Host] = true
	}
	return nil
}

func (s Spec) Validate() error {
	if s.VCPUs == 0 || s.MemoryGB == 0 || s.DiskGB == 0 {
		return errors.Wrap(ErrInvalid, "vcpus, memory_gb and disk_gb must be positive")
	}
	if !osIdentifier.MatchString(s.OS) {
		return errors.Wrap(ErrInvalid, "os must be a catalog identifier such as ubuntu-24.04")
	}
	return s.Network.Validate()
}
