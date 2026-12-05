package lima

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/DEADBA5E/stack/sandbox"
	"github.com/cockroachdb/errors"
)

type Backend struct {
	home    string
	limactl string
}

var _ sandbox.Backend = (*Backend)(nil)

func New(home string) (*Backend, error) {
	if runtime.GOOS != "darwin" {
		return nil, errors.Wrap(sandbox.ErrUnsupported, "Lima backend currently requires macOS with VZ")
	}
	if home == "" {
		return nil, errors.Wrap(sandbox.ErrInvalid, "dedicated Lima home is required")
	}
	path, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	bin, err := exec.LookPath("limactl")
	if err != nil {
		return nil, errors.Wrap(err, "install Lima")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	if len(entries) != 0 {
		marker, err := os.ReadFile(filepath.Join(path, ".stack"))
		if err != nil || string(marker) != "stack-lima-v1\n" {
			return nil, errors.Wrap(sandbox.ErrConflict, "Lima home is not owned by stack; use a new directory")
		}
	} else if err := os.WriteFile(filepath.Join(path, ".stack"), []byte("stack-lima-v1\n"), 0600); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(path, "_stack"), 0700); err != nil {
		return nil, err
	}
	return &Backend{home: path, limactl: bin}, nil
}

func (b *Backend) lock(ctx context.Context) (func(), error) {
	f, err := os.OpenFile(filepath.Join(b.home, "_stack", "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			f.Close()
			return nil, err
		}
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (b *Backend) command(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, b.limactl, append([]string{"--tty=false"}, args...)...)
	cmd.Dir = b.home
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "LIMA_") || strings.HasPrefix(key, "QEMU_") || strings.HasPrefix(key, "SSH") || strings.Contains(strings.ToLower(key), "proxy") {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env, "LIMA_HOME="+b.home)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if err != nil {
		return out, errors.Wrapf(err, "limactl %s: %s", args[0], strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (b *Backend) metadata(name string) string { return filepath.Join(b.home, "_stack", name+".json") }

func normalize(spec sandbox.Spec) sandbox.Spec {
	spec.Network.Publish = append([]sandbox.Port(nil), spec.Network.Publish...)
	for i := range spec.Network.Publish {
		if spec.Network.Publish[i].HostIP == "" {
			spec.Network.Publish[i].HostIP = "127.0.0.1"
		}
	}
	sort.Slice(spec.Network.Publish, func(i, j int) bool { return spec.Network.Publish[i].Guest < spec.Network.Publish[j].Guest })
	return spec
}

func (b *Backend) readSpec(name string) (sandbox.Spec, error) {
	var spec sandbox.Spec
	data, err := os.ReadFile(b.metadata(name))
	if os.IsNotExist(err) {
		return spec, sandbox.ErrNotFound
	}
	if err != nil {
		return spec, err
	}
	err = json.Unmarshal(data, &spec)
	return spec, err
}

func (b *Backend) instances(ctx context.Context) (map[string]sandbox.State, error) {
	out, err := b.command(ctx, "list", "--json")
	if err != nil {
		return nil, err
	}
	result := map[string]sandbox.State{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var item struct {
			Name   string
			Status string
		}
		if err := dec.Decode(&item); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		state := sandbox.Unknown
		switch item.Status {
		case "Running":
			state = sandbox.Running
		case "Stopped":
			state = sandbox.Stopped
		}
		result[item.Name] = state
	}
	return result, nil
}

func (b *Backend) inspect(ctx context.Context, name string) (sandbox.Instance, error) {
	spec, err := b.readSpec(name)
	if err != nil {
		return sandbox.Instance{}, err
	}
	instances, err := b.instances(ctx)
	if err != nil {
		return sandbox.Instance{}, err
	}
	state, exists := instances[name]
	if !exists {
		return sandbox.Instance{}, sandbox.ErrNotFound
	}
	return sandbox.Instance{Name: name, Spec: spec, State: state}, nil
}

func (b *Backend) Create(ctx context.Context, name string, spec sandbox.Spec) (sandbox.Instance, error) {
	if err := sandbox.ValidateName(name); err != nil {
		return sandbox.Instance{}, err
	}
	if err := spec.Validate(); err != nil {
		return sandbox.Instance{}, err
	}
	unlock, err := b.lock(ctx)
	if err != nil {
		return sandbox.Instance{}, err
	}
	defer unlock()
	existing, err := b.readSpec(name)
	if err == nil {
		if !reflect.DeepEqual(normalize(existing), normalize(spec)) {
			return sandbox.Instance{}, sandbox.ErrConflict
		}
		if vm, err := b.inspect(ctx, name); err == nil {
			return vm, nil
		} else if !errors.Is(err, sandbox.ErrNotFound) {
			return sandbox.Instance{}, err
		}
	} else if !errors.Is(err, sandbox.ErrNotFound) {
		return sandbox.Instance{}, err
	}
	config, err := render(spec)
	if err != nil {
		return sandbox.Instance{}, err
	}
	states, err := b.instances(ctx)
	if err != nil {
		return sandbox.Instance{}, err
	}
	if _, exists := states[name]; exists {
		return sandbox.Instance{}, errors.Wrap(sandbox.ErrConflict, "unowned instance")
	}
	data, err := json.Marshal(spec)
	if err != nil {
		return sandbox.Instance{}, err
	}
	if err := writeAtomic(b.metadata(name), data); err != nil {
		return sandbox.Instance{}, err
	}
	configPath := filepath.Join(b.home, "_stack", name+".yaml")
	if err := writeAtomic(configPath, config); err != nil {
		return sandbox.Instance{}, err
	}
	if _, err := b.command(ctx, "create", "--name="+name, configPath); err != nil {
		return sandbox.Instance{}, err
	}
	return b.inspect(ctx, name)
}

func (b *Backend) Inspect(ctx context.Context, name string) (sandbox.Instance, error) {
	if err := sandbox.ValidateName(name); err != nil {
		return sandbox.Instance{}, err
	}
	unlock, err := b.lock(ctx)
	if err != nil {
		return sandbox.Instance{}, err
	}
	defer unlock()
	return b.inspect(ctx, name)
}

func (b *Backend) List(ctx context.Context) ([]sandbox.Instance, error) {
	unlock, err := b.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	states, err := b.instances(ctx)
	if err != nil {
		return nil, err
	}
	result := []sandbox.Instance{}
	for name, state := range states {
		spec, err := b.readSpec(name)
		if errors.Is(err, sandbox.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		result = append(result, sandbox.Instance{Name: name, Spec: spec, State: state})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func (b *Backend) Start(ctx context.Context, name string) error {
	return b.transition(ctx, name, "start", sandbox.Running)
}
func (b *Backend) Stop(ctx context.Context, name string) error {
	return b.transition(ctx, name, "stop", sandbox.Stopped)
}
func (b *Backend) transition(ctx context.Context, name, action string, want sandbox.State) error {
	if err := sandbox.ValidateName(name); err != nil {
		return err
	}
	unlock, err := b.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	vm, err := b.inspect(ctx, name)
	if err != nil {
		return err
	}
	if vm.State == want {
		return nil
	}
	_, err = b.command(ctx, action, name)
	return err
}

func (b *Backend) Delete(ctx context.Context, name string) error {
	if err := sandbox.ValidateName(name); err != nil {
		return err
	}
	unlock, err := b.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := b.readSpec(name); errors.Is(err, sandbox.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	states, err := b.instances(ctx)
	if err != nil {
		return err
	}
	if _, exists := states[name]; exists {
		if _, err := b.command(ctx, "delete", "--force", name); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(b.home, "_stack", name+".yaml")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Remove(b.metadata(name))
}

func (b *Backend) Exec(ctx context.Context, name string, args ...string) (string, error) {
	if len(args) == 0 {
		return "", errors.Wrap(sandbox.ErrInvalid, "exec requires a command")
	}
	if err := sandbox.ValidateName(name); err != nil {
		return "", err
	}
	unlock, err := b.lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	vm, err := b.inspect(ctx, name)
	if err != nil {
		return "", err
	}
	if vm.State != sandbox.Running {
		return "", errors.Wrap(sandbox.ErrConflict, "VM is not running")
	}
	out, err := b.command(ctx, append([]string{"shell", "--workdir=/", name, "--"}, args...)...)
	return string(out), err
}

func render(spec sandbox.Spec) ([]byte, error) {
	if spec.OS != "ubuntu-24.04" {
		return nil, errors.Wrap(sandbox.ErrUnsupported, "OS catalog supports ubuntu-24.04")
	}
	arch, digest := "aarch64", "6a61b967ba4a27dd1966f835a67643073ed55c2860ce3dc1cb0517282e6b8bec"
	imageArch := "arm64"
	if runtime.GOARCH == "amd64" {
		arch, imageArch, digest = "x86_64", "amd64", "53fdde898feed8b027d94baa9cfe8229867f330a1d9c49dc7d84465ee7f229f7"
	} else if runtime.GOARCH != "arm64" {
		return nil, sandbox.ErrUnsupported
	}
	forwards := []map[string]any{}
	for _, p := range normalize(spec).Network.Publish {
		forwards = append(forwards, map[string]any{"guestIP": "127.0.0.1", "guestPort": p.Guest, "hostIP": p.HostIP, "hostPort": p.Host, "proto": "tcp", "static": true})
	}
	forwards = append(forwards, map[string]any{"guestIP": "0.0.0.0", "guestIPMustBeZero": false, "ignore": true, "proto": "any"})
	return json.MarshalIndent(map[string]any{
		"arch":              arch,
		"containerd":        map[string]any{"system": false, "user": false},
		"cpus":              spec.VCPUs,
		"disk":              fmt.Sprintf("%dB", uint64(spec.DiskGB)*1000000000),
		"images":            []map[string]any{{"arch": arch, "digest": "sha256:" + digest, "location": "https://cloud-images.ubuntu.com/releases/noble/release-20260518/ubuntu-24.04-server-cloudimg-" + imageArch + ".img"}},
		"memory":            fmt.Sprintf("%dMiB", (uint64(spec.MemoryGB)*1000000000+1048575)/1048576),
		"mounts":            []any{},
		"portForwards":      forwards,
		"propagateProxyEnv": false,
		"ssh":               map[string]any{"forwardAgent": false, "loadDotSSHPubKeys": false, "overVsock": true},
		"vmType":            "vz",
	}, "", "  ")
}

func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
