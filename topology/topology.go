package topology

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
	linux "github.com/goccy/go-linux"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const (
	GatewayURL = "http://gateway:8080"
	SaasSecret = "saas-api-key"
)

var services = []string{"app", "gateway", "saas"}

type Options struct {
	DataDir string
	Logs    io.Writer
}

type Topology struct {
	AdminSecret string
	AppSecret   string
	Network     *linux.Network
	bin         string
	data        string
	dirs        []*linux.HostDir
	logs        io.Writer
	machines    map[string]*linux.Machine
	tempData    bool
}

func Start(ctx context.Context, opts Options) (*Topology, error) {
	t := &Topology{Network: &linux.Network{}, data: opts.DataDir, logs: opts.Logs, machines: map[string]*linux.Machine{}}
	if t.logs == nil {
		t.logs = io.Discard
	}
	if err := t.start(ctx); err != nil {
		return nil, errors.CombineErrors(err, t.Close())
	}
	return t, nil
}

func (t *Topology) start(ctx context.Context) error {
	var err error
	if t.bin, err = os.MkdirTemp("", "topology-bin"); err != nil {
		return errors.Wrap(err, "topology: bin dir")
	}
	if t.data == "" {
		if t.data, err = os.MkdirTemp("", "topology-data"); err != nil {
			return errors.Wrap(err, "topology: data dir")
		}
		t.tempData = true
	}
	if err := os.MkdirAll(filepath.Join(t.data, "gateway"), 0o700); err != nil {
		return errors.Wrap(err, "topology: data dir")
	}
	masterKey, err := loadMasterKey(filepath.Join(t.data, "master.key"))
	if err != nil {
		return err
	}
	for _, name := range services {
		if err := build(ctx, name, filepath.Join(t.bin, name)); err != nil {
			return err
		}
	}
	bin, err := t.open(t.bin)
	if err != nil {
		return err
	}
	data, err := t.open(filepath.Join(t.data, "gateway"))
	if err != nil {
		return err
	}
	if t.AdminSecret, err = randomSecret(); err != nil {
		return err
	}
	if t.AppSecret, err = randomSecret(); err != nil {
		return err
	}
	gateway := []linux.Mount{{FS: bin, Path: "/srv", ReadOnly: true}, {FS: data, Path: "/data"}}
	if err := t.boot(ctx, "gateway", gateway, []string{"GATEWAY_ADMIN_SECRET=" + t.AdminSecret, "GATEWAY_MASTER_KEY=" + masterKey}, "-db", "/data/gateway.db"); err != nil {
		return err
	}
	if err := t.machines["gateway"].WaitFor(ctx, "tcp", "127.0.0.1:8081"); err != nil {
		return errors.Wrap(err, "topology: wait for gateway proxy")
	}
	key, err := t.seed(ctx)
	if err != nil {
		return err
	}
	readOnly := []linux.Mount{{FS: bin, Path: "/srv", ReadOnly: true}}
	if err := t.boot(ctx, "saas", readOnly, []string{"SAAS_API_KEY=" + key}); err != nil {
		return err
	}
	return t.boot(ctx, "app", readOnly, []string{"CLIENT_ID=app", "CLIENT_SECRET=" + t.AppSecret})
}

func (t *Topology) open(path string) (*linux.HostDir, error) {
	dir, err := linux.OpenHostDir(path)
	if err != nil {
		return nil, errors.Wrapf(err, "topology: open %s", path)
	}
	t.dirs = append(t.dirs, dir)
	return dir, nil
}

func (t *Topology) boot(ctx context.Context, name string, mounts []linux.Mount, env []string, args ...string) error {
	m, err := linux.New(linux.Config{Mounts: mounts, Network: linux.NetworkConfig{Join: t.Network, Name: name}})
	if err != nil {
		return errors.Wrapf(err, "topology: boot %s", name)
	}
	t.machines[name] = m
	cmd := m.Command("/srv/"+name, args...)
	cmd.Env = env
	cmd.Stdout = prefixed(t.logs, name)
	cmd.Stderr = prefixed(t.logs, name)
	if err := cmd.Start(ctx); err != nil {
		return errors.Wrapf(err, "topology: start %s", name)
	}
	return errors.Wrapf(m.WaitFor(ctx, "tcp", "127.0.0.1:8080"), "topology: wait for %s", name)
}

func (t *Topology) seed(ctx context.Context) (string, error) {
	admin := t.Admin(ctx)
	var secret secrets.Secret
	err := call(ctx, admin, http.MethodGet, GatewayURL+"/v1/secrets/"+SaasSecret, nil, &secret)
	if errors.Is(err, errNotFound) {
		err = t.createSaasSecret(ctx, admin, &secret)
	}
	if err != nil {
		return "", errors.Wrap(err, "topology: seed saas key")
	}
	in := secrets.PutClientIn{Scopes: []string{secrets.ScopeProxy}, Secret: t.AppSecret}
	if err := call(ctx, admin, http.MethodPut, GatewayURL+"/v1/clients/app", in, nil); err != nil {
		return "", errors.Wrap(err, "topology: seed app client")
	}
	return secret.Value, nil
}

func (t *Topology) createSaasSecret(ctx context.Context, admin *http.Client, out *secrets.Secret) error {
	key, err := randomSecret()
	if err != nil {
		return err
	}
	in := secrets.PutSecretIn{Inject: &secrets.Inject{Clients: []string{"app"}, Format: "Bearer %s", Header: "Authorization", Host: "saas:8080"}, Value: key}
	return call(ctx, admin, http.MethodPut, GatewayURL+"/v1/secrets/"+SaasSecret, in, out)
}

func (t *Topology) Client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return t.Network.Dial(ctx, network, address)
		},
	}}
}

func (t *Topology) Credentials(id, secret string, scopes ...string) clientcredentials.Config {
	return clientcredentials.Config{ClientID: id, ClientSecret: secret, Scopes: scopes, TokenURL: GatewayURL + "/oauth/token"}
}

func (t *Topology) Admin(ctx context.Context) *http.Client {
	config := t.Credentials("admin", t.AdminSecret, secrets.ScopeClients, secrets.ScopeKeys, secrets.ScopeSecrets)
	return config.Client(context.WithValue(ctx, oauth2.HTTPClient, t.Client()))
}

func (t *Topology) Machine(name string) *linux.Machine {
	return t.machines[name]
}

func (t *Topology) Close() error {
	var err error
	for _, name := range services {
		if m := t.machines[name]; m != nil {
			err = errors.CombineErrors(err, m.Close())
		}
	}
	for _, dir := range t.dirs {
		err = errors.CombineErrors(err, dir.Close())
	}
	if t.bin != "" {
		err = errors.CombineErrors(err, os.RemoveAll(t.bin))
	}
	if t.tempData {
		err = errors.CombineErrors(err, os.RemoveAll(t.data))
	}
	return err
}

var errNotFound = errors.New("topology: not found")

func call(ctx context.Context, client *http.Client, method, url string, in, out any) error {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return errors.Wrap(err, "topology: encode")
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return errors.Wrap(err, "topology: request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.Wrapf(err, "topology: %s %s", method, url)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode >= 300:
		msg, _ := io.ReadAll(resp.Body)
		return errors.Newf("topology: %s %s: %s %s", method, url, resp.Status, msg)
	case out == nil:
		return nil
	}
	return errors.Wrap(json.NewDecoder(resp.Body).Decode(out), "topology: decode")
}

func loadMasterKey(path string) (string, error) {
	key, err := os.ReadFile(path)
	if err == nil {
		return string(bytes.TrimSpace(key)), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", errors.Wrap(err, "topology: read master key")
	}
	created, err := kms.NewMasterKey()
	if err != nil {
		return "", err
	}
	return created, errors.Wrap(os.WriteFile(path, []byte(created+"\n"), 0o600), "topology: write master key")
}

func randomSecret() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", errors.Wrap(err, "topology: random secret")
	}
	return fmt.Sprintf("%x", b), nil
}

func build(ctx context.Context, name, out string) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-o", out, "github.com/DEADBA5E/stack/cmd/"+name)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		return errors.Wrapf(err, "topology: build %s: %s", name, output)
	}
	return nil
}

type prefixWriter struct {
	prefix string
	w      io.Writer
}

func prefixed(w io.Writer, name string) io.Writer {
	return &prefixWriter{prefix: name + " | ", w: w}
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	for line := range bytes.Lines(b) {
		if _, err := io.WriteString(p.w, p.prefix+string(line)); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}
