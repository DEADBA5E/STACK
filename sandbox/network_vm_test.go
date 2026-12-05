package sandbox_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DEADBA5E/stack/sandbox"
	"github.com/DEADBA5E/stack/sandbox/lima"
)

func freePort(t *testing.T, ip string) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return uint16(port)
}

func serveGuest(t *testing.T, ctx context.Context, f *lima.Backend, port uint16, bind string) {
	t.Helper()
	args := []string{"sudo", "systemd-run", "--collect", "--unit=stack-http-" + strconv.Itoa(int(port)), "python3", "-m", "http.server", strconv.Itoa(int(port)), "--bind", bind, "--directory", "/var/tmp"}
	if _, err := f.Exec(ctx, "acceptance", args...); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		out, err := f.Exec(ctx, "acceptance", "curl", "--noproxy", "*", "--max-time", "2", "-fsS", fmt.Sprintf("http://127.0.0.1:%d/stack-network", port))
		return err == nil && out == "stack-network"
	})
}

func waitFor(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("condition did not become ready within 20 seconds")
}

func hostHTTP(ip string, port uint16) bool {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil}}
	resp, err := client.Get("http://" + net.JoinHostPort(ip, strconv.Itoa(int(port))) + "/stack-network")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return err == nil && resp.StatusCode == http.StatusOK && string(body) == "stack-network"
}

func requireClosed(t *testing.T, ip string, port uint16) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(int(port))), 2*time.Second)
	if err == nil {
		conn.Close()
		t.Fatalf("unexpected listener on %s:%d", ip, port)
	}
}

func TestVMNetwork(t *testing.T) {
	if testing.Short() {
		t.Skip("real VM acceptance tests")
	}
	t.Run("explicit_ingress", func(t *testing.T) {
		f := newVMFixture(t)
		ctx := vmContext(t)
		selectedIP := os.Getenv("STACK_TEST_VPN_IP")
		if selectedIP == "" {
			selectedIP = "127.0.0.2"
		}
		localhostPort, selectedPort := freePort(t, "127.0.0.1"), freePort(t, selectedIP)
		spec := sandbox.DefaultSpec()
		spec.Network.Publish = []sandbox.Port{{Guest: 8080, Host: localhostPort}, {Guest: 8082, Host: selectedPort, HostIP: selectedIP}}
		requireVM(t, ctx, f, spec)
		for range 2 {
			if err := f.Start(ctx, "acceptance"); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Exec(ctx, "acceptance", "sh", "-c", "printf stack-network > /var/tmp/stack-network"); err != nil {
				t.Fatal(err)
			}
			for _, port := range []uint16{8080, 8081, 8082} {
				serveGuest(t, ctx, f, port, "0.0.0.0")
			}
			serveGuest(t, ctx, f, 8083, "127.0.0.1")
			waitFor(t, func() bool { return hostHTTP("127.0.0.1", localhostPort) })
			waitFor(t, func() bool { return hostHTTP(selectedIP, selectedPort) })
			requireClosed(t, "127.0.0.1", selectedPort)
			requireClosed(t, selectedIP, localhostPort)
			requireClosed(t, "127.0.0.1", 8081)
			requireClosed(t, "127.0.0.1", 8083)
			if _, err := f.Exec(ctx, "acceptance", "curl", "--noproxy", "*", "--max-time", "20", "-fsS", "https://example.com"); err != nil {
				t.Fatalf("outbound HTTPS/DNS: %v", err)
			}
			addresses, err := net.InterfaceAddrs()
			if err != nil {
				t.Fatal(err)
			}
			for _, address := range addresses {
				ip, _, err := net.ParseCIDR(address.String())
				if err == nil && ip.To4() != nil && !ip.IsLoopback() {
					requireClosed(t, ip.String(), localhostPort)
				}
			}
			if err := f.Stop(ctx, "acceptance"); err != nil {
				t.Fatal(err)
			}
			requireClosed(t, "127.0.0.1", localhostPort)
			requireClosed(t, selectedIP, selectedPort)
		}
	})
	t.Run("default_no_ingress", func(t *testing.T) {
		f := newVMFixture(t)
		ctx := vmContext(t)
		requireVM(t, ctx, f, sandbox.DefaultSpec())
		if err := f.Start(ctx, "acceptance"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Exec(ctx, "acceptance", "sh", "-c", "printf stack-network > /var/tmp/stack-network"); err != nil {
			t.Fatal(err)
		}
		serveGuest(t, ctx, f, 8081, "0.0.0.0")
		serveGuest(t, ctx, f, 8083, "127.0.0.1")
		requireClosed(t, "127.0.0.1", 8081)
		requireClosed(t, "127.0.0.1", 8083)
		out, err := f.Exec(ctx, "acceptance", "getconf", "_NPROCESSORS_ONLN")
		if err != nil || strings.TrimSpace(out) != "2" {
			t.Fatalf("guest CPUs: %q %v", out, err)
		}
		out, err = f.Exec(ctx, "acceptance", "lsblk", "-b", "-d", "-n", "-o", "SIZE", "/dev/vda")
		if err != nil || strings.TrimSpace(out) != "20000000000" {
			t.Fatalf("guest disk bytes: %q %v", out, err)
		}
		out, err = f.Exec(ctx, "acceptance", "awk", "/MemTotal/ {print $2}", "/proc/meminfo")
		if err != nil {
			t.Fatal(err)
		}
		memoryKB, err := strconv.ParseUint(strings.TrimSpace(out), 10, 64)
		if err != nil || memoryKB*1024 < 3744000000 || memoryKB*1024 > 3815*1048576 {
			t.Fatalf("guest RAM outside allocated size minus OS overhead: %q %v", out, err)
		}
		out, err = f.Exec(ctx, "acceptance", "sh", "-c", ". /etc/os-release; printf '%s %s' \"$ID\" \"$VERSION_ID\"")
		if err != nil || out != "ubuntu 24.04" {
			t.Fatalf("guest OS: %q %v", out, err)
		}
	})
}
