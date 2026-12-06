# stack

A small Go library for local VMs. The Lima backend currently supports macOS VZ,
Ubuntu 24.04, and the host's ARM64 or x86-64 architecture.

```go
backend, err := lima.New("/absolute/path/to/dedicated-lima-home")
// Handle err.
spec := vm.DefaultSpec()
spec.Network.Publish = []vm.Port{{Guest: 80, Host: 8080}}
instance, err := backend.Create(ctx, "dev", spec)
// Handle err, then backend.Start(ctx, instance.Name).
```

Install Lima (`brew install lima`). Use a new, dedicated directory; the backend
refuses to adopt an existing unmanaged Lima home. It never manages `~/.lima` VMs.
Images are downloaded on the host and checked against pinned SHA-256 digests.

## Resources and networking

```json
{
  "disk_gb": 20,
  "memory_gb": 4,
  "network": {
    "publish": [{"guest": 80, "host": 8080}]
  },
  "os": "ubuntu-24.04",
  "vcpus": 2
}
```

Resources are positive integers. GB is decimal; RAM is rounded up to VZ's MiB
allocation granularity. Disk is virtual capacity, not reserved host space.
Unknown OS names return `ErrUnsupported`.

The VM can use the internet through Lima's normal outbound networking. By default
no application ports are forwarded to the host. Published ports are TCP and bind
to `127.0.0.1` unless an explicit `host_ip` is given. Lima's management SSH remains
local. Host mounts, host SSH-agent forwarding and containerd are disabled.

To allow VPN users to connect, run the VPN on the host and publish on its IP:

```json
{"guest": 80, "host": 8080, "host_ip": "100.64.0.5"}
```

That address must belong to the host. VPN ACLs govern which peers can connect.
No guest VPN credentials, network profiles, or internet-egress firewall are needed.
Wildcard listener addresses are rejected; exposure requires a specific host IP.
Each guest port can be published once. The backend does not promise guest-to-host
or outbound isolation, nor configure public router forwarding.

## Lifecycle

`vm.VM` provides create, inspect, list, start, stop, delete and exec. Create returns a
stopped VM. Repeating a name/spec returns the existing VM; changing its spec
returns `ErrConflict`. Empty lists, omitted localhost IPs and reordered ports are
compared canonically. Inspect reports the originally supplied spec.

Start waits for Lima readiness. Start/stop are idempotent for existing VMs;
missing VMs return `ErrNotFound`. Stop preserves data. Delete removes the VM and
disk, including when running, and succeeds if absent. List returns only owned VMs
sorted by name. `Exec` runs a command in a running guest without host-shell
interpolation. Other operations serialize across processes sharing a home; a
running `Exec` does not hold the lock, so a concurrent stop or delete ends it.

Cancellation returns a context error; inspect before retrying because operations
may already have taken effect. Creation records ownership before invoking Lima
so interrupted creation can be deleted by name. Keep resizing, snapshots,
multiple publications of one guest port and guest VPN management out of v1.

## Prior art

[Compose networks](https://docs.docker.com/reference/compose-file/networks/) and
[published ports](https://docs.docker.com/reference/compose-file/services/) separate
network attachments from inbound exposure. We use explicit port mappings and
`host_ip`, without Compose's driver/IPAM options. Compose `internal: true` is for
external connectivity isolation; it is unnecessary for the chosen behavior.
[Lima forwarding rules](https://lima-vm.io/docs/config/port/) implement publications
followed by a catch-all ignore rule to prevent automatic forwarding.

## Checks

```sh
go tool god fix
go tool god vet
go tool god test
go tool god contract check
STACK_VM_TEST=1 go test ./vm -run '^TestVM' -v -timeout 30m
```

VM tests opt in because they download an image and boot real guests. Each fixture
creates a separate temporary Lima home and deletes its VMs with a fresh cleanup
context. Tests cover lifecycle, creation errors, cancellation, disk persistence
and deletion, default-denied inbound exposure, outbound HTTPS/DNS, selected-IP
binding, restart and closing listeners on stop. Guest services are checked before
asserting they cannot be reached through unpublished host ports.

Set `STACK_TEST_VPN_IP` to an IP assigned to the host VPN to test that binding;
otherwise the selected-address test uses a second loopback IP. This checks host
listeners, not VPN peer authentication or a remote device's routing/ACLs.
