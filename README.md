# stack

## Demo topology

Three [go-linux](https://github.com/goccy/go-linux) machines on one network, each
running a Go HTTP service on port 8080:

- `gateway` is an OIDC provider (client credentials grant), a secrets API at
  `/v1/secrets`, and a proxy on port 8081 that injects secrets into upstream requests.
  It stores everything in SQLite under `<data>/gateway`. Secrets and the token
  signing key are encrypted with versioned AES-256-GCM keys, which are themselves
  encrypted by a master key kept on the host in `<data>/master.key` and never mounted
  into the machine. Rotate with `POST /v1/keys/rotate`, re-encrypt existing data with
  `POST /v1/keys/rewrap`, then `DELETE /v1/keys/{version}` once a version is unused.
- `saas` is a demo API that requires an API key.
- `app` holds only its OAuth client credentials. It reaches `saas` through the
  gateway proxy, which adds the key; calling `saas` directly gets a 401.

```sh
go run ./cmd/demo -app 127.0.0.1:18080 -gateway 127.0.0.1:18082 -data ./demo-state
curl http://127.0.0.1:18080/widgets          # through the proxy: 200
curl http://127.0.0.1:18080/widgets/direct   # without the key: 401
open http://127.0.0.1:18082/docs             # gateway API
```

Without `-data`, the gateway database lives in a temporary directory removed on exit.
