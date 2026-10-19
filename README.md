# Xport Relay

Bridges public HTTPS endpoints to local [Xport](https://github.com/xport-dev/xport-cli)
clients. Zero-storage by design: content is relayed, never persisted.

## Status

Early development. Implemented so far:

- HTTP server with graceful shutdown
- Public `GET /healthz` endpoint
- Bearer-token authentication for client-facing routes
- YAML configuration with environment overrides

The tunnel data plane (registering tunnels, streaming traffic) is next
(see `../FEATURELIST.md`).

## Build

```bash
go build -o relay ./cmd/relay
```

## Run

```bash
cp config.example.yaml /etc/xport/relay.yaml   # or use env vars
./relay
```

Stop with `Ctrl-C` or `SIGTERM` — the server shuts down gracefully.

## Configuration

Configuration file: `/etc/xport/relay.yaml` (override the directory with
`XPORT_RELAY_CONFIG_DIR`). Every option also works as an environment
variable, e.g. `XPORT_RELAY_SERVER_PORT` or `XPORT_RELAY_AUTH_TOKEN`.

## Test

```bash
go test ./...
```

## License

Business Source License 1.1 — source available.
Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
Each version converts to the GNU GPL v3.0 or later four years after publication.
