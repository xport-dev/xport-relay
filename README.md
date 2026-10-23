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

## Install

On Linux, as root:

```bash
curl -fsSL https://install.xport.sh/install.sh | sh
```

The script detects the architecture (amd64/arm64), downloads the binary
from the R2 bucket, verifies its sha256 checksum and installs it to
`/usr/local/bin`. Updating is the same command — it always installs the
latest release. To pin a version: `XPORT_RELAY_VERSION=v0.1.0 sh -c
'curl -fsSL https://install.xport.sh/install.sh | sh'`.

## Release (maintainers)

Push a tag to publish:

```bash
git tag v0.1.0 && git push origin v0.1.0
```

`.github/workflows/release.yml` builds with GoReleaser and uploads the
binaries, `version.json` and `install.sh` to the `xport-relay-installer`
R2 bucket. Required GitHub secrets: `R2_ACCOUNT_ID`, `R2_ACCESS_KEY`,
`R2_SECRET_ACCESS_KEY`; variable: `R2_BASE_URL` (public bucket URL,
e.g. `https://install.xport.sh`). A published version is immutable —
re-publishing the same tag fails on purpose.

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
