<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://cdn.xport.dev/logo/xport_logo_w.png">
  <img alt="xPort logo" src="https://cdn.xport.dev/logo/xport_logo.png" height="60">
</picture>

# xPort Relay

*Developed and maintained by HostAtlas Technologies LLC, an Akyros Labs subsidiary.*

Bridges public HTTPS endpoints to local [xPort CLI](https://xport.dev)
clients. Zero-storage by design: content is relayed, never persisted.

The relay is the server half of the tunnel pair: the CLI opens a control
channel, registers a session, and stands ready on data connections; the
relay matches incoming public requests to those sessions and streams the
bytes both ways.

## Features

- WebSocket control plane (`/v1/control`): register, heartbeat, close
- Session registry with TTL expiry, random or reserved-free custom names
- HTTP/1.1-preamble data plane (`/v1/data` + public vhost routing)
- Constant-time bearer authentication on all client-facing routes
- Optional per-session password (HTTP Basic) on the public side
- OAuth mode with token introspection (hosted tier): identities and
  entitlements flow from the account server into the relay
- Hosted-tier name policy: anonymous clients get random names only,
  logged-in users claim custom names (per-plan limits), built-in +
  configurable blocked-word list, reserved names persist across
  restarts (`storage.names_file`)
- YAML configuration with environment overrides (`XPORT_RELAY_*`)
- Graceful shutdown, session reaping, structured logs (slog)

## Self-host quickstart

Build from source (Go 1.27+):

```bash
go build -o relay ./cmd/relay
```

Or run the pinned release image from GHCR (below) — there is
intentionally no `curl | sh` installer for server components.

Configure via `/etc/xport/relay.yaml` (see `config.example.yaml`; override
the directory with `XPORT_RELAY_CONFIG_DIR`) or entirely via environment
variables, then run:

```bash
cp config.example.yaml /etc/xport/relay.yaml
./relay
```

At minimum, set `auth.token` — without it the client-facing API is
unauthenticated. Put the relay behind a TLS-terminating proxy (or use the
built-in `tls.*` options) and point a wildcard DNS record at it that
matches `server.public_base`, e.g. `*.xport.sh`.

Stop with `Ctrl-C` or `SIGTERM` — the server shuts down gracefully.

## Docker

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR on
every release:

```bash
docker run -d --name xport-relay \
  -p 8080:8080 \
  -v "$PWD/relay.yaml:/etc/xport/relay.yaml:ro" \
  ghcr.io/xport-dev/xport-relay:latest
```

Images:
`ghcr.io/xport-dev/xport-relay:latest`,
`ghcr.io/xport-dev/xport-relay:<tag>`.

Configuration comes from the mounted `/etc/xport/relay.yaml` **or**
entirely from environment variables — no file needed. The most important
ones:

- `XPORT_RELAY_AUTH_TOKEN` — bearer token clients must present
- `XPORT_RELAY_SERVER_PUBLIC_BASE` — public URL template (`https://{name}.…`)
- `XPORT_RELAY_SERVER_HOST` / `XPORT_RELAY_SERVER_PORT` — listen address
- `XPORT_RELAY_LOGGING_LEVEL` — `debug`, `info`, `warn`, `error`

A [docker-compose.yml](docker-compose.yml) example is included for
convenience (also shows the gateway alongside).

## Protocol

The wire protocol is specified in
[xport-dev/xport-protocol](https://github.com/xport-dev/xport-protocol):
the relay serializes the incoming request, the client replays it to the
local target and returns the raw response bytes.

## Documentation

User and operator docs live at [docs.xport.dev](https://docs.xport.dev).

## Security

Please report vulnerabilities privately — see
[SECURITY.md](SECURITY.md) for contact and process.

## Release (maintainers)

Push a tag to publish:

```bash
git tag v0.1.0 && git push origin v0.1.0
```

`.github/workflows/release.yml` builds with GoReleaser, publishes a
GitHub release plus a multi-arch GHCR image, and uploads the binaries
and `version.json` to the `xport-relay-installer` R2 bucket — the
operator's own update channel for the hosted fleet (self-hosters use
the GH release or the image). Required GitHub secrets: `R2_ACCOUNT_ID`,
`R2_ACCESS_KEY`, `R2_SECRET_ACCESS_KEY`; variable: `R2_BASE_URL`
(public bucket URL). The GHCR image push uses `GITHUB_TOKEN`
automatically — no extra secret. A published version is immutable —
re-publishing the same tag fails on purpose.

## Test

```bash
go test ./...
```

## License

Business Source License 1.1 — source available.
Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
Self-hosting for yourself and your organization is permitted; offering a
competing hosted service to third parties is not. Each version converts
to the Apache License 2.0 four years after publication.
