# Contributing

Thanks for your interest in the xPort relay.

## Ground rules

- The relay is source available under the Business Source License 1.1 —
  by contributing you agree your contribution is licensed under the same
  terms.
- Keep files focused; Go files stay under ~300 lines.
- Match the existing style: small packages, doc comments on exported
  symbols, `slog` for logging, table tests where they read well.

## Development

```bash
go build ./...
go vet ./...
go test ./...
```

Tests must pass with the race detector (`go test -race ./...`) before a
pull request is merged; CI enforces the same.

## Pull requests

1. Fork and branch from `main`.
2. Run `gofmt` on your changes.
3. Describe the change and its motivation in the PR; link any related
   issue.

## Reporting issues

Use the issue templates for bugs and feature requests. For security
issues, see [SECURITY.md](SECURITY.md) — please do not file those
publicly.
