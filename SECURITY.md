# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately — do **not** open a public issue.

Email: **akyroslabs@gmail.com**

Include:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- the version/commit of the relay you tested against.

## What to expect

- We acknowledge reports within 72 hours.
- We keep you informed while the issue is being investigated and fixed.
- Credit is given in the advisory unless you prefer otherwise.

## Scope

- The relay server in this repository (`xport.dev/relay`).
- The tunnel protocol as implemented here.

The CLI client is a separate repository
([xport-dev/xport-cli](https://github.com/xport-dev/xport-cli)); reports
that turn out to be client-side are forwarded there.

## Supported versions

Only the latest release receives security fixes. Update to the newest
version before reporting (`curl -fsSL https://install.xport.sh/install.sh | sh`).
