#!/bin/sh
# Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
#
# Xport Relay installer for Linux:
#
#   curl -fsSL https://install.xport.host/install.sh | sh
#
# Environment:
#   XPORT_RELAY_VERSION      tag to install, e.g. v0.1.0 (default: latest)
#   XPORT_RELAY_INSTALL_DIR  target directory (default: /usr/local/bin if
#                            writable, else ~/.local/bin)
#   XPORT_RELAY_BASE_URL     download root (default: https://install.xport.host)
set -eu

BASE_URL="${XPORT_RELAY_BASE_URL:-https://install.xport.host}"
VERSION="${XPORT_RELAY_VERSION:-latest}"
NAME="xport-relay"

say() { printf '%s\n' "$*"; }
fail() { printf '%s install: %s\n' "$NAME" "$*" >&2; exit 1; }

detect_arch() {
	case "$(uname -m)" in
		x86_64 | amd64) arch=amd64 ;;
		aarch64 | arm64) arch=arm64 ;;
		*) fail "unsupported architecture $(uname -m)" ;;
	esac
}

download() { # url file
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		fail "need curl or wget"
	fi
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		fail "need sha256sum or shasum to verify the download"
	fi
}

choose_dir() {
	if [ -n "${XPORT_RELAY_INSTALL_DIR:-}" ]; then
		dir="$XPORT_RELAY_INSTALL_DIR"
	elif [ -w /usr/local/bin ]; then
		dir=/usr/local/bin
	else
		dir="$HOME/.local/bin"
	fi
	mkdir -p "$dir"
}

main() {
	[ "$(uname -s)" = "Linux" ] || fail "only Linux binaries are published — build from source instead"
	detect_arch
	bin="$NAME-linux-$arch"
	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' EXIT INT TERM

	say "Downloading $NAME ($VERSION, linux/$arch)…"
	download "$BASE_URL/$VERSION/$bin" "$tmp/$NAME"
	download "$BASE_URL/$VERSION/checksums.txt" "$tmp/checksums.txt"

	want="$(awk -v n="$bin" '$2 == n { print $1 }' "$tmp/checksums.txt")"
	[ -n "$want" ] || fail "$bin is not listed in checksums.txt"
	got="$(sha256_of "$tmp/$NAME")"
	[ "$want" = "$got" ] || fail "checksum mismatch for $bin — refusing to install"

	choose_dir
	chmod 755 "$tmp/$NAME"
	mv "$tmp/$NAME" "$dir/$NAME"
	say "Installed $($dir/$NAME -version) to $dir/$NAME"

	case ":$PATH:" in
		*":$dir:"*) ;;
		*) say "Note: $dir is not on your PATH — add: export PATH=\"$dir:\$PATH\"" ;;
	esac
	say ""
	say "Next steps:"
	say "  cp config.example.yaml /etc/xport/relay.yaml   # edit to taste"
	say "  $NAME"
}
