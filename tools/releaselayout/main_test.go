// Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) (dist string) {
	t.Helper()
	dist = t.TempDir()
	write := func(p, body string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dist, "metadata.json"), `{"project_name":"xport-relay","tag":"v0.1.0","date":"2026-10-20T12:00:00.5+02:00"}`)
	write(filepath.Join(dist, "build_amd64", "xport-relay"), "AMD64")
	write(filepath.Join(dist, "build_arm64", "xport-relay"), "ARM64")
	write(filepath.Join(dist, "checksums.txt"), "sums")
	write(filepath.Join(dist, "artifacts.json"), `[
		{"name":"xport-relay","path":"`+filepath.ToSlash(filepath.Join(dist, "build_amd64", "xport-relay"))+`","type":"Binary","goos":"linux","goarch":"amd64"},
		{"name":"xport-relay-linux-amd64","path":"`+filepath.ToSlash(filepath.Join(dist, "build_amd64", "xport-relay"))+`","type":"Binary","goos":"linux","goarch":"amd64"},
		{"name":"xport-relay-linux-arm64","path":"`+filepath.ToSlash(filepath.Join(dist, "build_arm64", "xport-relay"))+`","type":"Binary","goos":"linux","goarch":"arm64"},
		{"name":"checksums.txt","path":"`+filepath.ToSlash(filepath.Join(dist, "checksums.txt"))+`","type":"Checksum"}
	]`)
	return dist
}

func TestLayout(t *testing.T) {
	dist := fixture(t)
	out := filepath.Join(t.TempDir(), "publish")
	if err := run([]string{"-dist", dist, "-out", out, "-base", "https://cdn.test/"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"version.json",
		"v0.1.0/xport-relay-linux-amd64", "v0.1.0/xport-relay-linux-arm64", "v0.1.0/checksums.txt",
		"latest/xport-relay-linux-amd64", "latest/xport-relay-linux-arm64", "latest/checksums.txt"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(out, "latest", "xport-relay-linux-arm64")); string(b) != "ARM64" {
		t.Errorf("arm64 binary content = %q", b)
	}
	if _, err := os.Stat(filepath.Join(out, "latest", "xport-relay")); err == nil {
		t.Error("the unrenamed build binary must not be published")
	}
	var m manifest
	raw, _ := os.ReadFile(filepath.Join(out, "version.json"))
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Version != "v0.1.0" || m.Name != "xport-relay" || m.ReleasedAt.Second() != 0 || m.ReleasedAt.Nanosecond() != 0 {
		t.Errorf("manifest header = %+v", m)
	}
	if m.Platforms["linux/amd64"] != "https://cdn.test/v0.1.0/xport-relay-linux-amd64" ||
		m.Platforms["linux/arm64"] != "https://cdn.test/v0.1.0/xport-relay-linux-arm64" ||
		m.Latest["linux/amd64"] != "https://cdn.test/latest/xport-relay-linux-amd64" ||
		m.Latest["checksums"] != "https://cdn.test/latest/checksums.txt" {
		t.Errorf("urls = %+v", m)
	}
}

func TestLayoutErrors(t *testing.T) {
	dist := fixture(t)
	if err := run([]string{"-dist", dist, "-out", t.TempDir()}); err != nil {
		// Sanity: the happy path must keep working without -scripts.
		t.Fatalf("fixture layout failed: %v", err)
	}
	bare := t.TempDir()
	if err := os.WriteFile(filepath.Join(bare, "metadata.json"), []byte(`{"project_name":"x","tag":"v0","date":"2026-10-20T12:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-dist", bare, "-out", t.TempDir()}); err == nil {
		t.Error("missing artifacts.json must fail")
	}
	if err := run([]string{"-dist", t.TempDir()}); err == nil {
		t.Error("missing metadata must fail")
	}
	if err := run([]string{"-nope"}); err == nil {
		t.Error("bad flag must fail")
	}
}
