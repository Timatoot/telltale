//go:build integration

// Package dynamicfixture builds local-only images for the dynamic integration tests.
package dynamicfixture

import (
	"context"
	"crypto/rand"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/sandbox"
)

// Build copies only the synthetic server and stdio peer into the fixture image.
func Build(t *testing.T, suite, mode string) string {
	t.Helper()
	return build(t, suite, mode, "docker.io/library/python:3.12-alpine", ".", "server.py", "fastmcp.py", "")
}

// BuildNode installs the local stdio test double at the SDK import path so
// the same suite source can be analyzed statically and executed offline.
func BuildNode(t *testing.T, suite, mode string) string {
	t.Helper()
	const installPeer = "COPY --chmod=0444 mcp_stdio.mjs /app/node_modules/@modelcontextprotocol/sdk/server/mcp.js\n" +
		"COPY --chmod=0444 package.json /app/node_modules/@modelcontextprotocol/sdk/package.json\n"
	return build(t, suite, mode, "docker.io/library/node:22-alpine", "node", "server.mjs", "mcp_stdio.mjs", installPeer)
}

func build(t *testing.T, suite, mode, parentImage, subdir, server, peer, installPeer string) string {
	t.Helper()
	_, err := (sandbox.ContainerRuntime{Image: parentImage}).Preflight(t.Context())
	if err != nil {
		t.Fatalf("fixture image requires local rootless Podman and preloaded %s: %v", parentImage, err)
	}

	dir := t.TempDir()
	src := os.DirFS(filepath.Join("../../testdata/fixtures/dynamic", subdir))
	for dest, source := range map[string]string{server: suite + "/" + server, peer: peer} {
		data, err := fs.ReadFile(src, source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, dest), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if installPeer != "" {
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"type":"module"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tag := "localhost/telltale-dynamic-" + strings.ToLower(rand.Text())
	recipe := "FROM " + parentImage + "\nCOPY --chmod=0444 " + server + " " + peer + " /app/\n" + installPeer + "ENV FIXTURE_MODE=" + mode + "\nLABEL telltale.fixture=" + tag + "\n"
	if err := os.WriteFile(filepath.Join(dir, "Containerfile"), []byte(recipe), 0o600); err != nil {
		t.Fatal(err)
	}
	podman := func(ctx context.Context, args ...string) error {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "podman", args...) //nolint:gosec // Fixed commands and local test-owned tags and paths.
		cmd.Env = []string{"LANG=C.UTF-8"}
		for _, key := range []string{"PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if msg := strings.TrimSpace(string(out)); msg != "" {
				return fmt.Errorf("%w: %s", err, msg)
			}
			return err
		}
		return nil
	}
	if err := podman(t.Context(), "build", "--layers=false", "--no-cache", "--network=none", "--pull=never", "--tag", tag, dir); err != nil {
		t.Fatalf("building %s/%s: %v", suite, mode, err)
	}
	t.Cleanup(func() {
		if err := podman(context.Background(), "rmi", "--", tag); err != nil {
			t.Errorf("remove fixture image: %v", err)
		}
	})
	return tag
}
