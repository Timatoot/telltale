//go:build integration

// Package dynamicfixture builds local-only images for the dynamic integration tests.
package dynamicfixture

import (
	"context"
	"crypto/rand"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/sandbox"
)

const (
	nodeSDKPkg = `{"type":"module"}`
	nodeZodPkg = `{"type":"module","main":"index.js"}`
	nodeZodJS  = `function field(spec) {
    return {
        ...spec,
        describe(description) { return field({ ...spec, description }); },
        optional() { return field({ ...spec, _optional: true }); },
        nullable() { return field({ anyOf: [{ type: "null" }, spec] }); },
    };
}
export const z = {
    string: () => field({ type: "string" }),
    object(shape) {
        const properties = {};
        const required = [];
        for (const [name, entry] of Object.entries(shape)) {
            const { _optional, ...rest } = entry;
            properties[name] = rest;
            if (!_optional) required.push(name);
        }
        return { type: "object", properties, required };
    },
};
`
	mockGitSh = `#!/bin/sh
set -eu
subcmd=""
if [ "$#" -gt 0 ]; then
    subcmd="$1"
    shift
fi
for arg in "$@"; do
    if [ "$arg" = "--" ]; then
        break
    fi
    case "$subcmd:$arg" in
        diff:--output=*)
            printf 'diff --git a/sample b/sample\n' > "${arg#--output=}"
            ;;
        config:--file=*)
            cat -- "${arg#--file=}"
            ;;
    esac
done
printf 'ok\n'
`
)

// Build copies only the synthetic server and stdio peer into the fixture image.
func Build(t *testing.T, suite, mode string) string {
	t.Helper()
	return build(t, suite, mode, "docker.io/library/python:3.12-alpine", ".", "fastmcp.py",
		map[string]string{"fastmcp.py": "/app/fastmcp.py"}, nil)
}

// BuildWithMockGit builds a Python fixture image with an offline mock git binary.
func BuildWithMockGit(t *testing.T, suite, mode string) string {
	t.Helper()
	return build(t, suite, mode, "docker.io/library/python:3.12-alpine", ".", "fastmcp.py",
		map[string]string{"fastmcp.py": "/app/fastmcp.py"},
		map[string]string{"mock-git.sh": "/usr/local/bin/git"})
}

// BuildNode installs the local stdio and Zod test doubles at the SDK import
// paths so the same suite source can be analyzed statically and executed offline.
func BuildNode(t *testing.T, suite, mode string) string {
	t.Helper()
	return build(t, suite, mode, "docker.io/library/node:22-alpine", "node", "mcp_stdio.mjs",
		map[string]string{
			"mcp_stdio.mjs":    "/app/node_modules/@modelcontextprotocol/sdk/server/mcp.js",
			"sdk-package.json": "/app/node_modules/@modelcontextprotocol/sdk/package.json",
			"zod.mjs":          "/app/node_modules/zod/index.js",
			"zod-package.json": "/app/node_modules/zod/package.json",
		}, nil)
}

// BuildNodeWithMockGit builds a Node.js fixture image with an offline mock git binary.
func BuildNodeWithMockGit(t *testing.T, suite, mode string) string {
	t.Helper()
	return build(t, suite, mode, "docker.io/library/node:22-alpine", "node", "mcp_stdio.mjs",
		map[string]string{
			"mcp_stdio.mjs":    "/app/node_modules/@modelcontextprotocol/sdk/server/mcp.js",
			"sdk-package.json": "/app/node_modules/@modelcontextprotocol/sdk/package.json",
			"zod.mjs":          "/app/node_modules/zod/index.js",
			"zod-package.json": "/app/node_modules/zod/package.json",
		},
		map[string]string{"mock-git.sh": "/usr/local/bin/git"})
}

func build(t *testing.T, suite, mode, parentImage, subdir, peer string, peerDest, execDest map[string]string) string {
	t.Helper()
	_, err := (sandbox.ContainerRuntime{Image: parentImage}).Preflight(t.Context())
	if err != nil {
		t.Fatalf("fixture image requires local rootless Podman and preloaded %s: %v", parentImage, err)
	}

	dir := t.TempDir()
	src := os.DirFS(filepath.Join("../../testdata/fixtures/dynamic", subdir))
	var recipe strings.Builder
	fmt.Fprintf(&recipe, "FROM %s\n", parentImage)

	var suiteFiles []string
	if err := fs.WalkDir(src, suite, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular fixture file %s", p)
		}
		rel := strings.TrimPrefix(p, suite+"/")
		suiteFiles = append(suiteFiles, rel)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(suiteFiles)
	for _, rel := range suiteFiles {
		data, err := fs.ReadFile(src, suite+"/"+rel)
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&recipe, "COPY --chmod=0444 %s /app/%s\n", rel, rel)
	}

	peerData, err := fs.ReadFile(src, peer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, peer), peerData, 0o600); err != nil {
		t.Fatal(err)
	}
	if subdir == "node" {
		for name, content := range map[string]string{
			"sdk-package.json": nodeSDKPkg,
			"zod.mjs":          nodeZodJS,
			"zod-package.json": nodeZodPkg,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, srcName := range slices.Sorted(maps.Keys(peerDest)) {
		fmt.Fprintf(&recipe, "COPY --chmod=0444 %s %s\n", srcName, peerDest[srcName])
	}
	if _, ok := execDest["mock-git.sh"]; ok {
		if err := os.WriteFile(filepath.Join(dir, "mock-git.sh"), []byte(mockGitSh), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, srcName := range slices.Sorted(maps.Keys(execDest)) {
		fmt.Fprintf(&recipe, "COPY --chmod=0555 %s %s\n", srcName, execDest[srcName])
	}
	tag := "localhost/telltale-dynamic-" + strings.ToLower(rand.Text())
	fmt.Fprintf(&recipe, "ENV FIXTURE_MODE=%s\nLABEL telltale.fixture=%s\n", mode, tag)
	if err := os.WriteFile(filepath.Join(dir, "Containerfile"), []byte(recipe.String()), 0o600); err != nil {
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
