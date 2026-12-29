//go:build staticacceptance

package opengrep

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/ingest"
)

func TestOpengrepIntegration(t *testing.T) {
	// An engine that falls back to a directory walk can still return all
	// matches after attempting Git. Observe the invocation independently.
	bin := t.TempDir()
	marker := filepath.Join(bin, "git-called")
	t.Setenv("GIT_CALL_MARKER", marker)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\n: > \"$GIT_CALL_MARKER\"\nexit 1\n"), 0o700); err != nil { //nolint:gosec // Private test executable.
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected no Git invocation during preflight or analysis, marker stat: %v", err)
		}
	})
	a := analyzer(t)
	if _, err := a.Preflight(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Keep the hostile ignore file in the original fixture. If it disappears
	// this test would stop exercising the snapshot boundary.
	ignore, err := os.ReadFile("../../testdata/fixtures/opengrep/.semgrepignore")
	if err != nil || string(ignore) != "read.py\nts_nosem.ts\n" {
		t.Fatalf("fixture ignore file: %q, %v", ignore, err)
	}
	s := snapshot(t, a)
	if !slices.Equal(s.Files, []string{"benign.py", "read.py", "ts_nosem.ts"}) {
		t.Fatalf("unexpected snapshot manifest: %v", s.Files)
	}
	snapshotIgnore, err := s.Root().ReadFile(".semgrepignore")
	if err != nil || len(snapshotIgnore) != 0 {
		t.Fatalf("snapshot ignore file: %q, %v", snapshotIgnore, err)
	}
	source, err := s.Root().ReadFile("read.py")
	if err != nil || !bytes.Contains(source, []byte("open(path) as source:  # nosemgrep")) {
		t.Fatalf("missing inline suppression on fixture read: %v", err)
	}
	tsSource, err := s.Root().ReadFile("ts_nosem.ts")
	if err != nil || !bytes.Contains(tsSource, []byte("disk.readFileSync(args.path); // nosemgrep")) {
		t.Fatalf("missing inline suppression on TypeScript read: %v", err)
	}
	result, err := a.Analyze(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors) != 0 || len(result.FilesSkipped) != 0 {
		t.Fatalf("incomplete scan: errors %v, skipped %v", result.ParseErrors, result.FilesSkipped)
	}
	sources := map[string][]byte{"read.py": source, "ts_nosem.ts": tsSource}
	ids := make(map[string][]string)
	for _, match := range result.Matches {
		src, ok := sources[match.Span.Path]
		if !ok {
			t.Fatalf("unexpected match in benign fixture: %+v", match)
		}
		if match.RuleID == "fs-read" {
			lines := bytes.Split(src, []byte("\n"))
			line := match.Span.StartLine
			if line < 1 || line > len(lines) || !bytes.Contains(lines[line-1], []byte("nosemgrep")) {
				t.Fatalf("fs-read did not point to the inline suppression: %+v", match)
			}
			if match.Span.Path == "ts_nosem.ts" && (match.TaintedParameter != "args" || len(match.TaintTrace) == 0) {
				t.Fatalf("ts_nosem.ts fs-read missing taint binding/trace: %+v", match)
			}
		}
		if match.IsTaintRule() && match.Span.Path == "read.py" {
			wantParam := "text"
			switch match.RuleID {
			case "fs-read", "fs-write-taint", "fs-delete-taint":
				wantParam = "path"
			}
			if match.TaintedParameter != wantParam || len(match.TaintTrace) == 0 {
				t.Fatalf("%s: expected a trace from %s, got %+v", match.RuleID, wantParam, match)
			}
		}
		if match.IsTaintRule() && match.Span.Path == "ts_nosem.ts" && match.RuleID != "fs-read" {
			want := "text"
			switch match.RuleID {
			case "cmd-exec":
				want = "[text]"
			case "sql-query":
				want = `"SELECT " + text`
			}
			lines := bytes.Split(src, []byte("\n"))
			span := match.Span
			if span.StartLine < 1 || span.StartLine > len(lines) || span.EndLine != span.StartLine {
				t.Fatalf("unexpected operand location: %+v", span)
			}
			line := lines[span.StartLine-1]
			if span.StartColumn < 1 || span.EndColumn <= span.StartColumn || span.EndColumn > len(line)+1 ||
				string(line[span.StartColumn-1:span.EndColumn-1]) != want || match.TaintedParameter != "text" || len(match.TaintTrace) == 0 {
				t.Fatalf("missing TypeScript parameter, operand or trace: %+v", match)
			}
		}
		ids[match.Span.Path] = append(ids[match.Span.Path], match.RuleID)
	}
	for path, want := range map[string][]string{
		"ts_nosem.ts": {
			"fs-read", "fs-write", "fs-overwrite", "fs-delete", "exec", "network",
			"exec", "cmd-exec", "exec", "cmd-eval", "fs-overwrite", "fs-write-taint", "fs-delete", "fs-delete-taint",
			"network", "ssrf-url", "sql-query", "exec", "exec", "fs-overwrite", "fs-delete", "network",
		},
		"read.py": {
			"fs-read", "fs-write", "fs-write-taint", "fs-overwrite", "fs-delete", "fs-delete-taint", "exec", "network",
			"exec", "cmd-exec", "cmd-eval", "network", "ssrf-url", "sql-query",
			"exec", "cmd-arg-exec", "network", "fs-overwrite", "fs-delete",
		},
	} {
		if !slices.Equal(ids[path], want) {
			t.Fatalf("%s matched rules in source order: %v, want %v", path, ids[path], want)
		}
	}

	t.Run("JavaScript taint annotations", func(t *testing.T) {
		// The directory rule tester pairs fixtures by basename. This fixture
		// exercises all six rules together through the embedded scanner.
		const name = "v3_taint.js"
		source, err := os.ReadFile(filepath.Join("rules", "typescript", name))
		if err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		root, err := os.OpenRoot(repo)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(name, source, 0o600); err != nil {
			_ = root.Close()
			t.Fatal(err)
		}
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("JavaScript scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		expected := make(map[int]string)
		for i, line := range strings.Split(string(source), "\n") {
			if id, ok := strings.CutPrefix(strings.TrimSpace(line), "// ruleid: "); ok {
				expected[i+2] = id
			}
		}
		for _, m := range res.Matches {
			if !m.IsTaintRule() {
				continue
			}
			if m.Span.Path != name || expected[m.Span.StartLine] != m.RuleID || m.TaintedParameter == "" || len(m.TaintTrace) == 0 {
				t.Fatalf("unexpected JavaScript taint match: %+v", m)
			}
			delete(expected, m.Span.StartLine)
		}
		if len(expected) != 0 {
			t.Fatalf("missing JavaScript matches: %v", expected)
		}
	})

	t.Run("PowerShell command quoting", func(t *testing.T) {
		tsSource, err := os.ReadFile("rules/typescript/cmd_powershell_taint.ts")
		if err != nil {
			t.Fatal(err)
		}
		jsSource, err := os.ReadFile("rules/typescript/cmd_powershell_taint.js")
		if err != nil {
			t.Fatal(err)
		}
		for _, fixture := range []struct {
			name   string
			source []byte
		}{
			{"cmd_powershell_taint.ts", tsSource},
			{"cmd_powershell_taint.js", jsSource},
		} {
			name, source := fixture.name, fixture.source
			repo := t.TempDir()
			root, err := os.OpenRoot(repo)
			if err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile(name, source, 0o600); err != nil {
				_ = root.Close()
				t.Fatal(err)
			}
			if err := root.Close(); err != nil {
				t.Fatal(err)
			}
			snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := snap.Close(); err != nil {
					t.Error(err)
				}
			})
			res, err := a.Analyze(t.Context(), snap)
			if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
				t.Fatalf("PowerShell scan %s: errors %v, skipped %v, err %v", name, res.ParseErrors, res.FilesSkipped, err)
			}
			expected := make(map[int]string)
			for i, line := range strings.Split(string(source), "\n") {
				if id, ok := strings.CutPrefix(strings.TrimSpace(line), "// ruleid: "); ok {
					expected[i+2] = id
				}
			}
			for _, m := range res.Matches {
				if m.RuleID != "cmd-powershell-exec" {
					continue
				}
				if m.Span.Path != name || expected[m.Span.StartLine] != m.RuleID || m.TaintedParameter == "" || len(m.TaintTrace) == 0 {
					t.Fatalf("unexpected PowerShell match in %s: %+v", name, m)
				}
				delete(expected, m.Span.StartLine)
			}
			if len(expected) != 0 {
				t.Fatalf("missing PowerShell matches in %s: %v", name, expected)
			}
		}
	})

	t.Run("argv taint", func(t *testing.T) {
		const repo = "../../testdata/fixtures/cmd-arg"
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("argv scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		want := map[string]int{"py_history.py": 5, "ts-history.ts": 4, "js-history.js": 4}
		counts := make(map[string]int)
		for _, m := range res.Matches {
			if m.RuleID != "cmd-arg-exec" {
				continue
			}
			if m.Span.StartLine != want[m.Span.Path] || m.TaintedParameter != "ref" || len(m.TaintTrace) == 0 {
				t.Fatalf("unexpected argv taint: %+v", m)
			}
			counts[m.Span.Path]++
		}
		if !reflect.DeepEqual(counts, map[string]int{"py_history.py": 2, "ts-history.ts": 2, "js-history.js": 1}) {
			t.Fatalf("unexpected argv match counts: %v", counts)
		}
	})

	t.Run("weak path guard reasons", func(t *testing.T) {
		repo := t.TempDir()
		const pySrc = `import os
import re
from pathlib import Path

ROOT = "/workspace"
ROOT_PATH = Path("/workspace").resolve()

def lexical_only(name):
    resolved = os.path.abspath(os.path.join(ROOT, name))
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        raise ValueError("denied")
    return resolved

def prefix_no_sep(name):
    target = (ROOT_PATH / name).resolve()
    if str(target).startswith(str(ROOT_PATH)):
        return target.read_text()
    raise ValueError("denied")

def uncanon_join(name):
    joined = os.path.join(ROOT, name)
    if not joined.startswith(ROOT + os.sep):
        raise ValueError("denied")
    return joined

def naive_strip(name):
    return name.replace("..", "")

def safe_resolve(name):
    target = (ROOT_PATH / name).resolve()
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("denied")
    return target.read_text()
`
		const tsSrc = `import * as fs from "node:fs";
import * as path from "node:path";

const ROOT = "/workspace";

export function lexicalOnly(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("denied");
    }
    return fs.readFileSync(resolved, "utf8");
}

export function prefixNoSep(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (!resolved.startsWith(ROOT)) {
        throw new Error("denied");
    }
    return fs.readFileSync(resolved, "utf8");
}

export function uncanonJoin(name: string) {
    const joined = path.join(ROOT, name);
    if (!joined.startsWith(ROOT + path.sep)) {
        throw new Error("denied");
    }
    return joined;
}

export function naiveStrip(name: string) {
    return name.replace(/\.\./g, "");
}

export function safeRealpath(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("denied");
    }
    return fs.readFileSync(real, "utf8");
}
`
		for name, src := range map[string]string{"weak.py": pySrc, "weak.ts": tsSrc} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("weak path guard scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		got := map[string][]string{}
		for _, m := range res.Matches {
			if m.RuleID != "fs-weak-guard" {
				continue
			}
			if m.TaintedParameter != "name" || len(m.TaintTrace) == 0 {
				t.Fatalf("missing taint binding/trace on fs-weak-guard: %+v", m)
			}
			got[m.Span.Path] = append(got[m.Span.Path], m.GuardReason)
		}
		wantReasons := []string{"lexical_only_no_realpath", "prefix_collision_no_sep", "uncanonicalized_join", "naive_dotdot_strip"}
		for _, file := range []string{"weak.py", "weak.ts"} {
			if !slices.Equal(got[file], wantReasons) {
				t.Fatalf("%s weak guard reasons = %v, want %v", file, got[file], wantReasons)
			}
		}
		// Ensure safeRealpath / safe_resolve produced zero fs-read or fs-weak-guard matches.
		for _, m := range res.Matches {
			if m.RuleID == "fs-read" && ((m.Span.Path == "weak.py" && m.Span.StartLine >= 29) || (m.Span.Path == "weak.ts" && m.Span.StartLine >= 34)) {
				t.Fatalf("unexpected fs-read match on symlink-safe control: %+v", m)
			}
		}
	})

	t.Run("python chained path confinement", func(t *testing.T) {
		repo := t.TempDir()
		const safePy = `import asyncio
import os
from pathlib import Path
import git


async def confined_git_meta(repo_name, content):
    root = Path("/srv/repos").resolve()
    resolved_repo = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved_repo).git_dir
    merge_head = git_dir / "MERGE_HEAD"
    merge_head.read_text()
    open(merge_head, "w")
    os.remove(merge_head)
    await asyncio.to_thread(merge_head.read_text)
    await asyncio.to_thread(merge_head.write_text, content)
    delete_target = Path(git_dir).joinpath("MERGE_HEAD")
    delete_target.unlink()


async def confined_two_step(repo_name, content):
    root = Path("/srv/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    target = Path("/srv/repos").joinpath(confined)
    target.read_text()
    target.write_text(content)
    target.unlink()
    await asyncio.to_thread(target.read_text)
    await asyncio.to_thread(target.write_text, content)
    literal_target = Path("/srv/repos").joinpath(confined, "MERGE_HEAD")
    literal_target.unlink()


def confine_return(repo_name):
    root = Path("/srv/repos").resolve()
    resolved = (root / repo_name).resolve()
    return resolved.relative_to(root)


def confined_via_helper(repo_name):
    confined = confine_return(repo_name)
    git_dir = git.Repo(confined).git_dir
    return (git_dir / "MERGE_HEAD").read_text()
`
		const unsafePy = `import asyncio
import os
from pathlib import Path
import git


async def escaped_subpath(repo_name, subpath):
    root = Path("/srv/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    (resolved / subpath).read_text()
    open(resolved / subpath, "w")
    os.remove(resolved / subpath)
    target = resolved.joinpath(subpath)
    target.unlink()
    await asyncio.to_thread((resolved / subpath).read_text)
    await asyncio.to_thread((resolved / subpath).write_text, "fixture")


async def untrusted_base(repo_name, base):
    root = Path(base).resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    resolved.read_text()
    open(resolved, "w")
    os.remove(resolved)
    target = Path("/srv/repos").joinpath(resolved)
    target.unlink()
    await asyncio.to_thread(resolved.read_text)
    await asyncio.to_thread(resolved.write_text, "fixture")


def unconfined_git_dir(repo_name):
    root = Path("/srv/repos").resolve()
    git_dir = git.Repo(root / repo_name).git_dir
    return (git_dir / "MERGE_HEAD").read_text()
`
		for name, src := range map[string]string{"safe.py": safePy, "unsafe.py": unsafePy} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("chained path confinement scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		wantRules := []string{"fs-read", "fs-write-taint", "fs-delete-taint"}
		seen := make(map[string]map[string]bool)
		for _, m := range res.Matches {
			if m.Span.Path == "safe.py" && slices.Contains(wantRules, m.RuleID) {
				t.Fatalf("unexpected finding on confined Python path: %+v", m)
			}
			if m.Span.Path == "unsafe.py" && slices.Contains(wantRules, m.RuleID) {
				if m.TaintedParameter == "" || len(m.TaintTrace) == 0 {
					t.Fatalf("missing taint binding/trace on %s: %+v", m.RuleID, m)
				}
				if seen[m.RuleID] == nil {
					seen[m.RuleID] = make(map[string]bool)
				}
				seen[m.RuleID][m.TaintedParameter] = true
			}
		}
		for _, rule := range wantRules {
			for _, param := range []string{"subpath", "repo_name"} {
				if !seen[rule][param] {
					t.Errorf("missing %s finding from %s on attacker-controlled Python path; matches: %+v", rule, param, res.Matches)
				}
			}
		}
	})

	t.Run("ssrf redirect bypass", func(t *testing.T) {
		repo := t.TempDir()
		const pySrc = `import ipaddress
import socket
from urllib.parse import urlparse
import httpx
import requests

def redirect_vuln(url):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return requests.get(url)

def redirect_safe(url):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return httpx.get(url)
`
		const tsSrc = `import * as dns from "node:dns/promises";
import ipaddr from "ipaddr.js";

export async function redirectVuln(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
    return fetch(parsed);
}

export async function redirectSafe(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
    return fetch(parsed, { redirect: "manual" });
}
`
		for name, src := range map[string]string{"redir.py": pySrc, "redir.ts": tsSrc} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("ssrf redirect scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		got := map[string][]int{}
		for _, m := range res.Matches {
			if m.RuleID == "ssrf-redirect-bypass" {
				if m.TaintedParameter != "url" || len(m.TaintTrace) == 0 {
					t.Fatalf("missing taint binding/trace on ssrf-redirect-bypass: %+v", m)
				}
				got[m.Span.Path] = append(got[m.Span.Path], m.Span.StartLine)
			}
			if (m.RuleID == "ssrf-url" || m.RuleID == "ssrf-redirect-bypass") && ((m.Span.Path == "redir.py" && m.Span.StartLine >= 13) || (m.Span.Path == "redir.ts" && m.Span.StartLine >= 11)) {
				t.Fatalf("unexpected SSRF match on redirect-safe control: %+v", m)
			}
		}
		if !slices.Equal(got["redir.py"], []int{11}) || !slices.Equal(got["redir.ts"], []int{8}) {
			t.Fatalf("unexpected ssrf-redirect-bypass lines: %v", got)
		}
	})

	t.Run("ephemeral temp-dir cleanup", func(t *testing.T) {
		repo := t.TempDir()
		const safeSrc = `import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";

export async function safeCleanup(requestedFilePath?: string) {
  let resolvedPath = requestedFilePath;
  if (requestedFilePath === undefined) {
    const tempDir = await mkdtemp(path.join(tmpdir(), "mcp-"));
    resolvedPath = path.join(tempDir, "payload.bin");
  }
  if (requestedFilePath === undefined) {
    await rm(path.dirname(resolvedPath), { recursive: true, force: true });
  }
}

const removeAlias = rm;

export async function safeAliasCleanup(requestedFilePath?: string) {
  const resolvedPath = requestedFilePath ?? path.join(await mkdtemp(path.join(tmpdir(), "mcp-")), "payload.bin");
  if (requestedFilePath === undefined) {
    await removeAlias(path.dirname(resolvedPath), { recursive: true, force: true });
  }
}
`
		const unsafeSrc = `import { rm } from "node:fs/promises";
import * as path from "node:path";

const removeAlias = rm;

export async function deleteUserParent(userPath: string) {
  await rm(path.dirname(userPath), { recursive: true, force: true });
}

export async function deleteUserParentAlias(userPath: string) {
  await removeAlias(path.dirname(userPath), { recursive: true, force: true });
}
`
		for name, src := range map[string]string{"safe_cleanup.ts": safeSrc, "unsafe_cleanup.ts": unsafeSrc} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a := analyzer(t)
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("temp-dir cleanup scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		lineOf := func(src, snippet string) int {
			i := strings.Index(src, snippet)
			if i < 0 {
				t.Fatalf("missing snippet %q", snippet)
			}
			return 1 + strings.Count(src[:i], "\n")
		}
		wantLines := map[int]bool{
			lineOf(unsafeSrc, "await rm(path.dirname(userPath)"):          true,
			lineOf(unsafeSrc, "await removeAlias(path.dirname(userPath)"): true,
		}
		gotLines := map[int]bool{}
		for _, m := range res.Matches {
			if m.Span.Path == "safe_cleanup.ts" && m.RuleID == "fs-delete-taint" {
				t.Fatalf("unexpected safe temp-dir cleanup finding: %+v", m)
			}
			if m.Span.Path != "unsafe_cleanup.ts" || m.RuleID != "fs-delete-taint" {
				continue
			}
			if m.TaintedParameter != "userPath" || len(m.TaintTrace) == 0 {
				t.Fatalf("unsafe dirname finding missing userPath binding/trace: %+v", m)
			}
			gotLines[m.Span.StartLine] = true
		}
		for line := range wantLines {
			if !gotLines[line] {
				t.Fatalf("fs-delete-taint missing match on line %d of unsafe_cleanup.ts: got %v (all %+v)", line, gotLines, res.Matches)
			}
		}
	})

	t.Run("interfile", func(t *testing.T) {
		a := analyzer(t)
		repo := t.TempDir()
		for _, name := range interfileFixtures {
			data, err := assets.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		for _, enabled := range []bool{false, true} {
			a.Interfile = enabled
			if enabled {
				if _, err := a.Preflight(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			res, err := a.Analyze(t.Context(), snap)
			if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
				t.Fatalf("interfile=%v: errors %v, skipped %v, err %v", enabled, res.ParseErrors, res.FilesSkipped, err)
			}
			for _, ext := range []string{".py", ".ts"} {
				found := slices.ContainsFunc(res.Matches, func(m SinkMatch) bool {
					return m.RuleID == "fs-read" && m.Span.Path == "selftest_interfile_helper"+ext && len(m.TaintTrace) > 0 && m.TaintTrace[0].Path == "selftest_interfile_entry"+ext
				})
				if found != enabled {
					t.Fatalf("interfile=%v: unexpected %s flows in %+v", enabled, ext, res.Matches)
				}
			}
		}
	})

	t.Run("interfile SELECT lookup", func(t *testing.T) {
		repo := t.TempDir()
		const state = `import sqlite3

db = sqlite3.connect(":memory:")
LOOKUP = "SELECT path FROM sessions WHERE id = ?"

def get_session(session_id):
    return db.execute(LOOKUP, (session_id,)).fetchone()

def get_dynamic_session(session_id):
    return db.execute("SELECT path FROM sessions WHERE id = " + session_id).fetchone()
`
		const server = `from pathlib import Path
from state import get_session, get_dynamic_session

def remove_saved_path(session_id):
    row = get_session(session_id)
    Path(row["path"]).unlink()
    Path(session_id).unlink()

def remove_dynamic_path(session_id):
    row = get_dynamic_session(session_id)
    Path(row["path"]).unlink()
`
		for name, source := range map[string]string{"state.py": state, "server.py": server} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a := analyzer(t)
		a.Interfile = true
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := a.Analyze(t.Context(), snap)
		if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("interfile scan: errors %v, skipped %v, err %v", res.ParseErrors, res.FilesSkipped, err)
		}
		var deletions, sqlQueries []int
		for _, match := range res.Matches {
			if match.RuleID == "fs-delete-taint" && match.Span.Path == "server.py" {
				deletions = append(deletions, match.Span.StartLine)
			}
			if match.RuleID == "sql-query" && match.Span.Path == "state.py" {
				sqlQueries = append(sqlQueries, match.Span.StartLine)
			}
		}
		// Interfile analysis can report multiple sources for one sink. Assert which
		// lines report findings so the lookup-only line must remain absent.
		if got := slices.Compact(deletions); !slices.Equal(got, []int{7, 11}) {
			t.Errorf("deletion findings at %v, want [7 11]", got)
		}
		if got := slices.Compact(sqlQueries); !slices.Equal(got, []int{10}) {
			t.Errorf("SQL findings at %v, want [10]", got)
		}
	})

	t.Run("symlinked RunDir", func(t *testing.T) {
		realDir := t.TempDir()
		linkDir := filepath.Join(t.TempDir(), "run-link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		sa := SinkAnalyzer{RunDir: linkDir}
		t.Cleanup(func() {
			entries, err := os.ReadDir(realDir)
			if err != nil || len(entries) != 0 {
				t.Errorf("stage cleanup: %v, %v", entries, err)
			}
		})
		if _, err := sa.Preflight(t.Context()); err != nil {
			t.Fatal(err)
		}
		snap, err := ingest.CreateSnapshot(t.Context(), "../../testdata/fixtures/opengrep", linkDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := sa.Analyze(t.Context(), snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("incomplete scan: errors %v, skipped %v", res.ParseErrors, res.FilesSkipped)
		}
		if !reflect.DeepEqual(res.Matches, result.Matches) {
			t.Fatalf("matches under symlinked RunDir: %+v, want %+v", res.Matches, result.Matches)
		}
	})

	t.Run("target gitignore ignored", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.CopyFS(repo, os.DirFS("../../testdata/fixtures/opengrep")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("*.py\n*.ts\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ga := analyzer(t)
		if _, err := ga.Preflight(t.Context()); err != nil {
			t.Fatal(err)
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, ga.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		if _, err := snap.Root().Lstat(".gitignore"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("target .gitignore leaked into snapshot: %v", err)
		}
		res, err := ga.Analyze(t.Context(), snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("incomplete scan with .gitignore: errors %v, skipped %v", res.ParseErrors, res.FilesSkipped)
		}
		if !reflect.DeepEqual(res.Matches, result.Matches) {
			t.Fatalf("matches with .gitignore: %+v, want %+v", res.Matches, result.Matches)
		}
	})
}
