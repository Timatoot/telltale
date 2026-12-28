package seccomp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildProfile(t *testing.T) {
	first, err := BuildProfile()
	if err != nil {
		t.Fatal(err)
	}
	second, err := BuildProfile()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(first, second) {
		t.Fatal("BuildProfile is not deterministic")
	}
	var built profile
	if err := json.Unmarshal(first, &built); err != nil {
		t.Fatal(err)
	}
	if built.DefaultAction != actionErrno || built.DefaultErrnoRet == nil || *built.DefaultErrnoRet != 1 {
		t.Fatalf("unexpected default action: %+v", built)
	}
	if !slices.Equal(built.Architectures, []string{"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"}) {
		t.Fatalf("unexpected architectures: %q", built.Architectures)
	}

	allowNames := map[string]int{}
	notifyNames := map[string][]syscallArg{}
	errnoNames := map[string]*uint32{}
	for _, rule := range built.Syscalls {
		if len(rule.Names) == 0 {
			t.Fatal("empty syscall rule")
		}
		seen := map[string]bool{}
		for _, name := range rule.Names {
			if seen[name] {
				t.Fatalf("duplicate syscall %q in rule %+v", name, rule)
			}
			seen[name] = true
			switch rule.Action {
			case actionAllow:
				if len(rule.Args) == 0 {
					allowNames[name]++
				}
			case actionNotify:
				notifyNames[name] = rule.Args
			case actionErrno:
				errnoNames[name] = rule.ErrnoRet
			}
		}
	}
	for _, name := range []string{"execve", "execveat", "open", "openat", "openat2", "connect"} {
		if allowNames[name] != 0 {
			t.Fatalf("%s remained unconditionally allowed", name)
		}
		args, ok := notifyNames[name]
		if !ok || len(args) != 0 {
			t.Fatalf("%s notify rule = %+v (present=%v)", name, args, ok)
		}
	}
	for _, name := range []string{"io_uring_setup", "io_uring_enter", "io_uring_register"} {
		if allowNames[name] != 0 {
			t.Fatalf("%s remained allowed", name)
		}
		if _, ok := notifyNames[name]; ok {
			t.Fatalf("%s unexpectedly notified", name)
		}
		errnoRet, ok := errnoNames[name]
		if !ok || errnoRet == nil || *errnoRet != 1 {
			t.Fatalf("%s errnoRet = %v (present=%v)", name, errnoRet, ok)
		}
	}
	if allowNames["sendto"] != 0 {
		t.Fatal("sendto remained unconditionally allowed")
	}
	if args := notifyNames["sendto"]; !slices.Equal(args, []syscallArg{{Index: 4, Value: 0, Op: "SCMP_CMP_NE"}}) {
		t.Fatalf("sendto notify args = %+v", args)
	}
	foundSendtoAllow := false
	for _, rule := range built.Syscalls {
		if rule.Action != actionAllow || !slices.Contains(rule.Names, "sendto") {
			continue
		}
		foundSendtoAllow = true
		if !slices.Equal(rule.Names, []string{"sendto"}) ||
			!slices.Equal(rule.Args, []syscallArg{{Index: 4, Value: 0, Op: "SCMP_CMP_EQ"}}) {
			t.Fatalf("sendto allow rule = %+v", rule)
		}
	}
	if !foundSendtoAllow {
		t.Fatal("missing conditional sendto allow rule")
	}

	if allowNames["clone"] != 0 {
		t.Fatal("clone remained unconditionally allowed without namespace mask")
	}
	foundCloneAllow := false
	for _, rule := range built.Syscalls {
		if rule.Action != actionAllow || !slices.Contains(rule.Names, "clone") {
			continue
		}
		foundCloneAllow = true
		wantArgs := []syscallArg{{Index: 0, Value: 2114060288, ValueTwo: 0, Op: "SCMP_CMP_MASKED_EQ"}}
		if !slices.Equal(rule.Names, []string{"clone"}) || !slices.Equal(rule.Args, wantArgs) {
			t.Fatalf("clone allow rule = %+v, want masked namespace deny", rule)
		}
	}
	if !foundCloneAllow {
		t.Fatal("missing conditional clone allow rule")
	}
	if errnoRet, ok := errnoNames["clone3"]; !ok || errnoRet == nil || *errnoRet != 38 {
		t.Fatalf("clone3 errnoRet = %v (present=%v), want ENOSYS (38)", errnoRet, ok)
	}

	for _, denied := range []string{
		"ptrace", "mount", "umount", "umount2", "pivot_root", "bpf", "kexec_load",
		"kexec_file_load", "reboot", "unshare", "setns", "clone3", "creat",
		"io_uring_setup", "io_uring_enter", "io_uring_register",
	} {
		if allowNames[denied] != 0 {
			t.Fatalf("denied syscall %q is allowed by the baseline", denied)
		}
	}
	for _, safe := range []string{"read", "write", "mmap", "futex", "socket", "fcntl", "statx", "getrandom"} {
		if allowNames[safe] == 0 {
			t.Fatalf("baseline missing safe syscall %q", safe)
		}
	}
}

func TestApplyOverlayStripsAllowRules(t *testing.T) {
	eperm := uint32(13)
	p := profile{
		DefaultAction: actionErrno,
		Syscalls: []syscallRule{
			{Names: []string{"read", "open", "openat", "write", "io_uring_setup", "sendto", "execve"}, Action: actionAllow, Args: []syscallArg{{Index: 2, Value: 64, Op: "SCMP_CMP_EQ"}}},
			{Names: []string{"connect", "execveat", "openat2", "io_uring_enter", "io_uring_register"}, Action: actionAllow},
			{Names: []string{"ptrace"}, Action: actionErrno, ErrnoRet: &eperm},
		},
	}
	applyOverlay(&p)
	if len(p.Syscalls) != 6 {
		t.Fatalf("rules = %d, want 6: %+v", len(p.Syscalls), p.Syscalls)
	}
	if !slices.Equal(p.Syscalls[0].Names, []string{"read", "write"}) ||
		!slices.Equal(p.Syscalls[0].Args, []syscallArg{{Index: 2, Value: 64, Op: "SCMP_CMP_EQ"}}) {
		t.Fatalf("filtered allow rule = %+v", p.Syscalls[0])
	}
	if p.Syscalls[1].Names[0] != "ptrace" || p.Syscalls[1].Action != actionErrno || p.Syscalls[1].ErrnoRet != &eperm {
		t.Fatalf("non-allow rule was modified: %+v", p.Syscalls[1])
	}
	if !slices.Equal(p.Syscalls[2].Names, []string{"io_uring_setup", "io_uring_enter", "io_uring_register"}) ||
		p.Syscalls[2].Action != actionErrno || p.Syscalls[2].ErrnoRet == nil || *p.Syscalls[2].ErrnoRet != 1 {
		t.Fatalf("io_uring overlay rule = %+v", p.Syscalls[2])
	}
	if !slices.Equal(p.Syscalls[3].Names, []string{"execve", "execveat", "open", "openat", "openat2", "connect"}) ||
		p.Syscalls[3].Action != actionNotify {
		t.Fatalf("notify overlay rule = %+v", p.Syscalls[3])
	}
	if !slices.Equal(p.Syscalls[4].Names, []string{"sendto"}) ||
		p.Syscalls[4].Action != actionNotify ||
		!slices.Equal(p.Syscalls[4].Args, []syscallArg{{Index: 4, Value: 0, Op: "SCMP_CMP_NE"}}) {
		t.Fatalf("sendto notify overlay rule = %+v", p.Syscalls[4])
	}
	if !slices.Equal(p.Syscalls[5].Names, []string{"sendto"}) ||
		p.Syscalls[5].Action != actionAllow ||
		!slices.Equal(p.Syscalls[5].Args, []syscallArg{{Index: 4, Value: 0, Op: "SCMP_CMP_EQ"}}) {
		t.Fatalf("sendto allow overlay rule = %+v", p.Syscalls[5])
	}
}

func TestWriteProfile(t *testing.T) {
	dir := t.TempDir()
	path, digest, err := WriteProfile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "seccomp-profile.json") {
		t.Fatalf("profile path = %q", path)
	}
	if len(digest) != 64 {
		t.Fatalf("digest length = %d", len(digest))
	}
	if _, err := hex.DecodeString(digest); err != nil || strings.ToLower(digest) != digest {
		t.Fatalf("invalid sha256 digest %q: %v", digest, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := root.ReadFile("seccomp-profile.json")
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	want, err := BuildProfile()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(data, want) {
		t.Fatal("written profile differs from BuildProfile")
	}
	sum := sha256.Sum256(data)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %q, want %x", digest, sum)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		t.Fatalf("profile mode = %v", info.Mode())
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "seccomp-profile.json" {
		t.Fatalf("unexpected profile directory contents: %v, %v", entries, err)
	}

	// Replacing an existing profile is atomic and preserves the mode.
	if againPath, againDigest, err := WriteProfile(dir); err != nil || againPath != path || againDigest != digest {
		t.Fatalf("rewrite = %q, %q, %v", againPath, againDigest, err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("rewritten profile mode = %v, %v", info, err)
	}

	fileDir := t.TempDir()
	regular := filepath.Join(fileDir, "not-a-dir")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(fileDir, "link")
	if err := os.Symlink(t.TempDir(), linkDir); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "relative", "/", "/tmp/../tmp", filepath.Join(t.TempDir(), "missing"),
		regular, linkDir,
	} {
		if path, digest, err := WriteProfile(bad); err == nil || path != "" || digest != "" {
			t.Fatalf("WriteProfile(%q) = %q, %q, %v", bad, path, digest, err)
		}
	}
}
