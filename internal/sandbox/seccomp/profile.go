// Package seccomp provides the embedded OCI seccomp profile baseline for the
// sandbox's syscall observation boundary.
package seccomp

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	actionAllow  = "SCMP_ACT_ALLOW"
	actionErrno  = "SCMP_ACT_ERRNO"
	actionNotify = "SCMP_ACT_NOTIFY"
)

//go:embed default_profile.json
var defaultProfileJSON []byte

type profile struct {
	DefaultAction   string        `json:"defaultAction"`
	DefaultErrnoRet *uint32       `json:"defaultErrnoRet,omitempty"`
	Architectures   []string      `json:"architectures,omitempty"`
	Syscalls        []syscallRule `json:"syscalls"`
}

type syscallRule struct {
	Names    []string     `json:"names"`
	Action   string       `json:"action"`
	ErrnoRet *uint32      `json:"errnoRet,omitempty"`
	Args     []syscallArg `json:"args,omitempty"`
}

type syscallArg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo,omitempty"`
	Op       string `json:"op"`
}

var overlaidSyscalls = map[string]struct{}{
	"execve":            {},
	"execveat":          {},
	"open":              {},
	"openat":            {},
	"openat2":           {},
	"connect":           {},
	"sendto":            {},
	"io_uring_setup":    {},
	"io_uring_enter":    {},
	"io_uring_register": {},
}

// BuildProfile returns deterministic OCI seccomp JSON combining the embedded
// minimal-privilege allowlist with EPERM on io_uring_* and SCMP_ACT_NOTIFY on
// execve, execveat, open, openat, openat2, connect, and sendto (dest_addr != NULL).
func BuildProfile() ([]byte, error) {
	var p profile
	if err := json.Unmarshal(defaultProfileJSON, &p); err != nil {
		return nil, fmt.Errorf("parse embedded seccomp profile: %w", err)
	}
	applyOverlay(&p)
	data, err := json.MarshalIndent(&p, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode seccomp profile: %w", err)
	}
	return append(data, '\n'), nil
}

func applyOverlay(profile *profile) {
	rules := make([]syscallRule, 0, len(profile.Syscalls)+4)
	for _, rule := range profile.Syscalls {
		if rule.Action == actionAllow {
			names := make([]string, 0, len(rule.Names))
			for _, name := range rule.Names {
				if _, overlaid := overlaidSyscalls[name]; !overlaid {
					names = append(names, name)
				}
			}
			if len(names) == 0 {
				continue
			}
			rule.Names = names
		}
		rules = append(rules, rule)
	}
	eperm := uint32(1)
	rules = append(rules,
		syscallRule{
			Names:    []string{"io_uring_setup", "io_uring_enter", "io_uring_register"},
			Action:   actionErrno,
			ErrnoRet: &eperm,
		},
		syscallRule{
			Names:  []string{"execve", "execveat", "open", "openat", "openat2", "connect"},
			Action: actionNotify,
		},
		syscallRule{
			Names:  []string{"sendto"},
			Action: actionNotify,
			Args:   []syscallArg{{Index: 4, Value: 0, Op: "SCMP_CMP_NE"}},
		},
		syscallRule{
			Names:  []string{"sendto"},
			Action: actionAllow,
			Args:   []syscallArg{{Index: 4, Value: 0, Op: "SCMP_CMP_EQ"}},
		},
	)
	profile.Syscalls = rules
}

// WriteProfile writes BuildProfile() atomically to a 0400 file inside dir and
// returns its path and SHA-256 hex digest.
func WriteProfile(dir string) (path string, sha256Hex string, err error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return "", "", errors.New("invalid seccomp profile directory")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", "", fmt.Errorf("inspect seccomp profile directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", "", errors.New("seccomp profile directory is not a directory")
	}
	data, err := BuildProfile()
	if err != nil {
		return "", "", err
	}
	digest := sha256.Sum256(data)
	sha256Hex = hex.EncodeToString(digest[:])

	temp, err := os.CreateTemp(dir, ".seccomp-profile-*")
	if err != nil {
		return "", "", fmt.Errorf("create seccomp profile: %w", err)
	}
	tempPath := temp.Name()
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return "", "", fmt.Errorf("write seccomp profile: %w", err)
	}
	if err := temp.Chmod(0o400); err != nil {
		_ = temp.Close()
		return "", "", fmt.Errorf("protect seccomp profile: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return "", "", fmt.Errorf("sync seccomp profile: %w", err)
	}
	if err := temp.Close(); err != nil {
		return "", "", fmt.Errorf("close seccomp profile: %w", err)
	}
	path = filepath.Join(dir, "seccomp-profile.json")
	if err := os.Rename(tempPath, path); err != nil {
		return "", "", fmt.Errorf("publish seccomp profile: %w", err)
	}
	cleanupTemp = false
	return path, sha256Hex, nil
}
