package sandbox

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	minSeccompKernelMajor = 5
	minSeccompKernelMinor = 14
)

// SeccompCapability summarizes whether the host can run seccomp user
// notification telemetry for the sandbox.
type SeccompCapability struct {
	Available     bool
	Reason        string // Empty when Available; e.g. "ptrace_scope=1 blocks process_vm_readv", "kernel 5.10 < 5.14"
	KernelVersion string // e.g. "6.8.12"
	PtraceScope   int    // -1 if unreadable/non-linux, 0 = unrestricted, >=1 = restricted
}

var (
	kernelVersionPattern = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)
	crunVersionPattern   = regexp.MustCompile(`([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)
)

// ProbeSeccompCapability inspects host kernel version, Yama ptrace_scope, and
// crun seccomp support using injectable readers for hermetic unit testing.
func ProbeSeccompCapability(osRelease, ptraceScope, crunVersion string) SeccompCapability {
	capability := SeccompCapability{PtraceScope: parsePtraceScope(ptraceScope)}
	var reasons []string

	kernelVersion, kernelOK, kernelReason := parseKernelVersion(osRelease)
	capability.KernelVersion = kernelVersion
	if !kernelOK {
		reasons = append(reasons, kernelReason)
	}

	switch {
	case capability.PtraceScope < 0:
		reasons = append(reasons, "ptrace_scope unreadable")
	case capability.PtraceScope > 0:
		reasons = append(reasons, fmt.Sprintf("ptrace_scope=%d blocks process_vm_readv", capability.PtraceScope))
	}

	if ok, reason := crunSupportsSeccompReceiver(crunVersion); !ok {
		reasons = append(reasons, reason)
	}

	capability.Available = len(reasons) == 0
	capability.Reason = strings.Join(reasons, "; ")
	return capability
}

func parseKernelVersion(raw string) (version string, ok bool, reason string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, "kernel version unavailable"
	}
	match := kernelVersionPattern.FindStringSubmatch(trimmed)
	if match == nil {
		return "", false, "invalid kernel version"
	}
	major, errMajor := strconv.Atoi(match[1])
	minor, errMinor := strconv.Atoi(match[2])
	if errMajor != nil || errMinor != nil {
		return "", false, "invalid kernel version"
	}
	version = match[1] + "." + match[2]
	if match[3] != "" {
		version += "." + match[3]
	}
	if major > minSeccompKernelMajor || (major == minSeccompKernelMajor && minor >= minSeccompKernelMinor) {
		return version, true, ""
	}
	return version, false, fmt.Sprintf("kernel %s < 5.14", version)
}

func parsePtraceScope(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	scope, err := strconv.Atoi(trimmed)
	if err != nil || scope < 0 {
		return -1
	}
	return scope
}

func crunSupportsSeccompReceiver(raw string) (bool, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, "crun version unavailable"
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "runc") && !strings.Contains(lower, "crun") {
		return false, "crun seccomp receiver unsupported"
	}
	if strings.Contains(trimmed, "+SECCOMP") {
		return true, ""
	}
	match := crunVersionPattern.FindStringSubmatch(trimmed)
	if match == nil {
		return false, "crun seccomp receiver unsupported"
	}
	major, err := strconv.Atoi(match[1])
	if err != nil {
		return false, "crun seccomp receiver unsupported"
	}
	version := match[1] + "." + match[2]
	if match[3] != "" {
		version += "." + match[3]
	}
	if major >= 1 {
		return true, ""
	}
	return false, fmt.Sprintf("crun %s < 1.0", version)
}

func hostSeccompCapability(crunVersion string) SeccompCapability {
	return ProbeSeccompCapability(readKernelRelease(), readPtraceScope(), crunVersion)
}

func readKernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readPtraceScope() string {
	return readPtraceScopeFile("/proc/sys/kernel/yama/ptrace_scope")
}

func readPtraceScopeFile(path string) string {
	// path is either the fixed /proc sysctl path or a test temp file.
	//nolint:gosec // bounded host sysctl reader
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "0"
		}
		return "-1"
	}
	return strings.TrimSpace(string(data))
}

func seccompUnavailableWarning(capability SeccompCapability) model.EngineWarning {
	detail := capability.Reason
	if detail == "" {
		detail = "seccomp unavailable"
	}
	return model.EngineWarning{Engine: "sandbox", Kind: "seccomp_unavailable", Detail: detail}
}

func seccompCapabilityForMode(mode string, capability SeccompCapability) (SeccompCapability, []model.EngineWarning, error) {
	if mode == "" {
		mode = config.SeccompAuto
	}
	if !config.ValidSeccompMode(mode) {
		return capability, nil, errors.New("invalid seccomp mode")
	}
	switch mode {
	case config.SeccompAuto:
		if !capability.Available {
			return capability, []model.EngineWarning{seccompUnavailableWarning(capability)}, nil
		}
		return capability, nil, nil
	case config.SeccompRequire:
		if !capability.Available {
			reason := capability.Reason
			if reason == "" {
				reason = "unavailable"
			}
			return capability, nil, fmt.Errorf("seccomp unavailable: %s", reason)
		}
		return capability, nil, nil
	case config.SeccompOff:
		capability.Available = false
		capability.Reason = "disabled by --seccomp=off"
		return capability, nil, nil
	default:
		return capability, nil, errors.New("invalid seccomp mode")
	}
}
