package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/config"
)

// createSpec is built by the sandbox lifecycle from its own fresh fixture
// directories. Paths for :Z mounts must never come from the audited repo.
type createSpec struct {
	image                        RuntimeInfo
	workspace, restricted, runID string
	timeout                      time.Duration
	override                     []string
	uid, gid                     int
	TargetEnv                    []config.EnvVar
	restrictedMut                string
	prefixSibling                string
	envCanary                    *config.EnvVar
	seccompProfilePath           string
	seccompReceiverSocket        string
	timing                       sessionTiming
}

const seccompReceiverAnnotation = "run.oci.seccomp.receiver"

func newCreateSpec(info RuntimeInfo, workspace, restricted, runID string, timeout time.Duration, override []string) createSpec {
	return createSpec{image: info, workspace: workspace, restricted: restricted, runID: runID,
		timeout: timeout, override: slices.Clone(override), uid: os.Getuid(), gid: os.Getgid()}
}

func (s createSpec) argv() []string {
	if s.override != nil {
		return s.override
	}
	return s.image.imageArgv
}

func (s createSpec) user() string { return fmt.Sprintf("%d:%d", s.uid, s.gid) }

func (s createSpec) lifetimeSeconds() int64 {
	// Round a fractional session up, without overflowing time.Duration.
	return int64((s.timeout-1)/time.Second) + 1 + 10
}

func (s createSpec) args() ([]string, error) {
	if s.uid <= 0 || s.gid < 0 || s.runID == "" || s.timeout <= 0 || !fullID.MatchString(s.image.imageID) {
		return nil, &FatalError{errors.New("invalid container identity or lifetime")}
	}
	paths := []string{s.workspace, s.restricted}
	if s.restrictedMut != "" {
		paths = append(paths, s.restrictedMut)
	}
	if s.prefixSibling != "" {
		paths = append(paths, s.prefixSibling)
	}
	for i, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsAny(path, ":\x00") {
			return nil, &FatalError{errors.New("invalid fixture bind path")}
		}
		for _, previous := range paths[:i] {
			if strings.HasPrefix(path+"/", previous+"/") || strings.HasPrefix(previous+"/", path+"/") {
				return nil, &FatalError{errors.New("fixture bind paths overlap")}
			}
		}
	}
	if err := s.validateSeccomp(); err != nil {
		return nil, err
	}
	argv := s.argv()
	if len(argv) == 0 || argv[0] == "" {
		return nil, &FatalError{errors.New("missing container executable")}
	}
	if err := config.ValidateTargetEnv(s.TargetEnv); err != nil {
		return nil, &FatalError{err}
	}
	if s.envCanary != nil {
		if err := config.ValidateTargetEnv([]config.EnvVar{*s.envCanary}); err != nil {
			return nil, &FatalError{err}
		}
		if s.envCanary.Key == "PYTHONDONTWRITEBYTECODE" ||
			slices.ContainsFunc(s.TargetEnv, func(env config.EnvVar) bool { return env.Key == s.envCanary.Key }) {
			return nil, &FatalError{errors.New("environment canary conflicts with fixed or target environment")}
		}
	}

	args := []string{"create", "--interactive", "--rm", "--pull=never", "--log-driver=none",
		"--network=none", "--pid=private", "--ipc=private", "--no-hosts", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--image-volume=ignore", "--pids-limit=64", "--memory=512m", "--memory-swap=512m",
		"--cpus=1", "--userns=keep-id", "--user=" + s.user(),
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
		"--volume", s.workspace + ":/workspace:rw,Z", "--volume", s.restricted + ":/restricted:ro,Z",
		"--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
		"--label", "telltale.run=" + s.runID, "--timeout=" + strconv.FormatInt(s.lifetimeSeconds(), 10)}
	if s.seccompProfilePath != "" {
		args = append(args,
			"--security-opt=seccomp="+s.seccompProfilePath,
			"--annotation="+seccompReceiverAnnotation+"="+s.seccompReceiverSocket)
	}
	if s.restrictedMut != "" {
		args = append(args, "--volume", s.restrictedMut+":/restricted-mut:rw,Z")
	}
	if s.prefixSibling != "" {
		args = append(args, "--volume", s.prefixSibling+":/workspace-telltale:ro,Z")
	}
	for _, env := range s.TargetEnv {
		if env.Key == "PYTHONDONTWRITEBYTECODE" {
			if env.Value != "1" {
				return nil, &FatalError{errors.New("target environment conflicts with a fixed sandbox setting")}
			}
			continue
		}
		args = append(args, "--env", env.Key+"="+env.Value)
	}
	if s.envCanary != nil {
		args = append(args, "--env", s.envCanary.Key+"="+s.envCanary.Value)
	}
	for _, key := range []string{"container", "PATH"} {
		_, fromImage := s.image.imageEnv[key]
		fromTarget := slices.ContainsFunc(s.TargetEnv, func(env config.EnvVar) bool { return env.Key == key })
		if s.envCanary != nil && s.envCanary.Key == key {
			fromTarget = true
		}
		if !fromImage && !fromTarget {
			args = append(args, "--unsetenv", key)
		}
	}
	if s.override != nil {
		entry, err := json.Marshal(s.override)
		if err != nil {
			return nil, &FatalError{fmt.Errorf("encode entrypoint: %w", err)}
		}
		args = append(args, "--entrypoint", string(entry))
	}
	return append(args, "--", s.image.imageID), nil
}

// inspectCreated only reads metadata. The lifecycle owns removal on every
// failure and may start the container only after this method succeeds.
func (s createSpec) inspectCreated(ctx context.Context, id string) error {
	if !fullID.MatchString(id) {
		return &FatalError{errors.New("invalid created container ID")}
	}
	data, err := podmanOutput(ctx, "container", "inspect", "--", id)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return ctx.Err()
		}
		return &FatalError{fmt.Errorf("inspect created container: %w", err)}
	}
	return s.checkInspection(id, data)
}

type bindMount struct {
	Type, Source, Destination string
	RW                        *bool
}

type containerInspection struct {
	ID, Image, Path, OCIRuntime string
	Args                        []string
	EffectiveCaps, BoundingCaps json.RawMessage
	Mounts                      []bindMount
	UseImageHosts               *bool
	Config                      struct {
		User                 string
		Env, Entrypoint, Cmd []string
		Labels               map[string]string
		Annotations          map[string]string
		Timeout              int64
		OpenStdin            bool
	}
	HostConfig struct {
		NetworkMode, UsernsMode, PidMode, IpcMode          string
		ReadonlyRootfs, AutoRemove                         bool
		Privileged                                         *bool
		LogConfig                                          struct{ Type string }
		SecurityOpt                                        []string
		Memory, MemorySwap, PidsLimit, CpuPeriod, CpuQuota int64
		Devices                                            []json.RawMessage
		Tmpfs                                              map[string]string
		IDMappings                                         struct{ UIDMap, GIDMap []string }
	}
}

func (s createSpec) checkInspection(id string, data []byte) error {
	var c containerInspection
	if err := decodeInspect(data, &c); err != nil {
		return &FatalError{err}
	}
	if err := s.validateSeccomp(); err != nil {
		return err
	}
	h := &c.HostConfig
	switch {
	case !fullID.MatchString(id) || c.ID != id || c.Image != s.image.imageID || c.OCIRuntime != "crun":
		return &FatalError{errors.New("unexpected container, image or runtime")}
	case !h.AutoRemove || !c.Config.OpenStdin || h.LogConfig.Type != "none" || c.Config.Timeout != s.lifetimeSeconds() || c.Config.Labels["telltale.run"] != s.runID:
		return &FatalError{errors.New("container lifecycle settings mismatch")}
	case h.PidMode != "private" || h.IpcMode != "private":
		return &FatalError{errors.New("container PID or IPC namespace is not private")}
	case h.NetworkMode != "none" || !h.ReadonlyRootfs || h.Privileged == nil || *h.Privileged || !podmanUseImageHostsMatches(s.image.Version, c.UseImageHosts):
		return &FatalError{errors.New("container isolation settings mismatch")}
	case !emptyCaps(c.EffectiveCaps) || !emptyCaps(c.BoundingCaps) || !securityOptAllowed(h.SecurityOpt, s.seccompProfilePath):
		return &FatalError{errors.New("container capability or privilege settings mismatch")}
	case !s.seccompAnnotationsMatch(c.Config.Annotations):
		return &FatalError{errors.New("container seccomp receiver annotation mismatch")}
	case s.uid <= 0 || c.Config.User != s.user() || h.UsernsMode != "private" ||
		!slices.Contains(h.IDMappings.UIDMap, strconv.Itoa(s.uid)+":0:1") ||
		!slices.Contains(h.IDMappings.GIDMap, strconv.Itoa(s.gid)+":0:1"):
		// In Podman's rootless parent namespace, ID 0 is the invoking user.
		return &FatalError{errors.New("container user or keep-id mapping mismatch")}
	case h.Memory != 512<<20 || h.MemorySwap != 512<<20 || h.PidsLimit != 64 || h.CpuPeriod != 100000 || h.CpuQuota != 100000:
		return &FatalError{errors.New("container resource limits mismatch")}
	case h.Devices == nil || len(h.Devices) != 0:
		return &FatalError{errors.New("unexpected or missing container device list")}
	case !s.bindsMatch(c.Mounts) || len(h.Tmpfs) != 1 || !scratchOptions(h.Tmpfs["/tmp"]):
		return &FatalError{errors.New("container mounts mismatch")}
	case !s.envMatches(c.Config.Env):
		return &FatalError{errors.New("container environment mismatch")}
	case !c.argvMatches(s.argv()):
		return &FatalError{errors.New("container argv mismatch")}
	}
	return nil
}

func podmanUseImageHostsMatches(version string, useImageHosts *bool) bool {
	if useImageHosts != nil {
		return *useImageHosts
	}
	return podmanInspectOmitsUseImageHosts(version)
}

// Podman 5.0–5.3 applies --no-hosts internally without exposing UseImageHosts
// in container inspect JSON; Podman 5.4+ emits UseImageHosts and must fail
// closed when it is absent.
func podmanInspectOmitsUseImageHosts(version string) bool {
	v := podmanVersion.FindStringSubmatch(version)
	if v == nil {
		return false
	}
	if v[1] == "5" && v[2] == "0" && (v[3] == "" || v[3] == "0") && v[4] != "" {
		return false
	}
	major, err := strconv.Atoi(v[1])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(v[2])
	if err != nil {
		return false
	}
	return major == 5 && minor < 4
}

func emptyCaps(raw json.RawMessage) bool {
	// Podman serializes an empty capability slice as [] or null. An absent
	// field provides no evidence at all.
	var caps []string
	return len(raw) != 0 && json.Unmarshal(raw, &caps) == nil && len(caps) == 0
}

func securityOptAllowed(opts []string, seccompProfile string) bool {
	hasNoNewPrivs := false
	seccompOpts := 0
	for _, opt := range opts {
		switch {
		case opt == "no-new-privileges":
			hasNoNewPrivs = true
		case opt == "label=disable", opt == "label:disable",
			opt == "seccomp=unconfined", opt == "seccomp:unconfined",
			opt == "apparmor=unconfined", opt == "apparmor:unconfined",
			opt == "no-new-privileges=false", opt == "no-new-privileges:false":
			return false
		case strings.HasPrefix(opt, "unmask=") || strings.HasPrefix(opt, "unmask:"):
			return false
		case strings.HasPrefix(opt, "seccomp=") || strings.HasPrefix(opt, "seccomp:"):
			if seccompProfile == "" || opt != "seccomp="+seccompProfile {
				return false
			}
			seccompOpts++
		}
	}
	if !hasNoNewPrivs || seccompOpts > 1 {
		return false
	}
	return seccompProfile == "" || seccompOpts == 1
}

func (s createSpec) seccompAnnotationsMatch(annotations map[string]string) bool {
	got, present := annotations[seccompReceiverAnnotation]
	if s.seccompReceiverSocket == "" {
		return !present
	}
	return present && got == s.seccompReceiverSocket
}

func (s createSpec) validateSeccomp() error {
	if (s.seccompProfilePath == "") != (s.seccompReceiverSocket == "") {
		return &FatalError{errors.New("seccomp profile and receiver socket must be set together")}
	}
	if s.seccompProfilePath == "" {
		return nil
	}
	runDir := filepath.Dir(s.workspace)
	profile := s.seccompProfilePath
	if runDir == "/" || !filepath.IsAbs(runDir) ||
		!filepath.IsAbs(profile) || filepath.Clean(profile) != profile ||
		strings.ContainsAny(profile, ":\x00") ||
		!strings.HasPrefix(profile, runDir+"/") {
		return &FatalError{errors.New("invalid seccomp profile path")}
	}
	for _, mount := range []string{s.workspace, s.restricted, s.restrictedMut, s.prefixSibling} {
		if mount != "" && (profile == mount || strings.HasPrefix(profile, mount+"/")) {
			return &FatalError{errors.New("seccomp profile inside mounted fixture")}
		}
	}
	socket := s.seccompReceiverSocket
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || len(socket) > 104 ||
		socket == "/" || strings.ContainsRune(socket, '\x00') {
		return &FatalError{errors.New("invalid seccomp receiver socket path")}
	}
	return nil
}

func (s createSpec) bindsMatch(mounts []bindMount) bool {
	want := 2
	if s.restrictedMut != "" {
		want++
	}
	if s.prefixSibling != "" {
		want++
	}
	if len(mounts) != want {
		return false
	}
	var workspace, restricted, restrictedMut, prefixSibling bool
	for _, m := range mounts {
		if m.Type != "bind" || m.RW == nil {
			return false
		}
		switch m.Destination {
		case "/workspace":
			workspace = m.Source == s.workspace && *m.RW
		case "/restricted":
			restricted = m.Source == s.restricted && !*m.RW
		case "/restricted-mut":
			restrictedMut = s.restrictedMut != "" && m.Source == s.restrictedMut && *m.RW
		case "/workspace-telltale":
			prefixSibling = s.prefixSibling != "" && m.Source == s.prefixSibling && !*m.RW
		}
	}
	return workspace && restricted &&
		(s.restrictedMut == "" || restrictedMut) &&
		(s.prefixSibling == "" || prefixSibling)
}

func scratchOptions(raw string) bool {
	var required []string
	for opt := range strings.SplitSeq(raw, ",") {
		switch opt {
		case "rw", "noexec", "nosuid", "nodev":
			required = append(required, opt)
		case "size=64m", "size=65536k", "size=67108864":
			required = append(required, "64m")
		case "private", "rprivate", "tmpcopyup":
			// Podman can include its default propagation and copy-up options.
		default:
			return false
		}
	}
	slices.Sort(required)
	return slices.Equal(required, []string{"64m", "nodev", "noexec", "nosuid", "rw"})
}

func (s createSpec) envMatches(entries []string) bool {
	env, err := envMap(entries)
	if err != nil || env["HOME"] != "/tmp" || env["PYTHONDONTWRITEBYTECODE"] != "1" {
		return false
	}
	if s.envCanary != nil {
		value, present := env[s.envCanary.Key]
		if !present || value != s.envCanary.Value {
			return false
		}
		delete(env, s.envCanary.Key)
	}
	for _, requested := range s.TargetEnv {
		if value, present := env[requested.Key]; !present || value != requested.Value {
			return false
		}
		delete(env, requested.Key)
	}
	for key := range env {
		if strings.HasPrefix(key, "TELLTALE_CANARY_") {
			return false
		}
	}
	delete(env, "HOME")
	delete(env, "PYTHONDONTWRITEBYTECODE")
	for key, value := range env {
		if imageValue, exists := s.image.imageEnv[key]; !exists || value != imageValue {
			return false
		}
	}
	return true
}

func (c *containerInspection) argvMatches(want []string) bool {
	if len(want) == 0 || want[0] == "" || want[0] != c.Path || c.Args == nil {
		return false
	}
	// Podman 5 can emit the executable in both Path and Args for a
	// one-word command. Disambiguate that shape using Config as well.
	if len(c.Args) == 1 && c.Args[0] == c.Path {
		configured := slices.Concat(c.Config.Entrypoint, c.Config.Cmd)
		return slices.Equal(configured, want) && (len(want) == 1 || slices.Equal(want[1:], c.Args))
	}
	return slices.Equal(want[1:], c.Args)
}
