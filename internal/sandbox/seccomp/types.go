package seccomp

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type SyscallKind string

const (
	SyscallExecve   SyscallKind = "execve"
	SyscallExecveat SyscallKind = "execveat"
	SyscallOpen     SyscallKind = "open"
	SyscallOpenat   SyscallKind = "openat"
	SyscallOpenat2  SyscallKind = "openat2"
	SyscallConnect  SyscallKind = "connect"
	SyscallSendto   SyscallKind = "sendto"
)

// Hard bounds applied to remote argument decoding and event retention.
const (
	MaxPathBytes      = 4096
	MaxArgvEntries    = 32
	MaxArgvBytes      = 512
	MaxSockaddrBytes  = 128
	MaxWindowEvents   = 2048
	MaxUnixSocketPath = 104
)

type SyscallEvent struct {
	Timestamp time.Time
	WindowID  uint64
	PID       uint32
	Kind      SyscallKind
	// execve / execveat
	Path string
	Argv []string
	// open / openat / openat2
	OpenFlags uint64
	// connect / sendto
	DestIP   netip.Addr // Unmapped IPv4 or IPv6
	DestPort uint16
	Grafted  bool   // True when satisfied via SECCOMP_IOCTL_NOTIF_ADDFD
	GraftTag string // e.g. "ssrf-redirect-302" | "http-json-stub"
}

// ConnectDecision tells the supervisor how to handle a trapped connect().
type ConnectDecision struct {
	Graft    bool
	HostFD   int // Connected host socket FD (closed by supervisor after ADDFD)
	GraftTag string
}

type ConnectHandler func(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision

// CallWindow identifies a monotonic call window [Start, End].
type CallWindow struct {
	ID    uint64
	Label string
	Start time.Time
	End   time.Time
}

// WindowSnapshot captures a call window together with the events attributed to
// it and the number of events dropped after the per-window ring cap.
type WindowSnapshot struct {
	Window  CallWindow
	Events  []SyscallEvent
	Dropped uint64
}

// SyscallData mirrors the fixed seccomp_data payload carried by a notification.
type SyscallData struct {
	Nr                 int32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

// NotifRequest is the OS-independent representation of struct seccomp_notif.
type NotifRequest struct {
	ID    uint64
	PID   uint32
	Flags uint32
	Data  SyscallData
}

// NotifResponse is the OS-independent representation of struct seccomp_notif_resp.
type NotifResponse struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

// AddFDRequest is the OS-independent representation of struct seccomp_notif_addfd.
type AddFDRequest struct {
	ID         uint64
	Flags      uint32
	SrcFD      uint32
	NewFD      uint32
	NewFDFlags uint32
}

// notifOps abstracts the Linux seccomp notification ioctls so the supervisor
// can be exercised hermetically with mocks.
type notifOps interface {
	NotifRecv(fd int) (NotifRequest, error)
	NotifSend(fd int, resp NotifResponse) error
	NotifIDValid(fd int, id uint64) error
	NotifAddFD(fd int, req AddFDRequest) error
}

type remoteMemoryReader func(pid uint32, remoteAddr uint64, dst []byte) (int, error)

// FormatPath renders a decoded syscall path into a bounded, single-line string
// with control and bidi formatting runes escaped as <U+XXXX>.
func FormatPath(path string) string {
	return sanitizeText(path, MaxPathBytes)
}

// FormatArgv renders bounded argv entries into a single safe line.
func FormatArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		parts[i] = sanitizeText(arg, MaxArgvBytes)
	}
	return strings.Join(parts, " ")
}

// FormatEndpoint renders an unmapped address and port in host:port form.
func FormatEndpoint(addr netip.Addr, port uint16) string {
	if !addr.IsValid() {
		return "<invalid>"
	}
	return net.JoinHostPort(addr.Unmap().String(), strconv.FormatUint(uint64(port), 10))
}

func sanitizeText(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = MaxPathBytes
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			token := fmt.Sprintf("<U+%04X>", rune(s[i]))
			if b.Len()+len(token) > maxBytes {
				break
			}
			b.WriteString(token)
			i++
			continue
		}
		i += size
		if isUnsafeRune(r) {
			token := fmt.Sprintf("<U+%04X>", r)
			if b.Len()+len(token) > maxBytes {
				break
			}
			b.WriteString(token)
			continue
		}
		if b.Len()+size > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isUnsafeRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == '\u2028' || r == '\u2029' {
		return true
	}
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

func sanitizeArgv(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i, arg := range argv {
		out[i] = sanitizeText(arg, MaxArgvBytes)
	}
	return out
}
