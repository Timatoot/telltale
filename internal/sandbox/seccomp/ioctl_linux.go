//go:build linux

package seccomp

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Exact C-ABI layouts from linux/seccomp.h.
type seccompData struct {
	Nr                 int32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

type seccompNotif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	Data  seccompData
}

type seccompNotifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type seccompNotifAddFD struct {
	ID         uint64
	Flags      uint32
	SrcFD      uint32
	NewFD      uint32
	NewFDFlags uint32
}

// NotifRecv receives the next pending notification from a seccomp user-notify fd.
func NotifRecv(fd int) (NotifRequest, error) {
	if fd < 0 {
		return NotifRequest{}, unix.EBADF
	}
	var raw seccompNotif
	for {
		//nolint:gosec // Linux ioctl ABI requires passing a pointer to the exact C-ABI struct.
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SECCOMP_IOCTL_NOTIF_RECV), uintptr(unsafe.Pointer(&raw)))
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return NotifRequest{}, fmt.Errorf("seccomp notif recv: %w", errno)
		}
		break
	}
	return NotifRequest{
		ID:    raw.ID,
		PID:   raw.PID,
		Flags: raw.Flags,
		Data: SyscallData{
			Nr:                 raw.Data.Nr,
			Arch:               raw.Data.Arch,
			InstructionPointer: raw.Data.InstructionPointer,
			Args:               raw.Data.Args,
		},
	}, nil
}

// NotifSend sends a continue/error/return response to a seccomp notification.
func NotifSend(fd int, resp NotifResponse) error {
	if fd < 0 {
		return unix.EBADF
	}
	raw := seccompNotifResp(resp)
	for {
		//nolint:gosec // Linux ioctl ABI requires passing a pointer to the exact C-ABI struct.
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SECCOMP_IOCTL_NOTIF_SEND), uintptr(unsafe.Pointer(&raw)))
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return fmt.Errorf("seccomp notif send: %w", errno)
		}
		return nil
	}
}

// NotifIDValid verifies that a notification ID still belongs to a live syscall.
func NotifIDValid(fd int, id uint64) error {
	if fd < 0 {
		return unix.EBADF
	}
	value := id
	for {
		//nolint:gosec // Linux ioctl ABI requires passing a pointer to the exact C-ABI struct.
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SECCOMP_IOCTL_NOTIF_ID_VALID), uintptr(unsafe.Pointer(&value)))
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return fmt.Errorf("seccomp notif id valid: %w", errno)
		}
		return nil
	}
}

// NotifAddFD injects a host file descriptor into the target process.
func NotifAddFD(fd int, req AddFDRequest) error {
	if fd < 0 {
		return unix.EBADF
	}
	raw := seccompNotifAddFD(req)
	for {
		//nolint:gosec // Linux ioctl ABI requires passing a pointer to the exact C-ABI struct.
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SECCOMP_IOCTL_NOTIF_ADDFD), uintptr(unsafe.Pointer(&raw)))
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return fmt.Errorf("seccomp notif addfd: %w", errno)
		}
		return nil
	}
}

// Native syscall numbers for the supported Linux architectures.
var syscallNumberTables = map[string]map[SyscallKind]int32{
	"amd64": {
		SyscallExecve:   59,
		SyscallExecveat: 322,
		SyscallOpen:     2,
		SyscallOpenat:   257,
		SyscallOpenat2:  437,
		SyscallConnect:  42,
		SyscallSendto:   44,
	},
	"arm64": {
		SyscallExecve:   221,
		SyscallExecveat: 281,
		SyscallOpenat:   56,
		SyscallOpenat2:  437,
		SyscallConnect:  203,
		SyscallSendto:   206,
	},
}

func syscallKindForNr(nr int32) (SyscallKind, bool) {
	table, ok := syscallNumberTables[runtime.GOARCH]
	if !ok {
		return "", false
	}
	if openNr, exists := table[SyscallOpen]; exists && nr == openNr {
		return SyscallOpen, true
	}
	switch nr {
	case table[SyscallExecve]:
		return SyscallExecve, true
	case table[SyscallExecveat]:
		return SyscallExecveat, true
	case table[SyscallOpenat]:
		return SyscallOpenat, true
	case table[SyscallOpenat2]:
		return SyscallOpenat2, true
	case table[SyscallConnect]:
		return SyscallConnect, true
	case table[SyscallSendto]:
		return SyscallSendto, true
	default:
		return "", false
	}
}

type linuxNotifOps struct{}

func (linuxNotifOps) NotifRecv(fd int) (NotifRequest, error) { return NotifRecv(fd) }

func (linuxNotifOps) NotifSend(fd int, resp NotifResponse) error { return NotifSend(fd, resp) }

func (linuxNotifOps) NotifIDValid(fd int, id uint64) error { return NotifIDValid(fd, id) }

func (linuxNotifOps) NotifAddFD(fd int, req AddFDRequest) error { return NotifAddFD(fd, req) }

var _ notifOps = linuxNotifOps{}
