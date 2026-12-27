//go:build linux

package seccomp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

var (
	// ErrNotificationGone indicates the syscall notification is no longer valid
	// (typically ENOENT from SECCOMP_IOCTL_NOTIF_ID_VALID).
	ErrNotificationGone = errors.New("seccomp: notification no longer valid")
	// ErrRemoteMemory indicates a bounded process_vm_readv argument read failed.
	ErrRemoteMemory = errors.New("seccomp: remote memory read failed")
)

type memReader struct {
	ops  notifOps
	read remoteMemoryReader
}

func newMemReader(ops notifOps, read remoteMemoryReader) *memReader {
	if read == nil {
		read = readProcessVMReadv
	}
	return &memReader{ops: ops, read: read}
}

func readProcessVMReadv(pid uint32, remoteAddr uint64, dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if pid == 0 {
		return 0, unix.ESRCH
	}
	if remoteAddr == 0 {
		return 0, unix.EFAULT
	}
	local := []unix.Iovec{{Base: &dst[0], Len: uint64(len(dst))}}
	remote := []unix.RemoteIovec{{Base: uintptr(remoteAddr), Len: len(dst)}}
	//nolint:gosec // Linux pid values fit in int on supported 64-bit architectures.
	n, err := unix.ProcessVMReadv(int(pid), local, remote, 0)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, unix.EIO
	}
	return n, nil
}

func (r *memReader) validate(notifyFD int, id uint64) error {
	if r.ops == nil {
		return errors.New("seccomp: missing notification operations")
	}
	err := r.ops.NotifIDValid(notifyFD, id)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotificationGone) {
		return err
	}
	if errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: %w", ErrNotificationGone, err)
	}
	return fmt.Errorf("validate seccomp notification: %w", err)
}

// ReadCString reads a NUL-terminated string from remote process memory with a
// hard byte cap and mandatory SECCOMP_IOCTL_NOTIF_ID_VALID checks both before
// and after process_vm_readv.
func (r *memReader) ReadCString(notifyFD int, id uint64, pid uint32, addr uint64, maxLen int) (string, error) {
	return r.readCString(notifyFD, id, pid, addr, maxLen, false)
}

func (r *memReader) readCString(notifyFD int, id uint64, pid uint32, addr uint64, maxLen int, truncate bool) (string, error) {
	if addr == 0 {
		return "", errors.New("seccomp: null string pointer")
	}
	if maxLen <= 0 || maxLen > MaxPathBytes {
		maxLen = MaxPathBytes
	}
	if err := r.validate(notifyFD, id); err != nil {
		return "", err
	}
	buf := make([]byte, maxLen)
	n, readErr := r.read(pid, addr, buf)
	if err := r.validate(notifyFD, id); err != nil {
		return "", err
	}
	if readErr != nil {
		return "", fmt.Errorf("%w: %w", ErrRemoteMemory, readErr)
	}
	if n < 0 {
		n = 0
	}
	if n > len(buf) {
		n = len(buf)
	}
	idx := bytes.IndexByte(buf[:n], 0)
	if idx < 0 {
		if n == len(buf) {
			if truncate {
				return string(buf[:n]), nil
			}
			return "", fmt.Errorf("%w: string exceeds %d bytes", ErrRemoteMemory, maxLen)
		}
		return "", fmt.Errorf("%w: unterminated string", ErrRemoteMemory)
	}
	return string(buf[:idx]), nil
}

// ReadStringArray reads a NULL-terminated string pointer array, stopping at the
// hard entry cap and reading each string with the bounded string helper.
func (r *memReader) ReadStringArray(notifyFD int, id uint64, pid uint32, addr uint64, maxEntries, maxLen int) ([]string, error) {
	if maxEntries <= 0 || maxEntries > MaxArgvEntries {
		maxEntries = MaxArgvEntries
	}
	if maxLen <= 0 || maxLen > MaxArgvBytes {
		maxLen = MaxArgvBytes
	}
	if addr == 0 {
		return nil, nil
	}
	if err := r.validate(notifyFD, id); err != nil {
		return nil, err
	}
	buf := make([]byte, maxEntries*8)
	n, readErr := r.read(pid, addr, buf)
	if err := r.validate(notifyFD, id); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrRemoteMemory, readErr)
	}
	if n < 0 || n > len(buf) || n%8 != 0 {
		return nil, fmt.Errorf("%w: truncated argv array", ErrRemoteMemory)
	}
	argv := make([]string, 0, n/8)
	terminated := false
	for off := 0; off < n; off += 8 {
		ptr := binary.NativeEndian.Uint64(buf[off : off+8])
		if ptr == 0 {
			terminated = true
			break
		}
		str, err := r.readCString(notifyFD, id, pid, ptr, maxLen, true)
		if err != nil {
			return nil, err
		}
		argv = append(argv, str)
	}
	if !terminated && n < len(buf) {
		return nil, fmt.Errorf("%w: truncated argv array", ErrRemoteMemory)
	}
	return argv, nil
}

// ReadSockaddr reads a bounded sockaddr from remote process memory and decodes
// it with ParseSockaddr, validating the notification ID before and after the read.
func (r *memReader) ReadSockaddr(notifyFD int, id uint64, pid uint32, addr uint64, length uint64) (netip.Addr, uint16, uint16, bool, error) {
	if addr == 0 {
		return netip.Addr{}, 0, 0, false, errors.New("seccomp: null sockaddr pointer")
	}
	if length < 2 || length > MaxSockaddrBytes {
		return netip.Addr{}, 0, 0, false, fmt.Errorf("seccomp: invalid sockaddr length %d", length)
	}
	if err := r.validate(notifyFD, id); err != nil {
		return netip.Addr{}, 0, 0, false, err
	}
	buf := make([]byte, int(length))
	n, readErr := r.read(pid, addr, buf)
	if err := r.validate(notifyFD, id); err != nil {
		return netip.Addr{}, 0, 0, false, err
	}
	if readErr != nil {
		return netip.Addr{}, 0, 0, false, fmt.Errorf("%w: %w", ErrRemoteMemory, readErr)
	}
	if n != len(buf) {
		return netip.Addr{}, 0, 0, false, fmt.Errorf("%w: short sockaddr read", ErrRemoteMemory)
	}
	ip, port, family, ok := ParseSockaddr(buf)
	return ip, port, family, ok, nil
}

// ParseSockaddr decodes a raw sockaddr buffer into an Unmapped address, port,
// and family. IPv4-mapped IPv6 addresses are unmapped to IPv4.
func ParseSockaddr(raw []byte) (netip.Addr, uint16, uint16, bool) {
	if len(raw) < 2 {
		return netip.Addr{}, 0, 0, false
	}
	family := binary.NativeEndian.Uint16(raw[:2])
	switch family {
	case unix.AF_INET:
		if len(raw) < 16 {
			return netip.Addr{}, 0, family, false
		}
		port := binary.BigEndian.Uint16(raw[2:4])
		var ip [4]byte
		copy(ip[:], raw[4:8])
		return netip.AddrFrom4(ip), port, family, true
	case unix.AF_INET6:
		if len(raw) < 28 {
			return netip.Addr{}, 0, family, false
		}
		port := binary.BigEndian.Uint16(raw[2:4])
		var ip [16]byte
		copy(ip[:], raw[8:24])
		return netip.AddrFrom16(ip).Unmap(), port, family, true
	case unix.AF_UNIX:
		return netip.Addr{}, 0, family, true
	default:
		return netip.Addr{}, 0, family, false
	}
}
