package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Compile-time C-ABI struct size assertions for Linux seccomp user-notify.
var (
	_ [80]byte = [unsafe.Sizeof(seccompNotif{})]byte{}
	_ [24]byte = [unsafe.Sizeof(seccompNotifResp{})]byte{}
	_ [24]byte = [unsafe.Sizeof(seccompNotifAddFD{})]byte{}
)

type mockNotifOps struct {
	mu           sync.Mutex
	recvFn       func(fd int) (NotifRequest, error)
	sendFn       func(fd int, resp NotifResponse) error
	sends        []NotifResponse
	sendErr      error
	idValidFn    func(fd int, id uint64) error
	idValidCalls []uint64
	addFDs       []AddFDRequest
	addFDErr     error
}

func (m *mockNotifOps) NotifRecv(fd int) (NotifRequest, error) {
	m.mu.Lock()
	fn := m.recvFn
	m.mu.Unlock()
	if fn != nil {
		return fn(fd)
	}
	return NotifRequest{}, unix.EAGAIN
}

func (m *mockNotifOps) NotifSend(fd int, resp NotifResponse) error {
	m.mu.Lock()
	fn := m.sendFn
	sendErr := m.sendErr
	if fn == nil && sendErr == nil {
		m.sends = append(m.sends, resp)
	}
	m.mu.Unlock()
	if fn != nil {
		if err := fn(fd, resp); err != nil {
			return err
		}
		m.mu.Lock()
		m.sends = append(m.sends, resp)
		m.mu.Unlock()
		return nil
	}
	return sendErr
}

func (m *mockNotifOps) NotifIDValid(_ int, id uint64) error {
	m.mu.Lock()
	m.idValidCalls = append(m.idValidCalls, id)
	fn := m.idValidFn
	m.mu.Unlock()
	if fn != nil {
		return fn(0, id)
	}
	return nil
}

func (m *mockNotifOps) NotifAddFD(_ int, req AddFDRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addFDs = append(m.addFDs, req)
	return m.addFDErr
}

func (m *mockNotifOps) sentResponses() []NotifResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]NotifResponse(nil), m.sends...)
}

func (m *mockNotifOps) idValidCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.idValidCalls)
}

func (m *mockNotifOps) addFDRequests() []AddFDRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AddFDRequest(nil), m.addFDs...)
}

type fakeMemory struct {
	mu    sync.Mutex
	base  uint64
	data  []byte
	next  int
	err   error
	reads int
}

func newFakeMemory(size int) *fakeMemory {
	if size <= 0 {
		size = 64 * 1024
	}
	return &fakeMemory{base: 0x10000000, data: make([]byte, size)}
}

func (m *fakeMemory) alloc(n int) int {
	off := (m.next + 7) &^ 7
	if off+n > len(m.data) {
		panic("fakeMemory exhausted")
	}
	m.next = off + n
	return off
}

func (m *fakeMemory) addr(off int) uint64 {
	// Derive the offset from slice lengths so the conversion stays range-safe.
	return m.base + uint64(len(m.data)) - uint64(len(m.data[off:]))
}

func (m *fakeMemory) putRaw(b []byte) uint64 {
	off := m.alloc(len(b))
	copy(m.data[off:], b)
	return m.addr(off)
}

func (m *fakeMemory) putString(s string) uint64 {
	off := m.alloc(len(s) + 1)
	copy(m.data[off:], s)
	return m.addr(off)
}

func (m *fakeMemory) putUnterminated(n int) uint64 {
	off := m.alloc(n)
	for i := range n {
		m.data[off+i] = 'a'
	}
	return m.addr(off)
}

func (m *fakeMemory) putPointers(ptrs ...uint64) uint64 {
	off := m.alloc(len(ptrs) * 8)
	for i, ptr := range ptrs {
		binary.NativeEndian.PutUint64(m.data[off+i*8:off+i*8+8], ptr)
	}
	return m.addr(off)
}

func (m *fakeMemory) putStringArray(args []string) uint64 {
	ptrs := make([]uint64, 0, len(args)+1)
	for _, arg := range args {
		ptrs = append(ptrs, m.putString(arg))
	}
	ptrs = append(ptrs, 0)
	return m.putPointers(ptrs...)
}

func (m *fakeMemory) putSockaddrIn(ip [4]byte, port uint16) uint64 {
	return m.putRaw(makeSockaddrIn(ip, port))
}

func (m *fakeMemory) putSockaddrIn6(ip [16]byte, port uint16) uint64 {
	return m.putRaw(makeSockaddrIn6(ip, port))
}

func (m *fakeMemory) read(_ uint32, addr uint64, dst []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reads++
	if m.err != nil {
		return 0, m.err
	}
	if addr < m.base {
		return 0, unix.EFAULT
	}
	offset := addr - m.base
	if offset >= uint64(len(m.data)) {
		return 0, unix.EFAULT
	}
	n := copy(dst, m.data[offset:])
	if n == 0 && len(dst) > 0 {
		return 0, unix.EFAULT
	}
	return n, nil
}

func (m *fakeMemory) readsCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reads
}

func newTestSupervisor(ops *mockNotifOps, mem *fakeMemory) *Supervisor {
	var reader *memReader
	if mem != nil {
		reader = newMemReader(ops, mem.read)
	} else {
		reader = newMemReader(ops, nil)
	}
	sup := newSupervisorCore(ops, reader)
	sup.closeFD = func(int) error { return nil }
	return sup
}

func makeSockaddrIn(ip [4]byte, port uint16) []byte {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw[0:2], uint16(unix.AF_INET))
	binary.BigEndian.PutUint16(raw[2:4], port)
	copy(raw[4:8], ip[:])
	return raw
}

func makeSockaddrIn6(ip [16]byte, port uint16) []byte {
	raw := make([]byte, 28)
	binary.NativeEndian.PutUint16(raw[0:2], uint16(unix.AF_INET6))
	binary.BigEndian.PutUint16(raw[2:4], port)
	copy(raw[8:24], ip[:])
	return raw
}

func makeSockaddrUnix(path string) []byte {
	raw := make([]byte, 2+len(path)+1)
	binary.NativeEndian.PutUint16(raw[0:2], uint16(unix.AF_UNIX))
	copy(raw[2:], path)
	return raw
}

func requestFor(kind SyscallKind, id uint64, pid uint32, args [6]uint64) NotifRequest {
	return NotifRequest{
		ID:  id,
		PID: pid,
		Data: SyscallData{
			Nr:   syscallNumberTables[runtime.GOARCH][kind],
			Args: args,
		},
	}
}

func buildExecveRequest(mem *fakeMemory, id uint64, pid uint32, path string, args []string) NotifRequest {
	pathAddr := mem.putString(path)
	argvAddr := mem.putStringArray(args)
	return requestFor(SyscallExecve, id, pid, [6]uint64{pathAddr, argvAddr})
}

func buildOpenatRequest(mem *fakeMemory, id uint64, pid uint32, path string, flags uint64) NotifRequest {
	pathAddr := mem.putString(path)
	return requestFor(SyscallOpenat, id, pid, [6]uint64{0, pathAddr, flags})
}

func TestSeccompABIStructLayout(t *testing.T) {
	var notif seccompNotif
	var data seccompData
	var resp seccompNotifResp
	var addfd seccompNotifAddFD

	sizeChecks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"seccompData", unsafe.Sizeof(seccompData{}), 64},
		{"seccompNotif", unsafe.Sizeof(notif), 80},
		{"seccompNotifResp", unsafe.Sizeof(resp), 24},
		{"seccompNotifAddFD", unsafe.Sizeof(addfd), 24},
	}
	for _, check := range sizeChecks {
		if check.got != check.want {
			t.Errorf("%s size = %d, want %d", check.name, check.got, check.want)
		}
	}

	alignChecks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"seccompNotif", unsafe.Alignof(notif), 8},
		{"seccompNotifResp", unsafe.Alignof(resp), 8},
		{"seccompNotifAddFD", unsafe.Alignof(addfd), 8},
	}
	for _, check := range alignChecks {
		if check.got != check.want {
			t.Errorf("%s alignment = %d, want %d", check.name, check.got, check.want)
		}
	}

	offsetChecks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"notif.ID", unsafe.Offsetof(notif.ID), 0},
		{"notif.PID", unsafe.Offsetof(notif.PID), 8},
		{"notif.Flags", unsafe.Offsetof(notif.Flags), 12},
		{"notif.Data", unsafe.Offsetof(notif.Data), 16},
		{"data.Nr", unsafe.Offsetof(data.Nr), 0},
		{"data.Arch", unsafe.Offsetof(data.Arch), 4},
		{"data.InstructionPointer", unsafe.Offsetof(data.InstructionPointer), 8},
		{"data.Args", unsafe.Offsetof(data.Args), 16},
		{"resp.ID", unsafe.Offsetof(resp.ID), 0},
		{"resp.Val", unsafe.Offsetof(resp.Val), 8},
		{"resp.Error", unsafe.Offsetof(resp.Error), 16},
		{"resp.Flags", unsafe.Offsetof(resp.Flags), 20},
		{"addfd.ID", unsafe.Offsetof(addfd.ID), 0},
		{"addfd.Flags", unsafe.Offsetof(addfd.Flags), 8},
		{"addfd.SrcFD", unsafe.Offsetof(addfd.SrcFD), 12},
		{"addfd.NewFD", unsafe.Offsetof(addfd.NewFD), 16},
		{"addfd.NewFDFlags", unsafe.Offsetof(addfd.NewFDFlags), 20},
	}
	for _, check := range offsetChecks {
		if check.got != check.want {
			t.Errorf("%s offset = %d, want %d", check.name, check.got, check.want)
		}
	}
}

func TestSeccompIoctlConstantsAndSyscallTables(t *testing.T) {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		checks := []struct {
			name string
			got  uint64
			want uint64
		}{
			{"SECCOMP_IOCTL_NOTIF_RECV", uint64(unix.SECCOMP_IOCTL_NOTIF_RECV), 0xC0502100},
			{"SECCOMP_IOCTL_NOTIF_SEND", uint64(unix.SECCOMP_IOCTL_NOTIF_SEND), 0xC0182101},
			{"SECCOMP_IOCTL_NOTIF_ID_VALID", uint64(unix.SECCOMP_IOCTL_NOTIF_ID_VALID), 0x40082102},
			{"SECCOMP_IOCTL_NOTIF_ADDFD", uint64(unix.SECCOMP_IOCTL_NOTIF_ADDFD), 0x40182103},
			{"SECCOMP_USER_NOTIF_FLAG_CONTINUE", uint64(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE), 1},
			{"SECCOMP_ADDFD_FLAG_SETFD", uint64(unix.SECCOMP_ADDFD_FLAG_SETFD), 1},
			{"SECCOMP_ADDFD_FLAG_SEND", uint64(unix.SECCOMP_ADDFD_FLAG_SEND), 2},
		}
		for _, check := range checks {
			if check.got != check.want {
				t.Errorf("%s = %#x, want %#x", check.name, check.got, check.want)
			}
		}
	}

	expected := map[string]map[SyscallKind]int32{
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
	for arch, wantTable := range expected {
		gotTable, ok := syscallNumberTables[arch]
		if !ok {
			t.Errorf("missing syscall table for %s", arch)
			continue
		}
		if len(gotTable) != len(wantTable) {
			t.Errorf("%s syscall table has %d entries, want %d", arch, len(gotTable), len(wantTable))
		}
		for kind, wantNr := range wantTable {
			if gotNr := gotTable[kind]; gotNr != wantNr {
				t.Errorf("%s %s = %d, want %d", arch, kind, gotNr, wantNr)
			}
		}
	}
	for kind, nr := range syscallNumberTables[runtime.GOARCH] {
		gotKind, ok := syscallKindForNr(nr)
		if !ok || gotKind != kind {
			t.Errorf("syscallKindForNr(%d) = (%q, %v), want (%q, true)", nr, gotKind, ok, kind)
		}
	}
	if _, ok := syscallKindForNr(-1); ok {
		t.Error("syscallKindForNr(-1) unexpectedly matched")
	}
	if _, ok := syscallKindForNr(0); ok {
		t.Error("syscallKindForNr(0) unexpectedly matched")
	}
}

func TestParseSockaddr(t *testing.T) {
	ipv4 := [4]byte{198, 51, 100, 42}
	ipv6 := netip.MustParseAddr("2001:db8::1").As16()
	mapped := netip.MustParseAddr("::ffff:198.51.100.42").As16()

	raw4 := makeSockaddrIn(ipv4, 8080)
	raw6 := makeSockaddrIn6(ipv6, 443)
	rawMapped := makeSockaddrIn6(mapped, 8080)
	rawUnix := makeSockaddrUnix("/tmp/test.sock")

	cases := []struct {
		name       string
		raw        []byte
		wantIP     netip.Addr
		wantPort   uint16
		wantFamily uint16
		wantOK     bool
	}{
		{
			name:       "ipv4",
			raw:        raw4,
			wantIP:     netip.MustParseAddr("198.51.100.42"),
			wantPort:   8080,
			wantFamily: uint16(unix.AF_INET),
			wantOK:     true,
		},
		{
			name:       "ipv6",
			raw:        raw6,
			wantIP:     netip.MustParseAddr("2001:db8::1"),
			wantPort:   443,
			wantFamily: uint16(unix.AF_INET6),
			wantOK:     true,
		},
		{
			name:       "ipv4-mapped-ipv6",
			raw:        rawMapped,
			wantIP:     netip.MustParseAddr("198.51.100.42"),
			wantPort:   8080,
			wantFamily: uint16(unix.AF_INET6),
			wantOK:     true,
		},
		{
			name:       "unix",
			raw:        rawUnix,
			wantFamily: uint16(unix.AF_UNIX),
			wantOK:     true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, port, family, ok := ParseSockaddr(tc.raw)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if family != tc.wantFamily {
				t.Errorf("family = %d, want %d", family, tc.wantFamily)
			}
			if !tc.wantOK {
				return
			}
			if tc.name == "unix" {
				if ip.IsValid() {
					t.Errorf("AF_UNIX ip = %v, want invalid", ip)
				}
				if port != 0 {
					t.Errorf("AF_UNIX port = %d, want 0", port)
				}
				return
			}
			if ip != tc.wantIP {
				t.Errorf("ip = %v, want %v", ip, tc.wantIP)
			}
			if tc.name == "ipv4-mapped-ipv6" && !ip.Is4() {
				t.Errorf("mapped IPv6 did not unmap to IPv4: %v", ip)
			}
			if port != tc.wantPort {
				t.Errorf("port = %d, want %d", port, tc.wantPort)
			}
		})
	}

	invalid := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"one-byte", []byte{2}},
		{"truncated-ipv4", raw4[:15]},
		{"truncated-ipv6", raw6[:27]},
		{"truncated-unix", rawUnix[:1]},
		{"unknown-family", func() []byte {
			raw := makeSockaddrIn(ipv4, 80)
			binary.NativeEndian.PutUint16(raw[0:2], 99)
			return raw
		}()},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, ok := ParseSockaddr(tc.raw); ok {
				t.Fatalf("ParseSockaddr(%x) unexpectedly succeeded", tc.raw)
			}
		})
	}
	for _, raw := range [][]byte{raw4, raw6, rawUnix} {
		for i := range len(raw) {
			_, _, _, _ = ParseSockaddr(raw[:i])
		}
	}
}

func TestFormatHelpers(t *testing.T) {
	unsafePath := "/tmp/ok\n\x1b[31m\u202e"
	formatted := FormatPath(unsafePath)
	if strings.ContainsAny(formatted, "\n\x1b\u202e") {
		t.Fatalf("FormatPath left unsafe runes in %q", formatted)
	}
	if !strings.Contains(formatted, "<U+000A>") || !strings.Contains(formatted, "<U+001B>") || !strings.Contains(formatted, "<U+202E>") {
		t.Fatalf("FormatPath = %q, want escaped control runes", formatted)
	}
	if got := FormatPath(string([]byte{'a', 0xff, 'b'})); !strings.Contains(got, "<U+00FF>") {
		t.Errorf("FormatPath invalid UTF-8 = %q, want <U+00FF>", got)
	}
	if got := FormatPath(strings.Repeat("x", MaxPathBytes+10)); len(got) > MaxPathBytes {
		t.Errorf("FormatPath length = %d, want <= %d", len(got), MaxPathBytes)
	}
	if got := FormatArgv([]string{"echo", "hello world"}); got != "echo hello world" {
		t.Errorf("FormatArgv = %q", got)
	}
	mapped := netip.MustParseAddr("::ffff:198.51.100.42")
	if got := FormatEndpoint(mapped, 8080); got != "198.51.100.42:8080" {
		t.Errorf("FormatEndpoint mapped = %q", got)
	}
	if got := FormatEndpoint(netip.Addr{}, 80); got != "<invalid>" {
		t.Errorf("FormatEndpoint invalid = %q", got)
	}
}

func TestReadStringArrayBoundsAndLimits(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(64 * 1024)
	reader := newMemReader(ops, mem.read)

	args := make([]string, 40)
	for i := range args {
		args[i] = fmt.Sprintf("arg-%02d", i)
	}
	arrayAddr := mem.putStringArray(args)
	got, err := reader.ReadStringArray(7, 100, 1234, arrayAddr, MaxArgvEntries, MaxArgvBytes)
	if err != nil {
		t.Fatalf("ReadStringArray: %v", err)
	}
	if len(got) != MaxArgvEntries {
		t.Fatalf("ReadStringArray returned %d entries, want %d", len(got), MaxArgvEntries)
	}
	if !slices.Equal(got, args[:MaxArgvEntries]) {
		t.Fatalf("ReadStringArray entries mismatch: %q", got)
	}

	got, err = reader.ReadStringArray(7, 101, 1234, 0, MaxArgvEntries, MaxArgvBytes)
	if err != nil || len(got) != 0 {
		t.Fatalf("ReadStringArray(NULL) = (%v, %v), want (nil, nil)", got, err)
	}

	maxArg := strings.Repeat("b", MaxArgvBytes-1)
	maxArgAddr := mem.putString(maxArg)
	maxArgArray := mem.putPointers(maxArgAddr, 0)
	got, err = reader.ReadStringArray(7, 102, 1234, maxArgArray, MaxArgvEntries, MaxArgvBytes)
	if err != nil || len(got) != 1 || got[0] != maxArg {
		t.Fatalf("ReadStringArray(max length) = (%d entries, %v), err=%v", len(got), got, err)
	}

	tooLongValue := strings.Repeat("c", MaxArgvBytes+128)
	tooLongAddr := mem.putString(tooLongValue)
	tooLongArray := mem.putPointers(tooLongAddr, 0)
	got, err = reader.ReadStringArray(7, 103, 1234, tooLongArray, MaxArgvEntries, MaxArgvBytes)
	if err != nil {
		t.Fatalf("ReadStringArray(over-length arg) err = %v, want truncated arg", err)
	}
	if len(got) != 1 || got[0] != strings.Repeat("c", MaxArgvBytes) {
		t.Fatalf("ReadStringArray(over-length arg) = %d entries (len=%d), want 1 entry truncated to %d", len(got), len(got[0]), MaxArgvBytes)
	}

	unterminated := mem.putUnterminated(MaxPathBytes)
	if _, err := reader.ReadCString(7, 104, 1234, unterminated, MaxPathBytes); !errors.Is(err, ErrRemoteMemory) {
		t.Fatalf("ReadCString(unterminated) err = %v, want ErrRemoteMemory", err)
	}

	truncMem := newFakeMemory(64)
	first := truncMem.putString("one")
	second := truncMem.putString("two")
	truncArray := truncMem.putPointers(first, second)
	truncMem.data = truncMem.data[:32]
	truncReader := newMemReader(ops, truncMem.read)
	if _, err := truncReader.ReadStringArray(7, 105, 1234, truncArray, MaxArgvEntries, MaxArgvBytes); !errors.Is(err, ErrRemoteMemory) {
		t.Fatalf("ReadStringArray(truncated) err = %v, want ErrRemoteMemory", err)
	}
}

func TestReadCStringTOCTOU(t *testing.T) {
	ops := &mockNotifOps{}
	var calls atomic.Int32
	ops.idValidFn = func(int, uint64) error {
		if calls.Add(1) == 2 {
			return unix.ENOENT
		}
		return nil
	}
	mem := newFakeMemory(1024)
	strAddr := mem.putString("hello")
	reader := newMemReader(ops, mem.read)

	value, err := reader.ReadCString(5, 77, 55, strAddr, MaxPathBytes)
	if value != "" {
		t.Fatalf("ReadCString returned %q on TOCTOU rejection", value)
	}
	if !errors.Is(err, ErrNotificationGone) || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("ReadCString err = %v, want ErrNotificationGone/ENOENT", err)
	}
	if ops.idValidCount() != 2 {
		t.Fatalf("NotifIDValid calls = %d, want 2", ops.idValidCount())
	}
	if mem.readsCount() != 1 {
		t.Fatalf("remote memory reads = %d, want 1", mem.readsCount())
	}

	firstGone := &mockNotifOps{idValidFn: func(int, uint64) error { return unix.ENOENT }}
	memFirst := newFakeMemory(1024)
	addrFirst := memFirst.putString("hello")
	readerFirst := newMemReader(firstGone, memFirst.read)
	if _, err := readerFirst.ReadCString(5, 78, 55, addrFirst, MaxPathBytes); !errors.Is(err, ErrNotificationGone) {
		t.Fatalf("ReadCString err = %v, want ErrNotificationGone", err)
	}
	if memFirst.readsCount() != 0 {
		t.Fatalf("remote memory read after pre-read ENOENT = %d, want 0", memFirst.readsCount())
	}
}

func TestReadSockaddr(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(1024)
	addr := mem.putSockaddrIn([4]byte{198, 51, 100, 10}, 8080)
	reader := newMemReader(ops, mem.read)

	ip, port, family, ok, err := reader.ReadSockaddr(3, 9, 100, addr, 16)
	if err != nil {
		t.Fatalf("ReadSockaddr: %v", err)
	}
	if !ok || family != uint16(unix.AF_INET) || port != 8080 || ip != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("ReadSockaddr = (%v, %d, %d, %v)", ip, port, family, ok)
	}

	for _, length := range []uint64{0, 1, MaxSockaddrBytes + 1, 4096} {
		if _, _, _, _, err := reader.ReadSockaddr(3, 9, 100, addr, length); err == nil {
			t.Errorf("ReadSockaddr length %d unexpectedly succeeded", length)
		}
	}

	shortOps := &mockNotifOps{}
	shortReader := newMemReader(shortOps, func(uint32, uint64, []byte) (int, error) {
		return 8, nil
	})
	if _, _, _, _, err := shortReader.ReadSockaddr(3, 10, 100, addr, 16); !errors.Is(err, ErrRemoteMemory) {
		t.Fatalf("ReadSockaddr short read err = %v, want ErrRemoteMemory", err)
	}

	var validCalls atomic.Int32
	toctouOps := &mockNotifOps{idValidFn: func(int, uint64) error {
		if validCalls.Add(1) == 2 {
			return unix.ENOENT
		}
		return nil
	}}
	toctouMem := newFakeMemory(1024)
	toctouAddr := toctouMem.putSockaddrIn([4]byte{198, 51, 100, 10}, 8080)
	toctouReader := newMemReader(toctouOps, toctouMem.read)
	if _, _, _, _, err := toctouReader.ReadSockaddr(3, 11, 100, toctouAddr, 16); !errors.Is(err, ErrNotificationGone) {
		t.Fatalf("ReadSockaddr TOCTOU err = %v, want ErrNotificationGone", err)
	}
}

func TestSupervisorPreArmDrainAndArm(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(4096)
	sup := newTestSupervisor(ops, mem)
	req := buildExecveRequest(mem, 10, 400, "/bin/echo", []string{"/bin/echo", "hi"})

	preWindow := sup.BeginWindow("pre-arm")
	sup.handleNotification(9, &req)
	if events := sup.EndWindow(preWindow); len(events) != 0 {
		t.Fatalf("pre-arm events = %d, want 0", len(events))
	}
	sends := ops.sentResponses()
	if len(sends) != 1 || sends[0].ID != 10 || sends[0].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
		t.Fatalf("pre-arm sends = %+v, want one CONTINUE for id 10", sends)
	}
	if ops.idValidCount() != 0 {
		t.Fatalf("pre-arm decoded remote memory (%d validations), want 0", ops.idValidCount())
	}

	sup.Arm()
	window := sup.BeginWindow("armed")
	req.ID = 11
	sup.handleNotification(9, &req)
	events := sup.EndWindow(window)
	if len(events) != 1 {
		t.Fatalf("armed events = %d, want 1", len(events))
	}
	if events[0].WindowID != window || events[0].PID != 400 || events[0].Kind != SyscallExecve {
		t.Fatalf("armed event mismatch: %+v", events[0])
	}
	if events[0].Path != "/bin/echo" || !slices.Equal(events[0].Argv, []string{"/bin/echo", "hi"}) {
		t.Fatalf("armed event argv/path = %q %q", events[0].Path, events[0].Argv)
	}
	sends = ops.sentResponses()
	if len(sends) != 2 || sends[1].ID != 11 || sends[1].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
		t.Fatalf("armed sends = %+v, want second CONTINUE for id 11", sends)
	}
}

func TestSupervisorCallWindowAttribution(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(64 * 1024)
	sup := newTestSupervisor(ops, mem)
	sup.Arm()

	outside := buildOpenatRequest(mem, 1, 100, "/outside", 0)
	sup.handleNotification(3, &outside)

	before := time.Now()
	window1 := sup.BeginWindow("tools/call:one")
	execReq := buildExecveRequest(mem, 2, 101, "/usr/bin/python", []string{"python", "-V"})
	sup.handleNotification(3, &execReq)
	openReq := buildOpenatRequest(mem, 3, 101, "/restricted/secret", uint64(unix.O_RDONLY))
	sup.handleNotification(3, &openReq)
	events := sup.EndWindow(window1)
	after := time.Now()

	if len(events) != 2 {
		t.Fatalf("window1 events = %d, want 2", len(events))
	}
	if events[0].Kind != SyscallExecve || events[1].Kind != SyscallOpenat {
		t.Fatalf("window1 kinds = %q, %q", events[0].Kind, events[1].Kind)
	}
	if events[0].WindowID != window1 || events[1].WindowID != window1 {
		t.Fatalf("window IDs = %d, %d, want %d", events[0].WindowID, events[1].WindowID, window1)
	}
	if events[1].Path != "/restricted/secret" || events[1].OpenFlags != uint64(unix.O_RDONLY) {
		t.Fatalf("openat event = %+v", events[1])
	}
	for i, event := range events {
		if event.Timestamp.Before(before) || event.Timestamp.After(after) {
			t.Errorf("event %d timestamp %v outside call bounds [%v, %v]", i, event.Timestamp, before, after)
		}
	}
	if events[0].Timestamp.After(events[1].Timestamp) {
		t.Errorf("event timestamps out of order: %v after %v", events[0].Timestamp, events[1].Timestamp)
	}

	between := buildOpenatRequest(mem, 4, 102, "/between", 0)
	sup.handleNotification(3, &between)
	window2 := sup.BeginWindow("two")
	if window2 != window1+1 {
		t.Fatalf("window IDs not monotonic: first=%d second=%d", window1, window2)
	}
	inside := buildOpenatRequest(mem, 5, 103, "/inside", 0)
	sup.handleNotification(3, &inside)
	window2Events := sup.EndWindow(window2)
	if len(window2Events) != 1 || window2Events[0].Path != "/inside" {
		t.Fatalf("window2 events = %+v", window2Events)
	}
	if got := sup.EndWindow(9999); len(got) != 0 {
		t.Fatalf("unknown window returned %d events", len(got))
	}
}

func TestSupervisorEventCapAndConcurrentWindows(t *testing.T) {
	ops := &mockNotifOps{}
	sup := newTestSupervisor(ops, newFakeMemory(1024))
	sup.Arm()
	window := sup.BeginWindow("cap")
	for i := range MaxWindowEvents + 17 {
		sup.recordEvent(&SyscallEvent{Timestamp: time.Now(), PID: uint32(i), Kind: SyscallOpenat, Path: "/x"})
	}
	events := sup.EndWindow(window)
	if len(events) != MaxWindowEvents {
		t.Fatalf("capped window events = %d, want %d", len(events), MaxWindowEvents)
	}

	var wg sync.WaitGroup
	for worker := uint32(0); worker < 8; worker++ {
		wg.Add(1)
		go func(pid uint32) {
			defer wg.Done()
			id := sup.BeginWindow("parallel")
			sup.recordEvent(&SyscallEvent{Timestamp: time.Now(), PID: pid, Kind: SyscallOpenat, Path: "/p"})
			_ = sup.EndWindow(id)
		}(worker)
	}
	wg.Wait()
}

func TestSupervisorEPERMFallbackContinues(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(4096)
	mem.err = unix.EPERM
	sup := newTestSupervisor(ops, mem)
	sup.Arm()
	handlerCalls := 0
	sup.SetConnectHandler(func(uint32, int, netip.Addr, uint16) ConnectDecision {
		handlerCalls++
		return ConnectDecision{}
	})
	window := sup.BeginWindow("eperm")

	execReq := requestFor(SyscallExecve, 100, 500, [6]uint64{mem.base, mem.base + 8})
	sup.handleNotification(8, &execReq)
	connectReq := requestFor(SyscallConnect, 101, 501, [6]uint64{7, mem.base, 16})
	sup.handleNotification(8, &connectReq)

	sends := ops.sentResponses()
	if len(sends) != 2 {
		t.Fatalf("EPERM fallback sends = %d, want 2", len(sends))
	}
	for i, resp := range sends {
		if resp.Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
			t.Errorf("send %d flags = %d, want CONTINUE", i, resp.Flags)
		}
	}
	if handlerCalls != 0 {
		t.Fatalf("connect handler called %d times on EPERM decode, want 0", handlerCalls)
	}
	if events := sup.EndWindow(window); len(events) != 0 {
		t.Fatalf("EPERM events recorded = %d, want 0", len(events))
	}

	idValidOps := &mockNotifOps{idValidFn: func(int, uint64) error { return unix.EPERM }}
	idValidMem := newFakeMemory(2048)
	pathAddr := idValidMem.putString("/tmp/x")
	idValidSup := newTestSupervisor(idValidOps, idValidMem)
	idValidSup.Arm()
	idValidWindow := idValidSup.BeginWindow("idvalid-eperm")
	openatReq := requestFor(SyscallOpenat, 102, 502, [6]uint64{0, pathAddr, 0})
	idValidSup.handleNotification(8, &openatReq)
	idValidSends := idValidOps.sentResponses()
	if len(idValidSends) != 1 || idValidSends[0].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
		t.Fatalf("id-valid EPERM sends = %+v, want one CONTINUE", idValidSends)
	}
	if events := idValidSup.EndWindow(idValidWindow); len(events) != 0 {
		t.Fatalf("id-valid EPERM events = %d, want 0", len(events))
	}
}

func TestSupervisorTOCTOURejectsNotification(t *testing.T) {
	ops := &mockNotifOps{}
	var validCalls atomic.Int32
	ops.idValidFn = func(int, uint64) error {
		if validCalls.Add(1) == 2 {
			return unix.ENOENT
		}
		return nil
	}
	mem := newFakeMemory(4096)
	req := buildExecveRequest(mem, 200, 600, "/bin/true", []string{"/bin/true"})
	sup := newTestSupervisor(ops, mem)
	sup.Arm()
	window := sup.BeginWindow("toctou")
	sup.handleNotification(4, &req)

	if sends := ops.sentResponses(); len(sends) != 0 {
		t.Fatalf("TOCTOU sends = %+v, want none", sends)
	}
	if validCalls.Load() != 2 {
		t.Fatalf("NotifIDValid calls = %d, want 2", validCalls.Load())
	}
	if events := sup.EndWindow(window); len(events) != 0 {
		t.Fatalf("TOCTOU events = %d, want 0", len(events))
	}
}

func TestSupervisorDecodeAllSyscalls(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(64 * 1024)
	sup := newTestSupervisor(ops, mem)
	sup.Arm()

	var (
		handlerMu    sync.Mutex
		handlerCalls int
		gotPID       uint32
		gotSockfd    int
		gotDst       netip.Addr
		gotPort      uint16
	)
	sup.SetConnectHandler(func(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision {
		handlerMu.Lock()
		defer handlerMu.Unlock()
		handlerCalls++
		gotPID = pid
		gotSockfd = sockfd
		gotDst = dst
		gotPort = port
		return ConnectDecision{}
	})
	window := sup.BeginWindow("all")

	execPath := mem.putString("/usr/bin/echo")
	execArgv := mem.putStringArray([]string{"/usr/bin/echo", "hello"})
	execReq := requestFor(SyscallExecve, 300, 700, [6]uint64{execPath, execArgv})
	sup.handleNotification(12, &execReq)

	execatPath := mem.putString("/bin/true")
	execatArgv := mem.putStringArray([]string{"true"})
	execatReq := requestFor(SyscallExecveat, 301, 701, [6]uint64{0, execatPath, execatArgv})
	sup.handleNotification(12, &execatReq)

	openatPath := mem.putString("/restricted/abc")
	openatFlags := uint64(unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW)
	openatReq := requestFor(SyscallOpenat, 302, 702, [6]uint64{0, openatPath, openatFlags})
	sup.handleNotification(12, &openatReq)

	openat2Path := mem.putString("/etc/passwd")
	openat2Req := requestFor(SyscallOpenat2, 303, 703, [6]uint64{0, openat2Path})
	sup.handleNotification(12, &openat2Req)

	connectAddr := mem.putSockaddrIn([4]byte{198, 51, 100, 42}, 8080)
	connectReq := requestFor(SyscallConnect, 304, 704, [6]uint64{7, connectAddr, 16})
	sup.handleNotification(12, &connectReq)

	sendtoAddr := mem.putSockaddrIn6(netip.MustParseAddr("2001:db8::1").As16(), 53)
	sendtoReq := requestFor(SyscallSendto, 305, 705, [6]uint64{0, 0, 0, 0, sendtoAddr, 28})
	sup.handleNotification(12, &sendtoReq)

	unknownReq := NotifRequest{ID: 306, PID: 706, Data: SyscallData{Nr: 999999}}
	sup.handleNotification(12, &unknownReq)

	events := sup.EndWindow(window)
	if len(events) != 6 {
		t.Fatalf("decoded events = %d, want 6", len(events))
	}
	if events[0].Kind != SyscallExecve || events[0].Path != "/usr/bin/echo" ||
		!slices.Equal(events[0].Argv, []string{"/usr/bin/echo", "hello"}) || events[0].PID != 700 {
		t.Errorf("execve event = %+v", events[0])
	}
	if events[1].Kind != SyscallExecveat || events[1].Path != "/bin/true" ||
		!slices.Equal(events[1].Argv, []string{"true"}) || events[1].PID != 701 {
		t.Errorf("execveat event = %+v", events[1])
	}
	if events[2].Kind != SyscallOpenat || events[2].Path != "/restricted/abc" ||
		events[2].OpenFlags != openatFlags || events[2].PID != 702 {
		t.Errorf("openat event = %+v", events[2])
	}
	if events[3].Kind != SyscallOpenat2 || events[3].Path != "/etc/passwd" || events[3].PID != 703 {
		t.Errorf("openat2 event = %+v", events[3])
	}
	if events[4].Kind != SyscallConnect || events[4].DestIP != netip.MustParseAddr("198.51.100.42") ||
		events[4].DestPort != 8080 || events[4].PID != 704 || events[4].Grafted {
		t.Errorf("connect event = %+v", events[4])
	}
	if events[5].Kind != SyscallSendto || events[5].DestIP != netip.MustParseAddr("2001:db8::1") ||
		events[5].DestPort != 53 || events[5].PID != 705 {
		t.Errorf("sendto event = %+v", events[5])
	}
	for i, event := range events {
		if event.WindowID != window {
			t.Errorf("event %d WindowID = %d, want %d", i, event.WindowID, window)
		}
	}

	handlerMu.Lock()
	calls := handlerCalls
	pid, sockfd, dst, port := gotPID, gotSockfd, gotDst, gotPort
	handlerMu.Unlock()
	if calls != 1 || pid != 704 || sockfd != 7 ||
		dst != netip.MustParseAddr("198.51.100.42") || port != 8080 {
		t.Fatalf("connect handler = calls:%d pid:%d sockfd:%d dst:%v port:%d", calls, pid, sockfd, dst, port)
	}

	sends := ops.sentResponses()
	if len(sends) != 7 {
		t.Fatalf("sends = %d, want 7 (6 decoded + unknown)", len(sends))
	}
	for i, resp := range sends {
		if resp.ID != uint64(300+i) || resp.Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
			t.Errorf("send %d = %+v, want CONTINUE id %d", i, resp, 300+i)
		}
	}
}

func TestSupervisorGraftDecision(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		ops := &mockNotifOps{}
		mem := newFakeMemory(4096)
		req := requestFor(SyscallConnect, 400, 800, [6]uint64{9, mem.putSockaddrIn([4]byte{198, 51, 100, 42}, 8080), 16})
		sup := newTestSupervisor(ops, mem)
		var closed []int
		sup.closeFD = func(fd int) error {
			closed = append(closed, fd)
			return nil
		}
		sup.Arm()
		sup.SetConnectHandler(func(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision {
			if pid != 800 || sockfd != 9 || dst != netip.MustParseAddr("198.51.100.42") || port != 8080 {
				t.Errorf("handler args = (%d, %d, %v, %d)", pid, sockfd, dst, port)
			}
			return ConnectDecision{Graft: true, HostFD: 55, GraftTag: "ssrf-redirect-302"}
		})
		window := sup.BeginWindow("graft")
		sup.handleNotification(13, &req)

		addfds := ops.addFDRequests()
		want := AddFDRequest{
			ID:         400,
			Flags:      uint32(unix.SECCOMP_ADDFD_FLAG_SETFD),
			SrcFD:      55,
			NewFD:      9,
			NewFDFlags: uint32(unix.O_CLOEXEC),
		}
		if len(addfds) != 1 || addfds[0] != want {
			t.Fatalf("addfd requests = %+v, want %+v", addfds, want)
		}
		wantResp := NotifResponse{ID: 400, Val: 0, Error: 0, Flags: 0}
		if sends := ops.sentResponses(); len(sends) != 1 || sends[0] != wantResp {
			t.Fatalf("graft sends = %+v, want [%+v]", sends, wantResp)
		}
		if !slices.Equal(closed, []int{55}) {
			t.Fatalf("closed host fds = %v, want [55]", closed)
		}
		events := sup.EndWindow(window)
		if len(events) != 1 || !events[0].Grafted || events[0].GraftTag != "ssrf-redirect-302" {
			t.Fatalf("graft events = %+v", events)
		}
	})

	t.Run("send-error-after-addfd", func(t *testing.T) {
		ops := &mockNotifOps{sendErr: unix.ENOENT}
		mem := newFakeMemory(4096)
		req := requestFor(SyscallConnect, 404, 804, [6]uint64{13, mem.putSockaddrIn([4]byte{198, 51, 100, 42}, 8080), 16})
		sup := newTestSupervisor(ops, mem)
		var closed []int
		sup.closeFD = func(fd int) error {
			closed = append(closed, fd)
			return nil
		}
		sup.Arm()
		sup.SetConnectHandler(func(uint32, int, netip.Addr, uint16) ConnectDecision {
			return ConnectDecision{Graft: true, HostFD: 58, GraftTag: "ssrf-redirect-302"}
		})
		window := sup.BeginWindow("send-err")
		sup.handleNotification(13, &req)

		if !slices.Equal(closed, []int{58}) {
			t.Fatalf("closed host fds = %v, want [58]", closed)
		}
		if len(ops.addFDRequests()) != 1 {
			t.Fatalf("addfd requests = %d, want 1", len(ops.addFDRequests()))
		}
		if events := sup.EndWindow(window); len(events) != 0 {
			t.Fatalf("send-error events = %+v, want none", events)
		}
	})

	t.Run("addfd-fallback", func(t *testing.T) {
		ops := &mockNotifOps{addFDErr: unix.ELOOP}
		mem := newFakeMemory(4096)
		req := requestFor(SyscallConnect, 401, 801, [6]uint64{10, mem.putSockaddrIn([4]byte{198, 51, 100, 42}, 8080), 16})
		sup := newTestSupervisor(ops, mem)
		var closed []int
		sup.closeFD = func(fd int) error {
			closed = append(closed, fd)
			return nil
		}
		sup.Arm()
		sup.SetConnectHandler(func(uint32, int, netip.Addr, uint16) ConnectDecision {
			return ConnectDecision{Graft: true, HostFD: 56, GraftTag: "tag"}
		})
		window := sup.BeginWindow("fallback")
		sup.handleNotification(13, &req)

		if !slices.Equal(closed, []int{56}) {
			t.Fatalf("closed host fds = %v, want [56]", closed)
		}
		sends := ops.sentResponses()
		if len(sends) != 1 || sends[0].ID != 401 || sends[0].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
			t.Fatalf("fallback sends = %+v, want one CONTINUE", sends)
		}
		events := sup.EndWindow(window)
		if len(events) != 1 || events[0].Grafted || events[0].GraftTag != "" {
			t.Fatalf("fallback events = %+v", events)
		}
	})

	t.Run("addfd-ENOENT", func(t *testing.T) {
		ops := &mockNotifOps{addFDErr: unix.ENOENT}
		mem := newFakeMemory(4096)
		req := requestFor(SyscallConnect, 402, 802, [6]uint64{11, mem.putSockaddrIn([4]byte{198, 51, 100, 42}, 8080), 16})
		sup := newTestSupervisor(ops, mem)
		var closed []int
		sup.closeFD = func(fd int) error {
			closed = append(closed, fd)
			return nil
		}
		sup.Arm()
		sup.SetConnectHandler(func(uint32, int, netip.Addr, uint16) ConnectDecision {
			return ConnectDecision{Graft: true, HostFD: 57, GraftTag: "tag"}
		})
		window := sup.BeginWindow("enoent")
		sup.handleNotification(13, &req)

		if !slices.Equal(closed, []int{57}) {
			t.Fatalf("closed host fds = %v, want [57]", closed)
		}
		if sends := ops.sentResponses(); len(sends) != 0 {
			t.Fatalf("addfd ENOENT sends = %+v, want none", sends)
		}
		if events := sup.EndWindow(window); len(events) != 0 {
			t.Fatalf("addfd ENOENT events = %d, want 0", len(events))
		}
	})

	t.Run("invalid-host-fd", func(t *testing.T) {
		ops := &mockNotifOps{}
		mem := newFakeMemory(4096)
		req := requestFor(SyscallConnect, 403, 803, [6]uint64{12, mem.putSockaddrIn([4]byte{198, 51, 100, 42}, 8080), 16})
		sup := newTestSupervisor(ops, mem)
		sup.Arm()
		sup.SetConnectHandler(func(uint32, int, netip.Addr, uint16) ConnectDecision {
			return ConnectDecision{Graft: true, HostFD: -1, GraftTag: "tag"}
		})
		window := sup.BeginWindow("invalid-fd")
		sup.handleNotification(13, &req)

		if len(ops.addFDRequests()) != 0 {
			t.Fatal("addfd called with invalid host fd")
		}
		sends := ops.sentResponses()
		if len(sends) != 1 || sends[0].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
			t.Fatalf("invalid host fd sends = %+v, want one CONTINUE", sends)
		}
		events := sup.EndWindow(window)
		if len(events) != 1 || events[0].Grafted {
			t.Fatalf("invalid host fd events = %+v", events)
		}
	})
}

func TestSupervisorCloseDrainsNotifications(t *testing.T) {
	ops := &mockNotifOps{}
	var queueMu sync.Mutex
	queue := []NotifRequest{{ID: 501}, {ID: 502}}
	ops.recvFn = func(int) (NotifRequest, error) {
		queueMu.Lock()
		defer queueMu.Unlock()
		if len(queue) == 0 {
			return NotifRequest{}, unix.EAGAIN
		}
		request := queue[0]
		queue = queue[1:]
		return request, nil
	}
	sup := newTestSupervisor(ops, nil)
	var closed []int
	sup.closeFD = func(fd int) error {
		closed = append(closed, fd)
		return nil
	}
	sup.poller = func(_ int, timeoutMillis int) (bool, error) {
		if timeoutMillis == 0 {
			queueMu.Lock()
			defer queueMu.Unlock()
			return len(queue) > 0, nil
		}
		<-sup.closingCh
		return false, nil
	}
	sup.startNotifyLoop(77)
	if err := sup.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sends := ops.sentResponses()
	if len(sends) != 2 {
		t.Fatalf("drained sends = %+v, want 2", sends)
	}
	for i, wantID := range []uint64{501, 502} {
		if sends[i].ID != wantID || sends[i].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
			t.Errorf("drained send %d = %+v, want CONTINUE id %d", i, sends[i], wantID)
		}
	}
	if !slices.Equal(closed, []int{77}) {
		t.Fatalf("closed notify fds = %v, want [77]", closed)
	}
	if err := sup.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestSupervisorSocketLifecycle(t *testing.T) {
	sup, err := NewSupervisor()
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	path := sup.SocketPath()
	if len(path) > MaxUnixSocketPath {
		t.Errorf("socket path length = %d, want <= %d", len(path), MaxUnixSocketPath)
	}
	if !filepath.IsAbs(path) {
		t.Errorf("socket path %q is not absolute", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket mode = %v, want socket", info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("socket permissions = %o, want 600", info.Mode().Perm())
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat socket dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("socket dir permissions = %o, want 700", dirInfo.Mode().Perm())
	}
	if !strings.HasPrefix(filepath.Base(dir), seccompSocketDirPrefix) {
		t.Errorf("socket dir %q lacks prefix %q", dir, seccompSocketDirPrefix)
	}
	if err := sup.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket still exists after Close: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket dir still exists after Close: %v", err)
	}
	if err := sup.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestReceiveNotifyFD(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tt-sec-test-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	if len(path) > MaxUnixSocketPath {
		t.Fatalf("test socket path too long: %d", len(path))
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() { _ = readEnd.Close() })
	t.Cleanup(func() { _ = writeEnd.Close() })

	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatalf("AcceptUnix: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	payload := []byte(`{"ociVersion":"1.2.0","id":"seccomp-test"}`)
	if _, _, err := client.WriteMsgUnix(payload, unix.UnixRights(int(readEnd.Fd())), nil); err != nil {
		t.Fatalf("WriteMsgUnix: %v", err)
	}
	notifyFD, err := receiveNotifyFD(server)
	if err != nil {
		t.Fatalf("receiveNotifyFD: %v", err)
	}
	defer func() { _ = unix.Close(notifyFD) }()
	if notifyFD < 0 {
		t.Fatalf("notifyFD = %d, want >= 0", notifyFD)
	}
	if _, err := writeEnd.Write([]byte("x")); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	buf := make([]byte, 1)
	n, err := unix.Read(notifyFD, buf)
	if err != nil {
		t.Fatalf("read notify fd: %v", err)
	}
	if n != 1 || buf[0] != 'x' {
		t.Fatalf("read notify fd = (%d, %q), want (1, 'x')", n, buf)
	}

	plainClient, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix plain: %v", err)
	}
	t.Cleanup(func() { _ = plainClient.Close() })
	plainServer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatalf("AcceptUnix plain: %v", err)
	}
	t.Cleanup(func() { _ = plainServer.Close() })
	if _, _, err := plainClient.WriteMsgUnix([]byte("no fd"), nil, nil); err != nil {
		t.Fatalf("WriteMsgUnix plain: %v", err)
	}
	if fd, err := receiveNotifyFD(plainServer); err == nil || fd != -1 {
		t.Fatalf("receiveNotifyFD without rights = (%d, %v), want (-1, error)", fd, err)
	}
}

func TestSupervisorRecvENOENTRetries(t *testing.T) {
	ops := &mockNotifOps{}
	var calls atomic.Int32
	ops.recvFn = func(int) (NotifRequest, error) {
		switch calls.Add(1) {
		case 1:
			return NotifRequest{}, unix.ENOENT
		case 2:
			return NotifRequest{ID: 44}, nil
		default:
			return NotifRequest{}, unix.EBADF
		}
	}
	sup := newTestSupervisor(ops, nil)
	sup.poller = func(int, int) (bool, error) { return true, nil }
	sup.runNotifyLoop(66)
	if calls.Load() != 3 {
		t.Fatalf("NotifRecv calls = %d, want 3", calls.Load())
	}
	sends := ops.sentResponses()
	if len(sends) != 1 || sends[0].ID != 44 || sends[0].Flags != uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE) {
		t.Fatalf("sends after ENOENT retry = %+v, want one CONTINUE id 44", sends)
	}
}

func TestSupervisorEndWindowWaitsForInFlightDispatch(t *testing.T) {
	ops := &mockNotifOps{}
	sendEntered := make(chan struct{})
	releaseSend := make(chan struct{})
	ops.sendFn = func(_ int, _ NotifResponse) error {
		close(sendEntered)
		<-releaseSend
		return nil
	}
	mem := newFakeMemory(4096)
	req := buildOpenatRequest(mem, 600, 900, "/restricted/race-check", uint64(unix.O_RDONLY))
	sup := newTestSupervisor(ops, mem)
	sup.Arm()
	window := sup.BeginWindow("race-check")

	done := make(chan struct{})
	go func() {
		defer close(done)
		sup.handleNotification(15, &req)
	}()

	<-sendEntered
	endDone := make(chan []SyscallEvent, 1)
	go func() { endDone <- sup.EndWindow(window) }()
	for {
		select {
		case events := <-endDone:
			t.Fatalf("EndWindow returned before in-flight dispatch completed: %+v", events)
		default:
		}
		if sup.dispatchMu.TryRLock() {
			sup.dispatchMu.RUnlock()
			runtime.Gosched()
			continue
		}
		break
	}
	close(releaseSend)
	events := <-endDone
	<-done

	if len(events) != 1 || events[0].Path != "/restricted/race-check" {
		t.Fatalf("EndWindow lost in-flight syscall event: %+v", events)
	}
}

func TestSupervisorExecveTruncatesLongArgvWithoutDropping(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(8192)
	longScript := "marker-prefix-" + strings.Repeat("x", MaxArgvBytes+200)
	req := buildExecveRequest(mem, 601, 901, "/usr/bin/node", []string{"node", "-e", longScript})
	sup := newTestSupervisor(ops, mem)
	sup.Arm()
	window := sup.BeginWindow("long-argv")

	sup.handleNotification(15, &req)
	events := sup.EndWindow(window)
	if len(events) != 1 {
		t.Fatalf("long-argv execve events = %d, want 1", len(events))
	}
	if events[0].Path != "/usr/bin/node" || len(events[0].Argv) != 3 {
		t.Fatalf("long-argv execve event = %+v", events[0])
	}
	if len(events[0].Argv[2]) != MaxArgvBytes || !strings.HasPrefix(events[0].Argv[2], "marker-prefix-") {
		t.Fatalf("truncated argv[2] len=%d prefix=%q", len(events[0].Argv[2]), events[0].Argv[2][:min(20, len(events[0].Argv[2]))])
	}
}

func TestSupervisorDecodeOpenSyscall(t *testing.T) {
	ops := &mockNotifOps{}
	mem := newFakeMemory(4096)
	sup := newTestSupervisor(ops, mem)
	sup.Arm()

	openPath := mem.putString("/restricted/legacy-open")
	openFlags := uint64(unix.O_RDONLY | unix.O_CLOEXEC)

	var decoded SyscallEvent
	req := NotifRequest{ID: 700, PID: 1001, Data: SyscallData{Args: [6]uint64{openPath, openFlags}}}
	if _, err := sup.decodeNotification(12, &req, SyscallOpen, &decoded); err != nil {
		t.Fatalf("decodeNotification(open): %v", err)
	}
	if decoded.Path != "/restricted/legacy-open" || decoded.OpenFlags != openFlags {
		t.Fatalf("decoded open event = %+v", decoded)
	}

	if nr, hasOpen := syscallNumberTables[runtime.GOARCH][SyscallOpen]; hasOpen {
		window := sup.BeginWindow("open")
		notifyReq := NotifRequest{
			ID:   701,
			PID:  1002,
			Data: SyscallData{Nr: nr, Args: [6]uint64{openPath, openFlags}},
		}
		sup.handleNotification(12, &notifyReq)
		events := sup.EndWindow(window)
		if len(events) != 1 || events[0].Kind != SyscallOpen ||
			events[0].Path != "/restricted/legacy-open" || events[0].OpenFlags != openFlags || events[0].PID != 1002 {
			t.Fatalf("open notification events = %+v", events)
		}
	}
}
