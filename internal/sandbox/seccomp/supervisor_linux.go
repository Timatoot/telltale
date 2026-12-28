//go:build linux

package seccomp

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	seccompSocketDirPrefix     = "tt-"
	seccompSocketName          = "s.sock"
	receiverReadDeadline       = 2 * time.Second
	receiverPayloadBufferBytes = 64 * 1024
	receiverOOBBytes           = 256
	notifyPollIntervalMillis   = 50
)

type windowState struct {
	window  CallWindow
	events  []SyscallEvent
	dropped uint64
}

type connectTarget struct {
	sockfd int
	dst    netip.Addr
	port   uint16
	ok     bool
}

type notifyPoller func(fd int, timeoutMillis int) (bool, error)

// Supervisor receives the seccomp user-notify file descriptor from crun,
// decodes trapped syscalls, and attributes events to monotonic call windows.
type Supervisor struct {
	mu         sync.Mutex
	dispatchMu sync.RWMutex
	socketDir  string
	socketPath string
	listener   *net.UnixListener
	conns      map[*net.UnixConn]struct{}

	ops     notifOps
	reader  *memReader
	poller  notifyPoller
	closeFD func(int) error

	handler ConnectHandler

	armed     bool
	closing   bool
	closingCh chan struct{}

	acceptWG sync.WaitGroup
	loopsWG  sync.WaitGroup

	windows      map[uint64]*windowState
	nextWindowID uint64

	closeOnce sync.Once
	closeErr  error
}

// NewSupervisor allocates a short private receiver socket and starts accepting
// the seccomp notify fd from the OCI runtime.
func NewSupervisor() (*Supervisor, error) {
	dir, path, err := createShortSocketDir()
	if err != nil {
		return nil, err
	}
	listener, err := listenReceiverSocket(path)
	if err != nil {
		_ = os.Remove(path)
		_ = os.Remove(dir)
		return nil, err
	}
	ops := linuxNotifOps{}
	s := newSupervisorCore(ops, newMemReader(ops, nil))
	s.socketDir = dir
	s.socketPath = path
	s.listener = listener
	s.poller = pollNotifyFD
	s.acceptWG.Add(1)
	go s.acceptLoop()
	return s, nil
}

func newSupervisorCore(ops notifOps, reader *memReader) *Supervisor {
	return &Supervisor{
		conns:     make(map[*net.UnixConn]struct{}),
		ops:       ops,
		reader:    reader,
		closeFD:   unix.Close,
		closingCh: make(chan struct{}),
		windows:   make(map[uint64]*windowState),
	}
}

func createShortSocketDir() (string, string, error) {
	for range 8 {
		var raw [6]byte
		if _, err := cryptorand.Read(raw[:]); err != nil {
			return "", "", fmt.Errorf("generate seccomp receiver socket name: %w", err)
		}
		dir := filepath.Join("/tmp", seccompSocketDirPrefix+hex.EncodeToString(raw[:]))
		if err := os.Mkdir(dir, 0o700); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", "", fmt.Errorf("create seccomp receiver directory: %w", err)
		}
		path := filepath.Join(dir, seccompSocketName)
		if len(path) > MaxUnixSocketPath {
			_ = os.Remove(dir)
			return "", "", fmt.Errorf("seccomp receiver socket path exceeds %d bytes", MaxUnixSocketPath)
		}
		return dir, path, nil
	}
	return "", "", errors.New("create unique seccomp receiver directory: too many collisions")
}

func listenReceiverSocket(path string) (*net.UnixListener, error) {
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen seccomp receiver socket: %w", err)
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("secure seccomp receiver socket: %w", err)
	}
	return listener, nil
}

// SocketPath returns the short Unix socket path the OCI runtime connects to.
func (s *Supervisor) SocketPath() string {
	return s.socketPath
}

// SetConnectHandler installs the optional connect() decision callback.
func (s *Supervisor) SetConnectHandler(handler ConnectHandler) {
	s.mu.Lock()
	s.handler = handler
	s.mu.Unlock()
}

// Arm enables event recording. Notifications received before Arm are answered
// with SECCOMP_USER_NOTIF_FLAG_CONTINUE and discarded as startup noise.
func (s *Supervisor) Arm() {
	s.mu.Lock()
	s.armed = true
	s.mu.Unlock()
}

// BeginWindow opens a monotonic call window and returns its ID.
func (s *Supervisor) BeginWindow(label string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextWindowID++
	id := s.nextWindowID
	s.windows[id] = &windowState{
		window: CallWindow{
			ID:    id,
			Label: sanitizeText(label, 128),
			Start: time.Now(),
		},
	}
	return id
}

// EndWindow closes a call window and returns events whose timestamps fall within
// [start, end] in arrival order.
func (s *Supervisor) EndWindow(id uint64) []SyscallEvent {
	// Wait for any in-flight NotifSend/CONTINUE dispatch that already unblocked
	// the container to finish recording its event before closing the window.
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.windows[id]
	if !ok {
		return nil
	}
	state.window.End = time.Now()
	delete(s.windows, id)
	snapshot := WindowSnapshot{
		Window:  state.window,
		Events:  append([]SyscallEvent(nil), state.events...),
		Dropped: state.dropped,
	}
	var events []SyscallEvent
	for _, event := range snapshot.Events {
		if event.Timestamp.Before(snapshot.Window.Start) || event.Timestamp.After(snapshot.Window.End) {
			continue
		}
		events = append(events, event)
	}
	return events
}

// Close stops the receiver, drains pending notifications, closes the notify fds,
// and removes the short socket directory.
func (s *Supervisor) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		if s.closingCh != nil {
			close(s.closingCh)
		}
		conns := make([]*net.UnixConn, 0, len(s.conns))
		for conn := range s.conns {
			conns = append(conns, conn)
		}
		listener := s.listener
		s.mu.Unlock()

		var errs []error
		for _, conn := range conns {
			_ = conn.Close()
		}
		if listener != nil {
			if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, fmt.Errorf("close seccomp receiver listener: %w", err))
			}
		}
		s.acceptWG.Wait()
		s.loopsWG.Wait()
		if s.socketPath != "" {
			if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove seccomp receiver socket: %w", err))
			}
		}
		if s.socketDir != "" {
			if err := os.Remove(s.socketDir); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove seccomp receiver directory: %w", err))
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

func (s *Supervisor) acceptLoop() {
	defer s.acceptWG.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.isClosing() {
				return
			}
			return
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		_ = conn.SetReadDeadline(time.Now().Add(receiverReadDeadline))
		fd, recvErr := receiveNotifyFD(conn)

		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()

		if recvErr != nil {
			if s.isClosing() {
				return
			}
			continue
		}
		s.startNotifyLoop(fd)
	}
}

func receiveNotifyFD(conn *net.UnixConn) (int, error) {
	data := make([]byte, receiverPayloadBufferBytes)
	oob := make([]byte, receiverOOBBytes)
	_, oobn, flags, _, err := conn.ReadMsgUnix(data, oob)
	if err != nil {
		return -1, fmt.Errorf("read seccomp receiver message: %w", err)
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return -1, errors.New("seccomp receiver control message truncated")
	}
	if oobn <= 0 {
		return -1, errors.New("seccomp receiver message carried no file descriptor")
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, fmt.Errorf("parse seccomp receiver control message: %w", err)
	}
	var fds []int
	for i := range messages {
		message := &messages[i]
		if message.Header.Level != unix.SOL_SOCKET || message.Header.Type != unix.SCM_RIGHTS {
			continue
		}
		rights, parseErr := unix.ParseUnixRights(message)
		if parseErr != nil {
			closeFDList(fds)
			return -1, fmt.Errorf("parse seccomp receiver rights: %w", parseErr)
		}
		fds = append(fds, rights...)
	}
	if len(fds) == 0 {
		return -1, errors.New("seccomp receiver message carried no file descriptor")
	}
	notifyFD := fds[0]
	closeFDList(fds[1:])
	unix.CloseOnExec(notifyFD)
	return notifyFD, nil
}

func closeFDList(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}

func (s *Supervisor) startNotifyLoop(fd int) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = s.closeFD(fd)
		return
	}
	s.loopsWG.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.loopsWG.Done()
		defer func() { _ = s.closeFD(fd) }()
		s.runNotifyLoop(fd)
	}()
}

func (s *Supervisor) runNotifyLoop(fd int) {
	for {
		if s.isClosing() {
			s.drainNotifications(fd)
			return
		}
		if s.poller != nil {
			ready, err := s.poller(fd, notifyPollIntervalMillis)
			if err != nil {
				if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
					continue
				}
				if s.isClosing() {
					s.drainNotifications(fd)
				}
				return
			}
			if !ready {
				continue
			}
		}
		request, err := s.ops.NotifRecv(fd)
		if err != nil {
			// ENOENT can race a dying task between poll wakeup and recv.
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ENOENT) {
				if s.isClosing() {
					s.drainNotifications(fd)
					return
				}
				continue
			}
			if s.isClosing() {
				s.drainNotifications(fd)
			}
			return
		}
		s.handleNotification(fd, &request)
	}
}

func (s *Supervisor) drainNotifications(fd int) {
	for {
		if s.poller != nil {
			ready, err := s.poller(fd, 0)
			if err != nil || !ready {
				return
			}
		}
		request, err := s.ops.NotifRecv(fd)
		if err != nil {
			return
		}
		_ = s.sendContinue(fd, request.ID)
	}
}

func pollNotifyFD(fd int, timeoutMillis int) (bool, error) {
	if fd < 0 || fd > math.MaxInt32 {
		return false, unix.EBADF
	}
	//nolint:gosec // fd is validated against the int32 range above.
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, timeoutMillis)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return false, err
		}
		if n == 0 {
			return false, nil
		}
		revents := fds[0].Revents
		if revents&unix.POLLNVAL != 0 {
			return false, unix.EBADF
		}
		if revents&unix.POLLIN != 0 {
			return true, nil
		}
		if revents&(unix.POLLERR|unix.POLLHUP) != 0 {
			return false, unix.EIO
		}
		return false, nil
	}
}

func (s *Supervisor) handleNotification(fd int, request *NotifRequest) {
	now := time.Now()
	kind, known := syscallKindForNr(request.Data.Nr)
	if !known {
		_ = s.sendContinue(fd, request.ID)
		return
	}

	s.mu.Lock()
	armed := s.armed
	closing := s.closing
	handler := s.handler
	s.mu.Unlock()
	if closing || !armed {
		_ = s.sendContinue(fd, request.ID)
		return
	}

	event := SyscallEvent{
		Timestamp: now,
		PID:       request.PID,
		Kind:      kind,
	}
	target, decodeErr := s.decodeNotification(fd, request, kind, &event)
	if decodeErr != nil {
		if isNotificationGone(decodeErr) {
			return
		}
		_ = s.sendContinue(fd, request.ID)
		return
	}

	if kind == SyscallConnect && target.ok && handler != nil {
		decision := handler(request.PID, target.sockfd, target.dst, target.port)
		if decision.Graft {
			s.handleGraft(fd, request, &event, target, decision)
			return
		}
	}
	s.continueAndRecord(fd, request.ID, &event)
}

func (s *Supervisor) decodeNotification(fd int, request *NotifRequest, kind SyscallKind, event *SyscallEvent) (connectTarget, error) {
	if s.reader == nil {
		return connectTarget{}, errors.New("seccomp: missing remote memory reader")
	}
	args := request.Data.Args
	switch kind {
	case SyscallExecve:
		path, err := s.reader.ReadCString(fd, request.ID, request.PID, args[0], MaxPathBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Path = FormatPath(path)
		argv, err := s.reader.ReadStringArray(fd, request.ID, request.PID, args[1], MaxArgvEntries, MaxArgvBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Argv = sanitizeArgv(argv)
		return connectTarget{}, nil
	case SyscallExecveat:
		path, err := s.reader.ReadCString(fd, request.ID, request.PID, args[1], MaxPathBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Path = FormatPath(path)
		argv, err := s.reader.ReadStringArray(fd, request.ID, request.PID, args[2], MaxArgvEntries, MaxArgvBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Argv = sanitizeArgv(argv)
		return connectTarget{}, nil
	case SyscallOpen:
		path, err := s.reader.ReadCString(fd, request.ID, request.PID, args[0], MaxPathBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Path = FormatPath(path)
		event.OpenFlags = args[1]
		return connectTarget{}, nil
	case SyscallOpenat:
		path, err := s.reader.ReadCString(fd, request.ID, request.PID, args[1], MaxPathBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Path = FormatPath(path)
		event.OpenFlags = args[2]
		return connectTarget{}, nil
	case SyscallOpenat2:
		path, err := s.reader.ReadCString(fd, request.ID, request.PID, args[1], MaxPathBytes)
		if err != nil {
			return connectTarget{}, err
		}
		event.Path = FormatPath(path)
		return connectTarget{}, nil
	case SyscallConnect:
		sockfd, ok := decodeFDArg(args[0])
		if !ok {
			return connectTarget{}, errors.New("seccomp: invalid connect sockfd")
		}
		ip, port, _, parsed, err := s.reader.ReadSockaddr(fd, request.ID, request.PID, args[1], args[2])
		if err != nil {
			return connectTarget{}, err
		}
		if !parsed {
			return connectTarget{}, errors.New("seccomp: invalid connect sockaddr")
		}
		event.DestIP = ip
		event.DestPort = port
		if ip.IsValid() {
			return connectTarget{sockfd: sockfd, dst: ip, port: port, ok: true}, nil
		}
		return connectTarget{}, nil
	case SyscallSendto:
		ip, port, _, parsed, err := s.reader.ReadSockaddr(fd, request.ID, request.PID, args[4], args[5])
		if err != nil {
			return connectTarget{}, err
		}
		if !parsed {
			return connectTarget{}, errors.New("seccomp: invalid sendto sockaddr")
		}
		event.DestIP = ip
		event.DestPort = port
		return connectTarget{}, nil
	default:
		return connectTarget{}, fmt.Errorf("seccomp: unsupported syscall kind %q", kind)
	}
}

func decodeFDArg(value uint64) (int, bool) {
	if value > math.MaxInt32 {
		return 0, false
	}
	return int(value), true
}

func (s *Supervisor) continueAndRecord(fd int, id uint64, event *SyscallEvent) {
	s.dispatchMu.RLock()
	defer s.dispatchMu.RUnlock()
	if err := s.sendContinue(fd, id); err != nil && isNotificationGone(err) {
		return
	}
	s.recordEvent(event)
}

func (s *Supervisor) handleGraft(fd int, request *NotifRequest, event *SyscallEvent, target connectTarget, decision ConnectDecision) {
	hostFD := decision.HostFD
	closeHost := func() {
		if hostFD >= 0 {
			_ = s.closeFD(hostFD)
		}
	}
	if hostFD < 0 || uint64(hostFD) > math.MaxUint32 || target.sockfd < 0 {
		closeHost()
		s.continueAndRecord(fd, request.ID, event)
		return
	}
	if err := s.ops.NotifIDValid(fd, request.ID); err != nil {
		closeHost()
		if isNotificationGone(err) {
			return
		}
		s.continueAndRecord(fd, request.ID, event)
		return
	}
	// Replace the target socket FD atomically without SECCOMP_ADDFD_FLAG_SEND:
	// FLAG_SEND returns the allocated FD number (> 0) as the syscall return value,
	// whereas POSIX connect() must return 0 (CPython checks `if (!res)`).
	addErr := s.ops.NotifAddFD(fd, AddFDRequest{
		ID:         request.ID,
		Flags:      uint32(unix.SECCOMP_ADDFD_FLAG_SETFD),
		SrcFD:      uint32(hostFD),
		NewFD:      uint32(target.sockfd), //nolint:gosec // sockfd is validated non-negative by decodeFDArg.
		NewFDFlags: uint32(unix.O_CLOEXEC),
	})
	closeHost()
	if addErr != nil {
		if isNotificationGone(addErr) {
			return
		}
		s.continueAndRecord(fd, request.ID, event)
		return
	}
	s.dispatchMu.RLock()
	defer s.dispatchMu.RUnlock()
	if sendErr := s.ops.NotifSend(fd, NotifResponse{
		ID:    request.ID,
		Val:   0,
		Error: 0,
		Flags: 0,
	}); sendErr != nil {
		return
	}
	event.Grafted = true
	event.GraftTag = decision.GraftTag
	s.recordEvent(event)
}

func (s *Supervisor) sendContinue(fd int, id uint64) error {
	return s.ops.NotifSend(fd, NotifResponse{
		ID:    id,
		Flags: uint32(unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE),
	})
}

func (s *Supervisor) recordEvent(event *SyscallEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.armed || s.closing {
		return
	}
	for _, state := range s.windows {
		if len(state.events) >= MaxWindowEvents {
			state.dropped++
			continue
		}
		copyEvent := *event
		copyEvent.WindowID = state.window.ID
		state.events = append(state.events, copyEvent)
	}
}

func (s *Supervisor) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

func isNotificationGone(err error) bool {
	return errors.Is(err, ErrNotificationGone) || errors.Is(err, unix.ENOENT)
}
