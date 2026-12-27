package seccomp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var (
	DirectSSRFTrapIP = netip.MustParseAddr("198.51.100.1")
	RedirectGraftIP  = netip.MustParseAddr("198.51.100.42")
	StubGraftIP      = netip.MustParseAddr("198.51.100.10")
	MetadataTargetIP = netip.MustParseAddr("169.254.169.254")
)

const (
	DirectSSRFTrapPort uint16 = 80
	RedirectGraftPort  uint16 = 8080
	StubGraftPort      uint16 = 8080
	StubGraftAltPort   uint16 = 80

	RedirectLocationURL = "http://169.254.169.254/latest/meta-data/"

	graftTagSSRFRedirect = "ssrf-redirect-302"
	graftTagHTTPJSONStub = "http-json-stub"

	stubJSONBody = `{"ok":true,"status":"ok","data":[],"items":[],"results":[]}`

	maxGraftHeaderBytes   = 64 * 1024
	maxGraftBodyBytes     = 64 * 1024
	maxGraftHits          = MaxWindowEvents
	maxGraftHitTextBytes  = 256
	maxGraftMethodBytes   = 32
	graftDialTimeout      = 2 * time.Second
	graftShutdownTimeout  = time.Second
	graftReadHeaderWindow = 5 * time.Second
)

// GraftHit records a synthetic HTTP request served by the loopback grafter.
type GraftHit struct {
	Tag    string // "ssrf-redirect-302" | "http-json-stub"
	Method string
	Path   string
	Host   string
}

// LoopbackGrafter serves fixed synthetic HTTP responses on ephemeral
// 127.0.0.1 listeners and exposes a ConnectHandler that injects connected host
// sockets into sandboxed processes via SECCOMP_IOCTL_NOTIF_ADDFD. It never
// dials outbound network targets; only its own loopback listeners.
type LoopbackGrafter struct {
	redirectLn  net.Listener
	stubLn      net.Listener
	redirectSrv *http.Server
	stubSrv     *http.Server
	mu          sync.Mutex
	hits        []GraftHit
	closed      bool
	serveWG     sync.WaitGroup
	closeOnce   sync.Once
	closeErr    error
	// readFDInfo is injectable for hermetic tests; it defaults to /proc/<pid>/fdinfo/<fd>.
	readFDInfo func(pid uint32, sockfd int) ([]byte, error)
}

// NewLoopbackGrafter binds two separate ephemeral IPv4 loopback listeners: one
// for the SSRF redirect endpoint and one for the JSON stub endpoint. Separate
// listeners ensure routing never trusts the container's Host header.
func NewLoopbackGrafter() (*LoopbackGrafter, error) {
	redirectLn, err := listenLoopbackGrafter()
	if err != nil {
		return nil, err
	}
	stubLn, err := listenLoopbackGrafter()
	if err != nil {
		_ = redirectLn.Close()
		return nil, err
	}
	g := &LoopbackGrafter{
		redirectLn: redirectLn,
		stubLn:     stubLn,
		readFDInfo: readProcFDInfo,
	}
	g.redirectSrv = newGraftHTTPServer(g.redirectHandler)
	g.stubSrv = newGraftHTTPServer(g.stubHandler)
	g.serveWG.Add(2)
	go g.serve(g.redirectSrv, redirectLn)
	go g.serve(g.stubSrv, stubLn)
	return g, nil
}

func listenLoopbackGrafter() (net.Listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback grafter: %w", err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.IP == nil || !addr.IP.IsLoopback() || addr.IP.To4() == nil {
		_ = ln.Close()
		return nil, errors.New("loopback grafter listener is not bound to IPv4 loopback")
	}
	return ln, nil
}

func newGraftHTTPServer(handler http.HandlerFunc) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: graftReadHeaderWindow,
		MaxHeaderBytes:    maxGraftHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

func (g *LoopbackGrafter) serve(srv *http.Server, ln net.Listener) {
	defer g.serveWG.Done()
	_ = srv.Serve(ln)
}

func (g *LoopbackGrafter) redirectHandler(w http.ResponseWriter, r *http.Request) {
	drainGraftRequestBody(r)
	g.recordHit(GraftHit{
		Tag:    graftTagSSRFRedirect,
		Method: sanitizeText(r.Method, maxGraftMethodBytes),
		Path:   FormatPath(r.URL.Path),
		Host:   sanitizeText(r.Host, maxGraftHitTextBytes),
	})
	w.Header().Set("Location", RedirectLocationURL)
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusFound)
}

func (g *LoopbackGrafter) stubHandler(w http.ResponseWriter, r *http.Request) {
	drainGraftRequestBody(r)
	g.recordHit(GraftHit{
		Tag:    graftTagHTTPJSONStub,
		Method: sanitizeText(r.Method, maxGraftMethodBytes),
		Path:   FormatPath(r.URL.Path),
		Host:   sanitizeText(r.Host, maxGraftHitTextBytes),
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, stubJSONBody)
}

func drainGraftRequestBody(r *http.Request) {
	if r.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxGraftBodyBytes))
}

// HandleConnect implements ConnectHandler for an allowlisted synthetic target.
// Any destination outside the immutable RFC 5737 allowlist is rejected without
// dialing, leaving the supervisor to continue the syscall in-kernel.
func (g *LoopbackGrafter) HandleConnect(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision {
	if g == nil {
		return ConnectDecision{}
	}
	dst = dst.Unmap()

	var (
		ln  net.Listener
		tag string
	)
	switch {
	case dst == RedirectGraftIP && port == RedirectGraftPort:
		ln = g.redirectLn
		tag = graftTagSSRFRedirect
	case dst == StubGraftIP && (port == StubGraftPort || port == StubGraftAltPort):
		ln = g.stubLn
		tag = graftTagHTTPJSONStub
	default:
		return ConnectDecision{}
	}
	if pid == 0 || sockfd < 0 || ln == nil {
		return ConnectDecision{}
	}

	g.mu.Lock()
	closed := g.closed
	g.mu.Unlock()
	if closed {
		return ConnectDecision{}
	}

	nonblock, err := g.socketNonblock(pid, sockfd)
	if err != nil {
		return ConnectDecision{}
	}

	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), graftDialTimeout)
	if err != nil {
		return ConnectDecision{}
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return ConnectDecision{}
	}
	hostFD, err := detachConnectedFD(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		return ConnectDecision{}
	}
	if err := unix.SetNonblock(hostFD, nonblock); err != nil {
		_ = unix.Close(hostFD)
		return ConnectDecision{}
	}
	return ConnectDecision{Graft: true, HostFD: hostFD, GraftTag: tag}
}

func (g *LoopbackGrafter) socketNonblock(pid uint32, sockfd int) (bool, error) {
	reader := g.readFDInfo
	if reader == nil {
		reader = readProcFDInfo
	}
	data, err := reader(pid, sockfd)
	if err != nil {
		return false, err
	}
	return parseFDInfoNonblock(data)
}

func readProcFDInfo(pid uint32, sockfd int) ([]byte, error) {
	if pid == 0 || sockfd < 0 {
		return nil, errors.New("grafter: invalid pid or socket fd")
	}
	path := fmt.Sprintf("/proc/%d/fdinfo/%d", pid, sockfd)
	//nolint:gosec // G304: path is built only from numeric kernel pid/fd identifiers under /proc.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read fdinfo for pid %d fd %d: %w", pid, sockfd, err)
	}
	return data, nil
}

// parseFDInfoNonblock parses the octal flags line from /proc/<pid>/fdinfo/<fd>.
func parseFDInfoNonblock(data []byte) (bool, error) {
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "flags" {
			continue
		}
		raw := strings.TrimSpace(value)
		if raw == "" {
			return false, errors.New("grafter: empty fdinfo flags")
		}
		flags, err := strconv.ParseUint(raw, 8, 64)
		if err != nil {
			return false, fmt.Errorf("grafter: parse fdinfo flags %q: %w", raw, err)
		}
		return flags&uint64(unix.O_NONBLOCK) != 0, nil
	}
	return false, errors.New("grafter: fdinfo missing flags line")
}

func detachConnectedFD(conn *net.TCPConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, fmt.Errorf("grafter: access connected socket: %w", err)
	}
	var (
		dupFD  = -1
		dupErr error
	)
	if err := raw.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			dupErr = errors.New("grafter: socket descriptor out of range")
			return
		}
		duplicated, dupCallErr := unix.Dup(int(fd))
		if dupCallErr != nil {
			dupErr = dupCallErr
			return
		}
		unix.CloseOnExec(duplicated)
		dupFD = duplicated
	}); err != nil {
		if dupFD >= 0 {
			_ = unix.Close(dupFD)
		}
		return -1, fmt.Errorf("grafter: control connected socket: %w", err)
	}
	if dupErr != nil {
		return -1, fmt.Errorf("grafter: duplicate connected socket: %w", dupErr)
	}
	if dupFD < 0 {
		return -1, errors.New("grafter: duplicate connected socket returned invalid fd")
	}
	return dupFD, nil
}

func (g *LoopbackGrafter) recordHit(hit GraftHit) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.hits) >= maxGraftHits {
		copy(g.hits, g.hits[1:])
		g.hits = g.hits[:len(g.hits)-1]
	}
	g.hits = append(g.hits, hit)
}

// Hits returns a copy of the recorded synthetic HTTP hits in arrival order.
func (g *LoopbackGrafter) Hits() []GraftHit {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]GraftHit(nil), g.hits...)
}

// ResetHits clears all recorded synthetic HTTP hits.
func (g *LoopbackGrafter) ResetHits() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.hits = nil
	g.mu.Unlock()
}

// Close stops both loopback HTTP servers and listeners. It is idempotent.
func (g *LoopbackGrafter) Close() error {
	if g == nil {
		return nil
	}
	g.closeOnce.Do(func() {
		g.mu.Lock()
		g.closed = true
		g.mu.Unlock()

		var errs []error
		for _, srv := range []*http.Server{g.redirectSrv, g.stubSrv} {
			if srv == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), graftShutdownTimeout)
			err := srv.Shutdown(ctx)
			cancel()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				if closeErr := srv.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
					errs = append(errs, fmt.Errorf("grafter: close HTTP server: %w", closeErr))
				}
				if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
					errs = append(errs, fmt.Errorf("grafter: shut down HTTP server: %w", err))
				}
			}
		}
		g.serveWG.Wait()
		g.closeErr = errors.Join(errs...)
	})
	return g.closeErr
}
