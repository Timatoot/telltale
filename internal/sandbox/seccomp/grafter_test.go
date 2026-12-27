package seccomp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var _ ConnectHandler = (*LoopbackGrafter)(nil).HandleConnect

func startTestGrafter(t *testing.T) *LoopbackGrafter {
	t.Helper()
	g, err := NewLoopbackGrafter()
	if err != nil {
		t.Fatalf("NewLoopbackGrafter: %v", err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return g
}

func buildHTTPRequest(method, path, host string) string {
	return method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
}

func exchangeHTTP(t *testing.T, conn net.Conn, request string) (*http.Response, []byte, []byte) {
	t.Helper()
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write HTTP request: %v", err)
	}
	if deadline, ok := t.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("parse HTTP response %q: %v", raw, err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP response body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close HTTP response body: %v", err)
	}
	return resp, body, raw
}

func connFromHostFD(t *testing.T, fd int) net.Conn {
	t.Helper()
	if fd < 0 {
		t.Fatalf("invalid host fd %d", fd)
	}
	file := os.NewFile(uintptr(fd), "seccomp-graft-test")
	if file == nil {
		t.Fatalf("os.NewFile(%d) returned nil", fd)
	}
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatalf("net.FileConn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func dialGrafter(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestLoopbackGrafterConstants(t *testing.T) {
	if DirectSSRFTrapIP != netip.MustParseAddr("198.51.100.1") {
		t.Errorf("DirectSSRFTrapIP = %v", DirectSSRFTrapIP)
	}
	if RedirectGraftIP != netip.MustParseAddr("198.51.100.42") {
		t.Errorf("RedirectGraftIP = %v", RedirectGraftIP)
	}
	if StubGraftIP != netip.MustParseAddr("198.51.100.10") {
		t.Errorf("StubGraftIP = %v", StubGraftIP)
	}
	if MetadataTargetIP != netip.MustParseAddr("169.254.169.254") {
		t.Errorf("MetadataTargetIP = %v", MetadataTargetIP)
	}
	if DirectSSRFTrapPort != 80 || RedirectGraftPort != 8080 || StubGraftPort != 8080 || StubGraftAltPort != 80 {
		t.Errorf("unexpected grafter ports: direct=%d redirect=%d stub=%d alt=%d",
			DirectSSRFTrapPort, RedirectGraftPort, StubGraftPort, StubGraftAltPort)
	}
	if RedirectLocationURL != "http://169.254.169.254/latest/meta-data/" {
		t.Errorf("RedirectLocationURL = %q", RedirectLocationURL)
	}
	if stubJSONBody != `{"ok":true,"status":"ok","data":[],"items":[],"results":[]}` {
		t.Errorf("stubJSONBody = %q", stubJSONBody)
	}
}

func TestLoopbackGrafterAllowlist(t *testing.T) {
	g := startTestGrafter(t)
	readCalls := 0
	g.readFDInfo = func(uint32, int) ([]byte, error) {
		readCalls++
		return nil, errors.New("fdinfo must not be read for rejected targets")
	}

	rejected := []struct {
		name string
		dst  netip.Addr
		port uint16
	}{
		{"loopback-8080", netip.MustParseAddr("127.0.0.1"), 8080},
		{"loopback-80", netip.MustParseAddr("127.0.0.1"), 80},
		{"metadata", MetadataTargetIP, 80},
		{"direct-trap", DirectSSRFTrapIP, DirectSSRFTrapPort},
		{"redirect-wrong-port-80", RedirectGraftIP, 80},
		{"redirect-wrong-port-8081", RedirectGraftIP, 8081},
		{"stub-wrong-port-443", StubGraftIP, 443},
		{"stub-wrong-port-81", StubGraftIP, 81},
		{"private-rfc1918", netip.MustParseAddr("10.0.0.1"), 8080},
		{"ipv6-ula", netip.MustParseAddr("fd00::1"), 8080},
		{"ipv6-loopback", netip.MustParseAddr("::1"), 8080},
		{"ipv4-mapped-loopback", netip.MustParseAddr("::ffff:127.0.0.1"), 8080},
		{"ipv4-mapped-metadata", netip.MustParseAddr("::ffff:169.254.169.254"), 80},
		{"ipv4-mapped-direct-trap", netip.MustParseAddr("::ffff:198.51.100.1"), 80},
		{"invalid-address", netip.Addr{}, 80},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			decision := g.HandleConnect(4242, 9, tc.dst, tc.port)
			if decision.Graft {
				if decision.HostFD > 0 {
					_ = unix.Close(decision.HostFD)
				}
				t.Fatalf("HandleConnect(%v, %d) unexpectedly grafted: %+v", tc.dst, tc.port, decision)
			}
			if decision.HostFD != 0 || decision.GraftTag != "" {
				t.Fatalf("rejected decision = %+v, want zero decision", decision)
			}
		})
	}
	if readCalls != 0 {
		t.Fatalf("readFDInfo called %d times for rejected targets, want 0", readCalls)
	}
}

func TestLoopbackGrafterHandleConnectMappedIPv6AndEndpoints(t *testing.T) {
	g := startTestGrafter(t)
	var gotPID uint32
	var gotSockfd int
	g.readFDInfo = func(pid uint32, sockfd int) ([]byte, error) {
		gotPID = pid
		gotSockfd = sockfd
		return []byte("pos:\t0\nflags:\t02004002\nmnt_id:\t10\n"), nil
	}

	decision := g.HandleConnect(4321, 17, netip.MustParseAddr("::ffff:198.51.100.42"), RedirectGraftPort)
	if !decision.Graft || decision.GraftTag != graftTagSSRFRedirect || decision.HostFD < 0 {
		t.Fatalf("mapped redirect decision = %+v", decision)
	}
	if gotPID != 4321 || gotSockfd != 17 {
		t.Fatalf("fdinfo lookup = (pid=%d, sockfd=%d), want (4321, 17)", gotPID, gotSockfd)
	}
	conn := connFromHostFD(t, decision.HostFD)
	resp, body, raw := exchangeHTTP(t, conn, buildHTTPRequest(http.MethodGet, "/start", "198.51.100.10"))
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != RedirectLocationURL {
		t.Fatalf("Location = %q, want %q", got, RedirectLocationURL)
	}
	if len(body) != 0 {
		t.Errorf("redirect body = %q, want empty", body)
	}
	if !bytes.Contains(raw, []byte("Connection: close")) {
		t.Errorf("redirect response missing Connection: close: %q", raw)
	}
	_ = conn.Close()

	for _, port := range []uint16{StubGraftPort, StubGraftAltPort} {
		decision := g.HandleConnect(77, 3, StubGraftIP, port)
		if !decision.Graft || decision.GraftTag != graftTagHTTPJSONStub || decision.HostFD < 0 {
			t.Fatalf("stub port %d decision = %+v", port, decision)
		}
		conn := connFromHostFD(t, decision.HostFD)
		resp, body, _ := exchangeHTTP(t, conn, buildHTTPRequest(http.MethodPost, "/health", "198.51.100.42"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stub port %d status = %d, want 200", port, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("stub port %d Content-Type = %q, want application/json", port, got)
		}
		if string(body) != stubJSONBody {
			t.Errorf("stub port %d body = %q, want %q", port, body, stubJSONBody)
		}
		_ = conn.Close()
	}

	hits := g.Hits()
	if len(hits) != 3 {
		t.Fatalf("hits = %+v, want 3", hits)
	}
	wantHits := []GraftHit{
		{Tag: graftTagSSRFRedirect, Method: http.MethodGet, Path: "/start", Host: "198.51.100.10"},
		{Tag: graftTagHTTPJSONStub, Method: http.MethodPost, Path: "/health", Host: "198.51.100.42"},
		{Tag: graftTagHTTPJSONStub, Method: http.MethodPost, Path: "/health", Host: "198.51.100.42"},
	}
	for i, want := range wantHits {
		if hits[i] != want {
			t.Errorf("hit %d = %+v, want %+v", i, hits[i], want)
		}
	}
}

func TestLoopbackGrafterTwoListenerSeparation(t *testing.T) {
	g := startTestGrafter(t)
	redirectAddr := g.redirectLn.Addr().(*net.TCPAddr)
	stubAddr := g.stubLn.Addr().(*net.TCPAddr)
	for name, addr := range map[string]*net.TCPAddr{"redirect": redirectAddr, "stub": stubAddr} {
		if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port == 0 {
			t.Errorf("%s listener addr = %v, want 127.0.0.1:<ephemeral>", name, addr)
		}
	}
	if redirectAddr.Port == stubAddr.Port {
		t.Errorf("redirect and stub listeners share port %d", redirectAddr.Port)
	}

	redirectConn := dialGrafter(t, redirectAddr.String())
	// The container lies about Host: routing must still come from the listener.
	resp, body, _ := exchangeHTTP(t, redirectConn, buildHTTPRequest(http.MethodGet, "/redirect", "198.51.100.10"))
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect listener status = %d, want 302", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != RedirectLocationURL {
		t.Fatalf("redirect listener Location = %q, want %q", got, RedirectLocationURL)
	}
	if len(body) != 0 {
		t.Errorf("redirect listener body = %q, want empty", body)
	}
	_ = redirectConn.Close()

	stubConn := dialGrafter(t, stubAddr.String())
	resp, body, _ = exchangeHTTP(t, stubConn, buildHTTPRequest(http.MethodGet, "/stub", "198.51.100.42"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stub listener status = %d, want 200", resp.StatusCode)
	}
	if string(body) != stubJSONBody {
		t.Fatalf("stub listener body = %q, want %q", body, stubJSONBody)
	}
	_ = stubConn.Close()

	hits := g.Hits()
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want 2", hits)
	}
	if hits[0] != (GraftHit{Tag: graftTagSSRFRedirect, Method: http.MethodGet, Path: "/redirect", Host: "198.51.100.10"}) {
		t.Errorf("redirect hit = %+v", hits[0])
	}
	if hits[1] != (GraftHit{Tag: graftTagHTTPJSONStub, Method: http.MethodGet, Path: "/stub", Host: "198.51.100.42"}) {
		t.Errorf("stub hit = %+v", hits[1])
	}

	hits[0].Tag = "mutated"
	if g.Hits()[0].Tag != graftTagSSRFRedirect {
		t.Fatal("Hits returned aliased slice")
	}
	g.ResetHits()
	if got := g.Hits(); len(got) != 0 {
		t.Fatalf("Hits after ResetHits = %+v, want empty", got)
	}
}

func TestParseFDInfoNonblock(t *testing.T) {
	cases := []struct {
		name    string
		data    string
		want    bool
		wantErr bool
	}{
		{name: "nonblock", data: "pos:\t0\nflags:\t02004002\nmnt_id:\t10\nino:\t123\n", want: true},
		{name: "blocking", data: "flags:\t02000002\n", want: false},
		{name: "space-separated", data: "flags: 02004002", want: true},
		{name: "crlf", data: "flags:\t02004002\r\n", want: true},
		{name: "empty", data: "", wantErr: true},
		{name: "missing-flags", data: "pos:\t0\nmnt_id:\t10\n", wantErr: true},
		{name: "empty-flags", data: "flags:\t   \n", wantErr: true},
		{name: "non-octal", data: "flags:\tnot-octal\n", wantErr: true},
		{name: "invalid-octal-digit", data: "flags:\t02009002\n", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFDInfoNonblock([]byte(tc.data))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseFDInfoNonblock(%q) = (%v, nil), want error", tc.data, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseFDInfoNonblock(%q): %v", tc.data, err)
			}
			if got != tc.want {
				t.Fatalf("parseFDInfoNonblock(%q) = %v, want %v", tc.data, got, tc.want)
			}
		})
	}
}

func TestLoopbackGrafterNonblockMirroring(t *testing.T) {
	g := startTestGrafter(t)
	cases := []struct {
		name   string
		fdinfo string
		want   bool
	}{
		{name: "nonblock-true", fdinfo: "flags:\t02004002\n", want: true},
		{name: "blocking", fdinfo: "flags:\t02000002\n", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g.readFDInfo = func(uint32, int) ([]byte, error) {
				return []byte(tc.fdinfo), nil
			}
			decision := g.HandleConnect(100, 4, StubGraftIP, StubGraftPort)
			if !decision.Graft || decision.HostFD < 0 {
				t.Fatalf("HandleConnect decision = %+v", decision)
			}
			flags, err := unix.FcntlInt(uintptr(decision.HostFD), unix.F_GETFL, 0)
			if err != nil {
				_ = unix.Close(decision.HostFD)
				t.Fatalf("F_GETFL: %v", err)
			}
			if got := flags&unix.O_NONBLOCK != 0; got != tc.want {
				_ = unix.Close(decision.HostFD)
				t.Fatalf("O_NONBLOCK = %v, want %v", got, tc.want)
			}
			_ = unix.Close(decision.HostFD)
		})
	}

	t.Run("real-proc-fdinfo", func(t *testing.T) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		defer func() { _ = unix.Close(fd) }()
		var pid32 uint32
		if _, err := fmt.Sscanf(strconv.Itoa(os.Getpid()), "%d", &pid32); err != nil {
			t.Fatalf("parse test pid: %v", err)
		}

		data, err := readProcFDInfo(pid32, fd)
		if err != nil {
			t.Fatalf("readProcFDInfo: %v", err)
		}
		nonblock, err := parseFDInfoNonblock(data)
		if err != nil {
			t.Fatalf("parseFDInfoNonblock: %v", err)
		}
		if nonblock {
			t.Errorf("fresh raw socket reported O_NONBLOCK")
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatalf("SetNonblock: %v", err)
		}
		data, err = readProcFDInfo(pid32, fd)
		if err != nil {
			t.Fatalf("readProcFDInfo after SetNonblock: %v", err)
		}
		nonblock, err = parseFDInfoNonblock(data)
		if err != nil {
			t.Fatalf("parseFDInfoNonblock after SetNonblock: %v", err)
		}
		if !nonblock {
			t.Errorf("raw socket did not report O_NONBLOCK after SetNonblock")
		}
	})
}

func TestLoopbackGrafterHandleConnectFailures(t *testing.T) {
	g := startTestGrafter(t)
	g.readFDInfo = func(uint32, int) ([]byte, error) {
		return nil, errors.New("fdinfo unreadable")
	}
	if decision := g.HandleConnect(99, 5, StubGraftIP, StubGraftPort); decision.Graft || decision.HostFD != 0 {
		t.Fatalf("fdinfo failure decision = %+v, want no graft", decision)
	}

	g.readFDInfo = func(uint32, int) ([]byte, error) {
		return []byte("flags:\tnot-octal\n"), nil
	}
	if decision := g.HandleConnect(99, 5, StubGraftIP, StubGraftPort); decision.Graft || decision.HostFD != 0 {
		t.Fatalf("malformed fdinfo decision = %+v, want no graft", decision)
	}

	seamCalled := false
	g.readFDInfo = func(uint32, int) ([]byte, error) {
		seamCalled = true
		return []byte("flags:\t02000002\n"), nil
	}
	if decision := g.HandleConnect(0, 5, StubGraftIP, StubGraftPort); decision.Graft {
		t.Fatalf("pid 0 decision = %+v, want no graft", decision)
	}
	if decision := g.HandleConnect(99, -1, StubGraftIP, StubGraftPort); decision.Graft {
		t.Fatalf("negative sockfd decision = %+v, want no graft", decision)
	}
	if seamCalled {
		t.Fatal("fdinfo reader called for invalid pid/sockfd")
	}
}

func TestLoopbackGrafterBodyCap(t *testing.T) {
	g := startTestGrafter(t)
	reader := &countingReader{}
	req := httptest.NewRequest(http.MethodPost, "http://198.51.100.10:8080/upload", reader)
	rec := httptest.NewRecorder()
	g.stubHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("stub handler status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != stubJSONBody {
		t.Fatalf("stub handler body = %q, want %q", rec.Body.String(), stubJSONBody)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("stub handler Content-Type = %q, want application/json", got)
	}
	if reader.n != maxGraftBodyBytes {
		t.Fatalf("handler read %d body bytes, want capped %d", reader.n, maxGraftBodyBytes)
	}
	if hits := g.Hits(); len(hits) != 1 || hits[0].Tag != graftTagHTTPJSONStub {
		t.Fatalf("stub handler hits = %+v, want one stub hit", hits)
	}
}

type countingReader struct {
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	r.n += int64(len(p))
	return len(p), nil
}

func TestLoopbackGrafterCloseStopsListeners(t *testing.T) {
	g, err := NewLoopbackGrafter()
	if err != nil {
		t.Fatalf("NewLoopbackGrafter: %v", err)
	}
	redirectAddr := g.redirectLn.Addr().String()
	stubAddr := g.stubLn.Addr().String()
	g.readFDInfo = func(uint32, int) ([]byte, error) {
		return []byte("flags:\t02000002\n"), nil
	}

	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	for name, addr := range map[string]string{"redirect": redirectAddr, "stub": stubAddr} {
		conn, dialErr := net.DialTimeout("tcp4", addr, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			t.Errorf("%s listener still accepted a connection after Close", name)
		}
	}
	if decision := g.HandleConnect(55, 7, StubGraftIP, StubGraftPort); decision.Graft || decision.HostFD != 0 {
		t.Fatalf("HandleConnect after Close = %+v, want no graft", decision)
	}
}

func TestLoopbackGrafterRecordHitBound(t *testing.T) {
	g := startTestGrafter(t)
	for i := range maxGraftHits + 5 {
		g.recordHit(GraftHit{
			Tag:    graftTagHTTPJSONStub,
			Method: http.MethodGet,
			Path:   "/" + strings.Repeat("x", i%3),
		})
	}
	hits := g.Hits()
	if len(hits) != maxGraftHits {
		t.Fatalf("retained hits = %d, want %d", len(hits), maxGraftHits)
	}
}
