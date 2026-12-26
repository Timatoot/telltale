package h2stdio

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

// ErrAlreadyDialed is returned if the HTTP/2 transport attempts a second
// connection over the single stdio pipe pair.
var ErrAlreadyDialed = errors.New("h2stdio: stdio connection already dialed")

// Transport implements http.RoundTripper over a single HTTP/2 prior-knowledge
// (h2c) connection carried by stdio pipes.
type Transport struct {
	conn       *PipeConn
	dialedConn *transportConn
	rt         *http2.Transport
	dialed     atomic.Bool
}

type transportConn struct {
	*PipeConn
	closed atomic.Bool
}

func (c *transportConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.PipeConn.Read(p)
	if c.closed.Load() && err != nil {
		return n, net.ErrClosed
	}
	return n, err
}

func (c *transportConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.PipeConn.Write(p)
	if c.closed.Load() && err != nil {
		return n, net.ErrClosed
	}
	return n, err
}

func (c *transportConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		_ = c.SetDeadline(time.Unix(1, 0))
	}
	return nil
}

// NewTransport builds an HTTP/2 prior-knowledge RoundTripper over reader
// (target stdout) and writer (target stdin). The transport owns and closes
// both streams via Close.
func NewTransport(reader io.ReadCloser, writer io.WriteCloser) *Transport {
	conn := NewPipeConn(reader, writer)
	t := &Transport{
		conn:       conn,
		dialedConn: &transportConn{PipeConn: conn},
	}
	t.rt = &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !t.dialed.CompareAndSwap(false, true) {
				return nil, ErrAlreadyDialed
			}
			return t.dialedConn, nil
		},
	}
	return t
}

// Conn returns the underlying stdio connection used for preface inspection.
func (t *Transport) Conn() *PipeConn {
	if t == nil {
		return nil
	}
	return t.conn
}

// RoundTrip executes one HTTP/2 request over the stdio pipe connection. If the
// request context is canceled while the request or its response body is active,
// the underlying stdio connection is closed to unblock pipe I/O.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("h2stdio: nil request")
	}
	stop := context.AfterFunc(req.Context(), func() {
		_ = t.dialedConn.Close()
	})
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		stop()
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		stop()
		return resp, nil
	}
	resp.Body = &contextBody{ReadCloser: resp.Body, stop: stop}
	return resp, nil
}

type contextBody struct {
	io.ReadCloser
	stop func() bool
	once sync.Once
}

func (b *contextBody) stopWatching() {
	b.once.Do(func() {
		if b.stop != nil {
			b.stop()
		}
	})
}

func (b *contextBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.stopWatching()
	}
	return n, err
}

func (b *contextBody) Close() error {
	err := b.ReadCloser.Close()
	b.stopWatching()
	return err
}

// Close shuts down idle HTTP/2 state and closes the stdio pipe connection.
func (t *Transport) Close() error {
	if t == nil {
		return nil
	}
	if t.dialedConn != nil {
		_ = t.dialedConn.Close()
	}
	t.rt.CloseIdleConnections()
	if t.conn != nil {
		return t.conn.Close()
	}
	return nil
}
