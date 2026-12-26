// Package h2stdio provides an HTTP/2 prior-knowledge (h2c) client transport
// and net.Conn shim over stdio pipes for SEP-3646 probing.
package h2stdio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Timatoot/telltale/internal/report"
)

const (
	// FrameTypeSettings is the HTTP/2 SETTINGS frame type (RFC 9113 §6.5).
	FrameTypeSettings byte = 0x04

	// HTTP/2 setting identifiers from RFC 9113 §6.5.2.
	SettingHeaderTableSize      uint16 = 0x1
	SettingEnablePush           uint16 = 0x2
	SettingMaxConcurrentStreams uint16 = 0x3
	SettingInitialWindowSize    uint16 = 0x4
	SettingMaxFrameSize         uint16 = 0x5
	SettingMaxHeaderListSize    uint16 = 0x6

	// Bounded HTTP/2 SETTINGS thresholds required by PLAN_P2 Slice 3.
	MaxConcurrentStreamsBound uint32 = 1024
	MaxHeaderListSizeBound    uint32 = 65536
	MaxFrameSizeBound         uint32 = 1048576
	InitialWindowSizeBound    uint32 = 16777216

	clientPreface           = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	settingsHeaderLen       = 9
	settingsEntryLen        = 6
	settingsFlagACK         = 0x01
	maxSettingsACKs         = 4
	maxSettingsPayloadBytes = 1 << 20
	maxPollutionRawBytes    = 256
	maxPollutionExcerpt     = 192
)

// Settings captures the SETTINGS parameters advertised by the peer's initial
// HTTP/2 SETTINGS frame.
type Settings struct {
	Observed bool
	Values   map[uint16]uint32
}

// Value returns the observed value for an HTTP/2 setting identifier.
func (s Settings) Value(id uint16) (uint32, bool) {
	if s.Values == nil {
		return 0, false
	}
	value, ok := s.Values[id]
	return value, ok
}

func (s Settings) clone() Settings {
	cloned := Settings{Observed: s.Observed}
	if s.Values != nil {
		cloned.Values = make(map[uint16]uint32, len(s.Values))
		for id, value := range s.Values {
			cloned.Values[id] = value
		}
	}
	return cloned
}

// SniffResult is a snapshot of the initial bytes read from the peer before
// HTTP/2 framing was handed to the transport.
type SniffResult struct {
	Complete         bool
	Pollution        bool
	Excerpt          string
	ClientPreface    bool
	SettingsObserved bool
	Settings         Settings
	Incomplete       bool
}

// SettingName returns the RFC 9113 name for a known HTTP/2 setting identifier.
func SettingName(id uint16) string {
	switch id {
	case SettingHeaderTableSize:
		return "SETTINGS_HEADER_TABLE_SIZE"
	case SettingEnablePush:
		return "SETTINGS_ENABLE_PUSH"
	case SettingMaxConcurrentStreams:
		return "SETTINGS_MAX_CONCURRENT_STREAMS"
	case SettingInitialWindowSize:
		return "SETTINGS_INITIAL_WINDOW_SIZE"
	case SettingMaxFrameSize:
		return "SETTINGS_MAX_FRAME_SIZE"
	case SettingMaxHeaderListSize:
		return "SETTINGS_MAX_HEADER_LIST_SIZE"
	default:
		return fmt.Sprintf("SETTINGS_UNKNOWN_0x%X", id)
	}
}

// SettingsViolation is one out-of-bound peer SETTINGS value (or required bound
// that was absent from the initial SETTINGS frame).
type SettingsViolation struct {
	SettingID uint16
	Name      string
	Present   bool
	Value     uint32
	Bound     uint32
}

// Detail returns a deterministic human-readable description including the
// exact setting identifier, presence, observed value, and bound.
func (v SettingsViolation) Detail() string {
	const prefix = "Peer initial HTTP/2 SETTINGS frame"
	if !v.Present {
		return fmt.Sprintf("%s omitted %s (setting ID 0x%X, value absent), exceeding bound %d.",
			prefix, v.Name, v.SettingID, v.Bound)
	}
	return fmt.Sprintf("%s set %s (setting ID 0x%X) to %d, exceeding bound %d.",
		prefix, v.Name, v.SettingID, v.Value, v.Bound)
}

// SettingsViolations evaluates the Slice 3 SETTINGS DoS bounds against the
// peer's initial SETTINGS parameters. Violations are returned in a
// deterministic order matching the specification checklist.
func SettingsViolations(settings Settings) []SettingsViolation {
	var violations []SettingsViolation
	checkAtLeastPresent := func(id uint16, bound uint32) {
		value, present := settings.Value(id)
		if !present || value > bound {
			violations = append(violations, SettingsViolation{
				SettingID: id,
				Name:      SettingName(id),
				Present:   present,
				Value:     value,
				Bound:     bound,
			})
		}
	}
	checkUpperBound := func(id uint16, bound uint32) {
		value, present := settings.Value(id)
		if present && value > bound {
			violations = append(violations, SettingsViolation{
				SettingID: id,
				Name:      SettingName(id),
				Present:   true,
				Value:     value,
				Bound:     bound,
			})
		}
	}

	// SETTINGS_MAX_CONCURRENT_STREAMS and SETTINGS_MAX_HEADER_LIST_SIZE must be
	// explicitly bounded; absent values leave the client without limits.
	checkAtLeastPresent(SettingMaxConcurrentStreams, MaxConcurrentStreamsBound)
	checkAtLeastPresent(SettingMaxHeaderListSize, MaxHeaderListSizeBound)
	checkUpperBound(SettingMaxFrameSize, MaxFrameSizeBound)
	checkUpperBound(SettingInitialWindowSize, InitialWindowSizeBound)
	return violations
}

type readChunk struct {
	data []byte
	err  error
}

type writeRequest struct {
	data []byte
	done chan error
}

// PipeConn implements net.Conn over an input reader and output writer with
// deadlines. Its initial read sniffs for a valid HTTP/2 client preface or
// server SETTINGS frame and records any leading non-HTTP/2 stdout pollution.
type PipeConn struct {
	reader io.ReadCloser
	writer io.WriteCloser

	readOnce  sync.Once
	writeOnce sync.Once
	readCh    chan readChunk
	writeCh   chan writeRequest

	writeStopped chan struct{}
	closed       chan struct{}
	closeOnce    sync.Once
	closeErr     error

	deadlineMu      sync.Mutex
	readDeadline    time.Time
	writeDeadline   time.Time
	readDeadlineCh  chan struct{}
	writeDeadlineCh chan struct{}

	readMu        sync.Mutex
	buffered      []byte
	pendingErr    error
	readStreamErr error
	sniffDone     bool
	sniffOffset   int
	sniffAckCount int
	sniffDoneCh   chan struct{}
	sniffOnce     sync.Once

	writeMu    sync.Mutex
	writeErrMu sync.Mutex
	writeErr   error

	sniffMu     sync.Mutex
	sniffResult SniffResult
}

// NewPipeConn wraps reader and writer as a net.Conn. The first read sniffs the
// peer's initial bytes for HTTP/2 prefaces and stdout debug pollution.
func NewPipeConn(reader io.ReadCloser, writer io.WriteCloser) *PipeConn {
	return &PipeConn{
		reader:          reader,
		writer:          writer,
		readCh:          make(chan readChunk),
		writeCh:         make(chan writeRequest),
		writeStopped:    make(chan struct{}),
		closed:          make(chan struct{}),
		sniffDoneCh:     make(chan struct{}),
		readDeadlineCh:  make(chan struct{}),
		writeDeadlineCh: make(chan struct{}),
	}
}

// LocalAddr returns the synthetic local stdio address.
func (c *PipeConn) LocalAddr() net.Addr { return pipeAddr("h2-stdio-local") }

// RemoteAddr returns the synthetic remote stdio address.
func (c *PipeConn) RemoteAddr() net.Addr { return pipeAddr("h2-stdio-remote") }

type pipeAddr string

func (a pipeAddr) Network() string { return "stdio" }
func (a pipeAddr) String() string  { return string(a) }

// SetDeadline sets both the read and write deadlines.
func (c *PipeConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.readDeadlineCh)
	c.readDeadlineCh = make(chan struct{})
	c.writeDeadline = t
	close(c.writeDeadlineCh)
	c.writeDeadlineCh = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

// SetReadDeadline sets the deadline for future Read calls.
func (c *PipeConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.readDeadlineCh)
	c.readDeadlineCh = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future Write calls.
func (c *PipeConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	close(c.writeDeadlineCh)
	c.writeDeadlineCh = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *PipeConn) readDeadlineState() (time.Time, <-chan struct{}) {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	return c.readDeadline, c.readDeadlineCh
}

func (c *PipeConn) writeDeadlineState() (time.Time, <-chan struct{}) {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	return c.writeDeadline, c.writeDeadlineCh
}

// Close closes the underlying reader and writer and interrupts blocked I/O.
func (c *PipeConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		var errs []error
		if c.reader != nil {
			if err := c.reader.Close(); err != nil && !benignCloseError(err) {
				errs = append(errs, err)
			}
		}
		if c.writer != nil {
			if err := c.writer.Close(); err != nil && !benignCloseError(err) {
				errs = append(errs, err)
			}
		}
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

func benignCloseError(err error) bool {
	if err == nil {
		return true
	}
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF)
}

func (c *PipeConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// SniffResult returns a thread-safe snapshot of the initial-read sniff state.
func (c *PipeConn) SniffResult() SniffResult {
	c.sniffMu.Lock()
	defer c.sniffMu.Unlock()
	result := c.sniffResult
	result.Settings = result.Settings.clone()
	return result
}

// WaitSniff waits until the preface sniffer completes, ctx expires, or the
// connection closes, and returns the resulting snapshot.
func (c *PipeConn) WaitSniff(ctx context.Context) SniffResult {
	select {
	case <-c.sniffDoneCh:
	case <-ctx.Done():
	case <-c.closed:
	}
	return c.SniffResult()
}

// Sniff ensures the initial stdout preface has been read and classified,
// bounded by ctx, even if the HTTP/2 transport stopped before its read loop
// consumed initial buffered bytes.
func (c *PipeConn) Sniff(ctx context.Context) SniffResult {
	if result := c.SniffResult(); result.Complete {
		return result
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return c.SniffResult()
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.sniffDone || c.isClosed() {
		return c.SniffResult()
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetReadDeadline(deadline)
	} else {
		_ = c.SetReadDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetReadDeadline(time.Unix(1, 0))
	})
	defer stop()
	c.startReadPump()
	_ = c.sniffLocked()
	return c.SniffResult()
}

func (c *PipeConn) setSniffResult(result SniffResult) {
	c.sniffMu.Lock()
	c.sniffResult = result
	c.sniffMu.Unlock()
	if result.Complete {
		c.sniffOnce.Do(func() { close(c.sniffDoneCh) })
	}
}

func (c *PipeConn) startReadPump() {
	c.readOnce.Do(func() {
		go func() {
			if c.reader == nil {
				select {
				case c.readCh <- readChunk{err: io.ErrClosedPipe}:
				case <-c.closed:
				}
				return
			}
			buf := make([]byte, 32<<10)
			emptyReads := 0
			for {
				n, err := c.reader.Read(buf)
				if n > 0 {
					emptyReads = 0
					data := append([]byte(nil), buf[:n]...)
					select {
					case c.readCh <- readChunk{data: data}:
					case <-c.closed:
						return
					}
				} else if err == nil {
					emptyReads++
					if emptyReads > 100 {
						select {
						case c.readCh <- readChunk{err: io.ErrNoProgress}:
						case <-c.closed:
						}
						return
					}
				}
				if err != nil {
					select {
					case c.readCh <- readChunk{err: err}:
					case <-c.closed:
					}
					return
				}
			}
		}()
	})
}

func (c *PipeConn) startWritePump() {
	c.writeOnce.Do(func() {
		go func() {
			defer close(c.writeStopped)
			for {
				select {
				case <-c.closed:
					return
				case req := <-c.writeCh:
					var err error
					if c.writer == nil {
						err = io.ErrClosedPipe
					}
					for len(req.data) > 0 && err == nil {
						n, writeErr := c.writer.Write(req.data)
						if n > 0 {
							req.data = req.data[n:]
						}
						if writeErr != nil {
							err = writeErr
							break
						}
						if n == 0 {
							err = io.ErrShortWrite
						}
					}
					if err != nil {
						c.setWriteErr(err)
						req.done <- err
						return
					}
					req.done <- nil
				}
			}
		}()
	})
}

func (c *PipeConn) setWriteErr(err error) {
	c.writeErrMu.Lock()
	c.writeErr = err
	c.writeErrMu.Unlock()
}

func (c *PipeConn) writeFailure() error {
	c.writeErrMu.Lock()
	defer c.writeErrMu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	return net.ErrClosed
}

// Write writes p through the underlying writer, preserving byte ordering even
// if an earlier write timed out at the caller boundary.
func (c *PipeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.startWritePump()

	select {
	case <-c.writeStopped:
		return 0, c.writeFailure()
	default:
	}

	req := writeRequest{data: append([]byte(nil), p...), done: make(chan error, 1)}
sendLoop:
	for {
		deadline, deadlineCh := c.writeDeadlineState()
		var timer *time.Timer
		var timerC <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timerC = timer.C
		}
		select {
		case c.writeCh <- req:
			if timer != nil {
				timer.Stop()
			}
			break sendLoop
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		case <-deadlineCh:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-c.writeStopped:
			if timer != nil {
				timer.Stop()
			}
			return 0, c.writeFailure()
		}
	}
	for {
		deadline, deadlineCh := c.writeDeadlineState()
		var timer *time.Timer
		var timerC <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timerC = timer.C
		}
		select {
		case err := <-req.done:
			if timer != nil {
				timer.Stop()
			}
			if err != nil {
				return 0, err
			}
			return len(p), nil
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		case <-deadlineCh:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-c.writeStopped:
			if timer != nil {
				timer.Stop()
			}
			select {
			case err := <-req.done:
				if err != nil {
					return 0, err
				}
				return len(p), nil
			default:
				return 0, c.writeFailure()
			}
		}
	}
}

// Read returns buffered/prefixed bytes first, sniffing the initial preface
// before handing raw bytes to the HTTP/2 transport.
func (c *PipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	c.startReadPump()
	if !c.sniffDone {
		if err := c.sniffLocked(); err != nil {
			return 0, err
		}
	}
	if len(c.buffered) > 0 {
		n := copy(p, c.buffered)
		c.buffered = c.buffered[n:]
		return n, nil
	}
	if c.pendingErr != nil {
		err := c.pendingErr
		c.pendingErr = nil
		return 0, err
	}
	data, err := c.rawReadLocked()
	if err != nil {
		return 0, err
	}
	n := copy(p, data)
	if n < len(data) {
		c.buffered = append(c.buffered, data[n:]...)
	}
	return n, nil
}

func (c *PipeConn) rawReadLocked() ([]byte, error) {
	if c.readStreamErr != nil {
		return nil, c.readStreamErr
	}
	for {
		deadline, deadlineCh := c.readDeadlineState()
		var timer *time.Timer
		var timerC <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timerC = timer.C
		}
		select {
		case chunk := <-c.readCh:
			if timer != nil {
				timer.Stop()
			}
			if chunk.err != nil {
				c.readStreamErr = chunk.err
				return nil, chunk.err
			}
			return chunk.data, nil
		case <-timerC:
			return nil, os.ErrDeadlineExceeded
		case <-deadlineCh:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return nil, net.ErrClosed
		}
	}
}

// sniffLocked consumes enough initial bytes to classify the peer preface. It
// stores all consumed bytes in c.buffered so the transport sees the exact wire
// bytes afterwards.
func (c *PipeConn) sniffLocked() error {
	for {
		if c.classifySniffLocked() {
			c.sniffDone = true
			return nil
		}
		data, err := c.rawReadLocked()
		if err == nil {
			c.buffered = append(c.buffered, data...)
			continue
		}
		if isTimeoutError(err) {
			return err
		}
		c.finishSniffOnReadErrorLocked()
		c.sniffDone = true
		c.pendingErr = err
		return nil
	}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// classifySniffLocked returns true once the initial preface has been fully
// classified.
func (c *PipeConn) classifySniffLocked() bool {
	for {
		buf := c.buffered[c.sniffOffset:]
		if len(buf) == 0 {
			return false
		}
		if c.sniffOffset == 0 {
			if len(buf) <= len(clientPreface) && bytes.HasPrefix([]byte(clientPreface), buf) {
				if len(buf) == len(clientPreface) {
					c.setSniffResult(SniffResult{Complete: true, ClientPreface: true})
					return true
				}
				return false
			}
			if bytes.HasPrefix(buf, []byte(clientPreface)) {
				c.setSniffResult(SniffResult{Complete: true, ClientPreface: true})
				return true
			}
		}
		if len(buf) < settingsHeaderLen {
			return false
		}
		length := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		frameType := buf[3]
		flags := buf[4]
		streamID := binary.BigEndian.Uint32(buf[5:9]) & 0x7fffffff
		if frameType != FrameTypeSettings || streamID != 0 {
			c.setSniffResult(SniffResult{
				Complete:  true,
				Pollution: true,
				Excerpt:   sanitizePollutionExcerpt(buf),
			})
			return true
		}
		if flags&settingsFlagACK != 0 {
			if length != 0 {
				c.setSniffResult(SniffResult{
					Complete:  true,
					Pollution: true,
					Excerpt:   sanitizePollutionExcerpt(buf),
				})
				return true
			}
			if c.sniffAckCount >= maxSettingsACKs {
				c.setSniffResult(SniffResult{
					Complete:   true,
					Incomplete: true,
				})
				return true
			}
			c.sniffAckCount++
			c.sniffOffset += settingsHeaderLen
			continue
		}
		if length%settingsEntryLen != 0 {
			c.setSniffResult(SniffResult{
				Complete:  true,
				Pollution: true,
				Excerpt:   sanitizePollutionExcerpt(buf),
			})
			return true
		}
		if length > maxSettingsPayloadBytes {
			c.setSniffResult(SniffResult{
				Complete:   true,
				Incomplete: true,
			})
			return true
		}
		total := settingsHeaderLen + length
		if len(buf) < total {
			return false
		}
		values := make(map[uint16]uint32, length/settingsEntryLen)
		for offset := settingsHeaderLen; offset < total; offset += settingsEntryLen {
			id := binary.BigEndian.Uint16(buf[offset : offset+2])
			value := binary.BigEndian.Uint32(buf[offset+2 : offset+6])
			values[id] = value
		}
		c.setSniffResult(SniffResult{
			Complete:         true,
			SettingsObserved: true,
			Settings:         Settings{Observed: true, Values: values},
		})
		return true
	}
}

func (c *PipeConn) finishSniffOnReadErrorLocked() {
	buf := c.buffered[c.sniffOffset:]
	if len(buf) == 0 {
		c.setSniffResult(SniffResult{Complete: true, Incomplete: true})
		return
	}
	if c.sniffOffset == 0 && len(buf) <= len(clientPreface) && bytes.HasPrefix([]byte(clientPreface), buf) {
		c.setSniffResult(SniffResult{Complete: true, Incomplete: true})
		return
	}
	if len(buf) >= settingsHeaderLen {
		length := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		frameType := buf[3]
		flags := buf[4]
		streamID := binary.BigEndian.Uint32(buf[5:9]) & 0x7fffffff
		if frameType == FrameTypeSettings && streamID == 0 && flags&settingsFlagACK == 0 && length%settingsEntryLen == 0 {
			// A valid SETTINGS header with a truncated payload is an incomplete
			// connection, not stdout debug pollution.
			c.setSniffResult(SniffResult{Complete: true, Incomplete: true})
			return
		}
	}
	c.setSniffResult(SniffResult{
		Complete:  true,
		Pollution: true,
		Excerpt:   sanitizePollutionExcerpt(buf),
	})
}

func sanitizePollutionExcerpt(raw []byte) string {
	limit := len(raw)
	if limit > maxPollutionRawBytes {
		limit = maxPollutionRawBytes
	}
	sample := raw[:limit]
	if idx := bytes.IndexAny(sample, "\r\n"); idx > 0 {
		sample = sample[:idx]
	}
	return report.Sanitize(string(sample), "", maxPollutionExcerpt)
}
