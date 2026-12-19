package headless

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"
)

// discardConn is a net.Conn whose reads come from a buffer and whose writes
// (e.g. auto-pong replies) are discarded, so the frame decoder can be fuzzed in
// isolation.
type discardConn struct{ r *bytes.Reader }

func (d discardConn) Read(p []byte) (int, error)       { return d.r.Read(p) }
func (d discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (d discardConn) Close() error                     { return nil }
func (d discardConn) LocalAddr() net.Addr              { return nil }
func (d discardConn) RemoteAddr() net.Addr             { return nil }
func (d discardConn) SetDeadline(time.Time) error      { return nil }
func (d discardConn) SetReadDeadline(time.Time) error  { return nil }
func (d discardConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzReadFrame feeds arbitrary bytes to the WebSocket frame decoder. Chrome's
// DevTools endpoint is trusted, but the decoder parses length-prefixed binary
// frames off a socket, so it must never panic or hang on malformed input.
func FuzzReadFrame(f *testing.F) {
	// A well-formed unmasked single text frame "hi".
	f.Add([]byte{0x81, 0x02, 'h', 'i'})
	// Claims a huge 64-bit length (must be rejected, not allocated).
	f.Add([]byte{0x82, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{0x89, 0x00}) // empty ping
	f.Fuzz(func(t *testing.T, data []byte) {
		w := &wsConn{conn: discardConn{}, br: bufio.NewReader(bytes.NewReader(data))}
		_, _ = w.ReadMessage() // must return, never panic or loop forever
	})
}
