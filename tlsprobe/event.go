// Package tlsprobe captures what processes write to TLS connections, before it
// is encrypted. It passes buffers to a Handler and keeps nothing.
package tlsprobe

import (
	"net/netip"
	"time"
)

// Origin is the process behind an event.
type Origin struct {
	PID   uint32 // 0 if the process is outside this PID namespace
	Start uint64 // clock ticks after boot, as in /proc/<pid>/stat
	Comm  string // process name
}

// Source is where an event was captured.
type Source uint8

const (
	OpenSSL Source = iota // a TLS write
	GoTLS                 // a TLS write by crypto/tls
	GoHPACK               // the value of one HTTP/2 header, before compression
	NGHTTP2               // the same, from nghttp2
)

// IsHeader reports whether events from s are header values rather than writes.
func (s Source) IsHeader() bool { return s == GoHPACK || s == NGHTTP2 }

// Event is up to 4 KiB of one write or header value.
type Event struct {
	Origin
	Source    Source
	Name      []byte // headers only: up to 16 bytes of the header name, valid as long as Data
	Time      time.Time
	Conn      uint64 // address of the SSL, *tls.Conn, *hpack.Encoder or nghttp2_session
	Offset    uint32 // where Data starts within the write
	Data      []byte // valid only until Handle returns
	Truncated bool   // the write continues, but the rest was not captured
}

// Handler receives events. All methods are called from the same goroutine.
// Writes by sessions known to be a server's are left out.
type Handler interface {
	Handle(ev *Event)
	// Client reports a new TLS client session.
	Client(from Origin, conn uint64)
	// Connect reports an outbound TCP connection to an address other than loopback.
	Connect(from Origin, local uint16, remote netip.AddrPort)
	// Problem reports, once per process, something that was not captured:
	// "dropped", "read-failed", "quic" or "truncated".
	Problem(from Origin, what string)
	// Tick is called about once a second. Lost counts failures since the last
	// call that could not be tied to a process.
	Tick(now time.Time, lost uint64)
}
