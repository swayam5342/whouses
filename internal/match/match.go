// Package match searches the plaintext of each connection for a key, including
// a key split across writes.
package match

import (
	"bytes"
	"regexp"
	"time"

	"github.com/swayam5342/whouses/internal/needle"
)

// idle is how long a connection's last bytes are kept without a new write.
const idle = time.Minute

// Invalid replaces a Host header that is unsafe to print.
const Invalid = "(invalid)"

// Conn identifies a connection. Start guards against a reused PID.
type Conn struct {
	PID   uint32
	Start uint64
	ID    uint64
}

type Result struct {
	Matched bool
	Host    string // from the last request on this connection; the client chose it
}

type conn struct {
	tail []byte
	host string
	last time.Time
}

// Matcher is not safe for concurrent use.
type Matcher struct {
	set   *needle.Set
	conns map[Conn]*conn
	buf   []byte
	swept time.Time
}

func New(set *needle.Set) *Matcher {
	return &Matcher{set: set, conns: map[Conn]*conn{}}
}

// Write searches data, which starts offset bytes into one write. Truncated
// means the bytes that follow it were not captured.
func (m *Matcher) Write(id Conn, now time.Time, data []byte, offset uint32, truncated bool) Result {
	c := m.conn(id)
	if offset == 0 {
		if host := m.requestHost(data); host != "" {
			c.host = host
		}
	}
	return m.search(c, now, data, truncated)
}

// Field searches the value of an HTTP/2 header. The connection is known by its encoder.
func (m *Matcher) Field(id Conn, now time.Time, name string, value []byte, offset uint32, truncated bool) Result {
	c := m.conn(id)
	if offset == 0 {
		if name == ":authority" {
			c.host = m.safeHost(value)
		}
		clear(c.tail)
		c.tail = c.tail[:0]
	}
	return m.search(c, now, value, truncated)
}

func (m *Matcher) conn(id Conn) *conn {
	c := m.conns[id]
	if c == nil {
		c = &conn{}
		m.conns[id] = c
	}
	return c
}

func (m *Matcher) search(c *conn, now time.Time, data []byte, truncated bool) Result {
	c.last = now
	kept := len(c.tail)
	m.buf = append(append(m.buf[:0], c.tail...), data...)
	matched := m.set.MatchAfter(m.buf, kept)
	clear(c.tail)
	c.tail = c.tail[:0]
	if !truncated {
		c.tail = append(c.tail, m.buf[max(0, len(m.buf)-m.set.TailLen()):]...)
	}
	clear(m.buf)
	return Result{matched, c.host}
}

// Sweep wipes and forgets idle connections. It does the work at most once per idle period.
func (m *Matcher) Sweep(now time.Time) {
	if now.Sub(m.swept) < idle {
		return
	}
	m.swept = now
	for id, c := range m.conns {
		if now.Sub(c.last) >= idle {
			clear(c.tail)
			delete(m.conns, id)
		}
	}
}

// Wipe forgets every connection.
func (m *Matcher) Wipe() {
	for id, c := range m.conns {
		clear(c.tail)
		delete(m.conns, id)
	}
}

var (
	requestLine = regexp.MustCompile(`^[A-Z]+ \S+ HTTP/1\.[01]\r\n`)
	hostName    = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,255}$`)
)

// IsRequest reports whether an HTTP/1 request starts at data[0].
func IsRequest(data []byte) bool { return requestLine.Match(data) }

// requestHost returns the Host header of a request that starts at data[0]. It
// ignores text that only looks like a header, so nothing else captured is printed.
func (m *Matcher) requestHost(data []byte) string {
	first := requestLine.FindIndex(data)
	if first == nil {
		return ""
	}
	rest := data[first[1]:]
	for {
		line, after, complete := bytes.Cut(rest, []byte("\r\n"))
		if !complete || len(line) == 0 {
			return ""
		}
		if name, value, ok := bytes.Cut(line, []byte(":")); ok && bytes.EqualFold(name, []byte("host")) {
			return m.safeHost(bytes.TrimSpace(value))
		}
		rest = after
	}
}

func (m *Matcher) safeHost(host []byte) string {
	if !hostName.Match(host) || m.set.Match(host) {
		return Invalid
	}
	return string(host)
}
