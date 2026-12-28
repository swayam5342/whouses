package match

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/swayam5342/whouses/internal/needle"
)

const key = "whouses_test_0123456789"

var now = time.Unix(1_800_000_000, 0)

func matcher(t *testing.T) *Matcher {
	t.Helper()
	set, err := needle.New([]byte(key), needle.Any)
	if err != nil {
		t.Fatal(err)
	}
	return New(set)
}

func TestKeySplitAcrossWritesCountsOnce(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("user:" + key + "!"))
	for _, text := range []string{"Bearer " + key + "\r\n", "Basic " + encoded + "\r\n"} {
		for cut := range len(text) {
			m, hits := matcher(t), 0
			for _, part := range []string{text[:cut], text[cut:], "trailing data"} {
				if m.Write(Conn{PID: 1}, now, []byte(part), 0, false).Matched {
					hits++
				}
			}
			if hits != 1 {
				t.Errorf("%.6s... cut at %d: %d hits, want 1", text, cut, hits)
			}
		}
	}
}

func TestKeySentOneByteAtATime(t *testing.T) {
	m, hits := matcher(t), 0
	for i := range key {
		if m.Write(Conn{PID: 1}, now, []byte{key[i]}, 0, false).Matched {
			hits++
		}
	}
	if hits != 1 {
		t.Errorf("%d hits, want 1", hits)
	}
}

func TestHalvesOnDifferentConnectionsDoNotMatch(t *testing.T) {
	for name, other := range map[string]Conn{
		"connection": {PID: 1, Start: 5, ID: 8}, "process": {PID: 2, Start: 5, ID: 7}, "reused pid": {PID: 1, Start: 6, ID: 7},
	} {
		m := matcher(t)
		m.Write(Conn{PID: 1, Start: 5, ID: 7}, now, []byte(key[:10]), 0, false)
		if m.Write(other, now, []byte(key[10:]), 0, false).Matched {
			t.Errorf("joined halves from a different %s", name)
		}
	}
}

func TestNoJoinAcrossTruncatedWrite(t *testing.T) {
	m := matcher(t)
	m.Write(Conn{}, now, []byte(key[:10]), 0, true)
	if m.Write(Conn{}, now, []byte(key[10:]), 0, false).Matched {
		t.Error("joined across bytes that were never captured")
	}
}

func TestIdleConnectionsAreWiped(t *testing.T) {
	m := matcher(t)
	m.Write(Conn{PID: 1}, now, []byte("some plaintext"), 0, false)
	tail := m.conns[Conn{PID: 1}].tail
	m.Sweep(now.Add(idle / 2))
	if len(m.conns) != 1 {
		t.Fatal("dropped a connection that is not idle")
	}
	m.Sweep(now.Add(2 * idle))
	if len(m.conns) != 0 || len(bytes.Trim(tail, "\x00")) != 0 {
		t.Error("plaintext of an idle connection was kept")
	}
}

func TestDestination(t *testing.T) {
	get := func(host string) string { return "GET / HTTP/1.1\r\nAccept: */*\r\n" + host + "\r\n\r\n" }
	for name, c := range map[string]struct{ data, want string }{
		"host":             {get("Host: api.stripe.com"), "api.stripe.com"},
		"port, lower case": {get("host:  127.0.0.1:8443 "), "127.0.0.1:8443"},
		"ipv6":             {get("Host: [::1]:443"), "[::1]:443"},
		"only in the body": {"POST / HTTP/1.1\r\n\r\nx\r\nHost: secret.example\r\n", ""},
		"not a request":    {"\r\nHost: secret.example\r\n", ""},
		"not a host name":  {get("Host: some secret text"), Invalid},
		"holds the key":    {get("Host: " + key), Invalid},
		"too long":         {get("Host: " + strings.Repeat("a", 300)), Invalid},
	} {
		if got := matcher(t).Write(Conn{}, now, []byte(c.data), 0, false).Host; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestDestinationIsRememberedForLaterWrites(t *testing.T) {
	m := matcher(t)
	m.Write(Conn{}, now, []byte("POST / HTTP/1.1\r\nHost: a.example\r\n\r\n"), 0, false)
	r := m.Write(Conn{}, now, []byte(fmt.Sprintf(`{"key":"%s"}`, key)), 0, false)
	if !r.Matched || r.Host != "a.example" {
		t.Errorf("got %+v, want a match sent to a.example", r)
	}
	// Bytes in the middle of a write are never the start of a request.
	if r := m.Write(Conn{}, now, []byte("GET / HTTP/1.1\r\nHost: b.example\r\n\r\n"), 4096, false); r.Host != "a.example" {
		t.Errorf("took a destination from the middle of a write: %q", r.Host)
	}
}

func TestHeaderFields(t *testing.T) {
	m := matcher(t)
	c := Conn{PID: 1}
	m.Field(c, now, ":authority", []byte("api.example"), 0, false)
	if r := m.Field(c, now, "authorization", []byte("Bearer "+key), 0, false); !r.Matched || r.Host != "api.example" {
		t.Errorf("got %+v, want a match sent to api.example", r)
	}
	if r := m.Field(c, now, ":authority", []byte("two words"), 0, false); r.Host != Invalid {
		t.Errorf("host %q, want %q", r.Host, Invalid)
	}
	// Two values are separate, but one long value arrives in pieces.
	m.Field(c, now, "a", []byte(key[:10]), 0, false)
	if m.Field(c, now, "b", []byte(key[10:]), 0, false).Matched {
		t.Error("joined two header values")
	}
	m.Field(c, now, "a", []byte(key[:10]), 0, false)
	if !m.Field(c, now, "a", []byte(key[10:]), 4096, false).Matched {
		t.Error("missed a key split across two pieces of one value")
	}
}
