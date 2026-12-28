package coverage

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

const (
	toolStart = 100
	request   = "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
	http2     = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
)

var remote = netip.MustParseAddrPort("192.0.2.1:443")

func origin(pid uint32) tlsprobe.Origin { return tlsprobe.Origin{PID: pid, Start: 50, Comm: "app"} }

func tracker() *Tracker {
	return New(toolStart, func(o tlsprobe.Origin) procinfo.Process {
		return procinfo.Process{PID: int(o.PID), Start: o.Start, Workload: procinfo.Workload{Kind: "unit", Name: strconv.Itoa(int(o.PID))}}
	})
}

func reasons(t *Tracker) []string {
	var out []string
	for _, g := range t.Blind() {
		out = append(out, g.Workload.Name+" "+g.Reason)
	}
	slices.Sort(out)
	return out
}

func TestBlindReasons(t *testing.T) {
	p := origin(1)
	late := tlsprobe.Origin{PID: 1, Start: toolStart + 1}
	for name, c := range map[string]struct {
		do   func(t *Tracker)
		want []string
	}{
		"nothing": {func(t *Tracker) {}, nil},
		"readable request": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.OpenSSL, []byte(request))
			t.Write(p, 1, tlsprobe.OpenSSL, []byte("more body"))
		}, nil},
		"session address reused": {func(t *Tracker) {
			for range 3 {
				t.Connect(p, 5000, remote)
				t.Client(p, 1)
				t.Write(p, 1, tlsprobe.OpenSSL, []byte(request))
			}
		}, nil},
		"client state set again on close, as curl does": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.OpenSSL, []byte(request))
			t.Client(p, 1)
		}, nil},
		"another TLS library": {func(t *Tracker) { t.Connect(p, 5000, remote) }, []string{"1 unsupported-tls"}},
		"OpenSSL and another library": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.OpenSSL, []byte(request))
			t.Connect(p, 5001, remote)
		}, []string{"1 unsupported-tls"}},
		"http2": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.OpenSSL, []byte(http2))
		}, []string{"1 http2-unread"}},
		"Go http2": {func(t *Tracker) {
			for conn := range uint64(2) {
				t.Connect(p, 5000, remote)
				t.Client(p, conn)
				t.Write(p, conn, tlsprobe.GoTLS, []byte(http2))
				t.Request(p, 100+conn)
				t.Request(p, 100+conn)
			}
		}, nil},
		"Go http2 whose headers were not seen": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.GoTLS, []byte(http2))
		}, []string{"1 http2-unread"}},
		"Go http2 from before the watch": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Write(p, 1, tlsprobe.GoTLS, []byte("\x00\x00\x05\x01"))
			t.Request(p, 100)
		}, nil},
		"unencrypted http2, whose bodies are not seen": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Request(p, 100)
		}, []string{"1 unsupported-tls"}},
		"Go http2 does not hide another connection": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.GoTLS, []byte(http2))
			t.Request(p, 100)
			t.Connect(p, 5001, remote)
		}, []string{"1 unsupported-tls"}},
		"not http": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
			t.Write(p, 1, tlsprobe.OpenSSL, []byte("\x00\x00\x00\x08"))
		}, []string{"1 unknown-protocol"}},
		"session that never wrote": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Client(p, 1)
		}, []string{"1 no-writes-seen"}},
		"session from before the watch": {func(t *Tracker) {
			t.Connect(p, 5000, remote)
			t.Write(p, 1, tlsprobe.OpenSSL, []byte("rest of a body"))
			t.Write(p, 1, tlsprobe.OpenSSL, []byte(request))
			t.Write(p, 1, tlsprobe.OpenSSL, []byte(request))
		}, nil},
		"process hooked after its handshake": {func(t *Tracker) {
			t.Connect(late, 5000, remote)
			t.Write(late, 1, tlsprobe.OpenSSL, []byte(request))
		}, []string{"1 hooked-late"}},
		"responses from a server": {func(t *Tracker) { t.Write(p, 1, tlsprobe.OpenSSL, []byte("HTTP/1.1 200 OK\r\n")) }, nil},
		"reported by the probe":   {func(t *Tracker) { t.Problem(p, "dropped") }, []string{"1 dropped"}},
	} {
		tr := tracker()
		c.do(tr)
		if got := reasons(tr); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestConnectionsOpenBeforeTheWatch(t *testing.T) {
	socket := func(pids ...uint32) Socket {
		s := Socket{Local: 5000, Remote: remote}
		for _, pid := range pids {
			s.Holders = append(s.Holders, origin(pid))
		}
		return s
	}
	for name, c := range map[string]struct {
		do   func(t *Tracker)
		want []string
	}{
		"never read": {func(t *Tracker) { t.SetExisting([]Socket{socket(1)}) }, []string{"1 existing-connection"}},
		"read later": {func(t *Tracker) {
			t.SetExisting([]Socket{socket(1)})
			t.Write(origin(1), 1, tlsprobe.OpenSSL, []byte(request))
		}, nil},
		"used by a forked child": {func(t *Tracker) {
			t.SetExisting([]Socket{socket(1, 2)})
			t.Write(origin(2), 1, tlsprobe.OpenSSL, []byte(request))
		}, nil},
		"also seen connecting": {func(t *Tracker) {
			t.SetExisting([]Socket{socket(1)})
			t.Connect(origin(1), 5000, remote)
			t.Client(origin(1), 1)
			t.Write(origin(1), 1, tlsprobe.OpenSSL, []byte(request))
		}, nil},
		"seen connecting before the listing": {func(t *Tracker) {
			t.Connect(origin(1), 5000, remote)
			t.SetExisting([]Socket{socket(1)})
			t.Client(origin(1), 1)
			t.Write(origin(1), 1, tlsprobe.OpenSSL, []byte(request))
		}, nil},
	} {
		tr := tracker()
		c.do(tr)
		// Dropping processes that have exited must not change the answer.
		for _, when := range []string{"live", "exited"} {
			if got := reasons(tr); !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: %v, want %v", name, when, got, c.want)
			}
			tr.Forget(func(tlsprobe.Origin) bool { return false })
		}
		if len(tr.procs) != 0 {
			t.Errorf("%s: %d exited processes still tracked", name, len(tr.procs))
		}
	}
}

func TestManyBlindProcessesOfOneWorkloadStaySmall(t *testing.T) {
	tr := New(toolStart, func(o tlsprobe.Origin) procinfo.Process {
		return procinfo.Process{PID: int(o.PID), Workload: procinfo.Workload{Kind: "unit", Name: "cron.service"}}
	})
	const n = 3 * report.MaxListed
	for pid := range uint32(n) {
		tr.Connect(origin(pid+1), 5000, remote)
		tr.Forget(func(tlsprobe.Origin) bool { return false })
	}
	b := tr.Blind()
	if len(b) != 1 || b[0].Total != n || len(b[0].Processes) != report.MaxListed {
		t.Errorf("got %d groups; want one with %d processes counted and %d listed", len(b), n, report.MaxListed)
	}
}

func TestExistingFindsOutboundConnections(t *testing.T) {
	proc := t.TempDir()
	dir := filepath.Join(proc, "7")
	os.MkdirAll(filepath.Join(dir, "net"), 0o700)
	os.MkdirAll(filepath.Join(dir, "fd"), 0o700)
	os.WriteFile(filepath.Join(dir, "stat"), []byte("7 (app) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 50 0 0\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10 1 0 100 0 0 10 0
   1: 0100000A:1F90 020000C0:C000 01 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0
   2: 0100000A:1388 010200C0:01BB 01 00000000:00000000 00:00000000 00000000     0        0 12 1 0 100 0 0 10 0
   3: 0100007F:1389 0100007F:01BB 01 00000000:00000000 00:00000000 00000000     0        0 13 1 0 100 0 0 10 0
   4: 0100000A:138A 010200C0:01BB 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0 100 0 0 10 0
`), 0o600)
	os.WriteFile(filepath.Join(dir, "net", "tcp6"), []byte(`  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100000A:138B 0000000000000000FFFF0000010200C0:01BB 01 00000000:00000000 00:00000000 00000000     0        0 14 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:138C B80D0120000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000     0        0 15 1 0 100 0 0 10 0
   2: 00000000000000000000000001000000:138D 00000000000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000     0        0 16 1 0 100 0 0 10 0
`), 0o600)
	for inode := 10; inode <= 16; inode++ {
		if err := os.Symlink("socket:["+strconv.Itoa(inode)+"]", filepath.Join(dir, "fd", strconv.Itoa(inode))); err != nil {
			t.Skip(err) // Windows without developer mode
		}
	}
	got, err := Existing(proc, 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var found []string
	for _, s := range got {
		if len(s.Holders) != 1 || s.Holders[0].PID != 7 || s.Holders[0].Start != 50 {
			t.Errorf("wrong holders: %+v", s)
		}
		found = append(found, strconv.Itoa(int(s.Local))+" "+s.Remote.String())
	}
	slices.Sort(found)
	want := []string{"5000 192.0.2.1:443", "5003 192.0.2.1:443", "5004 [2001:db8::1]:443"}
	if !slices.Equal(found, want) {
		t.Errorf("got %v, want %v (not the listener, the accepted, the loopback or the closed ones)", found, want)
	}
}
