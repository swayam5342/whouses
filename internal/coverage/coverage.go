// Package coverage finds the processes whose outbound traffic no probe can read.
//
// It counts, for each process, the outbound connections the kernel reports and
// the TLS client sessions that were seen writing. A connection without such
// a session, or a session that can't be read, makes the process blind.
//
// shortcut: counts are compared, not tied to sockets, so TLS sessions over
// loopback or Unix sockets can hide the same number of unreadable connections in
// the same process. Tie each session to its socket if that turns out to matter.
package coverage

import (
	"bytes"
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"github.com/swayam5342/whouses/internal/match"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

type processID struct {
	pid   uint32
	start uint64
}

type process struct {
	origin   tlsprobe.Origin
	info     procinfo.Process
	connects int // outbound connections opened during the watch
	written  int // client sessions opened during the watch that wrote something
	adopted  int // sessions from before the watch, seen sending a request
	sessions map[uint64]*session
	flags    map[string]bool

	// Go writes HTTP/2 headers through an encoder, whose address is not the session's.
	http2    int             // sessions in written that began HTTP/2
	encoders map[uint64]bool // those that wrote a request
	opaque   map[uint64]bool // sessions from before the watch, in the middle of something
}

type session struct{ wrote bool }

// spare is how many more connections the process's sessions account for.
func (p *process) spare() int {
	// An encoder without the start of its session belongs to one from before the watch.
	earlier := min(max(0, len(p.encoders)-p.http2), len(p.opaque))
	return p.written + p.adopted + earlier - p.connects
}

type address struct {
	local  uint16
	remote netip.AddrPort
}

// Tracker is not safe for concurrent use.
type Tracker struct {
	toolStart uint64
	identify  func(tlsprobe.Origin) procinfo.Process
	procs     map[processID]*process
	existing  []Socket
	early     map[processID]map[address]bool // connections seen before SetExisting; nil afterwards
	finished  []report.Group                 // blind processes that have exited, or are from an earlier run
}

// New makes a Tracker. Processes that began after toolStart should have been hooked from their first write.
func New(toolStart uint64, identify func(tlsprobe.Origin) procinfo.Process) *Tracker {
	return &Tracker{
		toolStart: toolStart, identify: identify,
		procs: map[processID]*process{}, early: map[processID]map[address]bool{},
	}
}

// Resume starts from the blind processes of an earlier run.
func (t *Tracker) Resume(blind []report.Group) { t.finished = clone(blind) }

func (t *Tracker) process(o tlsprobe.Origin) *process {
	id := processID{o.PID, o.Start}
	p := t.procs[id]
	if p == nil {
		p = &process{origin: o, info: t.identify(o), sessions: map[uint64]*session{}, flags: map[string]bool{}, encoders: map[uint64]bool{}, opaque: map[uint64]bool{}}
		t.procs[id] = p
	}
	return p
}

// Connect records an outbound connection.
func (t *Tracker) Connect(o tlsprobe.Origin, local uint16, remote netip.AddrPort) {
	t.process(o).connects++
	id, addr := processID{o.PID, o.Start}, address{local, remote}
	if t.early != nil {
		if t.early[id] == nil {
			t.early[id] = map[address]bool{}
		}
		t.early[id][addr] = true
		return
	}
	// It completed just before the listing, which therefore has it too.
	t.existing = slices.DeleteFunc(t.existing, func(s Socket) bool {
		return address{s.Local, s.Remote} == addr && slices.ContainsFunc(s.Holders, func(h tlsprobe.Origin) bool { return processID{h.PID, h.Start} == id })
	})
}

// SetExisting adds the connections that were already open.
func (t *Tracker) SetExisting(sockets []Socket) {
	for _, s := range sockets {
		seen := false
		for _, h := range s.Holders {
			seen = seen || t.early[processID{h.PID, h.Start}][address{s.Local, s.Remote}]
		}
		if seen {
			continue
		}
		for _, h := range s.Holders {
			t.process(h)
		}
		t.existing = append(t.existing, s)
	}
	t.early = nil
}

// Client records a new TLS client session. A new session may reuse the
// address of a freed one. It counts only once it writes, because curl also sets
// the client state on a session that it is about to free.
func (t *Tracker) Client(o tlsprobe.Origin, conn uint64) {
	p := t.process(o)
	p.sessions[conn] = &session{}
}

// Write records the start of a write by a TLS session that is not known to be a server's.
func (t *Tracker) Write(o tlsprobe.Origin, conn uint64, source tlsprobe.Source, data []byte) {
	request := match.IsRequest(data)
	var s *session
	if p := t.procs[processID{o.PID, o.Start}]; p != nil {
		s = p.sessions[conn]
	}
	if s == nil {
		// It began before the watch, or before its library was hooked. It may be a
		// server's, unless it sends a request.
		if request {
			p := t.process(o)
			p.adopted++
			delete(p.opaque, conn)
			p.sessions[conn] = &session{wrote: true}
			if o.Start > t.toolStart {
				p.flags["hooked-late"] = true
			}
		} else if source == tlsprobe.GoTLS {
			t.process(o).opaque[conn] = true
		}
		return
	}
	if s.wrote {
		return
	}
	s.wrote = true
	p := t.process(o)
	p.written++
	if bytes.HasPrefix(data, []byte("PRI * HTTP/2.0\r\n")) {
		if source == tlsprobe.GoTLS {
			p.http2++
		} else {
			p.flags["http2-unread"] = true
		}
	} else if !request {
		p.flags["unknown-protocol"] = true
	}
}

// Request records that a Go HTTP/2 encoder wrote a request, so its headers can be read.
func (t *Tracker) Request(o tlsprobe.Origin, encoder uint64) { t.process(o).encoders[encoder] = true }

// Problem records something that the probe could not capture.
func (t *Tracker) Problem(o tlsprobe.Origin, what string) { t.process(o).flags[what] = true }

func (p *process) reasons() []string {
	r := slices.Sorted(maps.Keys(p.flags))
	silent := 0
	for _, s := range p.sessions {
		if !s.wrote {
			silent++
		}
	}
	if p.http2 > 0 && len(p.encoders) == 0 {
		r = append(r, "http2-unread")
	}
	missing := -p.spare()
	if missing > 0 && silent > 0 {
		r = append(r, "no-writes-seen")
	}
	if missing > silent {
		r = append(r, "unsupported-tls")
	}
	return r
}

// Blind returns every blind process seen so far, by workload and reason.
func (t *Tracker) Blind() []report.Group {
	groups := clone(t.finished)
	used := map[*process]int{}
	for _, s := range t.existing {
		var first *process
		explained := false
		for _, h := range s.Holders {
			p := t.procs[processID{h.PID, h.Start}]
			if p == nil {
				continue
			}
			first = cmp.Or(first, p)
			if p.spare() > used[p] {
				used[p]++
				explained = true
				break
			}
		}
		if !explained && first != nil && used[first] >= 0 {
			groups = report.AddProcess(groups, first.info, "existing-connection", nil)
			used[first] = -1 // list the process once
		}
	}
	for _, p := range slices.SortedFunc(maps.Values(t.procs), func(a, b *process) int { return cmp.Compare(a.origin.PID, b.origin.PID) }) {
		for _, reason := range p.reasons() {
			groups = report.AddProcess(groups, p.info, reason, nil)
		}
	}
	return groups
}

// Forget keeps only the totals of processes that have exited, so that a long
// watch does not grow with every short-lived process.
func (t *Tracker) Forget(alive func(tlsprobe.Origin) bool) {
	for id, p := range t.procs {
		if alive(p.origin) {
			continue
		}
		t.settle(id, p)
		for _, reason := range p.reasons() {
			t.finished = report.AddProcess(t.finished, p.info, reason, nil)
		}
		delete(t.procs, id)
	}
}

// settle decides the open question of each earlier connection that p held.
func (t *Tracker) settle(id processID, p *process) {
	kept := t.existing[:0]
	for _, s := range t.existing {
		i := slices.IndexFunc(s.Holders, func(h tlsprobe.Origin) bool { return processID{h.PID, h.Start} == id })
		switch {
		case i < 0:
			kept = append(kept, s)
		case p.spare() > 0:
			p.connects++
		case len(s.Holders) > 1:
			s.Holders = slices.Delete(slices.Clone(s.Holders), i, i+1)
			kept = append(kept, s)
		default:
			p.flags["existing-connection"] = true
		}
	}
	t.existing = kept
}

func clone(groups []report.Group) []report.Group {
	out := make([]report.Group, len(groups))
	for i, g := range groups {
		g.Processes = slices.Clone(g.Processes)
		out[i] = g
	}
	return out
}
