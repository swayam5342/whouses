// Package watch records which processes send a key, and which could not be read.
package watch

import (
	"cmp"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/swayam5342/whouses/internal/coverage"
	"github.com/swayam5342/whouses/internal/match"
	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

// maxDestinations bounds memory, because clients choose the Host header.
const maxDestinations = 32

type processID struct {
	pid   uint32
	start uint64
}

// Watcher is a tlsprobe.Handler. It is safe to call Record while the probe runs.
type Watcher struct {
	mu       sync.Mutex
	matcher  *match.Matcher
	coverage *coverage.Tracker
	find     func(pid int) (procinfo.Process, error)
	senders  map[procinfo.Workload]*report.Sender
	known    map[processID]*report.Sender // processes already counted
	gaps     []string
	swept    time.Time
}

// New makes a Watcher for the processes under proc.
func New(proc string, set *needle.Set) (*Watcher, error) {
	find := func(pid int) (procinfo.Process, error) {
		dir, err := os.OpenRoot(filepath.Join(proc, strconv.Itoa(pid)))
		if err != nil {
			return procinfo.Process{}, err
		}
		defer dir.Close()
		return procinfo.Read(dir, pid)
	}
	self, err := find(os.Getpid())
	if err != nil {
		return nil, err
	}
	return newWatcher(set, self.Start, find), nil
}

func newWatcher(set *needle.Set, toolStart uint64, find func(int) (procinfo.Process, error)) *Watcher {
	w := &Watcher{
		matcher: match.New(set), find: find,
		senders: map[procinfo.Workload]*report.Sender{}, known: map[processID]*report.Sender{},
	}
	w.coverage = coverage.New(toolStart, w.identify)
	return w
}

// Resume continues from what an earlier run recorded. Call it before the probe starts.
func (w *Watcher) Resume(prior report.Watch) {
	for _, s := range prior.Sending {
		s.Hosts = maps.Clone(s.Hosts)
		w.senders[s.Workload] = &s
	}
	w.coverage.Resume(prior.Blind)
	w.gaps = slices.Clone(prior.Gaps)
}

// SetExisting adds the connections that were open when the watch began.
func (w *Watcher) SetExisting(s []coverage.Socket) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coverage.SetExisting(s)
}

func (w *Watcher) Client(from tlsprobe.Origin, conn uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coverage.Client(from, conn)
}

func (w *Watcher) Connect(from tlsprobe.Origin, local uint16, remote netip.AddrPort) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coverage.Connect(from, local, remote)
}

func (w *Watcher) Problem(from tlsprobe.Origin, what string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coverage.Problem(from, what)
}

func (w *Watcher) Handle(ev *tlsprobe.Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ev.Source == tlsprobe.GoHPACK {
		if string(ev.Name) == ":method" {
			w.coverage.Request(ev.Origin, ev.Conn)
		}
	} else if ev.Offset == 0 {
		w.coverage.Write(ev.Origin, ev.Conn, ev.Source, ev.Data)
	}
	if ev.Truncated {
		w.coverage.Problem(ev.Origin, "truncated")
	}
	conn := match.Conn{PID: ev.PID, Start: ev.Start, ID: ev.Conn}
	var r match.Result
	if ev.Source == tlsprobe.GoHPACK {
		r = w.matcher.Field(conn, ev.Time, string(ev.Name), ev.Data, ev.Offset, ev.Truncated)
	} else {
		r = w.matcher.Write(conn, ev.Time, ev.Data, ev.Offset, ev.Truncated)
	}
	if !r.Matched {
		return
	}
	id := processID{ev.PID, ev.Start}
	s := w.known[id]
	if s == nil {
		p := w.identify(ev.Origin)
		if s = w.senders[p.Workload]; s == nil {
			s = &report.Sender{Workload: p.Workload, First: ev.Time, Hosts: map[string]uint64{}}
			w.senders[p.Workload] = s
		}
		s.Processes, s.Total = report.AppendProcess(s.Processes, report.Process{PID: p.PID, Start: p.Start}), s.Total+1
		w.known[id] = s
	}
	s.Writes++
	s.Last = ev.Time
	host := cmp.Or(r.Host, "unknown")
	if _, listed := s.Hosts[host]; !listed && len(s.Hosts) >= maxDestinations {
		host = "(others)"
	}
	s.Hosts[host]++
}

func (w *Watcher) Tick(now time.Time, lost uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if lost > 0 {
		w.addGap("lost-writes")
	}
	w.matcher.Sweep(now)
	if now.Sub(w.swept) >= time.Minute {
		w.swept = now
		w.coverage.Forget(w.alive)
	}
}

// AddGap records a reason why whole processes may be missing.
func (w *Watcher) AddGap(gap string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.addGap(gap)
}

func (w *Watcher) addGap(gap string) {
	if !slices.Contains(w.gaps, gap) {
		w.gaps = append(w.gaps, gap)
	}
}

func (w *Watcher) alive(o tlsprobe.Origin) bool {
	p, err := w.find(int(o.PID))
	return err == nil && p.Start == o.Start
}

// identify runs while the process is most likely still waiting for its response.
func (w *Watcher) identify(from tlsprobe.Origin) procinfo.Process {
	why := "outside this PID namespace"
	if from.PID != 0 {
		p, err := w.find(int(from.PID))
		if err == nil && p.Start == from.Start {
			return p
		}
		why = "exited"
	}
	return procinfo.Process{
		PID: int(from.PID), Start: from.Start,
		Workload: procinfo.Workload{Kind: "unknown", Name: "[" + from.Comm + "] " + why},
	}
}

// Record returns a copy of everything seen so far, first sender first.
func (w *Watcher) Record() report.Watch {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := report.Watch{Sending: []report.Sender{}, Blind: w.coverage.Blind(), Gaps: slices.Clone(w.gaps)}
	for _, s := range w.senders {
		c := *s
		c.Processes, c.Hosts = slices.Clone(s.Processes), maps.Clone(s.Hosts)
		r.Sending = append(r.Sending, c)
	}
	slices.SortFunc(r.Sending, func(a, b report.Sender) int {
		return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.Workload.Name, b.Workload.Name))
	})
	return r
}

// Wipe overwrites the captured bytes that are still held.
func (w *Watcher) Wipe() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.matcher.Wipe()
}
