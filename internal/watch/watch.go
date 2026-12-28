// Package watch records which processes send a key.
package watch

import (
	"cmp"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/swayam5342/whouses/internal/match"
	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

// maxDestinations bounds memory, because clients choose the Host header.
const maxDestinations = 32

var errGone = errors.New("process exited")

type Sender struct {
	Process      procinfo.Process
	Count        uint64 // write attempts that contained the key; retries count again
	First, Last  time.Time
	Destinations map[string]uint64 // by claimed host; "" when unknown
}

type processID struct {
	pid   uint32
	start uint64
}

// Watcher is a tlsprobe.Handler. Read the results after the probe has stopped.
type Watcher struct {
	matcher   *match.Matcher
	find      func(pid int) (procinfo.Process, error)
	senders   map[processID]*Sender
	lost      uint64
	truncated bool
}

func New(proc string, set *needle.Set) *Watcher {
	return &Watcher{
		matcher: match.New(set),
		senders: map[processID]*Sender{},
		find: func(pid int) (procinfo.Process, error) {
			dir, err := os.OpenRoot(filepath.Join(proc, strconv.Itoa(pid)))
			if err != nil {
				return procinfo.Process{}, err
			}
			defer dir.Close()
			return procinfo.Read(dir, pid)
		},
	}
}

func (w *Watcher) Handle(ev *tlsprobe.Event) {
	w.truncated = w.truncated || ev.Truncated
	r := w.matcher.Write(match.Conn{PID: ev.PID, Start: ev.Start, ID: ev.Conn}, ev.Time, ev.Data, ev.Offset, ev.Truncated)
	if !r.Matched {
		return
	}
	id := processID{ev.PID, ev.Start}
	s := w.senders[id]
	if s == nil {
		s = &Sender{Process: w.identify(ev), First: ev.Time, Destinations: map[string]uint64{}}
		w.senders[id] = s
	}
	s.Count++
	s.Last = ev.Time
	host := r.Host
	if _, known := s.Destinations[host]; !known && len(s.Destinations) >= maxDestinations {
		host = "(others)"
	}
	s.Destinations[host]++
}

func (w *Watcher) Tick(now time.Time, lost uint64) {
	w.lost += lost
	w.matcher.Sweep(now)
}

// identify runs while the process is most likely still waiting for its response.
func (w *Watcher) identify(ev *tlsprobe.Event) procinfo.Process {
	why := "outside this PID namespace"
	if ev.PID != 0 {
		p, err := w.find(int(ev.PID))
		if err == nil && p.Start == ev.Start {
			return p
		}
		why = "exited"
	}
	return procinfo.Process{
		PID: int(ev.PID), Start: ev.Start,
		Workload: procinfo.Workload{Kind: "unknown", Name: "[" + ev.Comm + "] " + why},
	}
}

// Senders returns the processes that sent the key, first sender first.
func (w *Watcher) Senders() []Sender {
	var out []Sender
	for s := range maps.Values(w.senders) {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b Sender) int {
		return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.Process.PID, b.Process.PID))
	})
	return out
}

// Gaps names what the watch could not see.
func (w *Watcher) Gaps() []string {
	var g []string
	if w.lost > 0 {
		g = append(g, "lost-writes")
	}
	if w.truncated {
		g = append(g, "truncated-writes")
	}
	return g
}

// Wipe overwrites the captured bytes that are still held.
func (w *Watcher) Wipe() { w.matcher.Wipe() }
