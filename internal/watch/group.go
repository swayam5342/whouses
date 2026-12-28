package watch

import (
	"net/netip"
	"time"

	"github.com/swayam5342/whouses/internal/coverage"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/tlsprobe"
)

// Group watches several keys through one probe, with a Watcher for each.
type Group []*Watcher

func (g Group) Handle(ev *tlsprobe.Event) {
	for _, w := range g {
		w.Handle(ev)
	}
}

func (g Group) Client(from tlsprobe.Origin, conn uint64) {
	for _, w := range g {
		w.Client(from, conn)
	}
}

func (g Group) Connect(from tlsprobe.Origin, local uint16, remote netip.AddrPort) {
	for _, w := range g {
		w.Connect(from, local, remote)
	}
}

func (g Group) Problem(from tlsprobe.Origin, what string) {
	for _, w := range g {
		w.Problem(from, what)
	}
}

func (g Group) Tick(now time.Time, lost uint64) {
	for _, w := range g {
		w.Tick(now, lost)
	}
}

func (g Group) SetExisting(s []coverage.Socket) {
	for _, w := range g {
		w.SetExisting(s)
	}
}

func (g Group) AddGap(gap string) {
	for _, w := range g {
		w.AddGap(gap)
	}
}

func (g Group) Wipe() {
	for _, w := range g {
		w.Wipe()
	}
}

// Record returns what was seen of each key, in order.
func (g Group) Record() []report.Watch {
	var out []report.Watch
	for _, w := range g {
		out = append(out, w.Record())
	}
	return out
}
