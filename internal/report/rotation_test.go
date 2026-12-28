package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
)

var end = time.Unix(1_800_000_000, 0)

// rotation has one workload, a.service. Ages are how long before the end it last sent each key; 0 is never.
func rotation(oldAge, newAge, watched time.Duration, holdsOld, holdsNew bool, blind ...Group) Rotation {
	one := func(age time.Duration, holds bool) Report {
		p := proc(1, "unit", "a.service")
		var scan procscan.Result
		if holds {
			scan.Holders = []procscan.Holder{{Process: p, Where: []string{"environ:K"}}}
		}
		w := Watch{Watched: watched, Blind: blind}
		if age > 0 {
			w.Sending = []Sender{{Workload: p.Workload, Total: 1, Processes: []Process{{PID: 1}}, Writes: 5, Last: end.Add(-age), Hosts: map[string]uint64{"h": 5}}}
		}
		r := FromScan(scan, nil, needle.Any)
		r.Host, r.Time = "web-1", end
		r.AddWatch(w, nil)
		return r
	}
	return NewRotation(one(oldAge, holdsOld), one(newAge, holdsNew), end, watched, time.Hour)
}

func TestRotationStates(t *testing.T) {
	const m, h = time.Minute, time.Hour
	for name, c := range map[string]struct {
		r       Rotation
		state   State
		verdict Verdict
		code    int
	}{
		"old only":                         {rotation(5*h, 0, 9*h, false, false), Old, NotSafe, 10},
		"both, old an instant ago":         {rotation(m, 2*m, 9*h, false, false), Mixed, NotSafe, 10},
		"both, old within the hour":        {rotation(59*m, m, 9*h, false, false), Mixed, NotSafe, 10},
		"both, old most recent":            {rotation(2*h, 3*h, 9*h, false, false), Mixed, NotSafe, 10},
		"switched":                         {rotation(2*h, m, 9*h, false, true), Switched, NoUseSeen, 0},
		"switched exactly an hour ago":     {rotation(h, m, 9*h, false, true), Switched, NoUseSeen, 0},
		"switched, still holds old":        {rotation(2*h, m, 9*h, true, true), Switched, StillHeld, 11},
		"new only, long watch":             {rotation(0, m, 9*h, false, true), Switched, NoUseSeen, 0},
		"new only, short watch":            {rotation(0, m, 10*m, false, true), New, Inconclusive, 12},
		"holds old, sent neither":          {rotation(0, 0, 9*h, true, false), Unseen, StillHeld, 11},
		"holds new, sent neither":          {rotation(0, 0, 9*h, false, true), Unseen, NoUseSeen, 0},
		"switched, but something is blind": {rotation(2*h, m, 9*h, false, true, blind("x", "quic")), Switched, Inconclusive, 12},
	} {
		if len(c.r.Workloads) != 1 || c.r.Workloads[0].State != c.state || c.r.Verdict != c.verdict || c.r.ExitCode() != c.code {
			t.Errorf("%s: %+v, %s, exit %d; want %s, %s, exit %d", name, c.r.Workloads, c.r.Verdict, c.r.ExitCode(), c.state, c.verdict, c.code)
		}
	}
}

func TestRotationText(t *testing.T) {
	r := rotation(2*time.Minute, time.Minute, 9*time.Hour, true, false, blind("x.service", "quic"))
	r.OldKey, r.NewKey = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	var b bytes.Buffer
	if err := r.Text(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"aaaaaaaaaaaa", "bbbbbbbbbbbb", "watched 9h 0m", "web-1", "MIXED", "a.service", "old: last 2m ago x5", "new: last 1m ago x5", "environ:K", "BLIND", "NOT SAFE TO REVOKE", "old key"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, b.String())
		}
	}
}

// The verdict must not claim more than was watched.
func TestRotationVerdictText(t *testing.T) {
	for name, c := range map[string]struct {
		r         Rotation
		want, not string
	}{
		"short watch":       {rotation(0, 0, 10*time.Minute, false, true), "of the old key for at least 10m", "1h"},
		"long watch":        {rotation(0, 0, 9*time.Hour, false, true), "of the old key for at least 1h 0m", "10m"},
		"old sent long ago": {rotation(5*time.Hour, 0, 9*time.Hour, false, false), "not every program that sent the old key has switched", "still being sent"},
	} {
		var b bytes.Buffer
		if err := c.r.Text(&b); err != nil {
			t.Fatal(err)
		}
		_, verdict, _ := strings.Cut(b.String(), "Verdict: ")
		if !strings.Contains(verdict, c.want) || strings.Contains(verdict, c.not) {
			t.Errorf("%s: %q; want %q and not %q", name, verdict, c.want, c.not)
		}
	}
}
