package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
	"github.com/swayam5342/whouses/internal/watch"
	"github.com/swayam5342/whouses/procinfo"
)

func proc(pid int, kind, name string) procinfo.Process {
	return procinfo.Process{PID: pid, Start: 1, Workload: procinfo.Workload{Kind: kind, Name: name}}
}

func text(t *testing.T, r Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := r.Text(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestVerdicts(t *testing.T) {
	held := procscan.Result{Holders: []procscan.Holder{{Process: proc(1, "unit", "a.service"), Where: []string{"environ:K"}}}}
	for name, c := range map[string]struct {
		scan  procscan.Result
		files []string
		want  Verdict
		code  int
	}{
		"held":                 {held, nil, StillHeld, 11},
		"nothing found":        {procscan.Result{}, nil, Inconclusive, 12},
		"only a file holds it": {procscan.Result{}, []string{"/etc/app.env"}, Inconclusive, 12},
	} {
		r := FromScan(c.scan, c.files, needle.Any)
		if r.Verdict != c.want || r.ExitCode() != c.code {
			t.Errorf("%s: %s, exit %d; want %s, exit %d", name, r.Verdict, r.ExitCode(), c.want, c.code)
		}
	}
}

func TestProcessesAreGroupedByWorkload(t *testing.T) {
	r := FromScan(procscan.Result{Holders: []procscan.Holder{
		{Process: proc(10, "unit", "a.service"), Where: []string{"environ:K"}},
		{Process: proc(11, "unit", "b.service"), Where: []string{"environ:K"}},
		{Process: proc(12, "unit", "a.service"), Where: []string{"environ:K", "cmdline"}},
	}}, nil, needle.Any)
	if len(r.Holding) != 2 || len(r.Holding[0].Processes) != 2 {
		t.Fatalf("got %+v, want a.service with two processes and b.service with one", r.Holding)
	}
	out := text(t, r)
	for _, want := range []string{"pid 10 (+1 more)", "environ:K, cmdline", "2 workloads hold this key", "WARNING"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

func TestSigningKeysAreNeverCalledNotSent(t *testing.T) {
	r := FromScan(procscan.Result{}, nil, needle.Signing)
	if out := text(t, r); !strings.Contains(out, "sending: not observable") || strings.Contains(out, "not sent") {
		t.Errorf("wrong sending line:\n%s", out)
	}
}

// Any local user can choose their process name, so it must not control the terminal or forge a line.
func TestTextNeutralisesControlCharacters(t *testing.T) {
	r := FromScan(procscan.Result{Blind: []procscan.Blind{
		{Process: proc(1, "exe", "/tmp/\x1b[2Jx\nVerdict: NO USE SEEN"), Reason: "read-failed"},
	}}, nil, needle.Any)
	if out := text(t, r); strings.Contains(out, "\x1b") || strings.Contains(out, "\nVerdict: NO USE") {
		t.Errorf("control characters reached the output: %q", out)
	}
}

func TestWatchReport(t *testing.T) {
	at := time.Now()
	r := FromScan(procscan.Result{Holders: []procscan.Holder{{Process: proc(3, "unit", "b.service"), Where: []string{"environ:K"}}}}, nil, needle.Any)
	r.Time = at
	r.AddWatch(7*24*time.Hour+time.Minute, []watch.Sender{
		{Process: proc(1, "unit", "a.service"), Count: 1900, First: at.Add(-time.Hour), Last: at.Add(-2 * time.Minute), Destinations: map[string]uint64{"api.stripe.com": 1900}},
		{Process: proc(2, "unit", "a.service"), Count: 4, First: at.Add(-2 * time.Hour), Last: at.Add(-time.Hour), Destinations: map[string]uint64{"api.stripe.com": 3, "": 1}},
	}, []string{"lost-writes"})
	if r.Verdict != NotSafe || r.ExitCode() != 10 {
		t.Errorf("%s, exit %d; want %s, exit 10", r.Verdict, r.ExitCode(), NotSafe)
	}
	out := text(t, r)
	for _, want := range []string{"watched 7d 0h", "SENDING", "pid 1 (+1 more)", "api.stripe.com, unknown", "last 2m ago", "x1904", "HOLDING", "GAP", "1 workload is sending this key"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

func TestQuietWatchIsInconclusive(t *testing.T) {
	r := FromScan(procscan.Result{}, nil, needle.Any)
	r.AddWatch(time.Second/2, nil, nil)
	if r.Verdict != Inconclusive || !strings.Contains(text(t, r), "watched 0s") || !strings.Contains(text(t, r), "not measured yet") {
		t.Errorf("a quiet watch must stay inconclusive until coverage is measured:\n%s", text(t, r))
	}
}
