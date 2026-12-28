package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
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
