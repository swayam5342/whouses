package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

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

func blind(name, reason string) Group {
	return Group{Workload: procinfo.Workload{Kind: "unit", Name: name}, Reason: reason, Total: 1, Processes: []Process{{PID: 9}}}
}

func TestWatchReport(t *testing.T) {
	at := time.Now()
	r := FromScan(procscan.Result{Holders: []procscan.Holder{{Process: proc(3, "unit", "b.service"), Where: []string{"environ:K"}}}}, nil, needle.Any)
	r.Time = at
	r.AddWatch(Watch{
		Watched: 7*24*time.Hour + time.Minute, Downtime: 3 * time.Hour,
		Sending: []Sender{{
			Workload: procinfo.Workload{Kind: "unit", Name: "a.service"}, Total: 2, Processes: []Process{{PID: 1}, {PID: 2}},
			Writes: 1904, First: at.Add(-time.Hour), Last: at.Add(-2 * time.Minute), Hosts: map[string]uint64{"api.stripe.com": 1903, "unknown": 1},
		}},
		Blind: []Group{blind("legacy.service", "unsupported-tls")},
	}, nil)
	if r.Verdict != NotSafe || r.ExitCode() != 10 {
		t.Errorf("%s, exit %d; want %s, exit 10", r.Verdict, r.ExitCode(), NotSafe)
	}
	out := text(t, r)
	for _, want := range []string{"watched 7d 0h", "SENDING", "pid 1 (+1 more)", "api.stripe.com, unknown", "last 2m ago", "x1904", "HOLDING",
		"BLIND", "legacy.service", "unsupported-tls", "GAP", "3h 0m", "1 workload is sending this key", "oopback"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

func TestWatchVerdicts(t *testing.T) {
	held := procscan.Result{Holders: []procscan.Holder{{Process: proc(3, "unit", "b.service"), Where: []string{"environ:K"}}}}
	id := strings.Repeat("0123456789abcdef", 4)
	container := Group{Workload: procinfo.Workload{Kind: "container", Name: id}, Reason: "quic", Total: 1, Processes: []Process{{PID: 9}}}
	for name, c := range map[string]struct {
		scan   procscan.Result
		files  []string
		watch  Watch
		accept []string
		want   Verdict
		code   int
	}{
		"clean":                       {want: NoUseSeen, code: 0},
		"held":                        {scan: held, want: StillHeld, code: 11},
		"held and blind":              {scan: held, watch: Watch{Blind: []Group{blind("x", "quic")}}, want: StillHeld, code: 11},
		"blind":                       {watch: Watch{Blind: []Group{blind("x", "quic")}}, want: Inconclusive, code: 12},
		"unreadable process":          {scan: procscan.Result{Blind: []procscan.Blind{{Process: proc(1, "unit", "x"), Reason: "read-failed"}}}, want: Inconclusive, code: 12},
		"gap":                         {watch: Watch{Gaps: []string{"attach-failed"}}, want: Inconclusive, code: 12},
		"scan gap":                    {scan: procscan.Result{Gaps: []string{"pid-namespace"}}, want: Inconclusive, code: 12},
		"downtime":                    {watch: Watch{Downtime: time.Second}, want: Inconclusive, code: 12},
		"key in a file":               {files: []string{"/etc/app.env"}, want: Inconclusive, code: 12},
		"accepted":                    {watch: Watch{Blind: []Group{blind("x", "quic"), blind("x", "dropped")}}, accept: []string{"x"}, want: NoUseSeen, code: 0},
		"another unit accepted":       {watch: Watch{Blind: []Group{blind("x", "quic")}}, accept: []string{"y"}, want: Inconclusive, code: 12},
		"container accepted":          {watch: Watch{Blind: []Group{container}}, accept: []string{id[:12]}, want: NoUseSeen, code: 0},
		"container prefix too short":  {watch: Watch{Blind: []Group{container}}, accept: []string{id[:4]}, want: Inconclusive, code: 12},
		"accepting does not hide use": {scan: held, accept: []string{"b.service"}, want: StillHeld, code: 11},
	} {
		c.watch.Watched = 7 * 24 * time.Hour
		r := FromScan(c.scan, c.files, needle.Any)
		r.Host = "web-1"
		r.AddWatch(c.watch, c.accept)
		if r.Verdict != c.want || r.ExitCode() != c.code {
			t.Errorf("%s: %s, exit %d; want %s, exit %d", name, r.Verdict, r.ExitCode(), c.want, c.code)
		}
		out := text(t, r)
		if strings.Contains(strings.ToLower(strings.ReplaceAll(out, "NOT SAFE", "")), "safe to revoke") {
			t.Errorf("%s: claims that it is safe to revoke", name)
		}
		if r.Verdict == NoUseSeen {
			_, verdict, _ := strings.Cut(out, "Verdict:")
			if !strings.Contains(verdict, "web-1") || !strings.Contains(verdict, "7d 0h") {
				t.Errorf("%s: verdict lacks the host or the watch length: %s", name, verdict)
			}
			if len(c.accept) > 0 && !strings.Contains(out, "ACCEPTED") {
				t.Errorf("%s: accepted unit not listed:\n%s", name, out)
			}
		}
	}
}
