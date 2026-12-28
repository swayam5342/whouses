// Package report turns scan results into a verdict, as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
	"github.com/swayam5342/whouses/internal/watch"
	"github.com/swayam5342/whouses/procinfo"
)

type Verdict string

const (
	NotSafe      Verdict = "NOT SAFE TO REVOKE"
	StillHeld    Verdict = "STILL HELD"
	Inconclusive Verdict = "INCONCLUSIVE"
)

type Report struct {
	Host        string      `json:"host"`
	Time        time.Time   `json:"time"`
	Fingerprint string      `json:"fingerprint"`
	Label       string      `json:"label,omitempty"`
	Kind        needle.Kind `json:"kind,omitempty"`
	Watched     int64       `json:"watched_seconds"`
	Status      string      `json:"sending_status"`
	Verdict     Verdict     `json:"verdict"`
	Sending     []Sender    `json:"sending"`
	Holding     []Group     `json:"holding"`
	Files       []string    `json:"files"`
	Blind       []Group     `json:"blind"`
	Gaps        []string    `json:"gaps"`
}

// Sender is one workload that sent the key. Writes counts write
// attempts that contained it, so a retried write counts again. The hosts come from the client, so they are only claimed.
type Sender struct {
	Workload  procinfo.Workload `json:"workload"`
	Processes []Process         `json:"processes"`
	Writes    uint64            `json:"writes"`
	First     time.Time         `json:"first"`
	Last      time.Time         `json:"last"`
	Hosts     map[string]uint64 `json:"claimed_hosts"`
}

// Group is one workload. Reason is set only for blind ones.
type Group struct {
	Workload  procinfo.Workload `json:"workload"`
	Reason    string            `json:"reason,omitempty"`
	Processes []Process         `json:"processes"`
}

type Process struct {
	PID   int      `json:"pid"`
	Start uint64   `json:"start_ticks"`
	Where []string `json:"where,omitempty"`
}

// FromScan reports a holder scan. A scan never watches traffic, so finding
// nothing is inconclusive. A key in a file doesn't show that a process loaded it.
func FromScan(scan procscan.Result, files []string, kind needle.Kind) Report {
	r := Report{
		Kind: kind, Status: "not watched", Verdict: Inconclusive, Sending: []Sender{},
		// Empty rather than nil, so that JSON has [] and not null.
		Holding: []Group{}, Blind: []Group{}, Files: append([]string{}, files...), Gaps: append([]string{}, scan.Gaps...),
	}
	if kind == needle.Signing {
		r.Status = "not observable"
	}
	for _, h := range scan.Holders {
		r.Holding = add(r.Holding, h.Process, "", h.Where)
	}
	for _, b := range scan.Blind {
		r.Blind = add(r.Blind, b.Process, b.Reason, nil)
	}
	if len(r.Holding) > 0 {
		r.Verdict = StillHeld
	}
	return r
}

func add(groups []Group, p procinfo.Process, reason string, where []string) []Group {
	i := slices.IndexFunc(groups, func(g Group) bool { return g.Workload == p.Workload && g.Reason == reason })
	if i < 0 {
		i = len(groups)
		groups = append(groups, Group{Workload: p.Workload, Reason: reason})
	}
	groups[i].Processes = append(groups[i].Processes, Process{p.PID, p.Start, where})
	return groups
}

// AddWatch adds what was sent while watching. Finding nothing stays inconclusive.
func (r *Report) AddWatch(watched time.Duration, senders []watch.Sender, gaps []string) {
	r.Watched, r.Status = int64(watched.Seconds()), "watched"
	// shortcut: programs no probe can read are not listed one by one, so every watch
	// has this gap; milestone 3 replaces it with a BLIND line for each.
	r.Gaps = append(append(r.Gaps, gaps...), "no-coverage")
	for _, s := range senders {
		i := slices.IndexFunc(r.Sending, func(x Sender) bool { return x.Workload == s.Process.Workload })
		if i < 0 {
			i = len(r.Sending)
			r.Sending = append(r.Sending, Sender{Workload: s.Process.Workload, First: s.First, Last: s.Last, Hosts: map[string]uint64{}})
		}
		g := &r.Sending[i]
		g.Processes = append(g.Processes, Process{PID: s.Process.PID, Start: s.Process.Start})
		g.Writes += s.Count
		if s.First.Before(g.First) {
			g.First = s.First
		}
		if s.Last.After(g.Last) {
			g.Last = s.Last
		}
		for host, n := range s.Destinations {
			if host == "" {
				host = "unknown"
			}
			g.Hosts[host] += n
		}
	}
	if len(r.Sending) > 0 {
		r.Verdict = NotSafe
	}
}

func (r Report) ExitCode() int {
	switch r.Verdict {
	case NotSafe:
		return 10
	case StillHeld:
		return 11
	}
	return 12
}

func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

var gapText = map[string]string{
	"hidden-processes": "pid 1 is not visible, so /proc is probably hiding other users' processes (hidepid)",
	"pid-namespace":    "not in the host PID namespace, so processes outside this namespace (container or WSL distribution) are missing",
	"lost-writes":      "some TLS writes could not be captured",
	"truncated-writes": "some TLS writes were longer than 16 KiB and only their start was searched",
	"attach-failed":    "some programs that use OpenSSL could not be hooked",
	"ended-early":      "the watch was stopped before its full length",
	"no-coverage":      "only HTTP/1.1 over OpenSSL is watched; programs that send any other way are not listed",
}

func (r Report) Text(w io.Writer) error {
	var b strings.Builder
	label := ""
	if r.Label != "" {
		label = " (" + clean(r.Label) + ")"
	}
	how := "scanned once"
	if r.Status == "watched" {
		how = "watched " + duration(time.Duration(r.Watched)*time.Second)
	}
	fmt.Fprintf(&b, "key %s%s   %s on %s at %s   sending: %s\n\n",
		r.Fingerprint, label, how, clean(r.Host), r.Time.Format(time.RFC3339), r.Status)

	inArguments := false
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, s := range r.Sending {
		hosts := slices.Sorted(maps.Keys(s.Hosts))
		fmt.Fprintf(tw, "SENDING\t%s\t%s\tto %s (claimed)  last %s ago  x%d\n",
			name(s.Workload), pids(s.Processes), strings.Join(hosts, ", "), ago(r.Time.Sub(s.Last)), s.Writes)
	}
	for _, g := range r.Holding {
		var where []string
		for _, p := range g.Processes {
			for _, place := range p.Where {
				if !slices.Contains(where, place) {
					where = append(where, place)
				}
			}
		}
		inArguments = inArguments || slices.Contains(where, "cmdline")
		fmt.Fprintf(tw, "HOLDING\t%s\t%s\t%s\n", name(g.Workload), pids(g.Processes), strings.Join(where, ", "))
	}
	for _, f := range r.Files {
		fmt.Fprintf(tw, "FILE\t%s\t\tno proof that a process loaded it\n", clean(f))
	}
	for _, g := range r.Blind {
		fmt.Fprintf(tw, "BLIND\t%s\t%s\t%s\n", name(g.Workload), pids(g.Processes), g.Reason)
	}
	tw.Flush()
	for _, g := range r.Gaps {
		fmt.Fprintf(&b, "GAP      %s\n", gapText[g])
	}
	if inArguments {
		b.WriteString("\nWARNING: a key in cmdline may be readable by every local user.\n")
	}

	why := "nothing found, but a scan does not watch traffic"
	if r.Status == "watched" {
		why = "nothing found, but which programs could be watched is not measured yet"
	}
	switch n := len(r.Holding); {
	case len(r.Sending) == 1:
		why = "1 workload is sending this key"
	case len(r.Sending) > 1:
		why = fmt.Sprintf("%d workloads are sending this key", len(r.Sending))
	case n == 1:
		why = "1 workload holds this key"
	case n > 1:
		why = fmt.Sprintf("%d workloads hold this key", n)
	case len(r.Files) > 0:
		why = "found only in files"
	}
	fmt.Fprintf(&b, "\nVerdict: %s (%s)\n", r.Verdict, why)
	_, err := io.WriteString(w, b.String())
	return err
}

func name(w procinfo.Workload) string {
	if w.Kind == "container" {
		return "container " + w.Name[:12]
	}
	return clean(w.Name)
}

func pids(p []Process) string {
	s := fmt.Sprintf("pid %d", p[0].PID)
	if n := len(p) - 1; n > 0 {
		s += fmt.Sprintf(" (+%d more)", n)
	}
	return s
}

// clean stops names chosen by other users from controlling the terminal or
// forging report lines.
func clean(s string) string {
	return strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, s)
}

func duration(d time.Duration) string {
	const day = 24 * time.Hour
	switch {
	case d >= day:
		return fmt.Sprintf("%dd %dh", d/day, d%day/time.Hour)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dm", d/time.Hour, d%time.Hour/time.Minute)
	case d >= time.Minute:
		return fmt.Sprintf("%dm %ds", d/time.Minute, d%time.Minute/time.Second)
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

// ago is the largest unit of duration.
func ago(d time.Duration) string {
	largest, _, _ := strings.Cut(duration(max(d, 0)), " ")
	return largest
}
