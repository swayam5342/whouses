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
	"github.com/swayam5342/whouses/procinfo"
)

type Verdict string

const (
	NotSafe      Verdict = "NOT SAFE TO REVOKE"
	StillHeld    Verdict = "STILL HELD"
	Inconclusive Verdict = "INCONCLUSIVE"
	NoUseSeen    Verdict = "NO USE SEEN"
)

// MaxListed is how many processes of a workload are listed. Total counts them all.
const MaxListed = 100

type Report struct {
	Host        string      `json:"host"`
	Time        time.Time   `json:"time"`
	Fingerprint string      `json:"fingerprint"`
	Label       string      `json:"label,omitempty"`
	Kind        needle.Kind `json:"kind,omitempty"`
	Watched     int64       `json:"watched_seconds"`
	Downtime    int64       `json:"downtime_seconds"`
	Status      string      `json:"sending_status"`
	Verdict     Verdict     `json:"verdict"`
	Sending     []Sender    `json:"sending"`
	Holding     []Group     `json:"holding"`
	Files       []string    `json:"files"`
	Blind       []Group     `json:"blind"`
	Accepted    []Group     `json:"accepted"`
	Gaps        []string    `json:"gaps"`
	Notes       []string    `json:"notes"`
}

// Watch is what a watch saw. It is saved between runs, and never holds the key.
type Watch struct {
	Began    time.Time     `json:"began"`
	Saved    time.Time     `json:"saved"`
	Watched  time.Duration `json:"watched_ns"`
	Downtime time.Duration `json:"downtime_ns"` // time between runs, when nothing was watching
	Sending  []Sender      `json:"sending"`
	Blind    []Group       `json:"blind"`
	Gaps     []string      `json:"gaps"`
}

// Sender is one workload that sent the key. Writes counts write attempts
// that contained it, so a retried write counts again. The hosts come from the
// client, so they are only claimed.
type Sender struct {
	Workload  procinfo.Workload `json:"workload"`
	Processes []Process         `json:"processes"`
	Total     int               `json:"process_count"`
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
	Total     int               `json:"process_count"`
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
		Holding: []Group{}, Blind: []Group{}, Accepted: []Group{}, Files: append([]string{}, files...), Notes: []string{}, Gaps: append([]string{}, scan.Gaps...),
	}
	if kind == needle.Signing {
		r.Status = "not observable"
	}
	for _, h := range scan.Holders {
		r.Holding = AddProcess(r.Holding, h.Process, "", h.Where)
	}
	for _, b := range scan.Blind {
		r.Blind = AddProcess(r.Blind, b.Process, b.Reason, nil)
	}
	if len(r.Holding) > 0 {
		r.Verdict = StillHeld
	}
	return r
}

// AddProcess puts p in the group with its workload and reason.
func AddProcess(groups []Group, p procinfo.Process, reason string, where []string) []Group {
	i := slices.IndexFunc(groups, func(g Group) bool { return g.Workload == p.Workload && g.Reason == reason })
	if i < 0 {
		i = len(groups)
		groups = append(groups, Group{Workload: p.Workload, Reason: reason})
	}
	g := &groups[i]
	g.Processes, g.Total = AppendProcess(g.Processes, Process{p.PID, p.Start, where}), g.Total+1
	return groups
}

// AppendProcess lists p unless the list is full.
func AppendProcess(list []Process, p Process) []Process {
	if len(list) < MaxListed {
		list = append(list, p)
	}
	return list
}

// AddWatch adds what a watch saw and decides the verdict again. The operator
// vouches for the blind workloads named in accept.
func (r *Report) AddWatch(w Watch, accept []string) {
	r.Watched, r.Downtime, r.Status = int64(w.Watched.Seconds()), int64((w.Downtime+time.Second-1)/time.Second), "watched"
	r.Sending = append(r.Sending, w.Sending...)
	r.Gaps = append(r.Gaps, w.Gaps...)
	if w.Downtime > 0 {
		r.Gaps = append(r.Gaps, "watch-gap")
	}
	r.Notes = append(r.Notes, "Loopback and Unix socket connections are not checked for traffic that no probe can read.")

	blind := append(r.Blind, w.Blind...)
	r.Blind = []Group{}
	for _, g := range blind {
		if slices.ContainsFunc(accept, func(unit string) bool { return names(unit, g.Workload) }) {
			r.Accepted = append(r.Accepted, g)
		} else {
			r.Blind = append(r.Blind, g)
		}
	}

	switch {
	case len(r.Sending) > 0:
		r.Verdict = NotSafe
	case len(r.Holding) > 0:
		r.Verdict = StillHeld
	case r.Kind == needle.Signing || len(r.Blind)+len(r.Gaps)+len(r.Files) > 0:
		r.Verdict = Inconclusive
	default:
		r.Verdict = NoUseSeen
	}
}

// names reports whether unit means w: its full name, or a container ID as short as Docker prints it.
func names(unit string, w procinfo.Workload) bool {
	return unit == w.Name || w.Kind == "container" && len(unit) >= 12 && strings.HasPrefix(w.Name, unit)
}

func (r Report) ExitCode() int {
	switch r.Verdict {
	case NotSafe:
		return 10
	case StillHeld:
		return 11
	case NoUseSeen:
		return 0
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
	"lost-writes":      "some traffic was not captured, and the process could not be recorded",
	"attach-failed":    "some programs could not be hooked; whouses doctor shows which of those still running",
	"ended-early":      "the watch was stopped before its full length",
}

var reasonText = map[string]string{
	"permission-denied":   "environment or arguments not readable",
	"read-failed":         "some memory could not be read",
	"unsupported-tls":     "outbound connections through another TLS library, Go before 1.17, or without TLS",
	"http2-unread":        "HTTP/2 whose headers could not be read",
	"unknown-protocol":    "TLS that can be read, but not HTTP",
	"no-writes-seen":      "a TLS session whose writes were not seen",
	"hooked-late":         "sent before its TLS library was hooked",
	"existing-connection": "a connection from before the watch that was never read",
	"quic":                "HTTP/3 over UDP",
	"truncated":           "a write longer than 36 KiB, or a request with over 64 headers, searched only at its start",
	"dropped":             "traffic came faster than it could be read",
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
			name(s.Workload), pids(s.Processes, s.Total), strings.Join(hosts, ", "), ago(r.Time.Sub(s.Last)), s.Writes)
	}
	for _, g := range r.Holding {
		where := g.places()
		inArguments = inArguments || slices.Contains(where, "cmdline")
		fmt.Fprintf(tw, "HOLDING\t%s\t%s\t%s\n", name(g.Workload), pids(g.Processes, g.Total), strings.Join(where, ", "))
	}
	for _, f := range r.Files {
		fmt.Fprintf(tw, "FILE\t%s\t\tno proof that a process loaded it\n", clean(f))
	}
	r.writeBlind(tw)
	tw.Flush()
	r.writeGaps(&b, inArguments)

	why := "nothing found, but a scan does not watch traffic"
	if r.Status == "watched" {
		why = "nothing found, but not everything could be checked"
	}
	switch n := len(r.Holding); {
	case r.Verdict == NoUseSeen:
		why = "on " + clean(r.Host) + ", watched " + duration(time.Duration(r.Watched)*time.Second) + "; this does not prove the key is unused"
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

func (r Report) writeBlind(tw io.Writer) {
	for _, g := range r.Blind {
		fmt.Fprintf(tw, "BLIND\t%s\t%s\t%s: %s\n", name(g.Workload), pids(g.Processes, g.Total), clean(g.Reason), reasonText[g.Reason])
	}
	for _, g := range r.Accepted {
		fmt.Fprintf(tw, "ACCEPTED\t%s\t%s\tvouched for with --accept-blind, was blind: %s\n", name(g.Workload), pids(g.Processes, g.Total), clean(g.Reason))
	}
}

func (r Report) writeGaps(b *strings.Builder, inArguments bool) {
	for _, g := range r.Gaps {
		what := gapText[g]
		if g == "watch-gap" {
			what = "the tool was not watching for " + duration(time.Duration(r.Downtime)*time.Second) + " between runs"
		}
		fmt.Fprintf(b, "GAP       %s\n", what)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(b, "\n%s\n", n)
	}
	if inArguments {
		b.WriteString("\nWARNING: a key in cmdline may be readable by every local user.\n")
	}
}

// places lists where the group's processes hold the key.
func (g Group) places() []string {
	var where []string
	for _, p := range g.Processes {
		for _, place := range p.Where {
			if !slices.Contains(where, place) {
				where = append(where, place)
			}
		}
	}
	return where
}

func name(w procinfo.Workload) string {
	if w.Kind == "container" {
		return "container " + w.Name[:12]
	}
	return clean(w.Name)
}

func pids(p []Process, total int) string {
	s := fmt.Sprintf("pid %d", p[0].PID)
	if n := total - 1; n > 0 {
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
