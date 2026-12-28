// Package report turns scan results into a verdict, as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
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
	StillHeld    Verdict = "STILL HELD"
	Inconclusive Verdict = "INCONCLUSIVE"
)

type Report struct {
	Host        string      `json:"host"`
	Time        time.Time   `json:"time"`
	Fingerprint string      `json:"fingerprint"`
	Label       string      `json:"label,omitempty"`
	Kind        needle.Kind `json:"kind,omitempty"`
	Sending     string      `json:"sending"`
	Verdict     Verdict     `json:"verdict"`
	Holding     []Group     `json:"holding"`
	Files       []string    `json:"files"`
	Blind       []Group     `json:"blind"`
	Gaps        []string    `json:"gaps"`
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
		Kind: kind, Sending: "not watched", Verdict: Inconclusive,
		// Empty rather than nil, so that JSON has [] and not null.
		Holding: []Group{}, Blind: []Group{}, Files: append([]string{}, files...), Gaps: append([]string{}, scan.Gaps...),
	}
	if kind == needle.Signing {
		r.Sending = "not observable"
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

func (r Report) ExitCode() int {
	if r.Verdict == StillHeld {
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
}

func (r Report) Text(w io.Writer) error {
	var b strings.Builder
	label := ""
	if r.Label != "" {
		label = " (" + clean(r.Label) + ")"
	}
	fmt.Fprintf(&b, "key %s%s   scanned %s once at %s   sending: %s\n\n",
		r.Fingerprint, label, clean(r.Host), r.Time.Format(time.RFC3339), r.Sending)

	inArguments := false
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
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
		fmt.Fprintf(tw, "HOLDING\t%s\t%s\t%s\n", name(g.Workload), pids(g), strings.Join(where, ", "))
	}
	for _, f := range r.Files {
		fmt.Fprintf(tw, "FILE\t%s\t\tno proof that a process loaded it\n", clean(f))
	}
	for _, g := range r.Blind {
		fmt.Fprintf(tw, "BLIND\t%s\t%s\t%s\n", name(g.Workload), pids(g), g.Reason)
	}
	tw.Flush()
	for _, g := range r.Gaps {
		fmt.Fprintf(&b, "GAP      %s\n", gapText[g])
	}
	if inArguments {
		b.WriteString("\nWARNING: a key in cmdline may be readable by every local user.\n")
	}

	why := "nothing found, but a scan does not watch traffic"
	switch n := len(r.Holding); {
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

func pids(g Group) string {
	s := fmt.Sprintf("pid %d", g.Processes[0].PID)
	if n := len(g.Processes) - 1; n > 0 {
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
