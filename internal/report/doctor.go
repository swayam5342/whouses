package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Level is the outcome of one of doctor's checks.
type Level string

const (
	OK   Level = "ok"
	Warn Level = "WARN" // reports from this host will have a gap
	Fail Level = "FAIL" // check and rotate can't work, or miss a lot
)

// Doctor says what a watch could see on this host.
type Doctor struct {
	checks   []check
	Hooked   []Group // by TLS library, in Reason
	Unhooked []Group // by TLS library and what is wrong
}

type check struct {
	level        Level
	name, detail string
}

func (d *Doctor) Add(name string, level Level, detail string) {
	d.checks = append(d.checks, check{level, name, detail})
}

func (d *Doctor) Failed() bool {
	for _, c := range d.checks {
		if c.level == Fail {
			return true
		}
	}
	return false
}

func (d *Doctor) Text(w io.Writer) error {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, c := range d.checks {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", c.level, c.name, clean(c.detail))
	}
	tw.Flush()
	if len(d.Hooked)+len(d.Unhooked) > 0 {
		b.WriteString("\nRunning programs that contain TLS code:\n\n")
	}
	for _, l := range []struct {
		label  string
		groups []Group
	}{{"HOOKED", d.Hooked}, {"NOT HOOKED", d.Unhooked}} {
		for _, g := range l.groups {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", l.label, name(g.Workload), pids(g.Processes, g.Total), clean(g.Reason))
		}
	}
	tw.Flush()
	b.WriteString("\nTLS code that can't be recognised is not listed, such as rustls, Java's, and OpenSSL built\n" +
		"into a program without symbols. A watch lists such a program as BLIND once it connects.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// GapText explains a gap.
func GapText(gap string) string { return gapText[gap] }
