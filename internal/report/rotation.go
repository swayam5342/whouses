package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/swayam5342/whouses/procinfo"
)

// State is how far a workload has moved from the old key to the new one.
type State string

const (
	Old      State = "OLD"      // sent only the old key
	Mixed    State = "MIXED"    // sent both, and the old one last or too recently
	Switched State = "SWITCHED" // sent the new key, and not the old one for the settling time
	New      State = "NEW"      // sent only the new key, but was watched for less than the settling time
	Unseen   State = "UNSEEN"   // holds a key, but sent neither
)

// KeyUse is what one workload did with one key.
type KeyUse struct {
	Writes uint64            `json:"writes"`
	Last   *time.Time        `json:"last"` // nil if never sent
	Hosts  map[string]uint64 `json:"claimed_hosts,omitempty"`
	Held   []string          `json:"held"`
}

type RotationWorkload struct {
	Workload procinfo.Workload `json:"workload"`
	State    State             `json:"state"`
	Old      KeyUse            `json:"old"`
	New      KeyUse            `json:"new"`
}

// Rotation reports two keys together. The verdict is about revoking the old one.
type Rotation struct {
	Host      string             `json:"host"`
	Time      time.Time          `json:"time"`
	OldKey    string             `json:"old_fingerprint"`
	NewKey    string             `json:"new_fingerprint"`
	Watched   int64              `json:"watched_seconds"`
	Downtime  int64              `json:"downtime_seconds"`
	Settle    int64              `json:"settle_seconds"`
	Verdict   Verdict            `json:"verdict"`
	Workloads []RotationWorkload `json:"workloads"`
	Blind     []Group            `json:"blind"`
	Accepted  []Group            `json:"accepted"`
	Gaps      []string           `json:"gaps"`
	Notes     []string           `json:"notes"`
}

// NewRotation combines the reports of one watch, which ended at end.
func NewRotation(old, new Report, end time.Time, watched, settle time.Duration) Rotation {
	r := Rotation{
		Host: old.Host, Time: old.Time, OldKey: old.Fingerprint, NewKey: new.Fingerprint,
		Watched: old.Watched, Downtime: old.Downtime, Settle: int64(settle / time.Second), Workloads: []RotationWorkload{},
		Blind: old.Blind, Accepted: old.Accepted, Gaps: old.Gaps, Notes: old.Notes,
	}
	r.add(old, func(w *RotationWorkload) *KeyUse { return &w.Old })
	r.add(new, func(w *RotationWorkload) *KeyUse { return &w.New })

	moved := true
	for i := range r.Workloads {
		w := &r.Workloads[i]
		w.State = w.state(end, watched, settle)
		moved = moved && w.State != New
	}
	// The old key's own verdict can't be used: having once sent it is fine for a workload that has switched.
	switch {
	case slices.ContainsFunc(r.Workloads, func(w RotationWorkload) bool { return w.State == Old || w.State == Mixed }):
		r.Verdict = NotSafe
	case len(old.Holding) > 0:
		r.Verdict = StillHeld
	case !moved || len(r.Blind)+len(r.Gaps) > 0:
		r.Verdict = Inconclusive
	default:
		r.Verdict = NoUseSeen
	}
	order := []State{Old, Mixed, New, Unseen, Switched}
	slices.SortStableFunc(r.Workloads, func(a, b RotationWorkload) int {
		return cmp.Compare(slices.Index(order, a.State), slices.Index(order, b.State))
	})
	return r
}

func (r *Rotation) add(from Report, use func(*RotationWorkload) *KeyUse) {
	find := func(id procinfo.Workload) *KeyUse {
		i := slices.IndexFunc(r.Workloads, func(w RotationWorkload) bool { return w.Workload == id })
		if i < 0 {
			i = len(r.Workloads)
			r.Workloads = append(r.Workloads, RotationWorkload{Workload: id, Old: KeyUse{Held: []string{}}, New: KeyUse{Held: []string{}}})
		}
		return use(&r.Workloads[i])
	}
	for _, s := range from.Sending {
		u := find(s.Workload)
		u.Writes, u.Last, u.Hosts = s.Writes, &s.Last, s.Hosts
	}
	for _, g := range from.Holding {
		find(g.Workload).Held = g.places()
	}
}

func (w *RotationWorkload) state(end time.Time, watched, settle time.Duration) State {
	switch old, new := w.Old.Last, w.New.Last; {
	case old == nil && new == nil:
		return Unseen
	case new == nil:
		return Old
	case old == nil && watched < settle:
		return New
	case old == nil || new.After(*old) && end.Sub(*old) >= settle:
		return Switched
	}
	return Mixed
}

func (r Rotation) ExitCode() int { return Report{Verdict: r.Verdict}.ExitCode() }

func (r Rotation) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func (r Rotation) Text(w io.Writer) error {
	var b strings.Builder
	watched, settle := duration(time.Duration(r.Watched)*time.Second), duration(time.Duration(r.Settle)*time.Second)
	fmt.Fprintf(&b, "old key %s   new key %s   watched %s on %s at %s\n\n", r.OldKey, r.NewKey, watched, clean(r.Host), r.Time.Format(time.RFC3339))

	inArguments := false
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, x := range r.Workloads {
		fmt.Fprintf(tw, "%s\t%s\told: %s\tnew: %s\n", x.State, name(x.Workload), x.Old.text(r.Time), x.New.text(r.Time))
		inArguments = inArguments || slices.Contains(x.Old.Held, "cmdline") || slices.Contains(x.New.Held, "cmdline")
	}
	unread := Report{Blind: r.Blind, Accepted: r.Accepted, Gaps: r.Gaps, Notes: r.Notes, Downtime: r.Downtime}
	unread.writeBlind(tw)
	tw.Flush()
	unread.writeGaps(&b, inArguments)

	quiet := duration(time.Duration(min(r.Watched, r.Settle)) * time.Second)
	why := map[Verdict]string{
		NotSafe:      "not every program that sent the old key has switched to the new one and then gone " + settle + " without the old one",
		StillHeld:    "the old key is still held",
		Inconclusive: "the old key was not seen, but not everything could be checked for long enough",
		NoUseSeen:    "of the old key for at least " + quiet + " on " + clean(r.Host) + ", watched " + watched + "; this does not prove the key is unused",
	}[r.Verdict]
	fmt.Fprintf(&b, "\nVerdict: %s (%s)\n", r.Verdict, why)
	_, err := io.WriteString(w, b.String())
	return err
}

func (u KeyUse) text(now time.Time) string {
	s := "never sent"
	if u.Last != nil {
		s = fmt.Sprintf("last %s ago x%d", ago(now.Sub(*u.Last)), u.Writes)
	}
	if len(u.Held) > 0 {
		s += ", held in " + strings.Join(u.Held, ", ")
	}
	return s
}
