package watch

import (
	"os"
	"testing"
	"time"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

const key = "whouses_test_0123456789"

var t0 = time.Unix(1_800_000_000, 0)

func watcher(t *testing.T, find func(int) (procinfo.Process, error)) *Watcher {
	t.Helper()
	set, err := needle.New([]byte(key), needle.Any)
	if err != nil {
		t.Fatal(err)
	}
	return newWatcher(set, 1000, find)
}

func unit(pid int) (procinfo.Process, error) {
	return procinfo.Process{PID: pid, Start: 100, Workload: procinfo.Workload{Kind: "unit", Name: "a.service"}}, nil
}

func send(w *Watcher, pid uint32, start uint64, at time.Time, data string) {
	w.Handle(&tlsprobe.Event{Origin: tlsprobe.Origin{PID: pid, Start: start, Comm: "curl"}, Time: at, Conn: uint64(pid), Data: []byte(data)})
}

func TestSendersAreCountedPerProcess(t *testing.T) {
	w := watcher(t, unit)
	request := "GET / HTTP/1.1\r\nHost: a.example\r\nX: " + key + "\r\n\r\n"
	send(w, 1, 100, t0, request)
	send(w, 1, 100, t0.Add(time.Minute), request)
	send(w, 2, 100, t0, "nothing here")
	send(w, 3, 100, t0.Add(time.Minute), request)
	got := w.Record().Sending
	if len(got) != 1 {
		t.Fatalf("got %d senders, want 1", len(got))
	}
	s := got[0]
	if s.Writes != 3 || s.Total != 2 || len(s.Processes) != 2 || !s.First.Equal(t0) || !s.Last.Equal(t0.Add(time.Minute)) || s.Hosts["a.example"] != 3 || s.Workload.Name != "a.service" {
		t.Errorf("got %+v", s)
	}
}

func TestResumedWatchAddsToTheEarlierOne(t *testing.T) {
	request := "GET / HTTP/1.1\r\nHost: a.example\r\nX: " + key + "\r\n\r\n"
	before := watcher(t, unit)
	send(before, 1, 100, t0, request)
	before.Problem(tlsprobe.Origin{PID: 1, Start: 100}, "dropped")

	after := watcher(t, unit)
	after.Resume(before.Record())
	send(after, 9, 100, t0.Add(time.Hour), request)
	after.Problem(tlsprobe.Origin{PID: 9, Start: 100}, "dropped")
	r := after.Record()
	if len(r.Sending) != 1 || r.Sending[0].Writes != 2 || r.Sending[0].Total != 2 || !r.Sending[0].First.Equal(t0) {
		t.Errorf("sending: %+v", r.Sending)
	}
	if len(r.Blind) != 1 || r.Blind[0].Total != 2 {
		t.Errorf("blind: %+v", r.Blind)
	}
	if again := after.Record(); again.Sending[0].Writes != 2 || again.Blind[0].Total != 2 {
		t.Error("taking a record changed the totals")
	}
}

// The PID may be gone, or belong to someone else, by the time the event is read.
func TestExitedOrReusedPIDIsNotBlamedOnAnotherWorkload(t *testing.T) {
	for name, find := range map[string]func(int) (procinfo.Process, error){
		"exited": func(pid int) (procinfo.Process, error) { return procinfo.Process{}, os.ErrNotExist },
		"reused": unit, // starts at 100, the event says 50
	} {
		w := watcher(t, find)
		send(w, 1, 50, t0, key)
		s := w.Record().Sending
		if len(s) != 1 || s[0].Workload != (procinfo.Workload{Kind: "unknown", Name: "[curl] exited"}) || s[0].Processes[0].Start != 50 {
			t.Errorf("%s: got %+v", name, s)
		}
	}
}

func TestProcessOutsideThisNamespaceIsStillReported(t *testing.T) {
	w := watcher(t, unit)
	send(w, 0, 50, t0, key)
	if s := w.Record().Sending; len(s) != 1 || s[0].Workload.Name != "[curl] outside this PID namespace" {
		t.Errorf("got %+v", s)
	}
}

func TestDestinationsAreCapped(t *testing.T) {
	w := watcher(t, unit)
	for i := range 3 * maxDestinations {
		send(w, 1, 100, t0, "GET / HTTP/1.1\r\nHost: h"+string(rune('a'+i%26))+string(rune('a'+i/26))+"\r\nX: "+key+"\r\n\r\n")
	}
	if s := w.Record().Sending[0]; len(s.Hosts) != maxDestinations+1 || s.Writes != uint64(3*maxDestinations) {
		t.Errorf("%d destinations, count %d", len(s.Hosts), s.Writes)
	}
}

func TestTruncatedWriteMakesTheProcessBlind(t *testing.T) {
	w := watcher(t, unit)
	w.Handle(&tlsprobe.Event{Origin: tlsprobe.Origin{PID: 1, Start: 100}, Time: t0, Data: []byte("x"), Truncated: true})
	if b := w.Record().Blind; len(b) != 1 || b[0].Reason != "truncated" {
		t.Errorf("got %+v", b)
	}
}
