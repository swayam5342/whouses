package watch

import (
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
	w := New("unused", set)
	w.find = find
	return w
}

func unit(pid int) (procinfo.Process, error) {
	return procinfo.Process{PID: pid, Start: 100, Workload: procinfo.Workload{Kind: "unit", Name: "a.service"}}, nil
}

func send(w *Watcher, pid uint32, start uint64, at time.Time, data string) {
	w.Handle(&tlsprobe.Event{Time: at, PID: pid, Start: start, Comm: "curl", Conn: uint64(pid), Data: []byte(data)})
}

func TestSendersAreCountedPerProcess(t *testing.T) {
	w := watcher(t, unit)
	request := "GET / HTTP/1.1\r\nHost: a.example\r\nX: " + key + "\r\n\r\n"
	send(w, 1, 100, t0, request)
	send(w, 1, 100, t0.Add(time.Minute), request)
	send(w, 2, 100, t0, "nothing here")
	got := w.Senders()
	if len(got) != 1 {
		t.Fatalf("got %d senders, want 1", len(got))
	}
	s := got[0]
	if s.Count != 2 || !s.First.Equal(t0) || !s.Last.Equal(t0.Add(time.Minute)) || s.Destinations["a.example"] != 2 || s.Process.Workload.Name != "a.service" {
		t.Errorf("got %+v", s)
	}
}

// The PID may be gone, or belong to someone else, by the time the event is read.
func TestExitedOrReusedPIDIsNotBlamedOnAnotherWorkload(t *testing.T) {
	for name, find := range map[string]func(int) (procinfo.Process, error){
		"exited": func(pid int) (procinfo.Process, error) { return procinfo.Process{}, errGone },
		"reused": unit, // starts at 100, the event says 50
	} {
		w := watcher(t, find)
		send(w, 1, 50, t0, key)
		s := w.Senders()
		if len(s) != 1 || s[0].Process.Workload != (procinfo.Workload{Kind: "unknown", Name: "[curl] exited"}) || s[0].Process.Start != 50 {
			t.Errorf("%s: got %+v", name, s)
		}
	}
}

func TestProcessOutsideThisNamespaceIsStillReported(t *testing.T) {
	w := watcher(t, unit)
	send(w, 0, 50, t0, key)
	if s := w.Senders(); len(s) != 1 || s[0].Process.Workload.Name != "[curl] outside this PID namespace" {
		t.Errorf("got %+v", s)
	}
}

func TestDestinationsAreCapped(t *testing.T) {
	w := watcher(t, unit)
	for i := range 3 * maxDestinations {
		send(w, 1, 100, t0, "GET / HTTP/1.1\r\nHost: h"+string(rune('a'+i%26))+string(rune('a'+i/26))+"\r\nX: "+key+"\r\n\r\n")
	}
	if s := w.Senders()[0]; len(s.Destinations) != maxDestinations+1 || s.Count != uint64(3*maxDestinations) {
		t.Errorf("%d destinations, count %d", len(s.Destinations), s.Count)
	}
}
