//go:build linux

package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/procinfo"
)

const key = "whouses_test_0123456789"

func set(t *testing.T) *needle.Set {
	s, err := needle.New([]byte(key), needle.Any)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func open(t *testing.T, dir string) (*File, []report.Watch) {
	t.Helper()
	f, prior, err := Open(dir, "abc")
	if err != nil {
		t.Fatal(err)
	}
	return f, prior
}

func TestSavedWatchIsResumedUntilRemoved(t *testing.T) {
	dir := t.TempDir()
	f, prior := open(t, dir)
	if prior != nil {
		t.Fatal("found a watch in an empty directory")
	}
	saved := report.Watch{Began: time.Unix(1, 0).UTC(), Saved: time.Unix(9, 0).UTC(), Watched: 8 * time.Second, Gaps: []string{"attach-failed"}}
	if err := f.Save([]report.Watch{saved}, set(t).Match); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(filepath.Join(dir, "abc.json")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode())
	}
	f.Close()

	f, prior = open(t, dir)
	if len(prior) != 1 || prior[0].Watched != saved.Watched || !prior[0].Saved.Equal(saved.Saved) || len(prior[0].Gaps) != 1 {
		t.Fatalf("resumed %+v, want %+v", prior, saved)
	}
	if err := f.Remove(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, prior = open(t, dir); prior != nil {
		t.Error("a finished watch was resumed")
	}
}

func TestSecondWatchOfTheSameKeyIsRefused(t *testing.T) {
	dir := t.TempDir()
	open(t, dir)
	if _, _, err := Open(dir, "abc"); err == nil {
		t.Error("two watches would overwrite each other's state")
	}
}

func TestSaveRefusesToWriteTheKey(t *testing.T) {
	dir := t.TempDir()
	f, _ := open(t, dir)
	w := report.Watch{Blind: []report.Group{{Workload: procinfo.Workload{Kind: "exe", Name: "/opt/" + key}}}}
	if err := f.Save([]report.Watch{w}, set(t).Match); err == nil {
		t.Error("saved a path that contains the key")
	}
	if _, err := os.Stat(filepath.Join(dir, "abc.json")); err == nil {
		t.Error("left a state file")
	}
}

func TestDamagedStateIsAnErrorAndNotAFreshStart(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "abc.json"), []byte("{"), 0o600)
	if _, _, err := Open(dir, "abc"); err == nil {
		t.Error("ignored a damaged state file")
	}
}
