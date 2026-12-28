package procscan

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/swayam5342/whouses/internal/needle"
)

const key = "whouses_test_key=with_equals"

func addProc(t *testing.T, proc string, pid int, environ, cmdline string) {
	t.Helper()
	dir := filepath.Join(proc, strconv.Itoa(pid))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stat := strconv.Itoa(pid) + " (app) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77 0 0\n"
	for name, body := range map[string]string{
		"stat": stat, "status": "Name:\tapp\nUid:\t5\t5\t5\t5\n", "cgroup": "0::/system.slice/app.service\n",
		"environ": environ, "cmdline": cmdline,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func scan(t *testing.T, proc string) Result {
	t.Helper()
	set, err := needle.New([]byte(key), needle.Any)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Scan(proc, 999, set)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestScanNamesWhereTheKeyIsHeld(t *testing.T) {
	for name, c := range map[string]struct {
		environ, cmdline string
		want             []string
	}{
		"variable":                {"A=1\x00STRIPE_KEY=" + key + "\x00", "app\x00", []string{"environ:STRIPE_KEY"}},
		"inside a longer value":   {"URL=https://u:" + key + "@h/\x00", "app\x00", []string{"environ:URL"}},
		"two variables":           {"A=" + key + "\x00B=" + key + "\x00", "", []string{"environ:A", "environ:B"}},
		"argument":                {"", "app\x00--token=" + key + "\x00", []string{"cmdline"}},
		"both":                    {"A=" + key + "\x00", key, []string{"environ:A", "cmdline"}},
		"key as the whole entry":  {key + "\x00", "", []string{"environ:(unnamed)"}},
		"key in name and value":   {key + "=" + key + "\x00", "", []string{"environ:(unnamed)"}},
		"name with control bytes": {"\x1b[2J=" + key + "\x00", "", []string{"environ:(unnamed)"}},
		"split across variables":  {"A=whouses_test_key\x00=with_equals\x00", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			proc := t.TempDir()
			addProc(t, proc, 10, c.environ, c.cmdline)
			r := scan(t, proc)
			var got []string
			for _, h := range r.Holders {
				got = append(got, h.Where...)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestScanSkipsItself(t *testing.T) {
	proc := t.TempDir()
	addProc(t, proc, 999, "K="+key+"\x00", "")
	if r := scan(t, proc); len(r.Holders) != 0 {
		t.Error("reported its own process")
	}
}

func TestScanReportsProcessItCannotRead(t *testing.T) {
	proc := t.TempDir()
	addProc(t, proc, 10, "", key)
	// A directory in place of the file makes the read fail on every platform, even as root.
	environ := filepath.Join(proc, "10", "environ")
	os.Remove(environ)
	os.Mkdir(environ, 0o700)
	r := scan(t, proc)
	if len(r.Blind) != 1 || r.Blind[0].Reason != "read-failed" || r.Blind[0].Process.PID != 10 {
		t.Errorf("blind = %+v, want pid 10 read-failed", r.Blind)
	}
	if len(r.Holders) != 1 {
		t.Error("the readable cmdline was not searched")
	}
}

func TestScanIgnoresProcessThatExited(t *testing.T) {
	proc := t.TempDir()
	os.Mkdir(filepath.Join(proc, "10"), 0o700)
	if r := scan(t, proc); len(r.Holders)+len(r.Blind) != 0 {
		t.Errorf("got %+v, want nothing", r)
	}
}

func TestScanReportsHiddenProcesses(t *testing.T) {
	proc := t.TempDir()
	if r := scan(t, proc); !slices.Contains(r.Gaps, "hidden-processes") {
		t.Errorf("gaps = %v, want hidden-processes when pid 1 is missing", r.Gaps)
	}
}
