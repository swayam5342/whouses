package procinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkloadUsesContainerThenUnitThenExecutable(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	for cgroup, want := range map[string]Workload{
		"0::/system.slice/docker-" + id + ".scope\n":                                     {"container", id},
		"0::/docker/" + id + "\n":                                                        {"container", id},
		"0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope\n":       {"container", id},
		"0::/system.slice/billing-worker.service\n":                                      {"unit", "billing-worker.service"},
		"0::/system.slice/billing.service/worker\n":                                      {"unit", "billing.service"},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-term-12.scope\n": {"unit", "app-term-12.scope"},
		"0::/\n": {"exe", "/usr/bin/app uid 1000"},
		"":       {"exe", "/usr/bin/app uid 1000"},
	} {
		if got := workload([]byte(cgroup), "/usr/bin/app", "1000"); got != want {
			t.Errorf("%q: got %v, want %v", cgroup, got, want)
		}
	}
}

func TestReadParsesStatWhenNameContainsParentheses(t *testing.T) {
	dir := t.TempDir()
	stat := "42 (a) b) S 1 42 42 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 987654 1 2\n"
	os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600)
	os.WriteFile(filepath.Join(dir, "status"), []byte("Name:\ta) b\nUid:\t1000\t1001\t1000\t1000\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::/\n"), 0o600)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	p, err := Read(root, 42)
	want := Process{PID: 42, Start: 987654, Workload: Workload{"exe", "[a) b] uid 1001"}}
	if err != nil || p != want {
		t.Errorf("got %+v, %v; want %+v", p, err, want)
	}
}

func TestReadMarksKernelThreads(t *testing.T) {
	dir := t.TempDir()
	stat := "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0\n"
	os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if p, err := Read(root, 2); err != nil || !p.Kernel {
		t.Errorf("got %+v, %v; want a kernel thread", p, err)
	}
}
