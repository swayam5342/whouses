// Package procinfo identifies a Linux process and the workload it belongs to.
package procinfo

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Workload groups processes. Kind is "container", "unit", "exe", or "unknown"
// when the process could not be identified.
type Workload struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Process is identified by PID and start time together, because PIDs are reused.
type Process struct {
	PID      int
	Start    uint64 // clock ticks after boot
	Kernel   bool   // a kernel thread, which has no user memory
	Workload Workload
}

const pfKthread = 0x00200000

var containerID = regexp.MustCompile(`[0-9a-f]{64}`)

// Read identifies the process whose /proc/<pid> directory is dir. Holding dir
// open means a reused PID can't be mistaken for the original process.
func Read(dir *os.Root, pid int) (Process, error) {
	p := Process{PID: pid, Workload: Workload{Kind: "unknown", Name: fmt.Sprintf("pid %d", pid)}}
	stat, err := dir.ReadFile("stat")
	if err != nil {
		return p, err
	}
	// The name is in parentheses and may itself contain any character.
	open, end := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return p, errors.New("malformed stat")
	}
	fields := strings.Fields(string(stat[end+1:])) // fields[0] is field 3 in proc(5)
	if len(fields) < 20 {
		return p, errors.New("malformed stat")
	}
	flags, err1 := strconv.ParseUint(fields[6], 10, 64)
	start, err2 := strconv.ParseUint(fields[19], 10, 64)
	if err := errors.Join(err1, err2); err != nil {
		return p, err
	}
	p.Start, p.Kernel = start, flags&pfKthread != 0
	if p.Kernel {
		return p, nil
	}

	// Each of these may be unreadable. The workload then falls back to less detail.
	exe, err := dir.Readlink("exe")
	if err != nil {
		exe = "[" + string(stat[open+1:end]) + "]"
	}
	uid := "unknown"
	status, _ := dir.ReadFile("status")
	for line := range strings.Lines(string(status)) {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "Uid:" {
			uid = f[2] // effective
		}
	}
	cgroup, _ := dir.ReadFile("cgroup")
	p.Workload = workload(cgroup, strings.TrimSuffix(exe, " (deleted)"), uid)
	return p, nil
}

func workload(cgroup []byte, exe, uid string) Workload {
	if id := containerID.Find(cgroup); id != nil {
		return Workload{"container", string(id)}
	}
	for line := range strings.Lines(string(cgroup)) {
		p, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
		for ok && p != "/" && p != "." {
			if base := path.Base(p); strings.HasSuffix(base, ".service") || strings.HasSuffix(base, ".scope") {
				return Workload{"unit", base}
			}
			p = path.Dir(p)
		}
	}
	return Workload{"exe", exe + " uid " + uid}
}
