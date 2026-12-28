//go:build linux

package main

import (
	"fmt"
	"os"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/swayam5342/whouses/tlsprobe"
)

// To read any process's environment and files.
var scanPrivileges = []int{unix.CAP_SYS_PTRACE, unix.CAP_DAC_READ_SEARCH}

// Also to load and attach probes (with CAP_SYS_ADMIN if tlsprobe.NeedsAdmin), and to open libraries through /proc/<pid>/map_files.
var watchPrivileges = append(slices.Clone(scanPrivileges), unix.CAP_BPF, unix.CAP_PERFMON, unix.CAP_CHECKPOINT_RESTORE)

// broader lists what does the same job when a container or unit withholds the narrow one.
var broader = map[int]int{
	unix.CAP_DAC_READ_SEARCH: unix.CAP_DAC_OVERRIDE,
	unix.CAP_BPF:             unix.CAP_SYS_ADMIN, unix.CAP_PERFMON: unix.CAP_SYS_ADMIN, unix.CAP_CHECKPOINT_RESTORE: unix.CAP_SYS_ADMIN,
}

var capabilityNames = map[int]string{
	unix.CAP_SYS_PTRACE: "CAP_SYS_PTRACE", unix.CAP_DAC_READ_SEARCH: "CAP_DAC_READ_SEARCH", unix.CAP_BPF: "CAP_BPF",
	unix.CAP_PERFMON: "CAP_PERFMON", unix.CAP_CHECKPOINT_RESTORE: "CAP_CHECKPOINT_RESTORE",
}

func privilegesToWatch() []int {
	if tlsprobe.NeedsAdmin() {
		return append(slices.Clone(watchPrivileges), unix.CAP_SYS_ADMIN)
	}
	return watchPrivileges
}

// missingPrivileges names those that this process has neither narrowly nor broadly.
func missingPrivileges(need []int) ([]string, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData
	if err := unix.Capget(&header, &sets[0]); err != nil {
		return nil, fmt.Errorf("read privileges: %w", err)
	}
	has := func(c int) bool { return sets[c/32].Effective&(1<<(c%32)) != 0 }
	var missing []string
	for _, c := range need {
		if b, ok := broader[c]; !has(c) && !(ok && has(b)) {
			missing = append(missing, capabilityNames[c])
		}
	}
	return missing, nil
}

// dropPrivileges gives up root's other capabilities for good. They belong to
// threads, and Go can't change all of them in a cgo program, so it limits what
// this thread can pass on and starts the program again in the same process.
// It does nothing for other users, or when there is nothing left to give up.
func dropPrivileges(need []int) error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData
	if err := unix.Capget(&header, &sets[0]); err != nil {
		return fmt.Errorf("read privileges: %w", err)
	}
	if os.Geteuid() != 0 || sets[0].Effective&(1<<unix.CAP_SETPCAP) == 0 {
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var allowed []int
	for c := 0; ; c++ {
		has, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err != nil {
			break // past the last one this kernel has
		}
		if has == 1 {
			allowed = append(allowed, c)
		}
	}
	if !slices.Contains(allowed, unix.CAP_SYS_PTRACE) {
		return nil // other processes can then be read only with at least their capabilities
	}
	keep := slices.Clone(need)
	for _, c := range need {
		if b, ok := broader[c]; ok && !slices.Contains(allowed, c) {
			keep = append(keep, b)
		}
	}
	dropped := false
	for _, c := range allowed {
		if slices.Contains(keep, c) {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil {
			return fmt.Errorf("give up privileges: %w", err)
		}
		dropped = true
	}
	if !dropped {
		return nil
	}
	// Inheritable ones would survive the restart.
	sets[0].Inheritable, sets[1].Inheritable = 0, 0
	if err := unix.Capset(&header, &sets[0]); err != nil {
		return fmt.Errorf("give up privileges: %w", err)
	}
	path, err := os.Executable()
	if err == nil {
		err = unix.Exec(path, os.Args, os.Environ())
	}
	return fmt.Errorf("restart with fewer privileges: %w", err)
}
