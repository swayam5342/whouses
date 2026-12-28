//go:build linux

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/swayam5342/whouses/internal/procscan"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

// doctor attaches the real probes for a moment, because kernel versions alone
// don't tell what works. It takes no key.
func doctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(new(bytes.Buffer)) // the package's own errors quote arguments
	keep := fs.Bool("keep-privileges", false, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return 0
	} else if err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "whouses: doctor takes no option but --keep-privileges; see whouses --help")
		return 1
	}
	if !*keep {
		if err := dropPrivileges(privilegesToWatch()); err != nil {
			fmt.Fprintln(os.Stderr, "whouses:", err)
			return 1
		}
	}

	var d report.Doctor
	level, detail := kernel()
	d.Add("kernel", level, detail)
	if missing, err := missingPrivileges(watchPrivileges); err != nil {
		d.Add("privileges", report.Fail, err.Error())
	} else if len(missing) > 0 {
		d.Add("privileges", report.Fail, "missing "+strings.Join(missing, ", ")+"; run as root, and in a container with --privileged and --pid=host")
	} else {
		d.Add("privileges", report.OK, "has what a watch needs")
	}
	gaps := procscan.Gaps("/proc")
	for _, g := range gaps {
		d.Add("namespace", report.Warn, report.GapText(g))
	}
	if len(gaps) == 0 {
		d.Add("namespace", report.OK, "sees every process on the host")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		d.Add("cgroups", report.Warn, "no cgroup v2, so container and unit names may be missing")
	} else {
		d.Add("cgroups", report.OK, "version 2")
	}

	uses, err := tlsprobe.Survey()
	if err != nil {
		d.Add("probes", report.Fail, err.Error())
	} else if tlsprobe.NeedsAdmin() {
		d.Add("probes", report.OK, "load and attach, through perf events; this kernel has no uprobe_multi, so CAP_SYS_ADMIN is kept")
	} else {
		d.Add("probes", report.OK, "load and attach, through uprobe_multi")
	}
	for _, u := range uses {
		p, err := identify(u.PID)
		if err != nil {
			continue // it has exited
		}
		if u.Err != nil {
			d.Unhooked = report.AddProcess(d.Unhooked, p, u.Stack+": "+u.Err.Error(), nil)
		} else {
			d.Hooked = report.AddProcess(d.Hooked, p, u.Stack, nil)
		}
	}
	if err := d.Text(os.Stdout); err != nil || d.Failed() {
		return 1
	}
	return 0
}

func kernel() (report.Level, string) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return report.Fail, err.Error()
	}
	release := unix.ByteSliceToString(u.Release[:])
	about := "Linux " + release + " on " + runtime.GOARCH
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return report.Fail, about + ", without BTF, which the probes need"
	}
	var major, minor int
	fmt.Sscanf(release, "%d.%d", &major, &minor)
	if major < 5 || major == 5 && minor < 15 {
		return report.Warn, about + ", with BTF; older than 5.15, which is the oldest supported"
	}
	return report.OK, about + ", with BTF"
}

func identify(pid int) (procinfo.Process, error) {
	dir, err := os.OpenRoot(filepath.Join("/proc", strconv.Itoa(pid)))
	if err != nil {
		return procinfo.Process{}, err
	}
	defer dir.Close()
	return procinfo.Read(dir, pid)
}
