//go:build linux

package main

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

func TestDoctorShowsWhatCanBeHooked(t *testing.T) {
	live(t)
	start(t, nil, "python3", "-c", "import ssl; input()")
	start(t, nil, "curl", "-K", "-", "https://127.0.0.1:1")
	start(t, nil, "node", "-e", "process.stdin.resume()")
	start(t, nil, "goclient", "get", "h1", "https://127.0.0.1:1")
	start(t, nil, "goclient-go1.16", "get", "h1", "https://127.0.0.1:1")

	r := cli(t, "", nil, "doctor")
	want(t, r, 0, "kernel", "privileges", "probes", "namespace")
	for _, line := range []string{
		`(?m)^HOOKED +\S*python3\S* uid 0 .* OpenSSL$`,
		`(?m)^HOOKED +/usr/bin/curl uid 0 .* OpenSSL$`,
		`(?m)^HOOKED +/usr/bin/curl uid 0 .* nghttp2`,
		`(?m)^HOOKED +/usr/local/bin/node uid 0 .* OpenSSL$`,
		`(?m)^HOOKED +/usr/local/bin/node uid 0 .* nghttp2`,
		`(?m)^HOOKED +/usr/local/bin/goclient uid 0 .* Go`,
		`(?m)^NOT HOOKED +/usr/local/bin/goclient-go1.16 uid 0 .* Go.*1\.17`,
	} {
		if !regexp.MustCompile(line).MatchString(r.stdout) {
			t.Errorf("no line matches %s", line)
		}
	}
	if t.Failed() {
		t.Log(r.stdout)
	}
}

func TestDoctorWithoutPrivileges(t *testing.T) {
	var attr *syscall.SysProcAttr
	if os.Getuid() == 0 {
		attr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	want(t, cli(t, "", attr, "doctor"), 1, "FAIL  privileges", "CAP_BPF", "CAP_SYS_PTRACE", "FAIL  probes")
}

func TestDoctorNamesTheMissingPrivilege(t *testing.T) {
	live(t)
	cmd := exec.Command("setpriv", "--bounding-set=-sys_ptrace", os.Args[0], "doctor")
	cmd.Env = []string{asCLI + "=1"}
	out, _ := cmd.CombinedOutput()
	record(out)
	if s := string(out); cmd.ProcessState.ExitCode() != 1 || !strings.Contains(s, "CAP_SYS_PTRACE") || strings.Contains(s, "CAP_BPF") {
		t.Errorf("exit %d:\n%s", cmd.ProcessState.ExitCode(), s)
	}
}

func TestDoctorTakesNoKey(t *testing.T) {
	r := cli(t, "", nil, "doctor", "--key-stdin")
	want(t, r, 1, "see whouses --help")
}
