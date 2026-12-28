// Package procscan finds processes that hold a key in their environment or
// arguments. It never returns a value, only where the value was.
package procscan

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/procinfo"
)

// maxFile is far above what the kernel allows for arguments and environment by default.
const maxFile = 64 << 20

type Holder struct {
	Process procinfo.Process
	Where   []string // "environ:NAME" or "cmdline"
}

type Blind struct {
	Process procinfo.Process
	Reason  string // "permission-denied" or "read-failed"
}

type Result struct {
	Holders []Holder
	Blind   []Blind
	Gaps    []string // reasons why whole processes may be missing from the scan
}

// Scan searches every process under proc except self.
func Scan(proc string, self int, set *needle.Set) (Result, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return Result{}, err
	}
	r := Result{Gaps: Gaps(proc)}
	var buf []byte
	defer func() { clear(buf[:cap(buf)]) }()

	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		var h Holder
		var failed error
		h, buf, failed = scanProcess(filepath.Join(proc, e.Name()), pid, set, buf)
		if len(h.Where) > 0 {
			r.Holders = append(r.Holders, h)
		}
		if failed != nil {
			reason := "read-failed"
			if errors.Is(failed, fs.ErrPermission) {
				reason = "permission-denied"
			}
			r.Blind = append(r.Blind, Blind{h.Process, reason})
		}
	}
	return r, nil
}

// scanProcess returns an error only if some part of a live process went unread.
func scanProcess(path string, pid int, set *needle.Set, buf []byte) (Holder, []byte, error) {
	h := Holder{Process: procinfo.Process{PID: pid, Workload: procinfo.Workload{Kind: "unknown", Name: "pid " + strconv.Itoa(pid)}}}
	dir, err := os.OpenRoot(path)
	if err != nil {
		return h, buf, unlessGone(err)
	}
	defer dir.Close()
	h.Process, err = procinfo.Read(dir, pid)
	if err != nil || h.Process.Kernel {
		return h, buf, unlessGone(err)
	}

	buf, envErr := readFile(dir, "environ", buf)
	for entry := range bytes.SplitSeq(buf, []byte{0}) {
		if set.Match(entry) {
			h.Where = append(h.Where, "environ:"+variableName(entry, set))
		}
	}
	buf, cmdErr := readFile(dir, "cmdline", buf)
	if set.Match(buf) {
		h.Where = append(h.Where, "cmdline")
	}
	return h, buf, errors.Join(unlessGone(envErr), unlessGone(cmdErr))
}

func readFile(dir *os.Root, name string, buf []byte) ([]byte, error) {
	f, err := dir.Open(name)
	if err != nil {
		return buf[:0], err
	}
	defer f.Close()
	return needle.ReadAll(f, buf, maxFile)
}

var plainName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// variableName returns the name only when it is safe to print. A process can
// overwrite its environment, so what precedes "=" may be part of the key.
func variableName(entry []byte, set *needle.Set) string {
	name, _, _ := bytes.Cut(entry, []byte("="))
	if set.Index(entry) > len(name) && plainName.Match(name) {
		return string(name)
	}
	return "(unnamed)"
}

func unlessGone(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

// Gaps returns the reasons why proc may not show every process on the host.
func Gaps(proc string) []string {
	var g []string
	if _, err := os.Stat(filepath.Join(proc, "1")); err != nil {
		g = append(g, "hidden-processes")
	}
	// The kernel gives the first PID namespace this fixed inode number.
	if ns, err := os.Readlink(filepath.Join(proc, "self", "ns", "pid")); err != nil || ns != "pid:[4026531836]" {
		g = append(g, "pid-namespace")
	}
	return g
}
