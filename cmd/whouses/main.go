//go:build linux

// Command whouses reports which processes on this host still hold a known key.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
	"github.com/swayam5342/whouses/internal/report"
)

const (
	maxKey  = 64 << 10
	maxFile = 64 << 20
)

const usage = `whouses scan --key-stdin [--kind bearer|basic|aws|signing] [--label NAME]
             [--files PATH]... [--state-dir DIR] [--json]

Lists the processes on this host that hold a key you already have. Run it as
root in the host PID namespace. Without --key-stdin it prompts for the key.

  --key-stdin      read the key from standard input
  --kind KIND      what the key is; an aws key is two lines: key ID, then secret
  --label NAME     a name for the key, to compare reports between hosts
  --files PATH     also search this file (repeatable)
  --state-dir DIR  where the fingerprint secret is kept (default /var/lib/whouses)
  --json           print JSON

There is no --key flag, because other users can see command-line arguments.

Exit codes: 11 STILL HELD, 12 INCONCLUSIVE, 1 the tool failed.

Limits:
  - It sees the environment at exec time, not later changes. A program can also
    overwrite its own environment.
  - It misses keys loaded from a file or a vault. --files searches a file, but
    finding a key there does not show that a process loaded it.
  - Child processes inherit variables they may never use.
  - It does not watch traffic, so it can never show that a key is unused.
`

func main() {
	if err := harden(); err != nil {
		fmt.Fprintln(os.Stderr, "whouses:", err)
		os.Exit(1)
	}
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Print(usage)
		return
	}
	// Arguments are never echoed below: one of them may be a mistyped key.
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(os.Stderr, "whouses: the only command so far is scan; see whouses --help")
		os.Exit(1)
	}
	os.Exit(scan(args[1:]))
}

// harden keeps the key out of core dumps and away from debuggers run by the same user.
func harden() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return fmt.Errorf("clear the dumpable flag: %w", errno)
	}
	return nil
}

func scan(args []string) int {
	var files []string
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the package's own errors quote arguments
	keyStdin := fs.Bool("key-stdin", false, "")
	kind := fs.String("kind", "", "")
	label := fs.String("label", "", "")
	stateDir := fs.String("state-dir", "/var/lib/whouses", "")
	asJSON := fs.Bool("json", false, "")
	fs.Func("files", "", func(path string) error {
		files = append(files, path)
		return nil
	})
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return 0
	} else if err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "whouses: unknown flag or extra argument; see whouses scan --help")
		return 1
	}

	key, err := readKey(*keyStdin, needle.Kind(*kind))
	defer func() { clear(key) }()
	if err != nil {
		fmt.Fprintln(os.Stderr, "whouses: read key:", err)
		return 1
	}
	set, err := needle.New(key, needle.Kind(*kind))
	if err != nil {
		fmt.Fprintln(os.Stderr, "whouses:", err)
		return 1
	}
	defer set.Wipe()

	var out bytes.Buffer
	code, err := buildReport(&out, set, needle.Kind(*kind), *label, *stateDir, files, *asJSON)
	// Paths, unit names and labels come from outside and could contain the key.
	if err != nil {
		msg := err.Error()
		if set.Match([]byte(msg)) {
			msg = "failed; the error is withheld because it contains the key"
		}
		fmt.Fprintln(os.Stderr, "whouses:", msg)
		return 1
	}
	if set.Match(out.Bytes()) {
		fmt.Fprintln(os.Stderr, "whouses: report withheld: a label, path or process name in it contains the key")
		return 1
	}
	if _, err := os.Stdout.Write(out.Bytes()); err != nil {
		fmt.Fprintln(os.Stderr, "whouses: write report:", err)
		return 1
	}
	return code
}

func buildReport(w io.Writer, set *needle.Set, kind needle.Kind, label, stateDir string, files []string, asJSON bool) (int, error) {
	fingerprint, err := set.Fingerprint(stateDir)
	if err != nil {
		return 0, err
	}
	host, err := os.Hostname()
	if err != nil {
		return 0, err
	}
	found, err := searchFiles(files, set)
	if err != nil {
		return 0, err
	}
	result, err := procscan.Scan("/proc", os.Getpid(), set)
	if err != nil {
		return 0, err
	}
	r := report.FromScan(result, found, kind)
	r.Host, r.Time, r.Fingerprint, r.Label = host, time.Now().UTC().Truncate(time.Second), fingerprint, label
	if asJSON {
		return r.ExitCode(), r.JSON(w)
	}
	return r.ExitCode(), r.Text(w)
}

func readKey(fromStdin bool, kind needle.Kind) ([]byte, error) {
	if fromStdin {
		key, err := needle.ReadAll(os.Stdin, nil, maxKey)
		return bytes.TrimRight(key, "\r\n"), err
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("standard input is not a terminal; pass --key-stdin to read the key from it")
	}
	prompts := []string{"Key: "}
	if kind == needle.AWS {
		prompts = []string{"Access key ID: ", "Secret access key: "}
	}
	var lines [][]byte
	for _, p := range prompts {
		fmt.Fprint(os.Stderr, p)
		line, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		defer clear(line)
		lines = append(lines, line)
	}
	return bytes.Join(lines, []byte("\n")), nil
}

// searchFiles returns the paths that contain the key. The operator named these
// files, so one that can't be searched is an error and not a gap.
// shortcut: reads each file whole, up to 64 MiB; search in chunks if larger files matter.
func searchFiles(paths []string, set *needle.Set) ([]string, error) {
	var found []string
	var buf []byte
	defer func() { clear(buf[:cap(buf)]) }()
	for _, path := range paths {
		info, err := os.Stat(path) // before opening, because opening a FIFO blocks
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s: not a regular file", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		buf, err = needle.ReadAll(f, buf, maxFile)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if set.Match(buf) {
			found = append(found, path)
		}
	}
	return found, nil
}
