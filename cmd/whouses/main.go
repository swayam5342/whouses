//go:build linux

// Command whouses reports which processes on this host still hold or send a known key.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/internal/watch"
	"github.com/swayam5342/whouses/tlsprobe"
)

const (
	maxKey  = 64 << 10
	maxFile = 64 << 20
)

const usage = `whouses scan  --key-stdin [options]
whouses check --key-stdin --watch 7d [options]

scan lists the processes on this host that hold a key you already have. check
first watches what programs send through OpenSSL, then scans. Ctrl-C ends the
watch early and still prints the report. Run both as root in the host PID
namespace. Without --key-stdin they prompt for the key.

  --watch TIME     how long to watch, such as 90m, 12h or 7d (check only)
  --key-stdin      read the key from standard input
  --kind KIND      what the key is; an aws key is two lines: key ID, then secret
  --label NAME     a name for the key, to compare reports between hosts
  --files PATH     also search this file (repeatable)
  --state-dir DIR  where the fingerprint secret is kept (default /var/lib/whouses)
  --json           print JSON

There is no --key flag, because other users can see command-line arguments.

Exit codes: 10 NOT SAFE TO REVOKE, 11 STILL HELD, 12 INCONCLUSIVE, 1 the tool failed.

Limits:
  - It sees the environment at exec time, not later changes. A program can also
    overwrite its own environment.
  - It misses keys loaded from a file or a vault. --files searches a file, but
    finding a key there does not show that a process loaded it.
  - Child processes inherit variables they may never use.
  - scan does not watch traffic, so it can never show that a key is unused.
  - check sees only HTTP/1.1 over OpenSSL. It misses HTTP/2, other TLS libraries,
    Go programs, unencrypted traffic, and OpenSSL built into a program without symbols.
  - check can miss a key sent in the first moments of a program whose copy of
    OpenSSL no earlier program has used.
  - The xN count is write attempts. A program that retries a write counts again.
  - The host a key was sent to is what the client claimed.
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
	if len(args) == 0 || args[0] != "scan" && args[0] != "check" {
		fmt.Fprintln(os.Stderr, "whouses: the commands so far are scan and check; see whouses --help")
		os.Exit(1)
	}
	os.Exit(run(args[0], args[1:]))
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

type options struct {
	kind     needle.Kind
	label    string
	stateDir string
	files    []string
	json     bool
	watch    time.Duration // 0 for a scan
}

func run(command string, args []string) int {
	var opt options
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the package's own errors quote arguments
	keyStdin := fs.Bool("key-stdin", false, "")
	kind := fs.String("kind", "", "")
	fs.StringVar(&opt.label, "label", "", "")
	fs.StringVar(&opt.stateDir, "state-dir", "/var/lib/whouses", "")
	fs.BoolVar(&opt.json, "json", false, "")
	fs.Func("files", "", func(path string) error {
		opt.files = append(opt.files, path)
		return nil
	})
	var watchFor string
	if command == "check" {
		fs.StringVar(&watchFor, "watch", "", "")
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return 0
	} else if err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "whouses: unknown flag or extra argument; see whouses --help")
		return 1
	}
	opt.kind = needle.Kind(*kind)
	if command == "check" {
		if opt.kind == needle.Signing {
			fmt.Fprintln(os.Stderr, "whouses: a signing key is never sent, so watching can't find it; use scan")
			return 1
		}
		var err error
		if opt.watch, err = parseWatch(watchFor); err != nil {
			fmt.Fprintln(os.Stderr, "whouses:", err)
			return 1
		}
	}

	key, err := readKey(*keyStdin, opt.kind)
	defer func() { clear(key) }()
	if err != nil {
		fmt.Fprintln(os.Stderr, "whouses: read key:", err)
		return 1
	}
	set, err := needle.New(key, opt.kind)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whouses:", err)
		return 1
	}
	defer set.Wipe()

	var out bytes.Buffer
	code, err := buildReport(&out, set, opt)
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

func buildReport(w io.Writer, set *needle.Set, opt options) (int, error) {
	fingerprint, err := set.Fingerprint(opt.stateDir)
	if err != nil {
		return 0, err
	}
	host, err := os.Hostname()
	if err != nil {
		return 0, err
	}
	var sent observation
	if opt.watch > 0 {
		if sent, err = observe(set, opt.watch); err != nil {
			return 0, err
		}
	}
	// The scan comes last, so that it shows who holds the key now and not who did days ago.
	found, err := searchFiles(opt.files, set)
	if err != nil {
		return 0, err
	}
	result, err := procscan.Scan("/proc", os.Getpid(), set)
	if err != nil {
		return 0, err
	}
	r := report.FromScan(result, found, opt.kind)
	r.Host, r.Time, r.Fingerprint, r.Label = host, time.Now().UTC().Truncate(time.Second), fingerprint, opt.label
	if opt.watch > 0 {
		r.AddWatch(sent.watched, sent.senders, sent.gaps)
	}
	if opt.json {
		return r.ExitCode(), r.JSON(w)
	}
	return r.ExitCode(), r.Text(w)
}

type observation struct {
	watched time.Duration
	senders []watch.Sender
	gaps    []string
}

// observe watches until the time is up or a signal arrives.
// shortcut: results are only in memory, so a crash or reboot loses the watch;
// milestone 3 saves them and records the time away as a gap.
func observe(set *needle.Set, length time.Duration) (observation, error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	watcher := watch.New("/proc", set)
	defer watcher.Wipe()
	probe, err := tlsprobe.Start(watcher)
	if err != nil {
		return observation{}, err
	}
	begin := time.Now()
	fmt.Fprintf(os.Stderr, "whouses: watching for %s, %d OpenSSL files hooked; Ctrl-C stops early and prints the report\n", length, probe.Hooked())

	early := false
	select {
	case <-time.After(length):
	case <-ctx.Done():
		early = true
	case err = <-probe.Failed():
	}
	watched := time.Since(begin)
	probe.Stop()
	if err != nil {
		return observation{}, err
	}
	o := observation{watched, watcher.Senders(), watcher.Gaps()}
	if early {
		o.gaps = append(o.gaps, "ended-early")
	}
	if probe.Missed() > 0 {
		o.gaps = append(o.gaps, "attach-failed")
	}
	return o, nil
}

// parseWatch accepts whole days as well as Go durations.
func parseWatch(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n uint64
		n, err = strconv.ParseUint(days, 10, 16)
		d = time.Duration(n) * 24 * time.Hour
	}
	if err != nil || d < time.Second {
		return 0, errors.New("check needs --watch with a time of at least 1s, such as 90m, 12h or 7d")
	}
	return d, nil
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
