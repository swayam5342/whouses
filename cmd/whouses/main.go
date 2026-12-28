//go:build linux

// Command whouses reports which processes on this host still hold or send a known key,
// and how far a rotation from one key to another has got.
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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/swayam5342/whouses/internal/coverage"
	"github.com/swayam5342/whouses/internal/needle"
	"github.com/swayam5342/whouses/internal/procscan"
	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/internal/state"
	"github.com/swayam5342/whouses/internal/watch"
	"github.com/swayam5342/whouses/tlsprobe"
)

const (
	maxKey  = 64 << 10
	maxFile = 64 << 20
)

const usage = `whouses scan  --key-stdin [options]
whouses check --key-stdin --watch 7d [options]
whouses rotate --old-key-file F --new-key-file F --watch 7d [options]
whouses doctor

scan lists the processes on this host that hold a key you already have. check
first watches what programs send over TLS, then scans, and lists the
programs it could not read. Ctrl-C ends the watch early and still prints the
report. After a crash, a reboot or SIGTERM, the same command continues the watch
and reports the time in between as a gap. rotate watches two keys, and shows which
programs have moved from the old one to the new one. Run them as root in the host
PID namespace. Without --key-stdin, scan and check prompt for the key.

rotate shows each program as OLD (sent only the old key), MIXED (sent both, and
the old one last or too recently), SWITCHED (sent the new key, and not the old one
for the --settle time), NEW (sent only the new key, but was watched for less than
that) or UNSEEN (holds a key, but sent neither). Its verdict is about the old key.

doctor needs no key. It attaches the probes for a moment, and shows whether a watch
works on this host and which running programs it could read. It exits with 1 if a
watch would not work.

  --watch TIME     how long to watch, such as 90m, 12h or 7d (check and rotate)
  --key-stdin      read the key from standard input (scan and check)
  --old-key-file F, --new-key-file F
                   files that hold the two keys (rotate)
  --settle TIME    how long a program must go without the old key to count as
                   SWITCHED (rotate, default 1h)
  --kind KIND      what the key is; an aws key is two lines: key ID, then secret
  --accept-blind UNIT
                   vouch for a program that check can't read, by its name in the
                   report: a systemd unit, a container ID, or a path with its uid
                   (check and rotate, repeatable)
  --label NAME     a name for the key, to compare reports between hosts (scan and
                   check)
  --files PATH     also search this file (scan and check, repeatable)
  --state-dir DIR  where the fingerprint secret and unfinished watches are
                   kept (default /var/lib/whouses)
  --keep-privileges
                   keep all of root's capabilities. Otherwise only CAP_SYS_PTRACE
                   and CAP_DAC_READ_SEARCH are kept, and to watch also CAP_BPF,
                   CAP_PERFMON and CAP_CHECKPOINT_RESTORE, and before Linux 6.6
                   CAP_SYS_ADMIN. Try it if the report says that some programs could
                   not be hooked.
  --json           print JSON

There is no --key flag, because other users can see command-line arguments.

Exit codes: 10 NOT SAFE TO REVOKE, 11 STILL HELD, 12 INCONCLUSIVE,
0 NO USE SEEN, 1 the tool failed. NO USE SEEN does not prove a key is unused.

Limits:
  - It sees the environment at exec time, not later changes. A program can also
    overwrite its own environment.
  - It misses keys loaded from a file or a vault. --files searches a file, but
    finding a key there does not show that a process loaded it.
  - Child processes inherit variables they may never use.
  - scan does not watch traffic, so it can never show that a key is unused.
  - check and rotate read HTTP/1.1 over OpenSSL, HTTP/2 over OpenSSL with nghttp2,
    and both from Go 1.17 or later (1.18 on arm64). Programs that connect any other
    way are listed as BLIND. That includes unencrypted traffic.
  - What a server sends in its replies is not counted as sending.
  - Loopback and Unix socket connections are not checked for unreadable traffic, and
    TLS sessions over them can hide other connections of the same program.
  - Of UDP, only traffic to port 443 is noticed.
  - Watching slows down programs that send or serve many small requests. OVERHEAD.md
    in the source has measurements.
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
	if len(args) > 0 && args[0] == "doctor" {
		os.Exit(doctor(args[1:]))
	}
	if len(args) == 0 || args[0] != "scan" && args[0] != "check" && args[0] != "rotate" {
		fmt.Fprintln(os.Stderr, "whouses: the commands are scan, check, rotate and doctor; see whouses --help")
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
	accept   []string
	settle   time.Duration // for a rotation; otherwise 0
}

func run(command string, args []string) int {
	var opt options
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the package's own errors quote arguments
	kind := fs.String("kind", "", "")
	fs.StringVar(&opt.stateDir, "state-dir", "/var/lib/whouses", "")
	fs.BoolVar(&opt.json, "json", false, "")
	keepPrivileges := fs.Bool("keep-privileges", false, "")
	var keyStdin bool
	var watchFor, settle, oldFile, newFile string
	if command == "rotate" {
		fs.StringVar(&oldFile, "old-key-file", "", "")
		fs.StringVar(&newFile, "new-key-file", "", "")
		fs.StringVar(&settle, "settle", "1h", "")
	} else {
		fs.BoolVar(&keyStdin, "key-stdin", false, "")
		fs.StringVar(&opt.label, "label", "", "")
		fs.Func("files", "", func(path string) error {
			opt.files = append(opt.files, path)
			return nil
		})
	}
	if command != "scan" {
		fs.StringVar(&watchFor, "watch", "", "")
		fs.Func("accept-blind", "", func(unit string) error {
			opt.accept = append(opt.accept, unit)
			return nil
		})
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return 0
	} else if err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "whouses: unknown flag or extra argument; see whouses --help")
		return 1
	}
	opt.kind = needle.Kind(*kind)
	fail := func(problem ...any) int {
		fmt.Fprintln(os.Stderr, append([]any{"whouses:"}, problem...)...)
		return 1
	}
	if command != "scan" {
		if opt.kind == needle.Signing {
			return fail("a signing key is never sent, so watching can't find it; use scan")
		}
		var ok bool
		if opt.watch, ok = parseTime(watchFor); !ok {
			return fail(command, "needs --watch with a time of at least 1s, such as 90m, 12h or 7d")
		}
		if opt.settle, ok = parseTime(settle); command == "rotate" && !ok {
			return fail("--settle needs a time of at least 1s, such as 30m or 2h")
		}
	}

	if !*keepPrivileges {
		need := scanPrivileges
		if command != "scan" {
			need = privilegesToWatch()
		}
		// Before the key is read, because this starts the program again.
		if err := dropPrivileges(need); err != nil {
			return fail(err)
		}
	}

	var sets needles
	defer func() { sets.wipe() }()
	if command == "rotate" {
		if oldFile == "" || newFile == "" {
			return fail("rotate needs --old-key-file and --new-key-file")
		}
		for _, f := range []struct{ which, path string }{{"old", oldFile}, {"new", newFile}} {
			key, err := readKeyFile(f.path)
			if err == nil {
				var set *needle.Set
				if set, err = needle.New(key, opt.kind); err == nil {
					// Every use of the longer key would count as a use of the shorter one.
					if sets.match(key) || len(sets) > 0 && set.Contains(sets[0]) {
						err = errors.New("one key contains the other, or part of it")
					}
					sets = append(sets, set)
				}
			}
			clear(key)
			if err != nil {
				return fail("read", f.which, "key:", err)
			}
		}
	} else {
		key, err := readKey(keyStdin, opt.kind)
		defer func() { clear(key) }()
		if err != nil {
			return fail("read key:", err)
		}
		set, err := needle.New(key, opt.kind)
		if err != nil {
			return fail(err)
		}
		sets = needles{set}
	}

	var out bytes.Buffer
	code, finish, err := buildReport(&out, sets, opt)
	defer finish(false)
	// Paths, unit names and labels come from outside and could contain a key.
	if err != nil {
		if sets.match([]byte(err.Error())) {
			return fail("failed; the error is withheld because it contains the key")
		}
		return fail(err)
	}
	if sets.match(out.Bytes()) {
		return fail("report withheld: a label, path or process name in it contains the key")
	}
	if _, err := os.Stdout.Write(out.Bytes()); err != nil {
		return fail("write report:", err)
	}
	finish(true)
	return code
}

// needles holds one key, or the old and the new one of a rotation.
type needles []*needle.Set

func (n needles) match(b []byte) bool {
	return slices.ContainsFunc(n, func(s *needle.Set) bool { return s.Match(b) })
}

func (n needles) wipe() {
	for _, s := range n {
		s.Wipe()
	}
}

// buildReport writes the report to w. Call finish(true) once the report has
// reached the user, so that a watch is not forgotten before then.
func buildReport(w io.Writer, sets needles, opt options) (code int, finish func(printed bool), err error) {
	finish = func(bool) {}
	host, err := os.Hostname()
	if err != nil {
		return 0, finish, err
	}
	var fingerprints []string
	for _, set := range sets {
		f, err := set.Fingerprint(opt.stateDir)
		if err != nil {
			return 0, finish, err
		}
		fingerprints = append(fingerprints, f)
	}
	var seen []report.Watch
	if opt.watch > 0 {
		if seen, finish, err = observe(sets, strings.Join(fingerprints, "-"), opt); err != nil {
			return 0, finish, err
		}
	}
	// The scan comes last, so that it shows who holds the key now and not who did days ago.
	var reports []report.Report
	for i, set := range sets {
		found, err := searchFiles(opt.files, set)
		if err != nil {
			return 0, finish, err
		}
		result, err := procscan.Scan("/proc", os.Getpid(), set)
		if err != nil {
			return 0, finish, err
		}
		r := report.FromScan(result, found, opt.kind)
		r.Host, r.Time, r.Fingerprint, r.Label = host, time.Now().UTC().Truncate(time.Second), fingerprints[i], opt.label
		if opt.watch > 0 {
			r.AddWatch(seen[i], opt.accept)
		}
		reports = append(reports, r)
	}

	var r interface {
		ExitCode() int
		JSON(io.Writer) error
		Text(io.Writer) error
	} = reports[0]
	if opt.settle > 0 {
		r = report.NewRotation(reports[0], reports[1], seen[0].Saved, seen[0].Watched, opt.settle)
	}
	if opt.json {
		return r.ExitCode(), finish, r.JSON(w)
	}
	return r.ExitCode(), finish, r.Text(w)
}

// observe watches until the time is up or a signal arrives, continuing an
// unfinished watch of the same keys. It returns what it saw of each key.
func observe(sets needles, name string, opt options) ([]report.Watch, func(bool), error) {
	none := func(bool) {}
	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// A shutdown or a lost terminal pauses the watch. Ctrl-C ends it.
	pause, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	file, prior, err := state.Open(opt.stateDir, name)
	if err != nil {
		return nil, none, err
	}
	closeFile := func(bool) { file.Close() }
	if prior != nil && len(prior) != len(sets) {
		return nil, closeFile, fmt.Errorf("%s is damaged; delete it to start over", file.Path())
	}
	var watchers watch.Group
	defer func() { watchers.Wipe() }()
	for i, set := range sets {
		w, err := watch.New("/proc", set)
		if err != nil {
			return nil, closeFile, err
		}
		if prior != nil {
			w.Resume(prior[i])
		}
		watchers = append(watchers, w)
	}
	var forms [][]byte
	for _, set := range sets {
		forms = append(forms, set.Forms()...)
	}
	probe, err := tlsprobe.Start(watchers, forms)
	if err != nil {
		return nil, closeFile, err
	}
	begin, end := time.Now(), time.Time{} // end is set when the watch is over
	base := report.Watch{Began: begin}
	if prior != nil {
		base = prior[0]
		base.Downtime += max(begin.Sub(base.Saved), time.Second)
		fmt.Fprintf(os.Stderr, "whouses: resuming the watch begun %s; to start over, delete %s\n", base.Began.Format(time.RFC3339), file.Path())
	}
	record := func() []report.Watch {
		all := watchers.Record()
		now := time.Now()
		if !end.IsZero() {
			now = end
		}
		for i := range all {
			w := &all[i]
			w.Began, w.Downtime, w.Saved, w.Watched = base.Began, base.Downtime, now, base.Watched+now.Sub(begin)
		}
		return all
	}
	save := func() {
		if err := file.Save(record(), sets.match); err != nil {
			// The error can name a path, so it goes out only if it is free of the key.
			msg := err.Error()
			if sets.match([]byte(msg)) {
				msg = "the error contains the key"
			}
			fmt.Fprintln(os.Stderr, "whouses: a restart will lose this watch, because saving it failed:", msg)
		}
	}
	existing, err := coverage.Existing("/proc", os.Getpid())
	if err != nil {
		probe.Stop()
		return nil, closeFile, err
	}
	watchers.SetExisting(existing)
	save()
	fmt.Fprintf(os.Stderr, "whouses: watching for %s, %d programs and libraries hooked; Ctrl-C stops early and prints the report\n",
		max(0, opt.watch-base.Watched).Round(time.Second), probe.Hooked())

	done := time.After(opt.watch - base.Watched - time.Since(begin))
	saving := time.NewTicker(time.Minute)
	defer saving.Stop()
	early, paused := false, false
	for watching := true; watching; {
		select {
		case <-saving.C:
			save()
			continue
		case <-done:
		case <-interrupt.Done():
			early = true
		case <-pause.Done():
			early, paused = true, true
		case err = <-probe.Failed():
		}
		watching = false
	}
	end = time.Now()
	probe.Stop()
	if err != nil {
		save()
		return nil, closeFile, err
	}
	if probe.Missed() > 0 {
		watchers.AddGap("attach-failed")
	}
	save()
	seen := record()
	if early {
		for i := range seen {
			seen[i].Gaps = append(seen[i].Gaps, "ended-early")
		}
	}
	return seen, func(printed bool) {
		if printed && !paused {
			if err := file.Remove(); err != nil {
				fmt.Fprintln(os.Stderr, "whouses: the next check will resume this finished watch, because its state could not be deleted:", err)
			}
		}
		file.Close()
	}, nil
}

// parseTime accepts whole days as well as Go durations, from one second up.
func parseTime(s string) (time.Duration, bool) {
	d, err := time.ParseDuration(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n uint64
		n, err = strconv.ParseUint(days, 10, 16)
		d = time.Duration(n) * 24 * time.Hour
	}
	if err != nil || d < time.Second {
		return 0, false
	}
	return d, true
}

// readKeyFile leaves the path out of errors, in case it is a key given by mistake.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return nil, pathErr.Err
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	key, err := needle.ReadAll(f, nil, maxKey)
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return bytes.TrimRight(key, "\r\n"), err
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
