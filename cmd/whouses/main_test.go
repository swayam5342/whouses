//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The test binary runs as the real CLI when this is set.
const asCLI = "WHOUSES_TEST_AS_CLI"

var (
	testMu sync.Mutex
	keys   []string     // every key made during the suite
	output bytes.Buffer // everything the CLI printed during the suite

	key       = newKey()
	stateRoot string
)

// The punctuation makes the URL and JSON forms differ from the raw key.
func newKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	k := "whouses_test_" + hex.EncodeToString(b) + `/"+`
	testMu.Lock()
	defer testMu.Unlock()
	keys = append(keys, k)
	return k
}

func TestMain(m *testing.M) {
	if os.Getenv(asCLI) != "" {
		main()
		return
	}
	var err error
	if stateRoot, err = os.MkdirTemp("", "whouses-state"); err != nil {
		panic(err)
	}
	os.Chmod(stateRoot, 0o777) // one test runs the CLI as another user
	code := m.Run()
	if err := leakCheck(); err != nil {
		fmt.Println("LEAK TEST FAILED:", err)
		code = 1
	}
	os.RemoveAll(stateRoot)
	os.Exit(code)
}

// encodings is written with the standard library on purpose, so a mistake in
// internal/needle can't hide a leak.
func encodings(key string) map[string]string {
	j, _ := json.Marshal(key)
	forms := map[string]string{"raw": key, "random part": key[13:45], "url": url.QueryEscape(key), "json": string(j[1 : len(j)-1])}
	for n := range 3 {
		enc := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("x", n) + key))
		forms[fmt.Sprintf("base64+%d", n)] = enc[4 : len(enc)-4]
	}
	return forms
}

func findLeak(b []byte) string {
	testMu.Lock()
	defer testMu.Unlock()
	for _, k := range keys {
		for name, form := range encodings(k) {
			if bytes.Contains(b, []byte(form)) {
				return name
			}
		}
	}
	return ""
}

// leakCheck searches everything the CLI wrote during the whole suite.
func leakCheck() error {
	if form := findLeak(output.Bytes()); form != "" {
		return fmt.Errorf("the CLI printed the key (%s form)", form)
	}
	return filepath.WalkDir(stateRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if form := findLeak(b); form != "" {
			return fmt.Errorf("%s holds the key (%s form)", path, form)
		}
		return nil
	})
}

type result struct {
	code           int
	stdout, stderr string
}

func cli(t *testing.T, stdin string, attr *syscall.SysProcAttr, args ...string) result {
	t.Helper()
	binary := os.Args[0]
	if attr != nil {
		// go test keeps the binary in a directory that other users can't enter.
		b, err := os.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		binary = filepath.Join(stateRoot, t.Name()+".bin")
		if err := os.WriteFile(binary, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(binary, args...)
	cmd.Env = []string{asCLI + "=1"}
	cmd.Stdin = strings.NewReader(stdin)
	cmd.SysProcAttr = attr
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); cmd.ProcessState == nil {
		t.Fatal(err)
	}
	record(stdout.Bytes(), stderr.Bytes())
	return result{cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()}
}

func record(printed ...[]byte) {
	testMu.Lock()
	defer testMu.Unlock()
	for _, b := range printed {
		output.Write(b)
	}
}

func stateDir(t *testing.T) string { return filepath.Join(stateRoot, t.Name()) }

func runScan(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	return cli(t, stdin, nil, append([]string{"scan", "--key-stdin", "--state-dir", stateDir(t)}, args...)...)
}

// hold starts a process that waits until the test ends.
func hold(t *testing.T, env string, args ...string) int {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", "echo ready; read x", "sh"}, args...)...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	stdout.Read(make([]byte, 16))
	return cmd.Process.Pid
}

func want(t *testing.T, r result, code int, parts ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("exit %d, want %d", r.code, code)
	}
	for _, p := range parts {
		if !strings.Contains(r.stdout+r.stderr, p) {
			t.Errorf("output lacks %q", p)
		}
	}
	if t.Failed() {
		if findLeak([]byte(r.stdout+r.stderr)) != "" {
			t.Fatal("output withheld: it contains the key")
		}
		t.Logf("stdout:\n%s\nstderr:\n%s", r.stdout, r.stderr)
	}
}

func TestKeyInEnvironment(t *testing.T) {
	pid := hold(t, "STRIPE_KEY="+key)
	want(t, runScan(t, key+"\n"), 11, "HOLDING", fmt.Sprintf("pid %d", pid), "environ:STRIPE_KEY", "STILL HELD")
}

func TestKeyInArgumentsWarns(t *testing.T) {
	hold(t, "A=1", "--token="+key)
	want(t, runScan(t, key), 11, "cmdline", "WARNING")
}

func TestEncodedKeyInEnvironment(t *testing.T) {
	values := map[string]string{"URL_FORM": url.QueryEscape(key)}
	for n := range 3 {
		values[fmt.Sprintf("BASIC_%d", n)] = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("u", n) + ":" + key))
	}
	var names []string
	for name, value := range values {
		hold(t, name+"="+value)
		names = append(names, "environ:"+name)
	}
	want(t, runScan(t, key), 11, names...)
}

func TestDifferentKeyOfTheSameLength(t *testing.T) {
	hold(t, "K="+newKey())
	r := runScan(t, key)
	want(t, r, 12, "INCONCLUSIVE")
	if strings.Contains(r.stdout, "HOLDING") {
		t.Error("matched a different key")
	}
}

func TestSigningKey(t *testing.T) {
	want(t, runScan(t, key, "--kind", "signing"), 12, "sending: not observable")
}

func TestAWSSecretAlone(t *testing.T) {
	hold(t, "AWS_SECRET_ACCESS_KEY="+key)
	want(t, runScan(t, "AKIAIOSFODNN7EXAMPLE\n"+key+"\n", "--kind", "aws"), 11, "environ:AWS_SECRET_ACCESS_KEY")
}

func TestJSON(t *testing.T) {
	pid := hold(t, "K="+key)
	r := runScan(t, key, "--json", "--label", "stripe live")
	want(t, r, 11)
	var got struct {
		Fingerprint, Label, Verdict string
		Holding                     []struct {
			Processes []struct {
				PID        int
				StartTicks uint64 `json:"start_ticks"`
				Where      []string
			}
		}
		Blind, Gaps, Files []any
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.Label != "stripe live" || got.Verdict != "STILL HELD" || len(got.Fingerprint) != 12 || got.Blind == nil || got.Files == nil {
		t.Errorf("got %+v", got)
	}
	for _, h := range got.Holding {
		for _, p := range h.Processes {
			if p.PID == pid && p.StartTicks > 0 && len(p.Where) == 1 && p.Where[0] == "environ:K" {
				return
			}
		}
	}
	t.Errorf("pid %d missing from %+v", pid, got.Holding)
}

func TestNamedFiles(t *testing.T) {
	dir := t.TempDir()
	with, without := filepath.Join(dir, "with.env"), filepath.Join(dir, "without.env")
	os.WriteFile(with, []byte("K="+key), 0o600)
	os.WriteFile(without, []byte("K=other"), 0o600)
	r := runScan(t, key, "--files", with, "--files", without)
	want(t, r, 12, "FILE", with)
	if strings.Contains(r.stdout, without) {
		t.Error("listed a file without the key")
	}
	want(t, runScan(t, key, "--files", filepath.Join(dir, "missing")), 1, "missing")
	want(t, runScan(t, key, "--files", dir), 1, "not a regular file")
}

func TestProcessOfAnotherUserIsBlind(t *testing.T) {
	var attr *syscall.SysProcAttr
	if os.Getuid() == 0 {
		attr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	r := cli(t, key, attr, "scan", "--key-stdin", "--state-dir", stateDir(t))
	want(t, r, 12, "BLIND", "permission-denied")
}

func TestStateIsPrivateAndFingerprintStable(t *testing.T) {
	first, second := runScan(t, key), runScan(t, key)
	if a, b := strings.Fields(first.stdout)[1], strings.Fields(second.stdout)[1]; a != b {
		t.Errorf("fingerprint changed from %s to %s", a, b)
	}
	info, err := os.Stat(filepath.Join(stateDir(t), "hmac.key"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("hmac.key: %v, %v; want mode 0600", info, err)
	}
}

func TestBadInputNeverEchoesTheKey(t *testing.T) {
	short := "tooshort"
	for name, r := range map[string]result{
		"short key":        runScan(t, short),
		"key as argument":  runScan(t, key, key),
		"key as command":   cli(t, "", nil, key),
		"key as kind":      runScan(t, key, "--kind", key),
		"key as flag":      runScan(t, key, "--"+key),
		"key as label":     runScan(t, key, "--label", key),
		"key as path":      runScan(t, key, "--files", "/"+key),
		"huge input":       runScan(t, strings.Repeat(key, 5000)),
		"no --key-stdin":   cli(t, key, nil, "scan", "--state-dir", stateDir(t)),
		"unwritable state": cli(t, key, nil, "scan", "--key-stdin", "--state-dir", "/proc/nope"),
		"no command":       cli(t, "", nil),
	} {
		if r.code != 1 || r.stderr == "" || r.stdout != "" {
			t.Errorf("%s: exit %d, %d bytes on stdout, %d on stderr; want exit 1 and only an error", name, r.code, len(r.stdout), len(r.stderr))
		}
		if findLeak([]byte(r.stdout+r.stderr)) != "" || strings.Contains(r.stderr, short) {
			t.Errorf("%s: echoed the key", name)
		}
	}
}

func TestFullOutputIsAnError(t *testing.T) {
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer full.Close()
	cmd := exec.Command(os.Args[0], "scan", "--key-stdin", "--state-dir", stateDir(t))
	cmd.Env, cmd.Stdin, cmd.Stdout = []string{asCLI + "=1"}, strings.NewReader(key), full
	cmd.Run()
	if code := cmd.ProcessState.ExitCode(); code != 1 {
		t.Errorf("exit %d when the report could not be written, want 1", code)
	}
}

func TestHelpStatesTheLimits(t *testing.T) {
	want(t, cli(t, "", nil, "scan", "--help"), 0, "exec time", "from a file or a vault", "inherit")
}

func TestCoreDumpsAreOffBeforeTheKeyIsRead(t *testing.T) {
	cmd := exec.Command(os.Args[0], "scan", "--key-stdin", "--state-dir", stateDir(t))
	cmd.Env = []string{asCLI + "=1"}
	stdin, _ := cmd.StdinPipe() // left open, so the CLI waits for the key
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	var core string
	for range 100 {
		limits, _ := os.ReadFile(fmt.Sprintf("/proc/%d/limits", cmd.Process.Pid))
		for line := range strings.Lines(string(limits)) {
			if strings.HasPrefix(line, "Max core file size") {
				core = strings.Join(strings.Fields(line)[4:6], " ")
			}
		}
		if core == "0 0" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("core limit is %q, want \"0 0\"", core)
}

// A leak check that can't fail proves nothing.
func TestLeakCheckDetectsEveryForm(t *testing.T) {
	for name, form := range encodings(key) {
		if findLeak([]byte("x"+form+"x")) == "" {
			t.Errorf("%s form not detected", name)
		}
	}
}
