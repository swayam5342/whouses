//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// live marks a test that attaches real probes. Such tests use their own key, so
// they can run side by side even though every watch sees every client.
func live(t *testing.T) string {
	t.Helper()
	if os.Getenv("WHOUSES_TEST_BPF") == "" {
		t.Skip("attaches BPF probes; run it as root with WHOUSES_TEST_BPF=1 (see test/Dockerfile)")
	}
	t.Parallel()
	return newKey()
}

// server answers slowly enough that a client is still alive when it is identified.
func server(t *testing.T) string {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(200 * time.Millisecond)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

type watching struct {
	cmd            *exec.Cmd
	stdout, stderr bytes.Buffer
	drained        chan struct{}
}

// check starts a watch and returns once its hooks are in place.
func check(t *testing.T, key string, args ...string) *watching {
	t.Helper()
	w := &watching{drained: make(chan struct{})}
	w.cmd = exec.Command(os.Args[0], append([]string{"check", "--key-stdin", "--state-dir", state(t)}, args...)...)
	w.cmd.Env = []string{asCLI + "=1"}
	w.cmd.Stdin = strings.NewReader(key)
	w.cmd.Stdout = &w.stdout
	stderr, _ := w.cmd.StderrPipe()
	if err := w.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.cmd.Process.Kill() })
	ready := make(chan struct{})
	go func() {
		defer close(w.drained)
		started := false
		for lines := bufio.NewScanner(stderr); lines.Scan(); {
			w.stderr.WriteString(lines.Text() + "\n")
			if !started && strings.Contains(lines.Text(), "watching") {
				started = true
				close(ready)
			}
		}
	}()
	select {
	case <-ready:
	case <-w.drained:
		w.cmd.Wait()
		t.Fatalf("the watch did not start: %s", w.stderr.String())
	case <-time.After(60 * time.Second):
		t.Fatal("the watch did not start within a minute")
	}
	return w
}

func (w *watching) wait() result {
	<-w.drained
	w.cmd.Wait()
	record(w.stdout.Bytes(), w.stderr.Bytes())
	return result{w.cmd.ProcessState.ExitCode(), w.stdout.String(), w.stderr.String()}
}

// stop ends the watch early, as Ctrl-C does.
func (w *watching) stop() result {
	w.cmd.Process.Signal(os.Interrupt)
	return w.wait()
}

type client struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bytes.Buffer
}

// start runs a client that waits for input. It returns when the client has loaded OpenSSL.
func start(t *testing.T, env []string, name string, args ...string) *client {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Fatal(err)
	}
	c := &client{cmd: exec.Command(name, args...), out: &bytes.Buffer{}}
	c.cmd.Env = append(os.Environ(), env...)
	c.cmd.Stdout, c.cmd.Stderr = c.out, c.out
	c.stdin, _ = c.cmd.StdinPipe()
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.cmd.Process.Kill() })
	for range 500 {
		maps, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", c.cmd.Process.Pid))
		if bytes.Contains(maps, []byte("libssl")) || bytes.Contains(maps, []byte("bin/node")) {
			return c
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never loaded OpenSSL", name)
	return nil
}

// send gives the client its input, which carries the key, and waits for it to finish.
func (c *client) send(t *testing.T, input string) {
	t.Helper()
	io.WriteString(c.stdin, input)
	c.stdin.Close()
	if err := c.cmd.Wait(); err != nil {
		t.Fatalf("client failed: %v (%d bytes of output)", err, c.out.Len())
	}
}

const pythonGet = `
import sys, requests, urllib3
urllib3.disable_warnings()
key = sys.stdin.readline().strip()
requests.get(sys.argv[1], headers={"Authorization": "Bearer " + key}, verify=False)
`

const nodeGet = `
let key = "";
process.stdin.on("data", d => key += d).on("end", () => {
  require("https").get(process.argv[1], {rejectUnauthorized: false, headers: {authorization: "Bearer " + key.trim()}}, r => r.resume());
});
`

// python runs a script with s, an open TLS connection, and key, as bytes.
const pythonSocket = `
import socket, ssl, sys, time, urllib.parse
u = urllib.parse.urlparse(sys.argv[1])
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
key = sys.stdin.readline().strip().encode()
s = c.wrap_socket(socket.create_connection((u.hostname, u.port)))
`

func curlConfig(key string) string {
	quoted, _ := json.Marshal("Authorization: Bearer " + key)
	return "header = " + string(quoted) + "\n"
}

func TestCheckFindsSenders(t *testing.T) {
	for name, c := range map[string]struct {
		workload string
		count    string
		start    func(t *testing.T, url string) *client
		input    func(key string) string
	}{
		"python requests, shared OpenSSL": {"python3", "x1\n", func(t *testing.T, url string) *client {
			return start(t, nil, "python3", "-c", pythonGet, url)
		}, func(k string) string { return k }},
		// Node retries SSL_write until the handshake is done, and each try is counted.
		"node, static OpenSSL": {"/usr/local/bin/node", "  x", func(t *testing.T, url string) *client {
			return start(t, nil, "/usr/local/bin/node", "-e", nodeGet, url)
		}, func(k string) string { return k }},
		"curl": {"/usr/bin/curl", "x1\n", func(t *testing.T, url string) *client {
			return start(t, nil, "curl", "-sk", "--http1.1", "-K", "-", url)
		}, curlConfig},
	} {
		t.Run(name, func(t *testing.T) {
			key, url := live(t), server(t)
			cl := c.start(t, url)
			w := check(t, key, "--watch", "1h")
			cl.send(t, c.input(key))
			want(t, w.stop(), 10, "SENDING", c.workload, fmt.Sprintf("pid %d", cl.cmd.Process.Pid),
				strings.TrimPrefix(url, "https://"), c.count, "NOT SAFE TO REVOKE", "stopped before its full length")
		})
	}
}

func TestCheckFindsKeySplitAcrossWrites(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", pythonSocket+`
s.sendall(b"GET / HTTP/1.1\r\nHost: split.example\r\nX-Key: " + key[:20])
time.sleep(0.1)
s.sendall(key[20:] + b"\r\n\r\n")
s.recv(100)`, url)
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	want(t, w.stop(), 10, "split.example", "x1\n")
}

func TestCheckFindsHTTPBasicAtEveryAlignment(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", `
import sys, requests, urllib3
urllib3.disable_warnings()
key = sys.stdin.readline().strip()
for user in ("u", "uu", "uuu"):
    requests.get(sys.argv[1], auth=(user, key), verify=False)`, url)
	w := check(t, key, "--watch", "1h", "--kind", "basic")
	cl.send(t, key)
	want(t, w.stop(), 10, "SENDING", "x3\n")
}

func TestCheckIgnoresADifferentKeyOfTheSameLength(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", pythonGet, url)
	w := check(t, key, "--watch", "1h")
	cl.send(t, newKey())
	r := w.stop()
	want(t, r, 12, "INCONCLUSIVE")
	if strings.Contains(r.stdout, "SENDING") {
		t.Error("matched a different key")
	}
}

func TestCheckReportsWritesTooLongToCapture(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", pythonSocket+`
s.sendall(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 40000\r\n\r\n" + b"x" * 20000 + key)`, url)
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	want(t, w.stop(), 12, "longer than 16 KiB")
}

// copyLibssl makes an OpenSSL file that nothing has loaded, so nothing has hooked it.
func copyLibssl(t *testing.T, dir string) {
	t.Helper()
	found, _ := filepath.Glob("/usr/lib/*-linux-gnu/libssl.so.3")
	if len(found) == 0 {
		t.Fatal("no libssl.so.3")
	}
	b, err := os.ReadFile(found[0])
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "libssl.so.3"), b, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckHooksOpenSSLLoadedDuringTheWatch(t *testing.T) {
	key, url := live(t), server(t)
	dir := t.TempDir()
	copyLibssl(t, dir)
	w := check(t, key, "--watch", "1h")
	cl := start(t, []string{"LD_LIBRARY_PATH=" + dir}, "python3", "-c", pythonGet, url)
	time.Sleep(3 * time.Second) // the last look at a new process is a second after exec
	cl.send(t, key)
	want(t, w.stop(), 10, "SENDING", "x1\n")
}

func TestCheckHooksDeletedOpenSSL(t *testing.T) {
	key, url := live(t), server(t)
	dir := t.TempDir()
	copyLibssl(t, dir)
	cl := start(t, []string{"LD_LIBRARY_PATH=" + dir}, "python3", "-c", pythonGet, url)
	os.Remove(filepath.Join(dir, "libssl.so.3")) // as a package upgrade does
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	want(t, w.stop(), 10, "SENDING", "x1\n")
}

// Containers from one image have separate overlay mounts over the same inode.
func TestCheckCountsOnceWhenContainersShareALayer(t *testing.T) {
	key, url := live(t), server(t)
	base := t.TempDir()
	mount := func(kind, target, opts string) {
		os.MkdirAll(target, 0o755)
		if err := syscall.Mount(kind, target, kind, 0, opts); err != nil {
			t.Fatalf("mount %s: %v", kind, err)
		}
		t.Cleanup(func() { syscall.Unmount(target, syscall.MNT_DETACH) })
	}
	disk := filepath.Join(base, "disk")
	mount("tmpfs", disk, "")
	layer, empty := filepath.Join(disk, "layer"), filepath.Join(disk, "empty")
	os.Mkdir(layer, 0o755)
	os.Mkdir(empty, 0o755)
	copyLibssl(t, layer)

	var clients []*client
	for _, name := range []string{"one", "two"} {
		dir := filepath.Join(base, name)
		mount("overlay", dir, "lowerdir="+layer+":"+empty)
		clients = append(clients, start(t, []string{"LD_LIBRARY_PATH=" + dir}, "python3", "-c", pythonGet, url))
	}
	w := check(t, key, "--watch", "1h")
	for _, cl := range clients {
		cl.send(t, key)
	}
	want(t, w.stop(), 10, "(+1 more)", "x2\n")
}

func TestCheckRunsForTheGivenTimeAndPrintsJSON(t *testing.T) {
	key := live(t)
	r := check(t, key, "--watch", "2s", "--json").wait()
	want(t, r, 12)
	var got struct {
		Watched int    `json:"watched_seconds"`
		Status  string `json:"sending_status"`
		Sending []any
		Gaps    []string
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.Watched != 2 || got.Status != "watched" || got.Sending == nil || strings.Contains(strings.Join(got.Gaps, " "), "ended-early") {
		t.Errorf("got %+v", got)
	}
}

func TestBPFMapsNeverHoldTheKey(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", pythonGet, url)
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	time.Sleep(200 * time.Millisecond)

	dumped := map[string]int{}
	for id, err := ebpf.MapGetNextID(0); err == nil; id, err = ebpf.MapGetNextID(id) {
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			continue // gone already
		}
		info, err := m.Info()
		if err == nil && m.KeySize() > 0 && m.ValueSize() > 0 {
			k, entries := []byte(nil), m.Iterate()
			if strings.HasPrefix(m.Type().String(), "PerCPU") || strings.HasPrefix(m.Type().String(), "LRUCPU") {
				for v := [][]byte(nil); entries.Next(&k, &v); {
					dumped[info.Name]++
					if findLeak(append(bytes.Join(v, nil), k...)) != "" {
						t.Errorf("map %s holds the key", info.Name)
					}
				}
			} else {
				for v := []byte(nil); entries.Next(&k, &v); {
					dumped[info.Name]++
					if findLeak(append(bytes.Clone(v), k...)) != "" {
						t.Errorf("map %s holds the key", info.Name)
					}
				}
			}
		}
		m.Close()
	}
	if dumped["last_writes"] == 0 || dumped["lost"] == 0 {
		t.Errorf("the tool's own maps were not dumped: %v", dumped)
	}
	want(t, w.stop(), 10)
}

func TestCheckRejectsBadOptions(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		say  string
	}{
		"no --watch":        {[]string{"check", "--key-stdin"}, "--watch"},
		"bad --watch":       {[]string{"check", "--key-stdin", "--watch", "soon"}, "--watch"},
		"--watch on a scan": {[]string{"scan", "--key-stdin", "--watch", "1h"}, "see whouses"},
		"signing key":       {[]string{"check", "--key-stdin", "--watch", "1h", "--kind", "signing"}, "use scan"},
	} {
		r := cli(t, key, nil, append(c.args, "--state-dir", state(t))...)
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, c.say) {
			t.Errorf("%s: exit %d, stderr %q; want exit 1 mentioning %q", name, r.code, r.stderr, c.say)
		}
	}
}

func TestCheckWithoutPrivilegesFails(t *testing.T) {
	var attr *syscall.SysProcAttr
	if os.Getuid() == 0 {
		attr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	r := cli(t, key, attr, "check", "--key-stdin", "--watch", "1s", "--state-dir", state(t))
	want(t, r, 1, "needs root")
}

func TestParseWatch(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute, "2s": 2 * time.Second,
		"": 0, "0s": 0, "-1h": 0, "-1d": 0, "d": 0, "1.5d": 0, "999999999d": 0, "500ms": 0,
	} {
		got, err := parseWatch(in)
		if got != want || (err != nil) != (want == 0) {
			t.Errorf("%q: %v, %v; want %v", in, got, err, want)
		}
	}
}
