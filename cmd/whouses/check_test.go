//go:build linux

package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/swayam5342/whouses/internal/report"
	"github.com/swayam5342/whouses/tlsprobe"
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
	return watchWith(t, key, append([]string{"check", "--key-stdin"}, args...)...)
}

func watchWith(t *testing.T, key string, args ...string) *watching {
	t.Helper()
	w := &watching{drained: make(chan struct{})}
	w.cmd = exec.Command(os.Args[0], append(args, "--state-dir", stateDir(t))...)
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
		if bytes.Contains(maps, []byte("libssl")) || bytes.Contains(maps, []byte("bin/node")) || bytes.Contains(maps, []byte("bin/go")) {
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
s.sendall(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 80000\r\n\r\n" + b"x" * 40000 + key)`, url)
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	want(t, w.stop(), 12, "BLIND", "truncated")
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

// A short-lived program may be the only user of its OpenSSL, as in a cron job's
// container, and be gone before the second look at it.
func TestCheckSeesShortLivedProgramsWithTheirOwnOpenSSL(t *testing.T) {
	key := live(t)
	ip, port, _, _ := outbound(t, false)
	dir := t.TempDir()
	copyLibssl(t, dir)
	w := check(t, key, "--watch", "1h")
	for range 3 {
		cmd := exec.Command("curl", "-sk", "--http1.1", "--max-time", "0.08", "-K", "-", "https://"+ip+":"+port)
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+dir)
		cmd.Stdin = strings.NewReader(curlConfig(key))
		cmd.Run() // times out, because the server is slower
		time.Sleep(300 * time.Millisecond)
	}
	want(t, w.stop(), 10, "SENDING", "curl")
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
		r := cli(t, key, nil, append(c.args, "--state-dir", stateDir(t))...)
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
	r := cli(t, key, attr, "check", "--key-stdin", "--watch", "1s", "--state-dir", stateDir(t))
	want(t, r, 1, "needs root")
}

func TestParseTime(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute, "2s": 2 * time.Second,
		"": 0, "0s": 0, "-1h": 0, "-1d": 0, "d": 0, "1.5d": 0, "999999999d": 0, "500ms": 0,
	} {
		got, ok := parseTime(in)
		if got != want || ok != (want != 0) {
			t.Errorf("%q: %v, %v; want %v", in, got, ok, want)
		}
	}
}

// outbound is a server on this host's own address, which is not loopback, so
// connections to it count as leaving the host. It passes on each Authorization header.
func outbound(t *testing.T, http2 bool) (ip, port, ca string, sent chan string) {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() && n.IP.To4() != nil {
			ip = n.IP.String()
		}
	}
	if ip == "" {
		t.Fatal("this host has only loopback addresses")
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	valid := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	root, leaf := valid, valid
	root.IsCA, root.BasicConstraintsValid, root.KeyUsage = true, true, x509.KeyUsageCertSign
	root.Subject.CommonName = "whouses test CA"
	leaf.IPAddresses = []net.IP{net.ParseIP(ip)}
	rootDER, err1 := x509.CreateCertificate(rand.Reader, &root, &root, &caKey.PublicKey, caKey)
	leafDER, err2 := x509.CreateCertificate(rand.Reader, &leaf, &root, &leafKey.PublicKey, caKey)
	ca = filepath.Join(t.TempDir(), "ca.der")
	l, err3 := net.Listen("tcp4", ip+":0")
	if err := errors.Join(err1, err2, err3, os.WriteFile(ca, rootDER, 0o600)); err != nil {
		t.Fatal(err)
	}
	sent = make(chan string, 100)
	s := &httptest.Server{Listener: l, EnableHTTP2: http2, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent <- r.Header.Get("Authorization")
		time.Sleep(200 * time.Millisecond)
	})}}
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return ip, port, ca, sent
}

func (w *watching) stopJSON(t *testing.T) report.Report {
	t.Helper()
	r := w.stop()
	var got report.Report
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatalf("exit %d, %v", r.code, err)
	}
	return got
}

func blindReason(r report.Report, pid int) (reasons []string) {
	for _, g := range r.Blind {
		for _, p := range g.Processes {
			if p.PID == pid {
				reasons = append(reasons, g.Reason)
			}
		}
	}
	return reasons
}

func TestReadableClientIsNotBlind(t *testing.T) {
	key := live(t)
	ip, port, _, _ := outbound(t, false)
	py := start(t, nil, "python3", "-c", pythonGet, "https://"+ip+":"+port)
	curl := start(t, nil, "curl", "-sk", "--http1.1", "-K", "-", "https://"+ip+":"+port)
	node := start(t, nil, "/usr/local/bin/node", "-e", nodeGet, "https://"+ip+":"+port)
	w := check(t, key, "--watch", "1h", "--json")
	py.send(t, key)
	curl.send(t, curlConfig(key))
	node.send(t, key)
	r := w.stopJSON(t)
	for name, c := range map[string]*client{"python": py, "curl": curl, "node": node} {
		if got := blindReason(r, c.cmd.Process.Pid); got != nil {
			t.Errorf("%s is blind: %v", name, got)
		}
	}
	if len(r.Sending) != 3 {
		t.Errorf("%d workloads sending, want 3", len(r.Sending))
	}
}

func TestRustlsClientIsBlind(t *testing.T) {
	key := live(t)
	ip, port, ca, sent := outbound(t, false)
	w := check(t, key, "--watch", "1h")
	cmd := exec.Command("rustls-client", ip, port, ca)
	cmd.Stdin = strings.NewReader(key)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if <-sent != "Bearer "+key {
		t.Fatal("the client did not send the key, so this test proves nothing")
	}
	r := w.stop()
	want(t, r, 12, "BLIND", "rustls-client", "unsupported-tls", "INCONCLUSIVE")
	if strings.Contains(r.stdout, "SENDING") {
		t.Error("claims to have read rustls")
	}
}

const nodeHTTP2 = `
const session = require("http2").connect(process.argv[1], {rejectUnauthorized: false});
session.on("connect", () => console.log("up"));
const lines = require("readline").createInterface({input: process.stdin});
let key;
lines.on("line", l => {
  key = key || l;
  const r = session.request({":path": "/", authorization: "Bearer " + key});
  r.on("close", () => console.log("sent")); r.resume(); r.end();
}).on("close", () => session.close());
`

func TestCheckFindsHTTP2OverOpenSSL(t *testing.T) {
	key := live(t)
	ip, port, _, sent := outbound(t, true)
	cl := start(t, nil, "curl", "-sk", "--http2", "-K", "-", "https://"+ip+":"+port)
	w := check(t, key, "--watch", "1h", "--json")
	cl.send(t, curlConfig(key))
	if <-sent != "Bearer "+key {
		t.Fatal("the key was not sent")
	}
	r := w.stopJSON(t)
	if len(r.Sending) != 1 || r.Sending[0].Workload.Name != "/usr/bin/curl uid 0" || r.Sending[0].Hosts[ip+":"+port] == 0 {
		t.Errorf("sending: %+v", r.Sending)
	}
	if got := blindReason(r, cl.cmd.Process.Pid); got != nil {
		t.Errorf("blind: %v", got)
	}
}

func TestHTTP2RequestWithTooManyHeadersIsBlind(t *testing.T) {
	key := live(t)
	ip, port, _, sent := outbound(t, true)
	cl := start(t, nil, "curl", "-sk", "--http2", "-K", "-", "https://"+ip+":"+port)
	w := check(t, key, "--watch", "1h", "--json")
	cl.send(t, strings.Repeat("header = \"X-Filler: some-long-value\"\n", 70)+curlConfig(key))
	if <-sent != "Bearer "+key {
		t.Fatal("the key was not sent")
	}
	r := w.stopJSON(t)
	if got := blindReason(r, cl.cmd.Process.Pid); !slices.Contains(got, "truncated") {
		t.Errorf("blind: %v; want truncated", got)
	}
}

func TestCheckFindsNodeHTTP2AttachedAfterTheFirstRequest(t *testing.T) {
	key := live(t)
	ip, port, _, sent := outbound(t, true)
	cmd := exec.Command("/usr/local/bin/node", "-e", nodeHTTP2, "https://"+ip+":"+port)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	lines := bufio.NewScanner(stdout)
	lines.Scan() // connected
	io.WriteString(stdin, key+"\n")
	lines.Scan() // the first request is done
	<-sent
	w := check(t, key, "--watch", "1h", "--json")
	io.WriteString(stdin, "again\n")
	lines.Scan()
	stdin.Close()
	cmd.Wait()
	if <-sent != "Bearer "+key {
		t.Fatal("the key was not sent again")
	}
	r := w.stopJSON(t)
	if len(r.Sending) != 1 || blindReason(r, cmd.Process.Pid) != nil {
		t.Errorf("sending %+v, blind %+v", r.Sending, r.Blind)
	}
}

// Some programs bring their own HTTP/2 code, whose headers no probe sees.
func TestOtherHTTP2OverOpenSSLIsBlind(t *testing.T) {
	key := live(t)
	ip, port, _, _ := outbound(t, false)
	cl := start(t, nil, "python3", "-c", pythonSocket+`
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); time.sleep(0.2)`, "https://"+ip+":"+port)
	w := check(t, key, "--watch", "1h", "--json")
	cl.send(t, key)
	if got := blindReason(w.stopJSON(t), cl.cmd.Process.Pid); len(got) != 1 || got[0] != "http2-unread" {
		t.Errorf("blind for %v, want http2-unread", got)
	}
}

func TestQUICAndPlainTrafficAreBlind(t *testing.T) {
	key := live(t)
	ip, port, _, _ := outbound(t, false)
	w := check(t, key, "--watch", "1h", "--json")
	script := `
import socket, sys, time
if sys.argv[1] == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", (sys.argv[2], 443))
else:
    s = socket.create_connection((sys.argv[2], int(sys.argv[3]))); s.sendall(b"GET / HTTP/1.1\r\n\r\n")
time.sleep(0.3)`
	pids := map[string]int{}
	for _, how := range []string{"udp", "tcp"} {
		cmd := exec.Command("python3", "-c", script, how, ip, port)
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		pids[how] = cmd.Process.Pid
	}
	r := w.stopJSON(t)
	for how, reason := range map[string]string{"udp": "quic", "tcp": "unsupported-tls"} {
		if got := blindReason(r, pids[how]); len(got) != 1 || got[0] != reason {
			t.Errorf("%s: blind for %v, want %s", how, got, reason)
		}
	}
}

func TestConnectionFromBeforeTheWatchIsBlindUntilRead(t *testing.T) {
	key := live(t)
	ip, port, _, _ := outbound(t, false)
	script := pythonSocket + `
if sys.argv[2] == "use":
    s.sendall(b"GET / HTTP/1.1\r\nHost: h\r\nX: " + key + b"\r\n\r\n"); s.recv(100)
time.sleep(0.2)`
	script = strings.Replace(script, "key = sys.stdin.readline().strip().encode()\n", "", 1)
	script = strings.Replace(script, "if sys.argv[2]", "print('up', flush=True); key = sys.stdin.readline().strip().encode()\nif sys.argv[2]", 1)
	clients := map[string]*client{}
	for _, how := range []string{"use", "idle"} {
		c := exec.Command("python3", "-c", script, "https://"+ip+":"+port, how)
		out, _ := c.StdoutPipe()
		in, _ := c.StdinPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill() })
		out.Read(make([]byte, 8)) // connected
		clients[how] = &client{cmd: c, stdin: in, out: &bytes.Buffer{}}
	}
	w := check(t, key, "--watch", "1h", "--json")
	for _, c := range clients {
		c.send(t, key)
	}
	r := w.stopJSON(t)
	if got := blindReason(r, clients["use"].cmd.Process.Pid); got != nil {
		t.Errorf("a connection that was read is blind: %v", got)
	}
	if got := blindReason(r, clients["idle"].cmd.Process.Pid); len(got) != 1 || got[0] != "existing-connection" {
		t.Errorf("idle connection: blind for %v, want existing-connection", got)
	}
}

func TestOverflowIsBlind(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", pythonSocket+`
s.sendall(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 16000000\r\n\r\n")
for _ in range(1000): s.sendall(b"x" * 16000)`, url)
	w := check(t, key, "--watch", "1h")
	w.cmd.Process.Signal(syscall.SIGSTOP) // nothing empties the ring buffer now
	cl.send(t, key)
	w.cmd.Process.Signal(syscall.SIGCONT)
	want(t, w.stop(), 12, "BLIND", "dropped", "INCONCLUSIVE")
}

func TestKilledWatchResumesWithAGap(t *testing.T) {
	key := live(t)
	w := check(t, key, "--watch", "1h")
	w.cmd.Process.Kill()
	w.wait()
	w = check(t, key, "--watch", "1h")
	want(t, w.stop(), 12, "resuming", "not watching for", "INCONCLUSIVE")
	// Ctrl-C ends the watch for good, so the next one starts fresh.
	r := check(t, key, "--watch", "1s").wait()
	if strings.Contains(r.stdout+r.stderr, "resuming") || strings.Contains(r.stdout, "not watching for") {
		t.Error("resumed a finished watch")
	}
}

func TestTerminatedWatchKeepsWhatItSaw(t *testing.T) {
	key, url := live(t), server(t)
	cl := start(t, nil, "python3", "-c", pythonGet, url)
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	w.cmd.Process.Signal(syscall.SIGTERM) // as systemd does at shutdown
	want(t, w.wait(), 10, "SENDING")
	want(t, check(t, key, "--watch", "1h").stop(), 10, "SENDING", "x1\n", "not watching for")
}

func TestAcceptedProgramIsListedAndNoLongerBlind(t *testing.T) {
	key := live(t)
	ip, port, ca, _ := outbound(t, false)
	w := check(t, key, "--watch", "1h", "--accept-blind", "/usr/local/bin/rustls-client uid 0", "--json")
	cmd := exec.Command("rustls-client", ip, port, ca)
	cmd.Stdin = strings.NewReader(key)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	r := w.stopJSON(t)
	// Other tests run the same client, so look for this process.
	accepted := blindReason(report.Report{Blind: r.Accepted}, cmd.Process.Pid)
	if len(accepted) != 1 || blindReason(r, cmd.Process.Pid) != nil {
		t.Errorf("accepted %+v, blind %+v", r.Accepted, r.Blind)
	}
}

func TestCheckFindsGoSenders(t *testing.T) {
	for _, c := range []struct{ program, proto string }{
		{"goclient", "h1"}, {"goclient", "h2"},
		{"goclient-stripped", "h1"}, {"goclient-stripped", "h2"},
		{"goclient-pie", "h2"}, {"goclient-cgo", "h2"}, {"goclient-cgo-pie", "h2"},
		{"goclient-go1.22", "h1"}, {"goclient-go1.22", "h2"},
		{"goxnet", "h2"},
	} {
		t.Run(c.program+" "+c.proto, func(t *testing.T) {
			key := live(t)
			ip, port, _, _ := outbound(t, c.proto == "h2")
			args := []string{"get", c.proto, "https://" + ip + ":" + port}
			if c.program == "goxnet" {
				args = args[2:]
			}
			cl := start(t, nil, c.program, args...)
			w := check(t, key, "--watch", "1h", "--json")
			cl.send(t, key)
			r := w.stopJSON(t)
			if len(r.Sending) != 1 || r.Sending[0].Processes[0].PID != cl.cmd.Process.Pid || r.Sending[0].Hosts[ip+":"+port] == 0 {
				t.Errorf("sending: %+v", r.Sending)
			}
			if got := blindReason(r, cl.cmd.Process.Pid); got != nil {
				t.Errorf("blind: %v", got)
			}
		})
	}
}

// A client's encoder can get the address of one that a server has freed.
func TestClientAfterAServerAtTheSameAddress(t *testing.T) {
	key := live(t)
	cl := start(t, nil, "goxnet", "reuse")
	w := check(t, key, "--watch", "1h", "--json")
	cl.send(t, key)
	r := w.stopJSON(t)
	if len(r.Sending) != 1 || r.Sending[0].Hosts["reused.test"] != 1 {
		t.Errorf("sending: %+v", r.Sending)
	}
}

// After the first request HPACK sends only a table reference in place of the key.
func TestCheckFindsGoHTTP2AttachedAfterTheFirstRequest(t *testing.T) {
	key := live(t)
	ip, port, _, sent := outbound(t, true)
	cmd := exec.Command("goclient-stripped", "twice", "h2", "https://"+ip+":"+port)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	io.WriteString(stdin, key+"\n")
	stdout.Read(make([]byte, 16)) // the first request is done
	<-sent
	w := check(t, key, "--watch", "1h", "--json")
	io.WriteString(stdin, "\n")
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if <-sent != "Bearer "+key {
		t.Fatal("the key was not sent again")
	}
	r := w.stopJSON(t)
	if len(r.Sending) != 1 || blindReason(r, cmd.Process.Pid) != nil {
		t.Errorf("sending %+v, blind %+v", r.Sending, r.Blind)
	}
}

func TestOldGoIsBlind(t *testing.T) {
	key := live(t)
	ip, port, _, sent := outbound(t, false)
	cl := start(t, nil, "goclient-go1.16", "get", "h1", "https://"+ip+":"+port)
	w := check(t, key, "--watch", "1h")
	cl.send(t, key)
	if <-sent != "Bearer "+key {
		t.Fatal("the key was not sent")
	}
	want(t, w.stop(), 12, "BLIND", "goclient-go1.16", "unsupported-tls")
}

func TestServerThatRepliesWithTheKeyIsNotSending(t *testing.T) {
	for _, proto := range []string{"h1", "h2"} {
		t.Run(proto, func(t *testing.T) {
			key := live(t)
			cmd := exec.Command("goclient", "serve", proto, "127.0.0.1")
			stdin, _ := cmd.StdinPipe()
			stdout, _ := cmd.StdoutPipe()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cmd.Process.Kill() })
			io.WriteString(stdin, key+"\n")
			url, _ := bufio.NewReader(stdout).ReadString('\n')
			w := check(t, key, "--watch", "1h")
			flag := map[string]string{"h1": "--http1.1", "h2": "--http2"}[proto]
			body, err := exec.Command("curl", "-sk", flag, strings.TrimSpace(url)).Output()
			if err != nil || string(body) != key {
				t.Fatalf("the server did not reply with the key: %v", err)
			}
			if r := w.stop(); strings.Contains(r.stdout, "SENDING") {
				t.Errorf("a reply was counted as sending:\n%s", r.stdout)
			}
		})
	}
}

func keyFile(t *testing.T, key string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func rotate(t *testing.T, oldKey, newKey string, args ...string) *watching {
	t.Helper()
	return watchWith(t, "", append([]string{"rotate", "--old-key-file", keyFile(t, oldKey), "--new-key-file", keyFile(t, newKey), "--watch", "1h"}, args...)...)
}

func (w *watching) states(t *testing.T) (map[string]report.State, report.Rotation) {
	t.Helper()
	res := w.stop()
	var r report.Rotation
	if err := json.Unmarshal([]byte(res.stdout), &r); err != nil {
		t.Fatalf("exit %d, %v", res.code, err)
	}
	states := map[string]report.State{}
	for _, x := range r.Workloads {
		states[filepath.Base(strings.TrimSuffix(x.Workload.Name, " uid 0"))] = x.State
	}
	return states, r
}

func TestRotateShowsWhoHasMoved(t *testing.T) {
	oldKey, next := live(t), newKey()
	ip, port, _, _ := outbound(t, true)
	url := "https://" + ip + ":" + port
	hold(t, "K="+oldKey) // a shell that sends nothing
	onlyOld := start(t, nil, "curl", "-sk", "--http2", "-K", "-", url)
	onlyNew := start(t, nil, "/usr/local/bin/node", "-e", nodeGet, url)
	goOld, goNew := start(t, nil, "goclient", "get", "h2", url), start(t, nil, "goclient", "get", "h2", url)
	pyNew, pyOld := start(t, nil, "python3", "-c", pythonGet, url), start(t, nil, "python3", "-c", pythonGet, url)

	w := rotate(t, oldKey, next, "--settle", "2s", "--json")
	onlyOld.send(t, curlConfig(oldKey))
	goOld.send(t, oldKey)
	time.Sleep(3 * time.Second)
	onlyNew.send(t, next)
	goNew.send(t, next)
	pyNew.send(t, next)
	pyOld.send(t, oldKey)

	got, r := w.states(t)
	for program, want := range map[string]report.State{
		"curl": report.Old, "goclient": report.Switched, "node": report.Switched, "python3.11": report.Mixed,
	} {
		if got[program] != want {
			t.Errorf("%s is %q, want %s", program, got[program], want)
		}
	}
	unseen := 0
	for _, x := range r.Workloads {
		if x.State == report.Unseen && len(x.Old.Held) == 1 && x.Old.Held[0] == "environ:K" {
			unseen++
		}
	}
	if unseen != 1 || r.Verdict != report.NotSafe {
		t.Errorf("%d unseen holders of the old key, verdict %s: %+v", unseen, r.Verdict, r.Workloads)
	}
}

func TestRotateResumes(t *testing.T) {
	oldKey, next := live(t), newKey()
	url := server(t)
	cl := start(t, nil, "python3", "-c", pythonGet, url)
	oldFile, newFile := keyFile(t, oldKey), keyFile(t, next)
	args := []string{"rotate", "--old-key-file", oldFile, "--new-key-file", newFile, "--watch", "1h"}
	w := watchWith(t, "", args...)
	cl.send(t, oldKey)
	w.cmd.Process.Signal(syscall.SIGTERM)
	want(t, w.wait(), 10, "OLD", "python3")
	want(t, watchWith(t, "", args...).stop(), 10, "OLD", "python3", "resuming", "not watching for")
}

func TestRotateRejectsBadOptions(t *testing.T) {
	a, b := keyFile(t, key), keyFile(t, newKey())
	missing := "/nope/" + key
	for name, c := range map[string]struct {
		args []string
		say  string
	}{
		"no files":      {[]string{"--watch", "1h"}, "--old-key-file"},
		"no new key":    {[]string{"--watch", "1h", "--old-key-file", a}, "--new-key-file"},
		"no --watch":    {[]string{"--old-key-file", a, "--new-key-file", b}, "--watch"},
		"same key":      {[]string{"--watch", "1h", "--old-key-file", a, "--new-key-file", a}, "contains"},
		"longer key":    {[]string{"--watch", "1h", "--old-key-file", a, "--new-key-file", keyFile(t, key+"2")}, "contains"},
		"key as a path": {[]string{"--watch", "1h", "--old-key-file", missing, "--new-key-file", b}, "old key"},
		"bad --settle":  {[]string{"--watch", "1h", "--old-key-file", a, "--new-key-file", b, "--settle", "soon"}, "--settle"},
		"signing":       {[]string{"--watch", "1h", "--old-key-file", a, "--new-key-file", b, "--kind", "signing"}, "never sent"},
		"stdin":         {[]string{"--watch", "1h", "--old-key-file", a, "--new-key-file", b, "--key-stdin"}, "unknown flag"},
	} {
		r := cli(t, "", nil, append(append([]string{"rotate"}, c.args...), "--state-dir", stateDir(t))...)
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, c.say) || findLeak([]byte(r.stderr)) != "" {
			t.Errorf("%s: exit %d, %d bytes of stderr; want exit 1 mentioning %q and not the key", name, r.code, len(r.stderr), c.say)
		}
	}
}

// capabilities returns the names' bits of a set in /proc/<pid>/status.
func capabilities(t *testing.T, pid int, set string) uint64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(b), set+":\t")
	var mask uint64
	if _, err := fmt.Sscanf(rest, "%x", &mask); err != nil {
		t.Fatal(err)
	}
	return mask
}

func TestCheckKeepsOnlyThePrivilegesItNeeds(t *testing.T) {
	key := live(t)
	// CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE, CAP_PERFMON, CAP_BPF and CAP_CHECKPOINT_RESTORE
	need := uint64(1<<2 | 1<<19 | 1<<38 | 1<<39 | 1<<40)
	if tlsprobe.NeedsAdmin() {
		need |= 1 << 21
	}
	url := server(t)
	cl := start(t, nil, "python3", "-c", pythonGet, url)
	w := check(t, key, "--watch", "1h")
	for _, set := range []string{"CapPrm", "CapEff", "CapBnd"} {
		if got := capabilities(t, w.cmd.Process.Pid, set); got != need {
			t.Errorf("%s: %x, want %x", set, got, need)
		}
	}
	cl.send(t, key)
	want(t, w.stop(), 10, "SENDING")
	w = check(t, key, "--watch", "1h", "--keep-privileges")
	if got, own := capabilities(t, w.cmd.Process.Pid, "CapEff"), capabilities(t, os.Getpid(), "CapEff"); got != own {
		t.Errorf("--keep-privileges: %x, want %x", got, own)
	}
	w.stop()
}

// Without CAP_SYS_PTRACE, reading another process takes at least its capabilities.
func TestScanWithoutPtraceStillReadsItsEquals(t *testing.T) {
	key := live(t)
	limited := []string{"--bounding-set=-sys_ptrace"}
	holder := exec.Command("setpriv", append(limited, "sleep", "60")...)
	holder.Env = []string{"K=" + key}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { holder.Process.Kill(); holder.Wait() })
	time.Sleep(200 * time.Millisecond) // until setpriv has become sleep
	scan := exec.Command("setpriv", append(limited, os.Args[0], "scan", "--key-stdin", "--state-dir", stateDir(t))...)
	scan.Env, scan.Stdin = []string{asCLI + "=1"}, strings.NewReader(key)
	out, _ := scan.CombinedOutput()
	record(out, nil)
	if !strings.Contains(string(out), "environ:K") {
		t.Errorf("the holder was not found:\n%s", out)
	}
}
