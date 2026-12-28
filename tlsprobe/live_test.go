//go:build linux && (amd64 || arm64)

package tlsprobe

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const asClient = "WHOUSES_TEST_AS_H2_CLIENT"

func TestMain(m *testing.M) {
	if os.Getenv(asClient) != "" {
		client()
		return
	}
	os.Exit(m.Run())
}

// client sends each line of stdin as a header of an HTTP/2 request to a server of its own.
func client() {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.EnableHTTP2 = true
	s.StartTLS()
	fmt.Println(s.URL)
	// Collecting garbage interrupts goroutines, which makes Go functions start again.
	go func() {
		for {
			runtime.GC()
		}
	}()
	for in := bufio.NewReader(os.Stdin); ; {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		req, _ := http.NewRequest("GET", s.URL, nil)
		req.Header.Set("X-Value", strings.TrimSpace(line))
		resp, err := s.Client().Do(req)
		if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != 200 {
			panic("the request failed")
		}
		resp.Body.Close()
	}
}

type seen struct {
	name string
	data []byte
}

// recorder keeps the header values that reach user space, by process.
type recorder struct {
	headers  map[uint32][]seen
	problems map[uint32][]string
}

func (r *recorder) Handle(ev *Event) {
	if ev.Source.IsHeader() {
		if ev.Offset > 0 {
			last := r.headers[ev.PID][len(r.headers[ev.PID])-1]
			r.headers[ev.PID][len(r.headers[ev.PID])-1].data = append(last.data, ev.Data...)
			return
		}
		r.headers[ev.PID] = append(r.headers[ev.PID], seen{string(ev.Name), bytes.Clone(ev.Data)})
	}
}
func (r *recorder) Client(Origin, uint64)                  {}
func (r *recorder) Connect(Origin, uint16, netip.AddrPort) {}
func (r *recorder) Tick(time.Time, uint64)                 {}
func (r *recorder) Problem(o Origin, what string) {
	r.problems[o.PID] = append(r.problems[o.PID], what)
}

func random() string {
	b := make([]byte, 20)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func TestOnlyMatchingHeaderValuesReachUserSpace(t *testing.T) {
	if os.Getenv("WHOUSES_TEST_BPF") == "" {
		t.Skip("attaches BPF probes; run it as root with WHOUSES_TEST_BPF=1 (see test/Dockerfile)")
	}
	t.Run("uprobe_multi", func(t *testing.T) { testOnlyMatching(t, true) })
	t.Run("perf events", func(t *testing.T) { testOnlyMatching(t, false) })
}

func testOnlyMatching(t *testing.T, multi bool) {
	if multi && NeedsAdmin() {
		t.Skip("this kernel has no uprobe_multi")
	}
	// The second value is long enough that only its end is hashed.
	key, long := random(), strings.Repeat(random(), 20)

	run := func(name string, args ...string) (*exec.Cmd, io.WriteCloser, *bufio.Reader) {
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), asClient+"=1")
		cmd.Stderr = os.Stderr
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill() })
		return cmd, in, bufio.NewReader(out)
	}
	match, matchIn, out := run(os.Args[0])
	url, _ := out.ReadString('\n')
	noise, noiseIn, out := run(os.Args[0])
	out.ReadString('\n')
	tooLong, tooLongIn, out := run(os.Args[0])
	out.ReadString('\n')
	curl, curlIn, _ := run("curl", "-sk", "--http2", "-K", "-", strings.TrimSpace(url))
	time.Sleep(300 * time.Millisecond) // until curl has loaded its libraries

	r := &recorder{map[uint32][]seen{}, map[uint32][]string{}}
	p, err := start(r, [][]byte{[]byte(key), []byte(long)}, multi)
	if err != nil {
		t.Fatal(err)
	}

	const limit = 36 << 10
	var matching []string
	for before := range 150 { // every position relative to the blocks that are searched
		matching = append(matching, strings.Repeat("x", before)+key+"tail")
	}
	matching = append(matching, key, "Bearer "+long, strings.Repeat("x", 5000)+long+"y", strings.Repeat("x", limit-len(key))+key)
	others := []string{
		random(), key[:len(key)-1], random()[:20] + key[20:], random()[:1] + "!" + key[2:],
		strings.Repeat(random(), 10), strings.Repeat(random(), 700), long[len(long)-200:], strings.Repeat("a", limit),
	}
	io.WriteString(curlIn, "header = \"x-value: "+random()+"\"\nheader = \"x-value: "+key+"\"\n")
	io.WriteString(noiseIn, strings.Join(others, "\n")+"\n")
	io.WriteString(tooLongIn, strings.Repeat("x", limit)+key+"\n")
	io.WriteString(matchIn, strings.Join(matching, "\n")+"\n")
	curlIn.Close()
	noiseIn.Close()
	tooLongIn.Close()
	err = curl.Wait() // before its server exits
	matchIn.Close()
	for _, cmd := range []*exec.Cmd{match, noise, tooLong} {
		if e := cmd.Wait(); e != nil {
			err = e
		}
	}
	p.Stop()
	if err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		cmd      *exec.Cmd
		requests int
		want     []string
	}{
		"matching": {match, len(matching), matching}, "others": {noise, len(others), nil},
		"too long": {tooLong, 1, nil}, "curl": {curl, 1, []string{key}},
	} {
		pid := uint32(c.cmd.Process.Pid)
		var got []string
		count := map[string]int{}
		for _, h := range r.headers[pid] {
			count[h.name]++
			switch h.name {
			case ":authority":
			case ":method":
				if len(h.data) > 0 {
					t.Errorf("%s: the method reached user space", name)
				}
			default:
				got = append(got, string(h.data))
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %d values reached user space, or not the right ones; want %d", name, len(got), len(c.want))
		}
		if count[":method"] != c.requests || count[":authority"] != c.requests {
			t.Errorf("%s: %v; want %d requests", name, count, c.requests)
		}
		if problems := r.problems[pid]; (name == "too long") != slices.Equal(problems, []string{"truncated"}) || name != "too long" && len(problems) > 0 {
			t.Errorf("%s: problems %v", name, problems)
		}
	}
}
