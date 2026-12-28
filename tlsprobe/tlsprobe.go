//go:build linux && (amd64 || arm64)

package tlsprobe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go tool bpf2go -tags linux -target amd64,arm64 probe probe.c -- -O2 -Wall -Werror -I/usr/include/x86_64-linux-gnu

const (
	rescanEvery = 10 * time.Second
	tickEvery   = time.Second
	headerSize  = 72
	connectSize = headerSize + 24
	problemSize = 16
	nsPerTick   = 10_000_000 // /proc counts in 1/100 s on amd64 and arm64
)

const (
	kindWrite = iota
	kindExec
	kindClient
	kindConnect
	kindGoWrite
	kindField
	kindNGHTTP2
)

var problemNames = []string{"dropped", "read-failed", "quic", "truncated"}

// A new process maps its libraries shortly after exec, so look more than once.
var retryAfter = []time.Duration{100 * time.Millisecond, time.Second}

// Probe watches every process on the host until Stop.
type Probe struct {
	objs    probeObjects
	multi   bool // hook through uprobe_multi links
	reader  *ringbuf.Reader
	kernel  []link.Link
	handler Handler
	failed  chan error
	quit    chan struct{}
	execs   chan int
	hooked  atomic.Int64
	missed  atomic.Int64

	discovery, reading sync.WaitGroup

	// Used by one goroutine at a time.
	seen     map[fileID][]Use // without PIDs
	note     func(Use)        // for Survey; otherwise nil
	links    []link.Link
	lost     uint64
	reported map[[problemSize]byte]bool
}

// fileID includes times and size, because container storage reuses device and inode numbers.
type fileID struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
}

// NeedsAdmin reports whether hooking programs takes CAP_SYS_ADMIN. Linux 6.6 added
// a way that makes do with CAP_BPF and CAP_PERFMON.
func NeedsAdmin() bool { return features.HaveBPFLinkUprobeMulti() != nil }

// Start hooks the processes that are already running, then follows new ones.
// It calls h from one goroutine until Stop returns. The kernel passes on an HTTP/2
// header value only if it contains one of values, which have at least 12 bytes
// each. The exception is :authority. Of :method it passes on the name alone.
func Start(h Handler, values [][]byte) (*Probe, error) { return start(h, values, !NeedsAdmin()) }

// Use is TLS code in a running process.
type Use struct {
	PID   int
	Stack string // which library
	Err   error  // why it is not hooked; nil if it is
}

const (
	stackOpenSSL = "OpenSSL"
	stackNGHTTP2 = "nghttp2, for HTTP/2 over OpenSSL"
	stackGo      = "Go"
	stackUnknown = "unknown"
)

var errUnsupported = errors.New("not supported")

// Survey attaches every probe for a moment and returns the TLS code that it
// recognised. Nothing that the probes capture is read.
func Survey() ([]Use, error) {
	var nothing [32]byte
	rand.Read(nothing[:]) // no header value contains this
	p, err := prepare(nil, [][]byte{nothing[:]}, !NeedsAdmin())
	if err != nil {
		return nil, err
	}
	defer p.Stop()
	var uses []Use
	known := map[string]bool{}
	p.note = func(u Use) {
		// A program can contain a library and also load it.
		if id := fmt.Sprint(u); !known[id] {
			known[id] = true
			uses = append(uses, u)
		}
	}
	if err := p.inspectAll(); err != nil {
		return nil, err
	}
	return uses, p.followConnections()
}

func start(h Handler, values [][]byte, multi bool) (*Probe, error) {
	p, err := prepare(h, values, multi)
	if err != nil {
		return nil, err
	}
	p.reading.Go(p.read)
	if err := p.inspectAll(); err != nil {
		p.Stop()
		return nil, err
	}
	// Last, so that a connection is not reported while its process still lacks hooks.
	if err := p.followConnections(); err != nil {
		p.Stop()
		return nil, err
	}
	p.discovery.Go(p.discover)
	return p, nil
}

// prepare loads the programs without hooking anything yet.
func prepare(h Handler, values [][]byte, multi bool) (*Probe, error) {
	f, err := newFilter(values)
	if err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("prepare to load BPF programs (this needs root): %w", err)
	}
	p := &Probe{
		multi: multi, handler: h, failed: make(chan error, 1), quit: make(chan struct{}),
		execs: make(chan int, 4096), seen: map[fileID][]Use{}, reported: map[[problemSize]byte]bool{},
	}
	if err := p.load(f); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (p *Probe) load(f *filter) error {
	spec, err := loadProbe()
	if err != nil {
		return err
	}
	ns, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return err
	}
	for name, value := range map[string]any{
		"pidns_inum": uint32(ns.Sys().(*syscall.Stat_t).Ino),
		"sip_key":    f.sipKey, "multiplier": f.multiplier, "leaving": f.leaving,
		"form_count": f.count, "forms": f.forms, "windows": f.windows,
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	for _, prog := range spec.Programs {
		if p.multi && strings.HasPrefix(prog.SectionName, "uprobe/") {
			prog.AttachType = ebpf.AttachTraceUprobeMulti
		}
	}
	if err := spec.LoadAndAssign(&p.objs, nil); err != nil {
		return fmt.Errorf("load BPF programs (this needs root and Linux 5.15 or later with BTF): %w", err)
	}
	if p.reader, err = ringbuf.NewReader(p.objs.Events); err != nil {
		return err
	}
	exec, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_exec", Program: p.objs.ProcessExec})
	if err != nil {
		return fmt.Errorf("watch for new processes: %w", err)
	}
	p.kernel = append(p.kernel, exec)
	return nil
}

func (p *Probe) followConnections() error {
	tcp, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "inet_sock_set_state", Program: p.objs.SocketState})
	if err != nil {
		return fmt.Errorf("watch outbound connections: %w", err)
	}
	p.kernel = append(p.kernel, tcp)
	for symbol, prog := range map[string]*ebpf.Program{"udp_sendmsg": p.objs.Udp4Send, "udpv6_sendmsg": p.objs.Udp6Send} {
		udp, err := link.Kprobe(symbol, prog, nil)
		if symbol == "udpv6_sendmsg" && errors.Is(err, fs.ErrNotExist) {
			continue // a kernel without IPv6
		}
		if err != nil {
			return fmt.Errorf("watch for QUIC: %w", err)
		}
		p.kernel = append(p.kernel, udp)
	}
	return nil
}

// Failed receives an error if the probe stops working before Stop.
func (p *Probe) Failed() <-chan error { return p.failed }

// Hooked is the number of programs and libraries hooked, and Missed the number that should have been but failed.
func (p *Probe) Hooked() int { return int(p.hooked.Load()) }
func (p *Probe) Missed() int { return int(p.missed.Load()) }

// Stop detaches everything and hands the events already captured to the Handler.
func (p *Probe) Stop() {
	close(p.quit)
	p.discovery.Wait()
	for _, l := range append(p.links, p.kernel...) {
		l.Close()
	}
	p.reader.Flush()
	p.reading.Wait()
	p.close()
}

func (p *Probe) close() {
	for _, l := range p.kernel {
		l.Close() // closing twice is harmless
	}
	if p.reader != nil {
		p.reader.Close()
	}
	p.objs.Close()
}

func (p *Probe) read() {
	var rec ringbuf.Record
	next := time.Now().Add(tickEvery)
	p.reader.SetDeadline(next)
	for {
		err := p.reader.ReadInto(&rec)
		now := time.Now()
		if err == nil {
			p.dispatch(rec.RawSample, now)
			clear(rec.RawSample) // also wipes what earlier events left beyond Len
		}
		if errors.Is(err, ringbuf.ErrFlushed) {
			p.tick(now)
			return
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			p.fail(fmt.Errorf("read events: %w", err))
			return
		}
		if !now.Before(next) {
			p.tick(now)
			next = now.Add(tickEvery)
			p.reader.SetDeadline(next)
		}
	}
}

func (p *Probe) dispatch(b []byte, now time.Time) {
	u16, u32, u64 := binary.NativeEndian.Uint16, binary.NativeEndian.Uint32, binary.NativeEndian.Uint64
	if len(b) < headerSize {
		return
	}
	from := origin(u64(b), u32(b[8:]), b[16:32])
	conn := u64(b[32:])
	switch kind := u32(b[40:]); kind {
	case kindWrite, kindGoWrite, kindField, kindNGHTTP2:
		source := map[uint32]Source{kindWrite: OpenSSL, kindGoWrite: GoTLS, kindField: GoHPACK, kindNGHTTP2: NGHTTP2}[kind]
		var name []byte
		if source.IsHeader() {
			name, _, _ = bytes.Cut(b[56:72], []byte{0})
		}
		if n := int(u32(b[48:])); n <= len(b)-headerSize {
			p.handler.Handle(&Event{
				Origin: from, Source: source, Name: name, Time: now, Conn: conn,
				Offset: u32(b[44:]), Truncated: u32(b[52:]) != 0, Data: b[headerSize : headerSize+n],
			})
		}
	case kindExec:
		if pid := int(from.PID); pid != 0 {
			p.enqueue(pid)
			for _, d := range retryAfter {
				time.AfterFunc(d, func() { p.enqueue(pid) })
			}
		}
	case kindClient:
		p.handler.Client(from, conn)
	case kindConnect:
		if len(b) >= connectSize {
			// By now it has loaded its TLS library, and has not finished the handshake.
			if from.PID != 0 {
				p.enqueue(int(from.PID))
			}
			ip := netip.AddrFrom16([16]byte(b[headerSize : headerSize+16])).Unmap()
			p.handler.Connect(from, u16(b[headerSize+18:]), netip.AddrPortFrom(ip, u16(b[headerSize+16:])))
		}
	}
}

func origin(start uint64, pid uint32, comm []byte) Origin {
	name, _, _ := bytes.Cut(comm, []byte{0})
	return Origin{PID: pid, Start: start / nsPerTick, Comm: string(name)}
}

// enqueue drops the PID when discovery is behind; the next rescan covers it.
func (p *Probe) enqueue(pid int) {
	select {
	case p.execs <- pid:
	default:
	}
}

func (p *Probe) tick(now time.Time) {
	var perCPU []uint64
	if err := p.objs.Lost.Lookup(uint32(0), &perCPU); err != nil {
		p.fail(fmt.Errorf("read the count of lost writes: %w", err))
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	if total < p.lost {
		total = p.lost
	}
	p.reportProblems()
	p.handler.Tick(now, total-p.lost)
	p.lost = total
}

func (p *Probe) reportProblems() {
	var key [problemSize]byte
	var comm [16]byte
	entries := p.objs.Problems.Iterate()
	for entries.Next(&key, &comm) {
		what := binary.NativeEndian.Uint32(key[12:])
		if p.reported[key] || int(what) >= len(problemNames) {
			continue
		}
		p.reported[key] = true
		p.handler.Problem(origin(binary.NativeEndian.Uint64(key[:]), binary.NativeEndian.Uint32(key[8:]), comm[:]), problemNames[what])
	}
	if err := entries.Err(); err != nil {
		p.fail(fmt.Errorf("read capture failures: %w", err))
	}
}

func (p *Probe) fail(err error) {
	select {
	case p.failed <- err:
	default:
	}
}

func (p *Probe) discover() {
	rescan := time.NewTicker(rescanEvery)
	defer rescan.Stop()
	for {
		select {
		case <-p.quit:
			return
		case pid := <-p.execs:
			p.inspect(pid)
		case <-rescan.C:
			if err := p.inspectAll(); err != nil {
				p.fail(err)
			}
		}
	}
}

func (p *Probe) inspectAll() error {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return fmt.Errorf("list processes: %w", err)
	}
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid != os.Getpid() {
			p.inspect(pid)
		}
	}
	return nil
}

// Python wheels bundle copies named like libssl-1e6df745.so.1.1. NSS's libssl3.so is something else.
var libraries = []struct {
	file  *regexp.Regexp
	kind  fileKind
	stack string
}{
	{regexp.MustCompile(`^libssl(-[^/]*)?\.so`), opensslLibrary, stackOpenSSL},
	{regexp.MustCompile(`^libnghttp2(-[^/]*)?\.so`), nghttp2Library, stackNGHTTP2},
	{regexp.MustCompile(`^libgnutls(-[^/]*)?\.so`), unsupported, "GnuTLS"},
	{regexp.MustCompile(`^libssl3\.so`), unsupported, "NSS"},
}

// inspect hooks the TLS code that a process uses. It opens files through /proc
// links that lead to the exact inode in use, which works in containers and after
// an upgrade has deleted the file.
func (p *Probe) inspect(pid int) {
	report := func(uses ...Use) {
		for _, u := range uses {
			if p.note != nil {
				u.PID = pid
				p.note(u)
			}
		}
	}
	report(p.hook(fmt.Sprintf("/proc/%d/exe", pid), program)...)

	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		report(p.unopened(err)...)
		return
	}
	for line := range strings.Lines(string(maps)) {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.Contains(f[1], "x") {
			continue
		}
		for _, l := range libraries {
			if !l.file.MatchString(path.Base(f[5])) {
				continue
			}
			var from, to uint64
			if l.kind == unsupported {
				report(Use{Stack: l.stack, Err: errUnsupported})
			} else if _, err := fmt.Sscanf(f[0], "%x-%x", &from, &to); err == nil {
				report(p.hook(fmt.Sprintf("/proc/%d/map_files/%x-%x", pid, from, to), l.kind)...)
			}
		}
	}
}

type fileKind int

const (
	program fileKind = iota // may contain any of the libraries
	opensslLibrary
	nghttp2Library
	unsupported
)

// hook attaches to a file once, however many processes use it, and returns the TLS code in it.
// shortcut: hooks stay until Stop and keep removed container layers on disk until
// then; detach unused files if that matters on hosts with many short-lived images.
func (p *Probe) hook(name string, kind fileKind) []Use {
	f, err := os.Open(name)
	if err != nil {
		return p.unopened(err)
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return p.miss(stackUnknown, err)
	}
	id := fileID{uint64(st.Dev), st.Ino, st.Size, st.Mtim, st.Ctim}
	uses, done := p.seen[id]
	if !done {
		p.seen[id] = nil // counts for the cookie
		uses = p.hookFile(f, kind, uint64(len(p.seen)))
		p.seen[id] = uses
	}
	return uses
}

func (p *Probe) hookFile(f *os.File, kind fileKind, cookie uint64) (uses []Use) {
	exe, err := link.OpenExecutable(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return p.miss(stackUnknown, err)
	}
	if kind == program {
		uses = p.hookGo(f, exe, cookie)
	}
	for _, l := range libraries {
		if l.kind == unsupported || kind != program && kind != l.kind {
			continue
		}
		err := p.hookLibrary(exe, l.kind, cookie)
		// ErrNotSupported means the symbol is only imported, so the library is hooked instead.
		if kind == program && (errors.Is(err, link.ErrNoSymbol) || errors.Is(err, link.ErrNotSupported)) {
			continue
		}
		if err != nil {
			uses = append(uses, p.miss(l.stack, err)...)
			continue
		}
		uses = append(uses, Use{Stack: l.stack})
	}
	if slices.ContainsFunc(uses, func(u Use) bool { return u.Err == nil }) {
		p.hooked.Add(1)
	}
	return uses
}

// hookLibrary attaches to the functions of one library. The first is in every
// version. Newer ones may be missing.
func (p *Probe) hookLibrary(exe *link.Executable, library fileKind, cookie uint64) error {
	type hook struct {
		symbol   string
		prog     *ebpf.Program
		optional bool
	}
	hooks := []hook{
		{"SSL_write", p.objs.SslWrite, false},
		// SSL_write_ex2 is left alone: SSL_write_ex may call it, and both would count.
		{"SSL_write_ex", p.objs.SslWriteEx, true},
		{"SSL_set_connect_state", p.objs.SslClient, false},
		{"SSL_set_accept_state", p.objs.SslServer, false},
	}
	if library == nghttp2Library {
		hooks = []hook{
			{"nghttp2_submit_request", p.objs.Nghttp2Request, false},
			{"nghttp2_submit_request2", p.objs.Nghttp2Request, true},
		}
	}
	for i, h := range hooks {
		err := p.attach(exe, h.symbol, 0, h.prog, cookie)
		if h.optional && errors.Is(err, link.ErrNoSymbol) {
			continue
		}
		if err != nil && i > 0 {
			// Not wrapped: with the first symbol present, this is not a file without the library.
			return fmt.Errorf("hook %s: %v", h.symbol, err)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// attach hooks a function by its symbol, or by its offset in the file.
func (p *Probe) attach(exe *link.Executable, symbol string, offset uint64, prog *ebpf.Program, cookie uint64) error {
	var l link.Link
	var err error
	if p.multi {
		opts := &link.UprobeMultiOptions{Cookies: []uint64{cookie}}
		var symbols []string
		if symbol != "" {
			symbols = []string{symbol}
		} else {
			opts.Addresses = []uint64{offset}
		}
		l, err = exe.UprobeMulti(symbols, prog, opts)
	} else {
		l, err = exe.Uprobe(symbol, prog, &link.UprobeOptions{Address: offset, Cookie: cookie})
	}
	if err != nil {
		return err
	}
	p.links = append(p.links, l)
	return nil
}

// hookGo hooks f if it is a Go program with TLS. One whose functions can't be
// found is not counted as missed, because its connections make it blind.
func (p *Probe) hookGo(f *os.File, exe *link.Executable, cookie uint64) []Use {
	found, err := findGo(f)
	if errors.Is(err, errOldGo) || errors.Is(err, errUnknownGo) {
		return []Use{{Stack: stackGo, Err: err}}
	}
	if err != nil || len(found[goWrite]) == 0 {
		return nil
	}
	for name, prog := range map[string]*ebpf.Program{
		goClient: p.objs.GoClient, goServer: p.objs.GoServer, goWrite: p.objs.GoWrite, goWriteField: p.objs.GoWriteField,
	} {
		for _, offset := range found[name] {
			if err := p.attach(exe, "", offset, prog, cookie); err != nil {
				return p.miss(stackGo, err)
			}
		}
	}
	return []Use{{Stack: stackGo}}
}

func (p *Probe) miss(stack string, err error) []Use {
	p.missed.Add(1)
	return []Use{{Stack: stack, Err: err}}
}

// unopened counts a file or process that could not be read, unless it is gone.
func (p *Probe) unopened(err error) []Use {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err // the path has the PID in it, which would split groups
	}
	return p.miss(stackUnknown, err)
}
