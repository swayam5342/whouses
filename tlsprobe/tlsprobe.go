//go:build linux && (amd64 || arm64)

package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go tool bpf2go -tags linux -target amd64,arm64 probe probe.c -- -O2 -Wall -Werror -I/usr/include/x86_64-linux-gnu

const (
	rescanEvery = 10 * time.Second
	tickEvery   = time.Second
	headerSize  = 56
	kindExec    = 1
	nsPerTick   = 10_000_000 // /proc counts in 1/100 s on amd64 and arm64
)

// A new process maps its libraries shortly after exec, so look more than once.
var retryAfter = []time.Duration{100 * time.Millisecond, time.Second}

// Probe watches every process on the host until Stop.
type Probe struct {
	objs    probeObjects
	reader  *ringbuf.Reader
	exec    link.Link
	handler Handler
	failed  chan error
	quit    chan struct{}
	execs   chan int
	hooked  atomic.Int64
	missed  atomic.Int64

	discovery, reading sync.WaitGroup

	// Used by one goroutine at a time.
	seen  map[fileID]bool
	links []link.Link
	lost  uint64
}

// fileID includes times and size, because container storage reuses device and inode numbers.
type fileID struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
}

// Start hooks the processes that are already running, then follows new ones.
// It calls h from one goroutine until Stop returns.
func Start(h Handler) (*Probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise the locked memory limit: %w", err)
	}
	p := &Probe{
		handler: h, failed: make(chan error, 1), quit: make(chan struct{}),
		execs: make(chan int, 4096), seen: map[fileID]bool{},
	}
	if err := p.load(); err != nil {
		p.close()
		return nil, err
	}
	p.reading.Go(p.read)
	if err := p.inspectAll(); err != nil {
		p.Stop()
		return nil, err
	}
	p.discovery.Go(p.discover)
	return p, nil
}

func (p *Probe) load() error {
	spec, err := loadProbe()
	if err != nil {
		return err
	}
	ns, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return err
	}
	if err := spec.Variables["pidns_inum"].Set(uint32(ns.Sys().(*syscall.Stat_t).Ino)); err != nil {
		return err
	}
	if err := spec.LoadAndAssign(&p.objs, nil); err != nil {
		return fmt.Errorf("load BPF programs (this needs root and Linux 5.15 or later with BTF): %w", err)
	}
	if p.reader, err = ringbuf.NewReader(p.objs.Events); err != nil {
		return err
	}
	p.exec, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_exec", Program: p.objs.ProcessExec})
	if err != nil {
		return fmt.Errorf("watch for new processes: %w", err)
	}
	return nil
}

// Failed receives an error if the probe stops working before Stop.
func (p *Probe) Failed() <-chan error { return p.failed }

// Hooked is the number of files hooked, and Missed the number that should have been but failed.
func (p *Probe) Hooked() int { return int(p.hooked.Load()) }
func (p *Probe) Missed() int { return int(p.missed.Load()) }

// Stop detaches everything and hands the events already captured to the Handler.
func (p *Probe) Stop() {
	close(p.quit)
	p.discovery.Wait()
	for _, l := range p.links {
		l.Close()
	}
	p.exec.Close()
	p.reader.Flush()
	p.reading.Wait()
	p.close()
}

func (p *Probe) close() {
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
	u32, u64 := binary.NativeEndian.Uint32, binary.NativeEndian.Uint64
	if len(b) < headerSize {
		return
	}
	pid := u32(b[4:])
	if u32(b) == kindExec {
		if pid != 0 {
			p.enqueue(int(pid))
			for _, d := range retryAfter {
				time.AfterFunc(d, func() { p.enqueue(int(pid)) })
			}
		}
		return
	}
	n := int(u32(b[28:]))
	if n > len(b)-headerSize {
		return
	}
	comm, _, _ := bytes.Cut(b[36:52], []byte{0})
	p.handler.Handle(&Event{
		Time: now, PID: pid, Start: u64(b[8:]) / nsPerTick, Comm: string(comm), Conn: u64(b[16:]),
		Offset: u32(b[24:]), Truncated: u32(b[32:]) != 0, Data: b[headerSize : headerSize+n],
	})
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
	p.handler.Tick(now, total-p.lost)
	p.lost = total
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
var libssl = regexp.MustCompile(`^libssl(-[^/]*)?\.so`)

// inspect hooks the OpenSSL that a process uses. It opens files through /proc
// links that lead to the exact inode in use, which works in containers and after
// an upgrade has deleted the file.
func (p *Probe) inspect(pid int) {
	p.hook(fmt.Sprintf("/proc/%d/exe", pid), false)

	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		p.countUnlessGone(err)
		return
	}
	for line := range strings.Lines(string(maps)) {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.Contains(f[1], "x") || !libssl.MatchString(path.Base(f[5])) {
			continue
		}
		var from, to uint64
		if _, err := fmt.Sscanf(f[0], "%x-%x", &from, &to); err == nil {
			p.hook(fmt.Sprintf("/proc/%d/map_files/%x-%x", pid, from, to), true)
		}
	}
}

// hook attaches to a file once, however many processes use it.
// shortcut: hooks stay until Stop and keep removed container layers on disk until
// then; detach unused files if that matters on hosts with many short-lived images.
func (p *Probe) hook(name string, isLibssl bool) {
	f, err := os.Open(name)
	if err != nil {
		p.countUnlessGone(err)
		return
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		p.missed.Add(1)
		return
	}
	id := fileID{uint64(st.Dev), st.Ino, st.Size, st.Mtim, st.Ctim}
	if p.seen[id] {
		return
	}
	p.seen[id] = true

	exe, err := link.OpenExecutable(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		p.missed.Add(1)
		return
	}
	opts := &link.UprobeOptions{Cookie: uint64(len(p.seen))}
	attach := func(symbol string, prog *ebpf.Program) error {
		l, err := exe.Uprobe(symbol, prog, opts)
		if err == nil {
			p.links = append(p.links, l)
		}
		return err
	}
	err = attach("SSL_write", p.objs.SslWrite)
	// ErrNotSupported means the symbol is only imported, so the library is hooked instead.
	if !isLibssl && (errors.Is(err, link.ErrNoSymbol) || errors.Is(err, link.ErrNotSupported)) {
		return
	}
	// SSL_write_ex2 is left alone: SSL_write_ex may call it, and both would count.
	// SSL_write_ex is missing before OpenSSL 1.1.1.
	if exErr := attach("SSL_write_ex", p.objs.SslWriteEx); !errors.Is(exErr, link.ErrNoSymbol) {
		err = errors.Join(err, exErr)
	}
	if err != nil {
		p.missed.Add(1)
		return
	}
	p.hooked.Add(1)
}

func (p *Probe) countUnlessGone(err error) {
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ESRCH) {
		p.missed.Add(1)
	}
}
