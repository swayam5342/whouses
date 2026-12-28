//go:build linux && (amd64 || arm64)

package tlsprobe

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"errors"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// Functions to hook. WriteField is matched by suffix, because net/http has its own copy.
const (
	goClient     = "crypto/tls.(*Conn).clientHandshake"
	goServer     = "crypto/tls.(*Conn).serverHandshake"
	goWrite      = "crypto/tls.(*Conn).Write"
	goWriteField = "golang.org/x/net/http2/hpack.(*Encoder).WriteField"
)

// maxShift is how much C code may come before Go's.
const maxShift = 1 << 20

var (
	errNotGo     = errors.New("not a Go program that uses TLS")
	errOldGo     = errors.New("built with Go before 1.17 (1.18 on arm64)")
	errUnknownGo = errors.New("its functions could not be located")
)

// findGo returns the file offsets at which to hook each function. It reads the table
// that Go keeps for stack traces, which stripping leaves in place.
func findGo(file io.ReaderAt) (map[string][]uint64, error) {
	f, err := elf.NewFile(file)
	if err != nil {
		return nil, err
	}
	text := f.Section(".text")
	i := slices.IndexFunc(f.Sections, func(s *elf.Section) bool { return strings.HasSuffix(s.Name, ".gopclntab") })
	if text == nil || i < 0 {
		return nil, errNotGo
	}
	info, err := buildinfo.Read(file)
	if err != nil {
		return nil, errNotGo
	}
	data, err := f.Sections[i].Data()
	if err != nil {
		return nil, err
	}
	table, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		return nil, err
	}

	names := map[uint64]string{}
	var hooks, sample []uint64
	for i, fn := range table.Funcs {
		for _, name := range []string{goClient, goServer, goWrite, goWriteField} {
			if fn.Name == name || name == goWriteField && strings.HasSuffix(fn.Name, "/"+name) {
				names[fn.Entry] = name
				hooks = append(hooks, fn.Entry)
			}
		}
		if i%(len(table.Funcs)/256+1) == 0 {
			sample = append(sample, fn.Entry)
		}
	}
	if len(hooks) == 0 {
		return nil, errNotGo
	}
	if !usesRegisters(info.GoVersion, runtime.GOARCH) {
		return nil, errOldGo
	}
	// The table holds offsets from the first Go function. That is the start of
	// .text only if no C code was linked in, and a stripped file doesn't say.
	read := func(addr uint64, b []byte) int {
		if addr < text.Addr {
			return 0
		}
		n, _ := text.ReadAt(b, int64(addr-text.Addr))
		return n
	}
	shift, ok := findShift(hooks, sample, maxShift, read)
	if !ok {
		return nil, errUnknownGo
	}
	found := map[string][]uint64{}
	var b [checkStack]byte
	for _, addr := range hooks {
		// A function starts again after its stack has grown or its goroutine was
		// interrupted, so a probe on its first instruction would count some calls
		// twice. After the check, the arguments are still in their registers.
		start := addr + shift
		start += uint64(stackCheck(b[:read(start, b[:])]))
		found[names[addr]] = append(found[names[addr]], start-text.Addr+text.Offset)
	}
	return found, nil
}

// findShift returns the shift at which every hook, and at least half of a sample
// of all functions, begin as Go functions do. A probe anywhere else could split
// an instruction and crash the program. Some functions have no such beginning.
func findShift(hooks, sample []uint64, limit uint64, read func(addr uint64, b []byte) int) (uint64, bool) {
	var b [checkStack]byte
	begins := func(addr uint64) bool { return stackCheck(b[:read(addr, b[:])]) > 0 }
	for shift := uint64(0); shift <= limit; shift += 16 {
		if slices.ContainsFunc(hooks, func(a uint64) bool { return !begins(a + shift) }) {
			continue
		}
		n := 0
		for _, a := range sample {
			if begins(a + shift) {
				n++
			}
		}
		if 2*n >= len(sample) {
			return shift, true
		}
	}
	return 0, false
}

// checkStack is enough bytes for the longest check that stackCheck recognises.
const checkStack = 24

// stackCheck returns the length of the check for stack space that begins a Go
// function, or 0 if b does not begin with one.
func stackCheck(b []byte) int {
	if runtime.GOARCH == "arm64" {
		if !bytes.HasPrefix(b, []byte{0x90, 0x0b, 0x40, 0xf9}) { // MOVD 16(g), R16
			return 0
		}
		for i := 4; i+4 <= len(b); i += 4 {
			if binary.LittleEndian.Uint32(b[i:])&0xff00001f == 0x54000009 { // BLS
				return i + 4
			}
		}
		return 0
	}
	n := 0
	compare := []byte{0x49, 0x3b, 0x66, 0x10} // CMPQ SP, 16(R14)
	if bytes.HasPrefix(b, []byte{0x4c, 0x8d, 0x64, 0x24}) {
		n = 5 // LEAQ -n(SP), R12 with one byte for n
	} else if bytes.HasPrefix(b, []byte{0x4c, 0x8d, 0xa4, 0x24}) {
		n = 8 // the same with four
	}
	if n > 0 {
		compare[0] = 0x4d // CMPQ R12, 16(R14)
	}
	if len(b) < n || !bytes.HasPrefix(b[n:], compare) {
		return 0
	}
	n += len(compare)
	if bytes.HasPrefix(b[n:], []byte{0x76}) { // JBE, near
		return n + 2
	} else if bytes.HasPrefix(b[n:], []byte{0x0f, 0x86}) { // JBE, far
		return n + 6
	}
	return 0
}

var goMinor = regexp.MustCompile(`\bgo1\.(\d+)`)

// usesRegisters reports whether a Go release passes arguments in registers.
func usesRegisters(version, arch string) bool {
	m := goMinor.FindStringSubmatch(version)
	if m == nil || strings.Contains(version, "noregabi") {
		return false
	}
	minor, err := strconv.Atoi(m[1])
	return err == nil && (minor >= 18 || minor == 17 && arch == "amd64")
}
