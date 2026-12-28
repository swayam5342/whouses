//go:build linux && (amd64 || arm64)

package tlsprobe

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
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

// findGo returns the file offsets of the functions to hook. It reads the table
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
	shift, ok := findShift(hooks, sample, maxShift, func(addr uint64, b []byte) int {
		if addr < text.Addr {
			return 0
		}
		n, _ := text.ReadAt(b, int64(addr-text.Addr))
		return n
	})
	if !ok {
		return nil, errUnknownGo
	}
	found := map[string][]uint64{}
	for _, addr := range hooks {
		found[names[addr]] = append(found[names[addr]], addr+shift-text.Addr+text.Offset)
	}
	return found, nil
}

// findShift returns the shift at which every hook, and at least half of a sample
// of all functions, begin as Go functions do. A probe anywhere else could split
// an instruction and crash the program. Some functions have no such beginning.
func findShift(hooks, sample []uint64, limit uint64, read func(addr uint64, b []byte) int) (uint64, bool) {
	var b [12]byte
	begins := func(addr uint64) bool { return isGoEntry(b[:read(addr, b[:])]) }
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

// isGoEntry recognises the check for stack space that begins a Go function.
func isGoEntry(b []byte) bool {
	if runtime.GOARCH == "arm64" {
		return bytes.HasPrefix(b, []byte{0x90, 0x0b, 0x40, 0xf9}) // MOVD 16(g), R16
	}
	if bytes.HasPrefix(b, []byte{0x49, 0x3b, 0x66, 0x10}) { // CMPQ SP, 16(R14)
		return true
	}
	large := []byte{0x4d, 0x3b, 0x66, 0x10} // CMPQ R12, 16(R14), after LEAQ -n(SP), R12
	return len(b) >= 12 && (bytes.HasPrefix(b, []byte{0x4c, 0x8d, 0x64, 0x24}) && bytes.Equal(b[5:9], large) ||
		bytes.HasPrefix(b, []byte{0x4c, 0x8d, 0xa4, 0x24}) && bytes.Equal(b[8:12], large))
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
