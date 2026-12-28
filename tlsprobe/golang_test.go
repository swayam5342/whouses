//go:build linux && (amd64 || arm64)

package tlsprobe

import (
	"bytes"
	"crypto/tls"
	"debug/elf"
	"os"
	"reflect"
	"runtime"
	"testing"
)

func TestPassesArgumentsInRegisters(t *testing.T) {
	for _, c := range []struct {
		version, arch string
		want          bool
	}{
		{"go1.16.15", "amd64", false}, {"go1.17", "amd64", true}, {"go1.27.5", "amd64", true},
		{"go1.17.13", "arm64", false}, {"go1.18rc1", "arm64", true},
		{"go1.22.1 X:boringcrypto", "amd64", true}, {"devel go1.28-1a2b3c Mon Jan 1", "amd64", true},
		{"go1.17 X:noregabi", "amd64", false}, {"unknown", "amd64", false}, {"", "amd64", false},
	} {
		if got := usesRegisters(c.version, c.arch); got != c.want {
			t.Errorf("%q on %s: %v, want %v", c.version, c.arch, got, c.want)
		}
	}
}

func TestFindsGoFunctionsInThisBinary(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	f, err := elf.NewFile(file)
	if err != nil {
		t.Fatal(err)
	}
	found, err := findGo(file)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != elf.ET_EXEC {
		t.Skip("addresses move at load time in this build")
	}
	write := reflect.ValueOf((*tls.Conn).Write).Pointer()
	var want uint64
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && uint64(write) >= p.Vaddr && uint64(write) < p.Vaddr+p.Filesz {
			want = uint64(write) - p.Vaddr + p.Off
		}
	}
	entry := make([]byte, checkStack)
	if _, err := file.ReadAt(entry, int64(want)); err != nil {
		t.Fatal(err)
	}
	if n := stackCheck(entry); n == 0 {
		t.Error("no stack check at the start")
	} else {
		want += uint64(n)
	}
	got := found[goWrite]
	if len(got) != 1 || got[0] != want {
		t.Errorf("%s at %x, want %x", runtime.FuncForPC(write).Name(), got, want)
	}
}

// Hooking an address that is not the start of a function can crash the process.
func TestRefusesAddressesThatAreNotFunctionStarts(t *testing.T) {
	code := make([]byte, 4096)
	at := func(addr uint64, b []byte) int { return copy(b, code[addr:]) }
	if _, ok := findShift([]uint64{0, 64}, []uint64{0, 64, 128}, 1024, at); ok {
		t.Error("accepted code without a Go function's first instructions")
	}
	entry := prologues[runtime.GOARCH][0].code
	for _, a := range []int{256, 320, 384} {
		copy(code[a:], entry)
	}
	if shift, ok := findShift([]uint64{0, 64}, []uint64{0, 64, 128}, 1024, at); !ok || shift != 256 {
		t.Errorf("shift %d, %v; want 256", shift, ok)
	}
}

type prologue struct {
	code []byte
	next []byte // the instruction after the check
}

// Taken from real programs.
var prologues = map[string][]prologue{
	"amd64": {
		{[]byte{0x49, 0x3b, 0x66, 0x10, 0x76, 0x20}, []byte{0x55}},
		{[]byte{0x4c, 0x8d, 0x64, 0x24, 0xb8, 0x4d, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0xb3, 0x07, 0, 0}, []byte{0x55}},
		{[]byte{0x4c, 0x8d, 0xa4, 0x24, 0x70, 0xfe, 0xff, 0xff, 0x4d, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0xf3, 0x0c, 0, 0}, []byte{0x55}},
	},
	"arm64": {
		{[]byte{0x90, 0x0b, 0x40, 0xf9, 0xf1, 0x43, 0x01, 0xd1, 0x3f, 0x02, 0x10, 0xeb, 0x29, 0x34, 0, 0x54}, []byte{0xfe, 0x0f, 0x13, 0xf8}},
	},
}

func TestStackCheckEndsBeforeTheNextInstruction(t *testing.T) {
	for i, p := range prologues[runtime.GOARCH] {
		if n := stackCheck(append(bytes.Clone(p.code), p.next...)); n != len(p.code) {
			t.Errorf("%d: %d bytes, want %d", i, n, len(p.code))
		}
		for cut := range p.code {
			if n := stackCheck(p.code[:cut]); n > len(p.code) {
				t.Errorf("%d: %d bytes from %d", i, n, cut)
			}
		}
	}
	if stackCheck([]byte{0x55, 0x48, 0x89, 0xe5, 0, 0, 0, 0, 0, 0, 0, 0}) != 0 {
		t.Error("accepted a C function")
	}
}
