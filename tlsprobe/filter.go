package tlsprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// These match probe.c.
const (
	maxForms  = 16
	window    = 12
	maxHashed = 256
)

// filter lets the kernel recognise values without having them, because root can
// dump BPF maps. A 16-bit rolling hash of each value's last bytes picks places to
// look at, and a SipHash of the whole value decides. Both use random keys. The
// SipHash still lets someone who dumps the maps test guesses at a weak value.
//
// shortcut: of a value longer than 256 bytes only the end is hashed, so another
// value with that same end gets through too; the Handler has to look anyway.
type filter struct {
	sipKey     [2]uint64
	multiplier uint64
	leaving    uint64 // multiplier to the power of window
	forms      [maxForms]form
	count      uint32
	windows    [1 << 16 / 64]uint64 // a bit for each rolling hash
}

type form struct {
	Hash uint64
	Len  uint32
	_    uint32
}

func newFilter(values [][]byte) (*filter, error) {
	if len(values) == 0 || len(values) > maxForms {
		return nil, fmt.Errorf("can search for 1 to %d values, not %d", maxForms, len(values))
	}
	var random [24]byte
	rand.Read(random[:]) // never fails: crypto/rand aborts the program instead
	f := &filter{count: uint32(len(values)), leaving: 1}
	f.sipKey = [2]uint64{binary.LittleEndian.Uint64(random[:]), binary.LittleEndian.Uint64(random[8:])}
	f.multiplier = binary.LittleEndian.Uint64(random[16:]) | 1
	for range window {
		f.leaving *= f.multiplier
	}
	for i, v := range values {
		if len(v) < window {
			return nil, errors.New("a value to search for is too short")
		}
		v = v[max(0, len(v)-maxHashed):]
		f.forms[i] = form{Hash: sipHash(f.sipKey, v), Len: uint32(len(v))}
		var h uint64
		for _, c := range v[len(v)-window:] {
			h = h*f.multiplier + uint64(c)
		}
		h >>= 48
		f.windows[h/64] |= 1 << (h % 64)
	}
	return f, nil
}

// sipHash is SipHash-2-4. The standard library's hash/maphash can't share its key with the kernel.
func sipHash(key [2]uint64, b []byte) uint64 {
	v0, v1 := key[0]^0x736f6d6570736575, key[1]^0x646f72616e646f6d
	v2, v3 := key[0]^0x6c7967656e657261, key[1]^0x7465646279746573
	rounds := func(n int) {
		for range n {
			v0 += v1
			v1 = bits.RotateLeft64(v1, 13) ^ v0
			v0 = bits.RotateLeft64(v0, 32)
			v2 += v3
			v3 = bits.RotateLeft64(v3, 16) ^ v2
			v0 += v3
			v3 = bits.RotateLeft64(v3, 21) ^ v0
			v2 += v1
			v1 = bits.RotateLeft64(v1, 17) ^ v2
			v2 = bits.RotateLeft64(v2, 32)
		}
	}
	add := func(m uint64) {
		v3 ^= m
		rounds(2)
		v0 ^= m
	}
	last := uint64(len(b)) << 56
	for ; len(b) >= 8; b = b[8:] {
		add(binary.LittleEndian.Uint64(b))
	}
	for i, c := range b {
		last |= uint64(c) << (8 * i)
	}
	add(last)
	v2 ^= 0xff
	rounds(4)
	return v0 ^ v1 ^ v2 ^ v3
}
