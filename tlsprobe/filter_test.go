package tlsprobe

import (
	"encoding/binary"
	"strings"
	"testing"
)

// The example from the SipHash paper.
func TestSipHash(t *testing.T) {
	var b [16]byte
	for i := range b {
		b[i] = byte(i)
	}
	key := [2]uint64{binary.LittleEndian.Uint64(b[:]), binary.LittleEndian.Uint64(b[8:])}
	if got := sipHash(key, b[:15]); got != 0xa129ca6149be45e5 {
		t.Errorf("%x", got)
	}
}

func TestFilterRejectsValuesItCannotFind(t *testing.T) {
	for name, values := range map[string][][]byte{
		"none": nil, "too short": {[]byte("elevenbytes")}, "too many": make17(),
	} {
		if _, err := newFilter(values); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "eleven") {
			t.Errorf("%s: the error quotes the value", name)
		}
	}
}

func make17() (values [][]byte) {
	for range maxForms + 1 {
		values = append(values, []byte("long enough value"))
	}
	return values
}
