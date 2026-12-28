// Package needle builds every form in which a known key may appear and searches
// buffers for them. Nothing here returns or logs the key.
package needle

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// MinLen is the shortest accepted key. Shorter values cause false matches.
const MinLen = 12

const hmacFile = "hmac.key"

type Kind string

const (
	Any     Kind = ""
	Bearer  Kind = "bearer"
	Basic   Kind = "basic"
	AWS     Kind = "aws"
	Signing Kind = "signing"
)

var (
	ErrTooShort  = fmt.Errorf("key is shorter than %d bytes", MinLen)
	ErrTooLarge  = errors.New("input is too large")
	ErrAWSFormat = errors.New("an aws key needs two lines: the access key ID, then the secret")
	ErrKind      = errors.New("kind must be bearer, basic, aws or signing")
)

// Set holds the key and its encoded forms until Wipe.
type Set struct {
	keys  [][]byte
	forms []form
}

// form is one encoding of the key. In base64 the characters at either end can
// mix key bits with neighbouring bytes, so only their key bits are compared.
type form struct {
	text          []byte
	before, after edge
}

// edge is the key's part of one base64 character. A zero mask means no check.
type edge struct{ mask, bits byte }

func (e edge) matches(b []byte, i int) bool {
	if e.mask == 0 {
		return true
	}
	if i < 0 || i >= len(b) {
		return false
	}
	v := base64Value(b[i])
	return v >= 0 && byte(v)&e.mask == e.bits
}

// New copies key, so the caller can wipe its own buffer.
func New(key []byte, kind Kind) (*Set, error) {
	parts := [][]byte{key}
	switch kind {
	case Any, Bearer, Basic, Signing:
	case AWS:
		parts = bytes.Split(key, []byte("\n"))
		if len(parts) != 2 {
			return nil, ErrAWSFormat
		}
		parts[0] = bytes.TrimSuffix(parts[0], []byte("\r"))
	default:
		return nil, ErrKind
	}

	s := &Set{}
	for _, p := range parts {
		if len(p) < MinLen {
			s.Wipe()
			return nil, ErrTooShort
		}
		k := bytes.Clone(p)
		s.keys = append(s.keys, k)
		s.forms = append(s.forms, form{text: k})
		for _, encoded := range [][]byte{urlEscape(k), jsonEscape(k)} {
			if !bytes.Equal(encoded, k) {
				s.forms = append(s.forms, form{text: encoded})
			}
		}
		if kind == Any || kind == Basic {
			s.forms = append(s.forms, base64Forms(k)...)
		}
	}
	return s, nil
}

// Match reports whether any form of the key is in b.
func (s *Set) Match(b []byte) bool { return s.Index(b) >= 0 }

// Forms returns the key and its encodings, without the edge characters of base64.
// They are the Set's own memory, so Wipe clears them.
func (s *Set) Forms() [][]byte {
	var out [][]byte
	for _, f := range s.forms {
		out = append(out, f.text)
	}
	return out
}

// Index returns where the earliest match in b starts, or -1.
func (s *Set) Index(b []byte) int {
	first := -1
	for _, f := range s.forms {
		if i := f.index(b); i >= 0 && (first < 0 || i < first) {
			first = i
		}
	}
	return first
}

func (f form) index(b []byte) int {
	for from := 0; ; {
		i := bytes.Index(b[from:], f.text)
		if i < 0 {
			return -1
		}
		i += from
		if f.before.matches(b, i-1) && f.after.matches(b, i+len(f.text)) {
			return i
		}
		from = i + 1
	}
}

// Contains reports whether any part of other's key is in s's key.
func (s *Set) Contains(other *Set) bool {
	return slices.ContainsFunc(s.keys, other.Match)
}

// MatchAfter reports whether a match in b ends after b[:n]. A caller that puts
// the tail of an earlier write in front of a new one uses it to count each match once.
func (s *Set) MatchAfter(b []byte, n int) bool {
	for _, f := range s.forms {
		from := max(0, n-f.span()+1)
		for i := f.index(b[from:]); i >= 0; i = f.index(b[from:]) {
			end := from + i + len(f.text)
			if f.after.mask != 0 {
				end++
			}
			if end > n {
				return true
			}
			from += i + 1
		}
	}
	return false
}

// TailLen is how much of a write to keep so that a match split across it and the next is found.
func (s *Set) TailLen() int {
	longest := 0
	for _, f := range s.forms {
		longest = max(longest, f.span())
	}
	return longest - 1
}

// span is the form's length with both edge characters.
func (f form) span() int { return len(f.text) + 2 }

// Wipe overwrites the key. Best effort: the runtime may have left copies.
func (s *Set) Wipe() {
	for _, f := range s.forms {
		clear(f.text)
	}
	s.keys, s.forms = nil, nil
}

// Fingerprint names the key without revealing it. It is keyed by a random value
// kept in dir, so fingerprints from different hosts can't be compared.
func (s *Set) Fingerprint(dir string) (string, error) {
	secret, err := hostSecret(dir)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	for i, k := range s.keys {
		if i > 0 {
			mac.Write([]byte("\n"))
		}
		mac.Write(k)
	}
	return hex.EncodeToString(mac.Sum(nil))[:12], nil
}

func hostSecret(dir string) ([]byte, error) {
	path := filepath.Join(dir, hmacFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := createSecret(dir, path); err != nil {
			return nil, fmt.Errorf("create HMAC key: %w", err)
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read HMAC key: %w", err)
	}
	if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a regular file with mode 0600", path)
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read HMAC key: %w", err)
	}
	if len(secret) != sha256.Size {
		return nil, fmt.Errorf("%s is damaged: %d bytes, want %d", path, len(secret), sha256.Size)
	}
	return secret, nil
}

// createSecret links a finished file into place, so that two first runs at once
// agree on one key and neither reads a partial one.
func createSecret(dir, path string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, hmacFile+".*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	secret := make([]byte, sha256.Size)
	rand.Read(secret) // never fails: crypto/rand aborts the program instead
	_, err = tmp.Write(secret)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// ReadAll reads r into buf, growing it when needed, and wipes each buffer it
// outgrows. io.ReadAll would leave those copies behind. On error it still
// returns the buffer, for reuse.
func ReadAll(r io.Reader, buf []byte, limit int) ([]byte, error) {
	buf = buf[:0]
	for {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), max(4096, 2*cap(buf)))
			copy(grown, buf)
			clear(buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > limit {
			return buf, ErrTooLarge
		}
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}

// The encoders below are written out because net/url and encoding/json work
// through strings, which can't be wiped.

// shortcut: one URL form (uppercase hex, everything but unreserved escaped), add
// others if a client that encodes differently turns up.
func urlEscape(k []byte) []byte {
	const upper = "0123456789ABCDEF"
	out := make([]byte, 0, 3*len(k))
	for _, c := range k {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || bytes.IndexByte([]byte("-_.~"), c) >= 0 {
			out = append(out, c)
		} else {
			out = append(out, '%', upper[c>>4], upper[c&15])
		}
	}
	return out
}

// shortcut: only the escapes JSON requires, add \/ and \u0026 forms if an encoder
// that emits them turns up.
func jsonEscape(k []byte) []byte {
	const lower = "0123456789abcdef"
	short := map[byte]byte{'"': '"', '\\': '\\', '\n': 'n', '\r': 'r', '\t': 't', '\b': 'b', '\f': 'f'}
	out := make([]byte, 0, 6*len(k))
	for _, c := range k {
		if e, ok := short[c]; ok {
			out = append(out, '\\', e)
		} else if c < 0x20 {
			out = append(out, '\\', 'u', '0', '0', lower[c>>4], lower[c&15])
		} else {
			out = append(out, c)
		}
	}
	return out
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func base64Value(c byte) int { return strings.IndexByte(base64Alphabet, c) }

// base64Forms encodes k at each of the three alignments, because the bytes
// before the key shift its encoding.
func base64Forms(k []byte) []form {
	var forms []form
	for before := range 3 {
		padded := make([]byte, before+len(k))
		copy(padded[before:], k)
		enc := make([]byte, base64.StdEncoding.EncodedLen(len(padded)))
		base64.StdEncoding.Encode(enc, padded)
		clear(padded)

		first := (before*8 + 5) / 6 // first character made only of key bits
		last := len(padded) * 8 / 6 // one past the last such character
		f := form{text: enc[first:last]}
		if shared := before * 8 % 6; shared > 0 {
			f.before = newEdge(enc[first-1], 0x3f>>shared)
		}
		if own := len(padded) * 8 % 6; own > 0 {
			f.after = newEdge(enc[last], 0x3f&^(0x3f>>own))
		}
		forms = append(forms, f)
	}
	return forms
}

func newEdge(c, mask byte) edge { return edge{mask, byte(base64Value(c)) & mask} }
