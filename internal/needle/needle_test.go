package needle

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const key = `s3cr3t/k"ey+w&th\odd` + "\n" + `bytes`

func mustNew(t *testing.T, k string, kind Kind) *Set {
	t.Helper()
	s, err := New([]byte(k), kind)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMatchesRawURLAndJSONForms(t *testing.T) {
	j, _ := json.Marshal(key)
	jsonForm := strings.ReplaceAll(string(j[1:len(j)-1]), `\u0026`, "&") // Go also escapes &, most encoders do not
	for _, kind := range []Kind{Any, Bearer, Basic, Signing} {
		s := mustNew(t, key, kind)
		for name, form := range map[string]string{"raw": key, "url": url.QueryEscape(key), "json": jsonForm} {
			if !s.Match([]byte("before " + form + " after")) {
				t.Errorf("kind %q: %s form not matched", kind, name)
			}
		}
	}
}

// Every alignment, key length and suffix must match, since each changes the edge characters.
func TestMatchesBase64AtEveryAlignment(t *testing.T) {
	for n := MinLen; n < MinLen+3; n++ {
		k := strings.Repeat("kQ7~", 5)[:n]
		s := mustNew(t, k, Basic)
		for pre := 0; pre < 4; pre++ {
			for post := 0; post < 4; post++ {
				text := strings.Repeat("\xff", pre) + k + strings.Repeat("\xff", post)
				if !s.Match([]byte(base64.StdEncoding.EncodeToString([]byte(text)))) {
					t.Errorf("len %d, %d before, %d after: not matched", n, pre, post)
				}
			}
		}
	}
}

func TestBase64OnlyForBasicOrUnsetKind(t *testing.T) {
	enc := []byte(base64.StdEncoding.EncodeToString([]byte(key)))
	for kind, want := range map[Kind]bool{Any: true, Basic: true, Bearer: false, Signing: false} {
		if got := mustNew(t, key, kind).Match(enc); got != want {
			t.Errorf("kind %q: match = %v, want %v", kind, got, want)
		}
	}
}

func TestDifferentKeyOfSameLengthDoesNotMatch(t *testing.T) {
	s := mustNew(t, "whouses_test_aaaaaaaaaaaaaaaa", Any)
	other := "whouses_test_aaaaaaaaaaaaaaab"
	if s.Match([]byte(other)) || s.Match([]byte(base64.StdEncoding.EncodeToString([]byte(other)))) {
		t.Error("matched a different key")
	}
}

// Numbered passwords differ only in the bits that share a base64 character with their neighbours.
func TestBase64TellsNeighbouringKeysApart(t *testing.T) {
	s := mustNew(t, "1-password-1", Basic)
	for _, other := range []string{"1-password-2", "2-password-1"} {
		for pre := range 3 {
			enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("u", pre) + other + "xyz"))
			if s.Match([]byte(enc)) {
				t.Errorf("%s with %d bytes before it matched", other, pre)
			}
		}
	}
}

func TestAWSMatchesIDAndSecretSeparately(t *testing.T) {
	s := mustNew(t, "AKIAIOSFODNN7EXAMPLE\r\nwJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", AWS)
	for _, part := range []string{"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"} {
		if !s.Match([]byte(part)) {
			t.Errorf("%s not matched", part)
		}
	}
}

func TestRejectsBadKeysWithoutEchoingThem(t *testing.T) {
	for name, c := range map[string]struct {
		key  string
		kind Kind
		want error
	}{
		"short":            {"elevenbytes", Any, ErrTooShort},
		"empty":            {"", Any, ErrTooShort},
		"aws one line":     {"AKIAIOSFODNN7EXAMPLE", AWS, ErrAWSFormat},
		"aws three lines":  {"AKIAIOSFODNN7EXAMPLE\nwJalrXUtnFEMI\nwJalrXUtnFEMI", AWS, ErrAWSFormat},
		"aws short secret": {"AKIAIOSFODNN7EXAMPLE\nshort", AWS, ErrTooShort},
		"unknown kind":     {"long enough key", "nonsense", ErrKind},
	} {
		if _, err := New([]byte(c.key), c.kind); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

func TestFingerprintIsStablePerHostAndDiffersBetweenHosts(t *testing.T) {
	a, b := t.TempDir(), filepath.Join(t.TempDir(), "made", "on", "demand")
	fp := func(k, dir string) string {
		t.Helper()
		f, err := mustNew(t, k, Any).Fingerprint(dir)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	first := fp("one key of many", a)
	if len(first) != 12 || strings.Trim(first, "0123456789abcdef") != "" {
		t.Fatalf("fingerprint %q is not 12 hex characters", first)
	}
	if fp("one key of many", a) != first {
		t.Error("changed between runs")
	}
	if fp("another key here", a) == first || fp("one key of many", b) == first {
		t.Error("two keys or two hosts share a fingerprint")
	}
	files, _ := os.ReadDir(a)
	if len(files) != 1 {
		t.Errorf("state directory holds %d files, want only the HMAC key", len(files))
	}
}

func TestFingerprintRefusesDamagedOrReadableHMACKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hmacFile)
	os.WriteFile(path, []byte("truncated"), 0o600)
	if _, err := mustNew(t, key, Any).Fingerprint(dir); err == nil {
		t.Error("accepted a truncated HMAC key")
	}
	if runtime.GOOS == "windows" {
		return
	}
	os.WriteFile(path, make([]byte, 32), 0o600)
	os.Chmod(path, 0o644)
	if _, err := mustNew(t, key, Any).Fingerprint(dir); err == nil {
		t.Error("accepted a world-readable HMAC key")
	}
}

func TestWipeClearsEveryForm(t *testing.T) {
	s := mustNew(t, key, Any)
	forms := s.forms
	s.Wipe()
	for _, f := range forms {
		if len(bytes.Trim(f.text, "\x00")) != 0 {
			t.Error("form left in memory")
		}
	}
}

func TestReadAllReusesBufferAndEnforcesLimit(t *testing.T) {
	big := strings.Repeat("x", 10_000)
	got, err := ReadAll(strings.NewReader(big), make([]byte, 0, 16), 10_000)
	if err != nil || string(got) != big {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
	if _, err := ReadAll(strings.NewReader(big), nil, 9_999); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestMatchAfterIgnoresMatchesThatEndedEarlier(t *testing.T) {
	const k = "whouses_test_0123"
	raw := mustNew(t, k, Bearer)
	b := []byte("..." + k + "...")
	end := 3 + len(k)
	if !raw.MatchAfter(b, end-1) || raw.MatchAfter(b, end) {
		t.Error("a raw match must count only if it ends after the given offset")
	}
	if !raw.MatchAfter([]byte(k+k), len(k)) {
		t.Error("a second match after an earlier one was missed")
	}
	if n := len(k); raw.TailLen() < n-1 {
		t.Errorf("tail of %d bytes can't hold the start of a %d byte key", raw.TailLen(), n)
	}
}

func TestFormsListsWhatMatches(t *testing.T) {
	s := mustNew(t, "a key/with escapes", Any)
	if len(s.Forms()) != 5 { // raw, URL and three of base64; JSON is the same as raw
		t.Errorf("%d forms", len(s.Forms()))
	}
	for _, f := range s.Forms() {
		if len(f) < MinLen {
			t.Errorf("a form of %d bytes; the kernel needs %d", len(f), MinLen)
		}
	}
}
