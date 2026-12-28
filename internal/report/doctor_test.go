package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestDoctorText(t *testing.T) {
	var d Doctor
	d.Add("kernel", OK, "Linux 6.6")
	d.Add("namespace", Warn, "nested")
	d.Hooked = AddProcess(AddProcess(nil, proc(1, "unit", "a.service"), "OpenSSL", nil), proc(2, "unit", "a.service"), "OpenSSL", nil)
	d.Unhooked = AddProcess(nil, proc(3, "path", "/bin/\x1b[2Jx uid 0"), "GnuTLS: not supported", nil)
	if d.Failed() {
		t.Error("a warning counts as a failure")
	}
	var b bytes.Buffer
	if err := d.Text(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ok", "kernel", "WARN", "nested", "HOOKED", "a.service", "pid 1 (+1 more)", "OpenSSL", "NOT HOOKED", "GnuTLS: not supported", "BLIND"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "\x1b") {
		t.Error("a program's name controls the terminal")
	}
	d.Add("probes", Fail, "no")
	if !d.Failed() {
		t.Error("a failure does not count")
	}
}
