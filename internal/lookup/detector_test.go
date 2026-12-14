package lookup

import (
	"errors"
	"testing"
)

func TestDetect(t *testing.T) {
	cases := []struct {
		in, value string
		typ       TargetType
		domain    string
	}{
		{"3.1.73.113", "3.1.73.113", TypeIPv4, ""},
		{" 8.8.8.8 ", "8.8.8.8", TypeIPv4, ""},
		{"2001:4860:4860::8888", "2001:4860:4860::8888", TypeIPv6, ""},
		{"[2001:4860:4860::8888]", "2001:4860:4860::8888", TypeIPv6, ""},
		{"2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888", TypeIPv6, ""},
		{"::ffff:1.2.3.4", "1.2.3.4", TypeIPv4, ""},
		{"google.com", "google.com", TypeDomain, "google.com"},
		{"Google.COM.", "google.com", TypeDomain, "google.com"},
		{"sg.google.com", "sg.google.com", TypeSubdomain, "google.com"},
		{"a.b.example.co.uk", "a.b.example.co.uk", TypeSubdomain, "example.co.uk"},
		{"example.co.uk", "example.co.uk", TypeDomain, "example.co.uk"},
		{"_dmarc.example.com", "_dmarc.example.com", TypeSubdomain, "example.com"},
		{"münchen.de", "xn--mnchen-3ya.de", TypeDomain, "xn--mnchen-3ya.de"},
		{"localhost", "localhost", TypeHostname, ""},
		{"server01", "server01", TypeHostname, ""},
		{"db.corp.internal", "db.corp.internal", TypeHostname, ""},
		{"com", "com", TypeHostname, ""},
	}
	for _, c := range cases {
		got, err := Detect(c.in)
		if err != nil {
			t.Errorf("Detect(%q): %v", c.in, err)
			continue
		}
		if got.Value != c.value || got.Type != c.typ || got.Domain != c.domain {
			t.Errorf("Detect(%q) = %+v, want value=%s type=%s domain=%s", c.in, got, c.value, c.typ, c.domain)
		}
	}
}

func TestDetectRejects(t *testing.T) {
	for _, in := range []string{
		"", "   ", "http://google.com", "google.com/path", "google.com:443", "1.2.3.4:80",
		"[::1]:80", "fe80::1%eth0", "1.2.3", "256.1.1.1", "1.2.3.4.5", "-bad.com", "bad-.com",
		"a..b", "exa mple.com", "user@example.com", "example.123", "under\\score.com",
		"averyveryveryveryveryveryveryveryveryveryveryveryveryveryverylonglabel64.com",
		"bad_char!.com",
	} {
		if _, err := Detect(in); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("Detect(%q) should fail, got %v", in, err)
		}
	}
	long := ""
	for i := 0; i < 60; i++ {
		long += "abcd."
	}
	if _, err := Detect(long + "com"); err == nil {
		t.Error("over-long hostname accepted")
	}
}
