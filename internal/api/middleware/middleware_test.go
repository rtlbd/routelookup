package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientIdentity(t *testing.T) {
	var got string
	h := ClientIdentity(false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = ClientID(r.Context()) }))
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "203.0.113.9" {
		t.Errorf("untrusted proxy headers must be ignored: %s", got)
	}

	h = ClientIdentity(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = ClientID(r.Context()) }))
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 1.2.3.4")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "1.2.3.4" {
		t.Errorf("trusted: want last XFF hop, got %s", got)
	}
	req.Header.Set("X-Forwarded-For", "garbage")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "203.0.113.9" {
		t.Errorf("invalid XFF must fall back: %s", got)
	}
}

func TestRateLimiterRefillAndIsolation(t *testing.T) {
	l := NewRateLimiter(60, 2)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if ok, _, _ := l.Take("a", 1); !ok {
			t.Fatal("burst")
		}
	}
	if ok, _, wait := l.Take("a", 1); ok || wait <= 0 {
		t.Fatal("should be limited")
	}
	if ok, _, _ := l.Take("b", 1); !ok {
		t.Fatal("clients must be isolated")
	}
	now = now.Add(time.Second)
	if ok, _, _ := l.Take("a", 1); !ok {
		t.Fatal("should refill at 1/s")
	}
	if ok, _, _ := l.Take("c", 5); ok {
		t.Fatal("cannot take more than burst")
	}
	if NewRateLimiter(0, 1) != nil {
		t.Fatal("0 disables")
	}
}

func TestRequestIDSanitized(t *testing.T) {
	var got string
	h := RequestIDs(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = RequestID(r.Context()) }))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Request-ID", "abc-123")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "abc-123" {
		t.Errorf("safe id should pass: %s", got)
	}
	req.Header.Set("X-Request-ID", "bad\nid<script>")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got == "bad\nid<script>" || len(got) != 16 {
		t.Errorf("unsafe id must be replaced: %q", got)
	}
}

func TestRecover(t *testing.T) {
	h := Recover(discard())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 {
		t.Errorf("code %d", rec.Code)
	}
}
