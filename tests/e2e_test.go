// Package tests holds end-to-end tests that build the real routelookup
// binary and drive it through environment configuration only, against mocked
// DNS and provider servers. No live external service is contacted.
package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/testutil"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "routelookup-e2e")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "routelookup")
	build := exec.Command("go", "build", "-o", binary, "..")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build failed:", err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func mockEnv(t *testing.T, extra ...string) []string {
	env := testutil.NewEnv(t, nil)
	return append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"NO_COLOR=1",
		"DNS_SERVERS=" + env.DNS.Addr,
		"PROVIDER_ORDER=ipapiis,ipapi",
		"IPAPI_BASE_URL=" + env.Providers.Server.URL + "/ipapi",
		"IPAPIIS_BASE_URL=" + env.Providers.Server.URL + "/ipapiis",
		"PROVIDER_MAX_RETRIES=0",
		// SSL/HTTP would hit the real network; their SSRF behaviour is
		// covered by package tests.
		"SSL_ENABLED=false",
		"HTTP_ENABLED=false",
	}, extra...)
}

func runCLI(t *testing.T, env []string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

func TestCLIEndToEnd(t *testing.T) {
	env := mockEnv(t)
	out, stderr, code := runCLI(t, env, "93.184.216.34", "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	geo := res["data"].(map[string]any)["geo"].([]any)
	if len(geo) != 1 || geo[0].(map[string]any)["city"] != "Norwell" {
		t.Errorf("geo %v", geo)
	}

	out, _, code = runCLI(t, env, "www.example.com", "--output", "text")
	if code != 0 || !strings.Contains(out, "CNAME") || !strings.Contains(out, "2606:2800:220:1:248:1893:25c8:1946") {
		t.Errorf("text code=%d out=%s", code, out)
	}

	_, _, code = runCLI(t, env, "nope.example.com")
	if code != 3 {
		t.Errorf("NXDOMAIN exit code %d", code)
	}
	_, _, code = runCLI(t, append(env, "LOOKUP_TIMEOUT=notaduration"), "example.com")
	if code != 5 {
		t.Errorf("config error exit code %d", code)
	}
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestServeEndToEnd(t *testing.T) {
	port := freePort(t)
	key := "e2e-key-abcdefghijklmnop"
	env := mockEnv(t, fmt.Sprintf("ROUTELOOKUP_PORT=%d", port), "ROUTELOOKUP_API_KEY="+key, "ROUTELOOKUP_LOG_LEVEL=warn")
	cmd := exec.Command(binary, "serve")
	cmd.Env = env
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
	}()
	base := fmt.Sprintf("http://127.0.0.1:%d", port)

	// Health check via the binary's own healthcheck command.
	var up bool
	for i := 0; i < 100; i++ {
		if _, _, code := runCLI(t, env, "healthcheck"); code == 0 {
			up = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		t.Fatalf("server did not start: %s", logs.String())
	}

	get := func(path string, withKey bool) (int, map[string]any) {
		req, _ := http.NewRequest("GET", base+path, nil)
		if withKey {
			req.Header.Set("X-API-Key", key)
		}
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return resp.StatusCode, m
	}
	if code, _ := get("/api/v1/lookup/93.184.216.34", false); code != 401 {
		t.Errorf("unauthenticated: %d", code)
	}
	code, m := get("/api/v1/lookup/sg.example.com", true)
	if code != 404 {
		t.Errorf("nxdomain: %d %v", code, m)
	}
	code, m = get("/api/v1/lookup/example.com", true)
	if code != 200 || m["type"] != "domain" {
		t.Errorf("lookup: %d %v", code, m)
	}

	// Graceful shutdown on SIGINT.
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("unclean exit: %v\n%s", err, logs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}
	if strings.Contains(logs.String(), key) {
		t.Fatal("API key leaked into server logs")
	}
}
