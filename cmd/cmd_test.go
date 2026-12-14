package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtlbd/routelookup/internal/config"
	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/testutil"
)

type run struct {
	code           int
	stdout, stderr string
}

func execute(t *testing.T, stdin string, args ...string) run {
	t.Helper()
	env := testutil.NewEnv(t, nil)
	var out, errb bytes.Buffer
	app := &App{
		Stdin:      strings.NewReader(stdin),
		Stdout:     &out,
		Stderr:     &errb,
		Env:        func(string) (string, bool) { return "", false },
		StdinIsTTY: stdin == "",
		Context:    context.Background(),
		NewEngine: func(cfg *config.Config, log *slog.Logger) (*lookup.Engine, error) {
			// Keep CLI-derived settings (timeouts, modules) but point
			// DNS and providers at the mocks.
			cfg.DNS = env.Config.DNS
			cfg.Providers = env.Config.Providers
			return lookup.New(cfg, append(env.EngineOptions(true), lookup.WithLogger(log))...)
		},
	}
	code := executeWithArgs(app, args)
	return run{code: code, stdout: out.String(), stderr: errb.String()}
}

func executeWithArgs(app *App, args []string) int {
	app.Args = append([]string{}, args...)
	return Execute(app)
}

func TestLookupIPText(t *testing.T) {
	r := execute(t, "", "93.184.216.34")
	if r.code != ExitOK || !strings.Contains(r.stdout, "Norwell") || !strings.Contains(r.stdout, "AS15133") {
		t.Fatalf("code=%d out=%s err=%s", r.code, r.stdout, r.stderr)
	}
}

func TestLookupJSONAndFlags(t *testing.T) {
	r := execute(t, "", "secure.example.com", "--json", "--no-http", "--no-ssl")
	if r.code != ExitOK {
		t.Fatalf("code=%d err=%s", r.code, r.stderr)
	}
	var res lookup.Result
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil {
		t.Fatalf("json: %v\n%s", err, r.stdout)
	}
	if res.Data.SSL != nil || res.Data.HTTP != nil || res.Meta.Options.SSL || res.Meta.Options.HTTP {
		t.Error("--no-ssl/--no-http ignored")
	}
	r = execute(t, "", "secure.example.com", "--pretty")
	if !strings.Contains(r.stdout, "\n  \"success\": true") {
		t.Errorf("pretty: %s", r.stdout)
	}
	r = execute(t, "", "secure.example.com", "--output", "markdown", "--full")
	if !strings.Contains(r.stdout, "## secure.example.com") || !strings.Contains(r.stdout, "### TLS certificate") {
		t.Errorf("markdown: %s", r.stdout)
	}
}

func TestExitCodes(t *testing.T) {
	if r := execute(t, "", "nope.example.com"); r.code != ExitLookup {
		t.Errorf("nxdomain code=%d", r.code)
	}
	if r := execute(t, "", "http://bad/"); r.code != ExitUsage {
		t.Errorf("invalid code=%d", r.code)
	}
	if r := execute(t, "", "example.com", "nope.example.com", "--no-http", "--no-ssl"); r.code != ExitPartial {
		t.Errorf("partial code=%d", r.code)
	}
	if r := execute(t, "", "example.com", "--output", "xml"); r.code != ExitUsage {
		t.Errorf("bad format code=%d", r.code)
	}
	if r := execute(t, "", "--bogus-flag"); r.code != ExitUsage {
		t.Errorf("bad flag code=%d", r.code)
	}
	if r := execute(t, ""); r.code != ExitUsage {
		t.Errorf("no target code=%d", r.code)
	}
}

func TestStdin(t *testing.T) {
	r := execute(t, "93.184.216.34\n# comment\n\nexample.com\n", "--json", "--no-http", "--no-ssl")
	var res []lookup.Result
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || len(res) != 2 || r.code != ExitOK {
		t.Fatalf("code=%d err=%v out=%s", r.code, err, r.stdout)
	}
}

func TestBatchFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("example.com\n93.184.216.34 # inline comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := execute(t, "", "batch", path, "--json", "--no-http", "--no-ssl")
	var res []lookup.Result
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || len(res) != 2 || r.code != ExitOK {
		t.Fatalf("code=%d err=%v out=%s stderr=%s", r.code, err, r.stdout, r.stderr)
	}
	if res[0].Query != "example.com" || res[1].Query != "93.184.216.34" {
		t.Error("order not preserved")
	}
	r = execute(t, "", "batch", filepath.Join(t.TempDir(), "missing.txt"))
	if r.code != ExitUsage {
		t.Errorf("missing file code=%d", r.code)
	}
}

func TestBatchStdinSingleIsArray(t *testing.T) {
	r := execute(t, "example.com\n", "batch", "-", "--json", "--no-http", "--no-ssl")
	if !strings.HasPrefix(strings.TrimSpace(r.stdout), "[") {
		t.Errorf("batch JSON must be an array: %s", r.stdout)
	}
}

func TestVersion(t *testing.T) {
	r := execute(t, "", "version")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "routelookup ") {
		t.Errorf("%+v", r)
	}
}

func TestServeRefusesUnsafeBind(t *testing.T) {
	var out, errb bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errb, StdinIsTTY: true, Context: context.Background(),
		Env: func(k string) (string, bool) {
			if k == "ROUTELOOKUP_HOST" {
				return "0.0.0.0", true
			}
			return "", false
		}}
	if code := executeWithArgs(app, []string{"serve"}); code != ExitConfig || !strings.Contains(errb.String(), "refusing") {
		t.Errorf("code=%d err=%s", code, errb.String())
	}
}
