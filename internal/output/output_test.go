package output_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/output"
	"github.com/rtlbd/routelookup/internal/testutil"
)

func results(t *testing.T) []*lookup.Result {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, true)
	a, _ := eng.Lookup(context.Background(), "secure.example.com", nil)
	b, _ := eng.Lookup(context.Background(), "93.184.216.34", nil)
	c, _ := eng.Lookup(context.Background(), "nope.example.com", nil)
	return []*lookup.Result{a, b, c}
}

func TestFormatsAgree(t *testing.T) {
	rs := results(t)
	var js, pretty, text, md bytes.Buffer
	for buf, f := range map[*bytes.Buffer]output.Format{&js: output.JSON, &pretty: output.Pretty, &text: output.Text, &md: output.Markdown} {
		if err := output.Write(buf, rs, output.Options{Format: f, Full: true}); err != nil {
			t.Fatal(err)
		}
	}
	var a, b []map[string]any
	if json.Unmarshal(js.Bytes(), &a) != nil || json.Unmarshal(pretty.Bytes(), &b) != nil || len(a) != 3 || len(b) != 3 {
		t.Fatal("json/pretty must be arrays of 3")
	}
	if !strings.Contains(pretty.String(), "\n  ") || strings.Contains(js.String(), "\n  ") {
		t.Error("pretty indentation wrong")
	}
	// Every format reports the same key facts.
	for name, out := range map[string]string{"text": text.String(), "markdown": md.String()} {
		for _, want := range []string{"secure.example.com", "127.0.0.1", "93.184.216.34", "Norwell", "AS15133", "example.com", "NXDOMAIN", "loopback address"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s output missing %q", name, want)
			}
		}
	}
	if strings.Contains(text.String(), "\x1b[") {
		t.Error("colour must be off when not requested")
	}
}

func TestColorAndSingleJSON(t *testing.T) {
	rs := results(t)
	var buf bytes.Buffer
	_ = output.Write(&buf, rs[:1], output.Options{Format: output.Text, Color: true})
	if !strings.Contains(buf.String(), "\x1b[") {
		t.Error("expected ANSI colour")
	}
	buf.Reset()
	_ = output.Write(&buf, rs[:1], output.Options{Format: output.JSON})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil || m["query"] != "secure.example.com" {
		t.Errorf("single result should be an object: %v", err)
	}
	buf.Reset()
	_ = output.Write(&buf, rs[:1], output.Options{Format: output.JSON, ForceArray: true})
	if !strings.HasPrefix(buf.String(), "[") {
		t.Error("ForceArray")
	}
}

func TestUnknownValuesNotInvented(t *testing.T) {
	rs := results(t)
	var buf bytes.Buffer
	_ = output.Write(&buf, rs[1:2], output.Options{Format: output.Text})
	// Mobile is reported false by the mocks; everything else shown is real.
	if !strings.Contains(buf.String(), "mobile=no") {
		t.Errorf("flags: %s", buf.String())
	}
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]output.Format{"json": output.JSON, "pretty": output.Pretty, "text": output.Text, "md": output.Markdown, "markdown": output.Markdown} {
		if got, err := output.ParseFormat(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	if _, err := output.ParseFormat("xml"); err == nil {
		t.Error("xml should fail")
	}
}
