package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/output"
)

func (lf *lookupFlags) outputOptions(app *App, g *globalFlags) (output.Options, error) {
	f, err := output.ParseFormat(lf.format)
	if err != nil {
		return output.Options{}, &ExitError{Code: ExitUsage, Err: err}
	}
	if lf.jsonOut {
		f = output.JSON
	}
	if lf.pretty {
		f = output.Pretty
	}
	return output.Options{Format: f, Full: lf.full, Color: app.StdoutIsTTY && !g.noColor && f == output.Text}, nil
}

func (lf *lookupFlags) apply(o lookup.Options) lookup.Options {
	if lf.noHTTP {
		o.HTTP = false
	}
	if lf.noSSL {
		o.SSL = false
	}
	if lf.noDNS {
		o.DNS = false
	}
	if lf.noGeo {
		o.Geo = false
	}
	if lf.noASN {
		o.ASN = false
	}
	if lf.noRDNS {
		o.ReverseDNS = false
	}
	o.NoCache = lf.noCache
	return o
}

// readTargets reads one target per line, ignoring blanks and # comments.
func readTargets(r io.Reader, limit int) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		// Allow "target, target" and whitespace-separated lists too.
		out = append(out, strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })...)
		if limit > 0 && len(out) > limit {
			return nil, fmt.Errorf("more than %d targets", limit)
		}
	}
	return out, sc.Err()
}

const maxCLITargets = 100000

func runLookup(c *cobra.Command, app *App, g *globalFlags, lf *lookupFlags, args []string) error {
	oo, err := lf.outputOptions(app, g)
	if err != nil {
		return err
	}
	targets := args
	if len(args) == 1 && args[0] == "-" || len(args) == 0 && !app.StdinIsTTY && app.Stdin != nil {
		targets, err = readTargets(app.Stdin, maxCLITargets)
		if err != nil {
			return exitf(ExitUsage, "reading stdin: %v", err)
		}
	}
	if len(targets) == 0 {
		_ = c.Help()
		return &ExitError{Code: ExitUsage, Err: errors.New("no target given")}
	}
	cfg, err := loadConfig(app, g)
	if err != nil {
		return err
	}
	level := "warn"
	if g.verbose {
		level = "debug"
	}
	log := newLogger(app.Stderr, level, "text")
	engine, err := buildEngine(app, cfg, log)
	if err != nil {
		return err
	}
	opts := lf.apply(engine.DefaultOptions())

	showProgress := !lf.noProgress && app.StderrIsTTY && (lf.progress || lf.full)
	var results []*lookup.Result
	if len(targets) == 1 {
		var sp *spinner
		if showProgress {
			sp = startSpinner(app.Stderr, "looking up "+targets[0])
			opts.Progress = sp.Set
		}
		res, _ := engine.Lookup(c.Context(), targets[0], &opts)
		sp.Stop()
		results = []*lookup.Result{res}
	} else {
		results = runBatch(c.Context(), app, engine, targets, &opts, 0, showProgress)
	}
	if err := output.Write(app.Stdout, results, oo); err != nil {
		return exitf(ExitFailure, "writing output: %v", err)
	}
	return exitCodeFor(results)
}

// runBatch runs a batch with an optional "n/total" progress line.
func runBatch(ctx context.Context, app *App, engine *lookup.Engine, targets []string, opts *lookup.Options, concurrency int, progress bool) []*lookup.Result {
	if !progress {
		return engine.Batch(ctx, targets, opts, concurrency)
	}
	sp := startSpinner(app.Stderr, fmt.Sprintf("looking up %d targets", len(targets)))
	defer sp.Stop()
	// Batch in chunks so progress can be reported without changing the
	// engine's ordering guarantees.
	chunk := 16
	if concurrency > chunk {
		chunk = concurrency
	}
	out := make([]*lookup.Result, 0, len(targets))
	for i := 0; i < len(targets); i += chunk {
		end := min(i+chunk, len(targets))
		sp.Set(fmt.Sprintf("%d/%d done", i, len(targets)))
		out = append(out, engine.Batch(ctx, targets[i:end], opts, concurrency)...)
	}
	return out
}

func exitCodeFor(results []*lookup.Result) error {
	failed := 0
	invalid := 0
	for _, r := range results {
		if !r.Success {
			failed++
			if r.Error != nil && r.Error.Code == lookup.CodeInvalidTarget {
				invalid++
			}
		}
	}
	switch {
	case failed == 0:
		return nil
	case failed < len(results):
		return &ExitError{Code: ExitPartial, Err: fmt.Errorf("%d of %d lookups failed", failed, len(results))}
	case invalid == len(results):
		return &ExitError{Code: ExitUsage, Err: errors.New("")}
	default:
		return &ExitError{Code: ExitLookup, Err: errors.New("")}
	}
}

// spinner is a minimal stderr progress indicator.
type spinner struct {
	w     io.Writer
	mu    sync.Mutex
	msg   string
	done  chan struct{}
	wg    sync.WaitGroup
	start time.Time
}

func startSpinner(w io.Writer, msg string) *spinner {
	s := &spinner{w: w, msg: msg, done: make(chan struct{}), start: time.Now()}
	s.wg.Add(1)
	go s.loop()
	return s
}

func (s *spinner) loop() {
	defer s.wg.Done()
	frames := []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for i := 0; ; i++ {
		s.mu.Lock()
		fmt.Fprintf(s.w, "\r\x1b[2K%c %s (%.1fs)", frames[i%len(frames)], s.msg, time.Since(s.start).Seconds())
		s.mu.Unlock()
		select {
		case <-s.done:
			fmt.Fprint(s.w, "\r\x1b[2K")
			return
		case <-t.C:
		}
	}
}

// Set updates the message. Safe on a nil spinner.
func (s *spinner) Set(msg string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.msg = msg
	s.mu.Unlock()
}

// Stop clears the line. Safe on a nil spinner.
func (s *spinner) Stop() {
	if s == nil {
		return
	}
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	s.wg.Wait()
}
