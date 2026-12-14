// Package cmd implements the routelookup command-line interface.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/rtlbd/routelookup/internal/config"
	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/output"
	"github.com/rtlbd/routelookup/internal/version"
)

// Exit codes.
const (
	ExitOK          = 0
	ExitFailure     = 1 // unexpected/internal error
	ExitUsage       = 2 // invalid flags or invalid target
	ExitLookup      = 3 // lookup failed (NXDOMAIN, DNS unavailable, timeout)
	ExitPartial     = 4 // batch completed with some failures
	ExitConfig      = 5 // configuration error
	ExitInterrupted = 130
)

// ExitError carries an exit code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

func exitf(code int, format string, args ...any) error {
	return &ExitError{Code: code, Err: fmt.Errorf(format, args...)}
}

// App holds I/O and factories so the CLI can be tested in-process.
type App struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Env    config.LookupEnvFunc
	// StdinIsTTY/StdoutIsTTY/StderrIsTTY describe the terminal.
	StdinIsTTY, StdoutIsTTY, StderrIsTTY bool
	// NewEngine builds the lookup engine (tests inject options here).
	NewEngine func(cfg *config.Config, log *slog.Logger) (*lookup.Engine, error)
	// Context is the base context (defaults to signal-aware background).
	Context context.Context
	// Args overrides os.Args[1:] (tests).
	Args []string
}

// DefaultApp wires the process's real stdio.
func DefaultApp() *App {
	return &App{
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Env:         os.LookupEnv,
		StdinIsTTY:  output.IsTerminal(os.Stdin),
		StdoutIsTTY: output.ColorSupported(os.Stdout),
		StderrIsTTY: output.ColorSupported(os.Stderr),
	}
}

type globalFlags struct {
	configPath string
	timeout    time.Duration
	dnsServers []string
	verbose    bool
	noColor    bool
}

type lookupFlags struct {
	full, jsonOut, pretty                 bool
	format                                string
	noHTTP, noSSL, noDNS, noGeo, noASN    bool
	noRDNS, noCache, progress, noProgress bool
}

// Execute runs the CLI and returns the process exit code.
func Execute(app *App) int {
	ctx := app.Context
	if ctx == nil {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
	}
	root := NewRootCmd(app)
	if app.Args != nil {
		root.SetArgs(app.Args)
	}
	root.SetContext(ctx)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		fmt.Fprintln(app.Stderr, "interrupted")
		return ExitInterrupted
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ee.Err != nil && ee.Err.Error() != "" {
			fmt.Fprintln(app.Stderr, "Error:", ee.Err)
		}
		return ee.Code
	}
	fmt.Fprintln(app.Stderr, "Error:", err)
	// Cobra flag/argument errors.
	return ExitUsage
}

// NewRootCmd builds the command tree.
func NewRootCmd(app *App) *cobra.Command {
	g := &globalFlags{}
	lf := &lookupFlags{}
	root := &cobra.Command{
		Use:   "routelookup [target...]",
		Short: "IP and hostname intelligence lookup",
		Long: `RouteLookup detects whether each target is an IPv4/IPv6 address or a
hostname and collects DNS records, reverse DNS, geolocation, ISP/ASN data,
detection flags, TLS certificate and HTTP information.

Targets can be given as arguments, or one per line on stdin
(use "-" or pipe input with no arguments).`,
		Example: `  routelookup 3.1.73.113
  routelookup 2001:4860:4860::8888
  routelookup google.com --full
  routelookup sg.google.com --json --no-http
  echo example.com | routelookup --output markdown
  routelookup batch targets.txt
  routelookup serve`,
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version.Version,
		RunE: func(c *cobra.Command, args []string) error {
			return runLookup(c, app, g, lf, args)
		},
	}
	root.SetIn(app.Stdin)
	root.SetOut(app.Stdout)
	root.SetErr(app.Stderr)
	root.SetVersionTemplate(fmt.Sprintf("routelookup %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date))

	pf := root.PersistentFlags()
	pf.StringVarP(&g.configPath, "config", "c", "", "path to YAML config file (env: ROUTELOOKUP_CONFIG)")
	pf.DurationVarP(&g.timeout, "timeout", "t", 0, "overall lookup timeout (env: LOOKUP_TIMEOUT, default 20s)")
	pf.StringSliceVar(&g.dnsServers, "dns-server", nil, "DNS server(s) to query, e.g. 1.1.1.1 (env: DNS_SERVERS)")
	pf.BoolVarP(&g.verbose, "verbose", "v", false, "verbose logging to stderr")
	pf.BoolVar(&g.noColor, "no-color", false, "disable coloured output (also NO_COLOR)")

	addLookupFlags(root, lf)
	root.AddCommand(newLookupCmd(app, g), newBatchCmd(app, g), newServeCmd(app, g), newHealthcheckCmd(app), newVersionCmd(app))
	return root
}

func addLookupFlags(c *cobra.Command, lf *lookupFlags) {
	f := c.Flags()
	f.BoolVar(&lf.full, "full", false, "detailed output: all records, headers, certificate chain, provider status")
	f.BoolVar(&lf.jsonOut, "json", false, "JSON output (same as --output json)")
	f.BoolVar(&lf.pretty, "pretty", false, "indented JSON output (same as --output pretty)")
	f.StringVarP(&lf.format, "output", "o", "text", "output format: text, json, pretty, markdown")
	f.BoolVar(&lf.noHTTP, "no-http", false, "skip HTTP/HTTPS probing")
	f.BoolVar(&lf.noSSL, "no-ssl", false, "skip TLS certificate inspection")
	f.BoolVar(&lf.noDNS, "no-dns", false, "skip DNS record collection (addresses are still resolved)")
	f.BoolVar(&lf.noGeo, "no-geo", false, "skip geolocation")
	f.BoolVar(&lf.noASN, "no-asn", false, "skip ISP/ASN data")
	f.BoolVar(&lf.noRDNS, "no-rdns", false, "skip reverse DNS")
	f.BoolVar(&lf.noCache, "no-cache", false, "bypass the cache")
	f.BoolVar(&lf.progress, "progress", false, "show progress on stderr (default with --full on a terminal)")
	f.BoolVar(&lf.noProgress, "no-progress", false, "never show progress")
}

func newLookupCmd(app *App, g *globalFlags) *cobra.Command {
	lf := &lookupFlags{}
	c := &cobra.Command{
		Use:   "lookup [target...]",
		Short: "Look up targets (the default command)",
		Args:  cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return runLookup(c, app, g, lf, args)
		},
	}
	addLookupFlags(c, lf)
	return c
}

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(*cobra.Command, []string) {
			fmt.Fprintf(app.Stdout, "routelookup %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
		},
	}
}

// loadConfig applies config file, environment and global flags.
func loadConfig(app *App, g *globalFlags) (*config.Config, error) {
	env := app.Env
	if env == nil {
		env = os.LookupEnv
	}
	cfg, err := config.LoadWithEnv(g.configPath, env)
	if err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: err}
	}
	if g.timeout > 0 {
		cfg.Lookup.Timeout = config.Duration(g.timeout)
	}
	if len(g.dnsServers) > 0 {
		cfg.DNS.Servers = g.dnsServers
	}
	if err := cfg.Validate(); err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: err}
	}
	return cfg, nil
}

func newLogger(w io.Writer, level, format string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.ToLower(format) == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func buildEngine(app *App, cfg *config.Config, log *slog.Logger) (*lookup.Engine, error) {
	var (
		e   *lookup.Engine
		err error
	)
	if app.NewEngine != nil {
		e, err = app.NewEngine(cfg, log)
	} else {
		e, err = lookup.New(cfg, lookup.WithLogger(log))
	}
	if err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: err}
	}
	return e, nil
}
