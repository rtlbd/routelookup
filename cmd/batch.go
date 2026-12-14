package cmd

import (
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/rtlbd/routelookup/internal/output"
)

func newBatchCmd(app *App, g *globalFlags) *cobra.Command {
	lf := &lookupFlags{}
	var concurrency int
	c := &cobra.Command{
		Use:   "batch <file|->",
		Short: "Look up every target listed in a file (one per line, # comments allowed)",
		Example: `  routelookup batch targets.txt --json
  cat targets.txt | routelookup batch - --no-http --no-ssl`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			oo, err := lf.outputOptions(app, g)
			if err != nil {
				return err
			}
			var r io.Reader = app.Stdin
			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return exitf(ExitUsage, "open %s: %v", args[0], err)
				}
				defer f.Close()
				r = f
			}
			targets, err := readTargets(r, maxCLITargets)
			if err != nil {
				return exitf(ExitUsage, "reading targets: %v", err)
			}
			if len(targets) == 0 {
				return exitf(ExitUsage, "no targets found in %s", args[0])
			}
			cfg, err := loadConfig(app, g)
			if err != nil {
				return err
			}
			level := "warn"
			if g.verbose {
				level = "debug"
			}
			engine, err := buildEngine(app, cfg, newLogger(app.Stderr, level, "text"))
			if err != nil {
				return err
			}
			opts := lf.apply(engine.DefaultOptions())
			showProgress := !lf.noProgress && app.StderrIsTTY
			results := runBatch(c.Context(), app, engine, targets, &opts, concurrency, showProgress)
			// Batch JSON is always an array, even for one target.
			oo.ForceArray = true
			if err := output.Write(app.Stdout, results, oo); err != nil {
				return exitf(ExitFailure, "writing output: %v", err)
			}
			return exitCodeFor(results)
		},
	}
	addLookupFlags(c, lf)
	c.Flags().IntVar(&concurrency, "concurrency", 0, "parallel lookups (default: lookup.concurrency)")
	return c
}
