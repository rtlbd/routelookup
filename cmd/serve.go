package cmd

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/rtlbd/routelookup/internal/api"
	"github.com/rtlbd/routelookup/internal/cache"
)

func newServeCmd(app *App, g *globalFlags) *cobra.Command {
	var host string
	var port int
	c := &cobra.Command{
		Use:   "serve",
		Short: "Start the REST API server",
		Long: `Start the REST API server.

The server binds 127.0.0.1:8080 by default. Binding a non-loopback address
requires an API key (ROUTELOOKUP_API_KEY) or ROUTELOOKUP_ALLOW_PUBLIC=true.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := loadConfig(app, g)
			if err != nil {
				return err
			}
			if c.Flags().Changed("host") {
				cfg.Server.Host = host
			}
			if c.Flags().Changed("port") {
				cfg.Server.Port = port
			}
			if err := cfg.Validate(); err != nil {
				return &ExitError{Code: ExitConfig, Err: err}
			}
			if err := cfg.CheckExposure(); err != nil {
				return &ExitError{Code: ExitConfig, Err: err}
			}
			level := cfg.Log.Level
			if g.verbose {
				level = "debug"
			}
			log := newLogger(app.Stderr, level, cfg.Log.Format)
			engine, err := buildEngine(app, cfg, log)
			if err != nil {
				return err
			}
			for _, d := range engine.DisabledProviders() {
				log.Info("provider inactive", "provider", d.Name, "reason", d.Reason)
			}
			log.Info("providers enabled", "providers", engine.Providers(), "strategy", cfg.Providers.Strategy)
			if m, ok := engine.Cache().(*cache.Memory); ok {
				m.StartJanitor(c.Context(), time.Minute)
			}
			srv := api.New(cfg, engine, log)
			if err := srv.ListenAndServe(c.Context(), nil); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			return nil
		},
	}
	c.Flags().StringVar(&host, "host", "", "listen address (env: ROUTELOOKUP_HOST, default 127.0.0.1)")
	c.Flags().IntVar(&port, "port", 0, "listen port (env: ROUTELOOKUP_PORT, default 8080)")
	return c
}

func newHealthcheckCmd(app *App) *cobra.Command {
	var url string
	var timeout time.Duration
	c := &cobra.Command{
		Use:    "healthcheck",
		Short:  "Probe a running server's /health endpoint (for container health checks)",
		Args:   cobra.NoArgs,
		Hidden: false,
		RunE: func(c *cobra.Command, _ []string) error {
			if url == "" {
				port := "8080"
				if v, ok := app.Env("ROUTELOOKUP_PORT"); ok && v != "" {
					port = v
				}
				url = "http://127.0.0.1:" + port + "/health"
			}
			ctx, cancel := context.WithTimeout(c.Context(), timeout)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}
			// Health checks target the local server; never use a proxy.
			client := &http.Client{Transport: &http.Transport{Proxy: nil}}
			resp, err := client.Do(req)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("unhealthy: HTTP %d", resp.StatusCode)}
			}
			fmt.Fprintln(app.Stdout, "ok")
			return nil
		},
	}
	c.Flags().StringVar(&url, "url", "", "health URL (default http://127.0.0.1:$ROUTELOOKUP_PORT/health)")
	c.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "request timeout")
	return c
}
