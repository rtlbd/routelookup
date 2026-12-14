// Package api wires the REST API: routes, middleware and the HTTP server.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rtlbd/routelookup/docs"
	"github.com/rtlbd/routelookup/internal/api/handlers"
	"github.com/rtlbd/routelookup/internal/api/middleware"
	"github.com/rtlbd/routelookup/internal/config"
)

// Server is the REST API server.
type Server struct {
	cfg      *config.Config
	log      *slog.Logger
	handlers *handlers.Handlers
	handler  http.Handler
}

// New builds the API around engine.
func New(cfg *config.Config, engine handlers.Engine, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	limiter := middleware.NewRateLimiter(cfg.Server.RateLimit, cfg.Server.RateBurst)
	h := &handlers.Handlers{
		Engine:           engine,
		MaxBatch:         cfg.Server.MaxBatch,
		BatchConcurrency: cfg.Lookup.Concurrency,
		Limiter:          limiter,
		PrivateAccess:    cfg.PrivateAccess(),
		OpenAPI:          docs.OpenAPI,
	}
	h.SetReady(true)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", h.Health)
	mux.HandleFunc("GET /ready", h.Ready)
	mux.HandleFunc("GET /openapi.yaml", h.OpenAPISpec)
	mux.HandleFunc("GET /api/v1/lookup/{target}", h.LookupGet)
	mux.HandleFunc("POST /api/v1/lookup", h.LookupPost)
	mux.HandleFunc("GET /api/v1/ip/{ip}", h.IP)
	mux.HandleFunc("GET /api/v1/hostname/{hostname}", h.Hostname)
	mux.HandleFunc("GET /api/v1/dns/{hostname}", h.DNS)
	mux.HandleFunc("GET /api/v1/reverse/{ip}", h.Reverse)
	mux.HandleFunc("POST /api/v1/batch", h.Batch)
	mux.HandleFunc("DELETE /api/v1/cache", h.PurgeCache)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		middleware.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "no such endpoint")
	})

	public := func(r *http.Request) bool {
		return r.URL.Path == "/health" || r.URL.Path == "/ready" || r.URL.Path == "/openapi.yaml"
	}
	keys := make([]string, 0, len(cfg.Server.APIKeys))
	for _, k := range cfg.Server.APIKeys {
		keys = append(keys, k.Value())
	}

	handler := middleware.Chain(mux,
		middleware.Recover(log),
		middleware.RequestIDs,
		middleware.ClientIdentity(cfg.Server.TrustProxy),
		middleware.AuditLog(log),
		middleware.SecurityHeaders,
		middleware.CORS(cfg.Server.CORSOrigins),
		middleware.RateLimit(limiter, public),
		middleware.Auth(keys, cfg.PrivateAccess(), public),
		middleware.MaxBody(cfg.Server.MaxBodyBytes),
		middleware.Timeout(cfg.Server.RequestTimeout.D()),
	)
	return &Server{cfg: cfg, log: log, handlers: h, handler: handler}
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// Addr returns the configured listen address.
func (s *Server) Addr() string {
	host := s.cfg.Server.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(s.cfg.Server.Port)
}

// ListenAndServe serves until ctx is cancelled, then shuts down gracefully.
// If ln is nil, the configured address is used.
func (s *Server) ListenAndServe(ctx context.Context, ln net.Listener) error {
	if err := s.cfg.CheckExposure(); err != nil {
		return err
	}
	if ln == nil {
		var err error
		ln, err = net.Listen("tcp", s.Addr())
		if err != nil {
			return err
		}
	}
	reqTimeout := s.cfg.Server.RequestTimeout.D()
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      reqTimeout + 10*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	if !config.IsLoopbackHost(s.cfg.Server.Host) && len(s.cfg.Server.APIKeys) == 0 {
		s.log.Warn("API is exposed on a non-loopback address without authentication", "addr", ln.Addr().String())
	}
	s.log.Info("api server listening", "addr", ln.Addr().String(), "private_access", s.cfg.PrivateAccess())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	s.handlers.SetReady(false)
	s.log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), s.cfg.Server.ShutdownTimeout.D())
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return err
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
