// Package handlers implements the REST API endpoints. Every endpoint uses
// the shared lookup engine; specialized endpoints only constrain the target
// type and the enabled modules.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rtlbd/routelookup/internal/api/middleware"
	"github.com/rtlbd/routelookup/internal/cache"
	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/providers"
	"github.com/rtlbd/routelookup/internal/version"
)

// Engine is the subset of *lookup.Engine used by the handlers.
type Engine interface {
	Lookup(ctx context.Context, input string, opts *lookup.Options) (*lookup.Result, error)
	LookupTarget(ctx context.Context, t lookup.Target, opts *lookup.Options) (*lookup.Result, error)
	Batch(ctx context.Context, inputs []string, opts *lookup.Options, concurrency int) []*lookup.Result
	DefaultOptions() lookup.Options
	Cache() cache.Cache
	Providers() []string
}

// Handlers holds dependencies.
type Handlers struct {
	Engine           Engine
	MaxBatch         int
	BatchConcurrency int
	Limiter          *middleware.RateLimiter
	PrivateAccess    bool
	OpenAPI          []byte
	ready            atomic.Bool
}

// SetReady toggles the readiness probe.
func (h *Handlers) SetReady(v bool) { h.ready.Store(v) }

// OptionOverrides are the per-request module switches. Omitted fields keep
// the server defaults.
type OptionOverrides struct {
	DNS        *bool `json:"dns"`
	Geo        *bool `json:"geo"`
	ASN        *bool `json:"asn"`
	ReverseDNS *bool `json:"reverse_dns"`
	SSL        *bool `json:"ssl"`
	HTTP       *bool `json:"http"`
	NoCache    *bool `json:"no_cache"`
}

// Apply merges overrides into o.
func (ov *OptionOverrides) Apply(o lookup.Options) lookup.Options {
	if ov == nil {
		return o
	}
	set := func(dst *bool, v *bool) {
		if v != nil {
			*dst = *v
		}
	}
	set(&o.DNS, ov.DNS)
	set(&o.Geo, ov.Geo)
	set(&o.ASN, ov.ASN)
	set(&o.ReverseDNS, ov.ReverseDNS)
	set(&o.SSL, ov.SSL)
	set(&o.HTTP, ov.HTTP)
	set(&o.NoCache, ov.NoCache)
	return o
}

// queryOverrides reads ?dns=false&ssl=0 style overrides.
func queryOverrides(r *http.Request) (*OptionOverrides, error) {
	q := r.URL.Query()
	ov := &OptionOverrides{}
	for name, dst := range map[string]**bool{
		"dns": &ov.DNS, "geo": &ov.Geo, "asn": &ov.ASN, "reverse_dns": &ov.ReverseDNS,
		"ssl": &ov.SSL, "http": &ov.HTTP, "no_cache": &ov.NoCache,
	} {
		if v := q.Get(name); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("query parameter %q must be a boolean", name)
			}
			*dst = &b
		}
	}
	return ov, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// StatusFor maps engine error codes to HTTP statuses.
func StatusFor(code string) int {
	switch code {
	case lookup.CodeInvalidTarget:
		return http.StatusBadRequest
	case lookup.CodeNXDomain:
		return http.StatusNotFound
	case lookup.CodeDNSUnavailable:
		return http.StatusBadGateway
	case lookup.CodeTimeout:
		return http.StatusGatewayTimeout
	case lookup.CodeCanceled:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func (h *Handlers) respond(w http.ResponseWriter, r *http.Request, res *lookup.Result) {
	res.Meta.RequestID = middleware.RequestID(r.Context())
	status := http.StatusOK
	if !res.Success {
		code := lookup.CodeInternal
		if res.Error != nil {
			code = res.Error.Code
		}
		status = StatusFor(code)
	}
	writeJSON(w, status, res)
}

type targetKind int

const (
	anyTarget targetKind = iota
	ipOnly
	hostOnly
)

func (h *Handlers) run(w http.ResponseWriter, r *http.Request, raw string, kind targetKind, opts lookup.Options) {
	t, err := lookup.Detect(raw)
	if err == nil {
		switch {
		case kind == ipOnly && !t.Type.IsIP():
			err = fmt.Errorf("%w: %q is not an IP address", lookup.ErrInvalidTarget, raw)
		case kind == hostOnly && t.Type.IsIP():
			err = fmt.Errorf("%w: %q is an IP address, not a hostname", lookup.ErrInvalidTarget, raw)
		}
	}
	if err != nil {
		h.respond(w, r, &lookup.Result{Query: raw, Error: &lookup.ErrorInfo{Code: lookup.CodeInvalidTarget, Message: err.Error()},
			Meta: lookup.Meta{Providers: []providers.Status{}, Timestamp: time.Now().UTC().Format(time.RFC3339)}})
		return
	}
	res, _ := h.Engine.LookupTarget(r.Context(), t, &opts)
	h.respond(w, r, res)
}

func (h *Handlers) optsFromQuery(w http.ResponseWriter, r *http.Request) (lookup.Options, bool) {
	ov, err := queryOverrides(r)
	if err != nil {
		middleware.WriteError(w, r, http.StatusBadRequest, "INVALID_OPTIONS", err.Error())
		return lookup.Options{}, false
	}
	return ov.Apply(h.Engine.DefaultOptions()), true
}

// LookupGet handles GET /api/v1/lookup/{target}.
func (h *Handlers) LookupGet(w http.ResponseWriter, r *http.Request) {
	if o, ok := h.optsFromQuery(w, r); ok {
		h.run(w, r, r.PathValue("target"), anyTarget, o)
	}
}

// LookupRequest is the POST /api/v1/lookup body.
type LookupRequest struct {
	Target  string           `json:"target"`
	Options *OptionOverrides `json:"options"`
}

// LookupPost handles POST /api/v1/lookup.
func (h *Handlers) LookupPost(w http.ResponseWriter, r *http.Request) {
	var req LookupRequest
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		middleware.WriteError(w, r, http.StatusBadRequest, lookup.CodeInvalidTarget, "target is required")
		return
	}
	h.run(w, r, req.Target, anyTarget, req.Options.Apply(h.Engine.DefaultOptions()))
}

// IP handles GET /api/v1/ip/{ip}: IP intelligence only.
func (h *Handlers) IP(w http.ResponseWriter, r *http.Request) {
	if o, ok := h.optsFromQuery(w, r); ok {
		h.run(w, r, r.PathValue("ip"), ipOnly, o)
	}
}

// Hostname handles GET /api/v1/hostname/{hostname}.
func (h *Handlers) Hostname(w http.ResponseWriter, r *http.Request) {
	if o, ok := h.optsFromQuery(w, r); ok {
		h.run(w, r, r.PathValue("hostname"), hostOnly, o)
	}
}

// DNS handles GET /api/v1/dns/{hostname}: DNS records only.
func (h *Handlers) DNS(w http.ResponseWriter, r *http.Request) {
	h.run(w, r, r.PathValue("hostname"), hostOnly, lookup.Options{DNS: true, NoCache: r.URL.Query().Get("no_cache") == "true"})
}

// Reverse handles GET /api/v1/reverse/{ip}: PTR records only.
func (h *Handlers) Reverse(w http.ResponseWriter, r *http.Request) {
	h.run(w, r, r.PathValue("ip"), ipOnly, lookup.Options{ReverseDNS: true, NoCache: r.URL.Query().Get("no_cache") == "true"})
}

// BatchRequest is the POST /api/v1/batch body.
type BatchRequest struct {
	Targets []string         `json:"targets"`
	Options *OptionOverrides `json:"options"`
}

// BatchResponse is the POST /api/v1/batch response.
type BatchResponse struct {
	Success bool             `json:"success"`
	Results []*lookup.Result `json:"results"`
	Meta    BatchMeta        `json:"meta"`
}

// BatchMeta summarizes a batch.
type BatchMeta struct {
	Count      int    `json:"count"`
	Succeeded  int    `json:"succeeded"`
	Failed     int    `json:"failed"`
	DurationMS int64  `json:"duration_ms"`
	Timestamp  string `json:"timestamp"`
	RequestID  string `json:"request_id"`
}

// Batch handles POST /api/v1/batch.
func (h *Handlers) Batch(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req BatchRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.Targets) == 0 {
		middleware.WriteError(w, r, http.StatusBadRequest, "INVALID_BATCH", "targets must be a non-empty array")
		return
	}
	if len(req.Targets) > h.MaxBatch {
		middleware.WriteError(w, r, http.StatusRequestEntityTooLarge, "BATCH_TOO_LARGE", fmt.Sprintf("at most %d targets per batch", h.MaxBatch))
		return
	}
	// Each target beyond the first costs one extra rate-limit token.
	if extra := len(req.Targets) - 1; extra > 0 && h.Limiter != nil {
		if ok, _, wait := h.Limiter.Take(middleware.ClientID(r.Context()), extra); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			middleware.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "batch exceeds remaining rate limit")
			return
		}
	}
	opts := req.Options.Apply(h.Engine.DefaultOptions())
	results := h.Engine.Batch(r.Context(), req.Targets, &opts, h.BatchConcurrency)
	resp := BatchResponse{Success: true, Results: results}
	for _, res := range results {
		res.Meta.RequestID = middleware.RequestID(r.Context())
		if res.Success {
			resp.Meta.Succeeded++
		} else {
			resp.Meta.Failed++
		}
	}
	resp.Meta.Count = len(results)
	resp.Meta.DurationMS = time.Since(start).Milliseconds()
	resp.Meta.Timestamp = time.Now().UTC().Format(time.RFC3339)
	resp.Meta.RequestID = middleware.RequestID(r.Context())
	writeJSON(w, http.StatusOK, resp)
}

// PurgeCache handles DELETE /api/v1/cache. It is only available when API
// access is private (authenticated).
func (h *Handlers) PurgeCache(w http.ResponseWriter, r *http.Request) {
	if !h.PrivateAccess || !middleware.Authenticated(r) {
		middleware.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "cache purge requires API key authentication")
		return
	}
	c := h.Engine.Cache()
	n := 0
	if c != nil {
		n = c.Len()
		c.Purge(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "purged": n})
}

// Health handles GET /health (liveness).
func (h *Handlers) Health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": version.Version})
}

// Ready handles GET /ready (readiness).
func (h *Handlers) Ready(w http.ResponseWriter, _ *http.Request) {
	if !h.ready.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "providers": h.Engine.Providers()})
}

// OpenAPISpec serves the embedded OpenAPI document.
func (h *Handlers) OpenAPISpec(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(h.OpenAPI)
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		middleware.WriteError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			middleware.WriteError(w, r, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body too large")
			return false
		}
		middleware.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "invalid JSON body: "+err.Error())
		return false
	}
	if dec.More() {
		middleware.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must contain a single JSON object")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		middleware.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "unexpected data after JSON object")
		return false
	}
	return true
}
