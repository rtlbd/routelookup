// Package output renders lookup results as JSON, plain text (optionally
// coloured) or Markdown. All formats are produced from the same Result value
// so they stay consistent.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/rtlbd/routelookup/internal/httpcheck"
	"github.com/rtlbd/routelookup/internal/lookup"
)

// Format is an output format name.
type Format string

// Formats.
const (
	JSON     Format = "json"
	Pretty   Format = "pretty"
	Text     Format = "text"
	Markdown Format = "markdown"
)

// ParseFormat validates a format name.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "json":
		return JSON, nil
	case "pretty", "pretty-json":
		return Pretty, nil
	case "text", "txt", "plain", "":
		return Text, nil
	case "markdown", "md":
		return Markdown, nil
	}
	return "", fmt.Errorf("unknown output format %q (json, pretty, text, markdown)", s)
}

// Options controls rendering.
type Options struct {
	Format Format
	Color  bool
	Full   bool // include every DNS record, HTTP header and certificate chain
	// ForceArray renders JSON as an array even for a single result.
	ForceArray bool
}

// Write renders results to w. Multiple results are rendered as a JSON array
// (json/pretty) or as consecutive sections (text/markdown).
func Write(w io.Writer, results []*lookup.Result, o Options) error {
	switch o.Format {
	case JSON, Pretty:
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		if o.Format == Pretty {
			enc.SetIndent("", "  ")
		}
		if len(results) == 1 && !o.ForceArray {
			return enc.Encode(results[0])
		}
		return enc.Encode(results)
	case Markdown:
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(w)
			}
			writeMarkdown(w, r, o)
		}
		return nil
	default:
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(w)
			}
			writeText(w, r, o)
		}
		return nil
	}
}

// ColorSupported reports whether f is a terminal that should get colours,
// honouring NO_COLOR and TERM=dumb.
func ColorSupported(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return IsTerminal(f)
}

// IsTerminal reports whether f is a character device.
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type painter bool

func (p painter) c(code, s string) string {
	if !p || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p painter) head(s string) string { return p.c("1;36", s) }
func (p painter) key(s string) string  { return p.c("2", s) }
func (p painter) good(s string) string { return p.c("32", s) }
func (p painter) bad(s string) string  { return p.c("31", s) }
func (p painter) warn(s string) string { return p.c("33", s) }
func (p painter) bold(s string) string { return p.c("1", s) }

const unknown = "unknown"

func sv(p *string) string {
	if p == nil {
		return unknown
	}
	return *p
}

func bv(b *bool) string {
	if b == nil {
		return unknown
	}
	if *b {
		return "yes"
	}
	return "no"
}

func fv(f *float64) string {
	if f == nil {
		return unknown
	}
	return strconv.FormatFloat(*f, 'f', 4, 64)
}

func asnv(n *int64) string {
	if n == nil {
		return unknown
	}
	return "AS" + strconv.FormatInt(*n, 10)
}

func location(g lookup.Geo) string {
	var parts []string
	for _, p := range []*string{g.City, g.Region, g.Country} {
		if p != nil && *p != "" {
			parts = append(parts, *p)
		}
	}
	if len(parts) == 0 {
		return unknown
	}
	s := strings.Join(parts, ", ")
	if g.CountryCode != nil {
		s += " (" + *g.CountryCode + ")"
	}
	return s
}

// perIP groups section entries by IP for display.
type perIP struct {
	addr lookup.IPAddress
	geo  *lookup.Geo
	isp  *lookup.ISP
	asn  *lookup.ASN
	sec  *lookup.Security
	rdns *lookup.ReverseDNS
}

func group(d *lookup.Data) []perIP {
	idx := map[string]int{}
	out := make([]perIP, 0, len(d.IPAddresses))
	for _, a := range d.IPAddresses {
		idx[a.IP] = len(out)
		out = append(out, perIP{addr: a})
	}
	for i := range d.Geo {
		if j, ok := idx[d.Geo[i].IP]; ok {
			out[j].geo = &d.Geo[i]
		}
	}
	for i := range d.ISP {
		if j, ok := idx[d.ISP[i].IP]; ok {
			out[j].isp = &d.ISP[i]
		}
	}
	for i := range d.ASN {
		if j, ok := idx[d.ASN[i].IP]; ok {
			out[j].asn = &d.ASN[i]
		}
	}
	for i := range d.Security {
		if j, ok := idx[d.Security[i].IP]; ok {
			out[j].sec = &d.Security[i]
		}
	}
	for i := range d.ReverseDNS {
		if j, ok := idx[d.ReverseDNS[i].IP]; ok {
			out[j].rdns = &d.ReverseDNS[i]
		}
	}
	return out
}

func sources(lists ...[]string) string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return strings.Join(out, ", ")
}

func writeText(w io.Writer, r *lookup.Result, o Options) {
	p := painter(o.Color)
	kv := func(indent int, k, v string) {
		fmt.Fprintf(w, "%s%s %s\n", strings.Repeat(" ", indent), p.key(fmt.Sprintf("%-14s", k+":")), v)
	}
	if !r.Success {
		code, msg := "ERROR", ""
		if r.Error != nil {
			code, msg = r.Error.Code, r.Error.Message
		}
		fmt.Fprintf(w, "%s %s: %s\n", p.bad("✗ "+r.Query), p.bad(code), msg)
		return
	}
	d := r.Data
	fmt.Fprintf(w, "%s %s\n", p.head("● "+d.Target), p.key("("+string(r.Type)+")"))
	if d.Domain != "" && d.Domain != d.Hostname {
		kv(2, "Domain", d.Domain)
	}

	groups := group(d)
	if d.Hostname != "" {
		fmt.Fprintf(w, "\n%s\n", p.bold("Addresses"))
		if len(groups) == 0 {
			fmt.Fprintln(w, "  (none)")
		}
	}
	for _, g := range groups {
		label := fmt.Sprintf("IPv%d", g.addr.Version)
		if d.Hostname != "" {
			fmt.Fprintf(w, "  %s %s\n", p.bold(g.addr.IP), p.key(label))
		} else {
			kv(2, "Version", label)
		}
		in := 4
		if d.Hostname == "" {
			in = 2
		}
		if !g.addr.Public {
			kv(in, "Scope", p.warn(g.addr.Scope))
		}
		if g.rdns != nil {
			v := strings.Join(g.rdns.Names, ", ")
			if v == "" {
				v = "none"
			}
			if g.rdns.Error != "" {
				v = p.warn("error: " + g.rdns.Error)
			}
			kv(in, "Reverse DNS", v)
		}
		if g.geo != nil {
			kv(in, "Location", location(*g.geo))
			if o.Full {
				kv(in, "Postal code", sv(g.geo.PostalCode))
				kv(in, "Coordinates", fv(g.geo.Latitude)+", "+fv(g.geo.Longitude))
			}
			kv(in, "Timezone", sv(g.geo.Timezone))
		}
		if g.isp != nil {
			kv(in, "ISP", sv(g.isp.ISP))
			kv(in, "Organization", sv(g.isp.Organization))
		}
		if g.asn != nil {
			asn := asnv(g.asn.ASN)
			if g.asn.Name != nil {
				asn += " " + *g.asn.Name
			}
			kv(in, "ASN", asn)
			kv(in, "Network", sv(g.asn.Network))
		}
		if g.sec != nil {
			kv(in, "Flags", fmt.Sprintf("hosting=%s proxy=%s vpn=%s tor=%s mobile=%s",
				bv(g.sec.Hosting), bv(g.sec.Proxy), bv(g.sec.VPN), bv(g.sec.Tor), bv(g.sec.Mobile)))
		}
		var srcs []string
		if g.geo != nil {
			srcs = append(srcs, g.geo.Sources...)
		}
		if g.asn != nil {
			srcs = append(srcs, g.asn.Sources...)
		}
		if g.sec != nil {
			srcs = append(srcs, g.sec.Sources...)
		}
		if s := sources(srcs); s != "" {
			kv(in, "Sources", p.key(s))
		}
	}

	if d.DNS != nil {
		fmt.Fprintf(w, "\n%s\n", p.bold("DNS"))
		rec := d.DNS
		list := func(name string, vals []string) {
			if len(vals) == 0 {
				if o.Full {
					kv(2, name, "-")
				}
				return
			}
			if !o.Full && len(vals) > 4 {
				vals = append(vals[:4:4], fmt.Sprintf("… (+%d more, use --full)", len(vals)-4))
			}
			kv(2, name, vals[0])
			for _, v := range vals[1:] {
				fmt.Fprintf(w, "  %-14s %s\n", "", v)
			}
		}
		list("A", rec.A)
		list("AAAA", rec.AAAA)
		list("CNAME", rec.CNAME)
		var mx []string
		for _, m := range rec.MX {
			mx = append(mx, fmt.Sprintf("%d %s", m.Preference, m.Host))
		}
		list("MX", mx)
		list("NS", rec.NS)
		list("TXT", rec.TXT)
		var soa []string
		for _, s := range rec.SOA {
			soa = append(soa, fmt.Sprintf("%s %s %s serial=%d", s.Zone, s.MName, s.RName, s.Serial))
		}
		list("SOA", soa)
		var caa []string
		for _, c := range rec.CAA {
			caa = append(caa, fmt.Sprintf("%d %s %q (%s)", c.Flag, c.Tag, c.Value, c.Name))
		}
		list("CAA", caa)
		if len(rec.Errors) > 0 {
			keys := make([]string, 0, len(rec.Errors))
			for k := range rec.Errors {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				kv(2, k+" error", p.warn(rec.Errors[k]))
			}
		}
	}

	if s := d.SSL; s != nil {
		fmt.Fprintf(w, "\n%s\n", p.bold("TLS"))
		kv(2, "Subject", s.Subject)
		kv(2, "Issuer", s.Issuer)
		status := s.ExpirationStatus
		switch status {
		case "valid":
			status = p.good(status)
		case "expiring_soon":
			status = p.warn(status)
		default:
			status = p.bad(status)
		}
		kv(2, "Valid", fmt.Sprintf("%s → %s (%s, %d days left)", s.ValidFrom.Format("2006-01-02"), s.ValidUntil.Format("2006-01-02"), status, s.DaysRemaining))
		trust := p.good("trusted")
		if !s.Trusted {
			trust = p.bad("untrusted: " + s.VerificationError)
		}
		kv(2, "Trust", trust)
		kv(2, "Protocol", strings.TrimSpace(s.TLSVersion+" "+s.CipherSuite))
		names := s.DNSNames
		if !o.Full && len(names) > 6 {
			names = append(names[:6:6], fmt.Sprintf("… (+%d more)", len(s.DNSNames)-6))
		}
		kv(2, "SAN", strings.Join(names, ", "))
		if o.Full {
			for i, c := range s.Chain {
				kv(2, fmt.Sprintf("Chain[%d]", i), fmt.Sprintf("%s (issuer: %s, expires %s)", c.Subject, c.Issuer, c.NotAfter.Format("2006-01-02")))
			}
		}
	}

	if h := d.HTTP; h != nil {
		fmt.Fprintf(w, "\n%s\n", p.bold("HTTP"))
		avail := p.bad("no")
		if h.HTTPSAvailable {
			avail = p.good("yes")
		}
		kv(2, "HTTPS", avail)
		kv(2, "HTTP→HTTPS", bv(h.HTTPRedirectsHTTPS))
		if h.StatusCode > 0 {
			kv(2, "Status", strconv.Itoa(h.StatusCode))
			kv(2, "Final URL", h.FinalURL)
		}
		if h.ContentType != "" {
			kv(2, "Content-Type", h.ContentType)
		}
		if h.Server != "" {
			kv(2, "Server header", h.Server)
		}
		primary := h.HTTPS
		if !h.HTTPSAvailable {
			primary = h.HTTP
		}
		if primary != nil {
			for _, rd := range primary.Redirects {
				kv(2, "Redirect", fmt.Sprintf("%d %s → %s", rd.StatusCode, rd.URL, rd.Location))
			}
			if o.Full && len(primary.Headers) > 0 {
				keys := make([]string, 0, len(primary.Headers))
				for k := range primary.Headers {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				fmt.Fprintf(w, "  %s\n", p.key("Headers:"))
				for _, k := range keys {
					fmt.Fprintf(w, "    %s: %s\n", k, primary.Headers[k])
				}
			}
		}
		for _, pr := range []struct {
			name string
			err  string
		}{{"https", errOf(h.HTTPS)}, {"http", errOf(h.HTTP)}} {
			if pr.err != "" {
				kv(2, pr.name+" error", p.warn(pr.err))
			}
		}
	}

	if len(r.Meta.Providers) > 0 && o.Full {
		fmt.Fprintf(w, "\n%s\n", p.bold("Providers"))
		for _, st := range r.Meta.Providers {
			line := fmt.Sprintf("%s for %s: %s", st.Name, st.IP, st.Status)
			if st.Cached {
				line += " (cached)"
			}
			if st.Error != "" {
				line += " — " + st.Error
			}
			fmt.Fprintf(w, "  %s\n", line)
		}
	} else {
		var bad []string
		for _, st := range r.Meta.Providers {
			if st.Status == "error" || st.Status == "rate_limited" {
				bad = append(bad, fmt.Sprintf("%s (%s): %s", st.Name, st.IP, st.Error))
			}
		}
		if len(bad) > 0 {
			fmt.Fprintf(w, "\n%s\n", p.bold("Provider issues"))
			for _, b := range bad {
				fmt.Fprintf(w, "  %s\n", p.warn(b))
			}
		}
	}
	if len(r.Meta.Warnings) > 0 {
		fmt.Fprintf(w, "\n%s\n", p.bold("Warnings"))
		for _, wmsg := range r.Meta.Warnings {
			fmt.Fprintf(w, "  %s\n", p.warn("! "+wmsg))
		}
	}
	cached := ""
	if r.Meta.Cached {
		cached = ", cached"
	}
	fmt.Fprintf(w, "\n%s\n", p.key(fmt.Sprintf("Completed in %dms%s at %s", r.Meta.DurationMS, cached, r.Meta.Timestamp)))
}

func errOf(p *httpcheck.Probe) string {
	if p == nil {
		return ""
	}
	return p.Error
}
