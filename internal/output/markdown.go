package output

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/rtlbd/routelookup/internal/lookup"
)

// mdEscape escapes characters that would break a Markdown table cell.
func mdEscape(s string) string {
	r := strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ", "`", "'")
	return r.Replace(s)
}

func writeMarkdown(w io.Writer, r *lookup.Result, o Options) {
	if !r.Success {
		code, msg := "ERROR", ""
		if r.Error != nil {
			code, msg = r.Error.Code, r.Error.Message
		}
		fmt.Fprintf(w, "## %s\n\n**Error:** `%s` — %s\n", mdEscape(r.Query), code, mdEscape(msg))
		return
	}
	d := r.Data
	fmt.Fprintf(w, "## %s\n\n", mdEscape(d.Target))
	fmt.Fprintf(w, "- **Type:** %s\n", r.Type)
	if d.Domain != "" {
		fmt.Fprintf(w, "- **Registrable domain:** %s\n", d.Domain)
	}
	fmt.Fprintf(w, "- **Generated:** %s (%d ms)\n\n", r.Meta.Timestamp, r.Meta.DurationMS)

	groups := group(d)
	if len(groups) > 0 {
		fmt.Fprintln(w, "### IP intelligence")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| IP | Ver | Reverse DNS | Location | Timezone | ISP | Organization | ASN | Network | Hosting | Proxy | VPN | Tor | Mobile | Sources |")
		fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
		for _, g := range groups {
			cells := []string{g.addr.IP, strconv.Itoa(g.addr.Version)}
			rd := "—"
			if g.rdns != nil && len(g.rdns.Names) > 0 {
				rd = strings.Join(g.rdns.Names, ", ")
			}
			cells = append(cells, rd)
			loc, tz := unknown, unknown
			if !g.addr.Public {
				loc = g.addr.Scope
			}
			if g.geo != nil {
				loc, tz = location(*g.geo), sv(g.geo.Timezone)
			}
			isp, org, asn, network := unknown, unknown, unknown, unknown
			if g.isp != nil {
				isp, org = sv(g.isp.ISP), sv(g.isp.Organization)
			}
			if g.asn != nil {
				asn = asnv(g.asn.ASN)
				if g.asn.Name != nil {
					asn += " " + *g.asn.Name
				}
				network = sv(g.asn.Network)
			}
			cells = append(cells, loc, tz, isp, org, asn, network)
			if g.sec != nil {
				cells = append(cells, bv(g.sec.Hosting), bv(g.sec.Proxy), bv(g.sec.VPN), bv(g.sec.Tor), bv(g.sec.Mobile))
			} else {
				cells = append(cells, unknown, unknown, unknown, unknown, unknown)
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
			cells = append(cells, sources(srcs))
			for i := range cells {
				cells[i] = mdEscape(cells[i])
			}
			fmt.Fprintf(w, "| %s |\n", strings.Join(cells, " | "))
		}
		fmt.Fprintln(w)
	}

	if rec := d.DNS; rec != nil {
		fmt.Fprintln(w, "### DNS records")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Type | Value |")
		fmt.Fprintln(w, "|---|---|")
		row := func(t, v string) { fmt.Fprintf(w, "| %s | %s |\n", t, mdEscape(v)) }
		for _, v := range rec.A {
			row("A", v)
		}
		for _, v := range rec.AAAA {
			row("AAAA", v)
		}
		for _, v := range rec.CNAME {
			row("CNAME", v)
		}
		for _, m := range rec.MX {
			row("MX", fmt.Sprintf("%d %s", m.Preference, m.Host))
		}
		for _, v := range rec.NS {
			row("NS", v)
		}
		for _, v := range rec.TXT {
			row("TXT", v)
		}
		for _, s := range rec.SOA {
			row("SOA", fmt.Sprintf("%s %s %s %d", s.Zone, s.MName, s.RName, s.Serial))
		}
		for _, c := range rec.CAA {
			row("CAA", fmt.Sprintf("%d %s \"%s\" (%s)", c.Flag, c.Tag, c.Value, c.Name))
		}
		fmt.Fprintln(w)
	}

	if s := d.SSL; s != nil {
		fmt.Fprintln(w, "### TLS certificate")
		fmt.Fprintln(w)
		fmt.Fprintf(w, "- **Subject:** %s\n", mdEscape(s.Subject))
		fmt.Fprintf(w, "- **Issuer:** %s\n", mdEscape(s.Issuer))
		fmt.Fprintf(w, "- **Valid:** %s → %s (%s, %d days remaining)\n", s.ValidFrom.Format("2006-01-02"), s.ValidUntil.Format("2006-01-02"), s.ExpirationStatus, s.DaysRemaining)
		fmt.Fprintf(w, "- **Trusted:** %t", s.Trusted)
		if s.VerificationError != "" {
			fmt.Fprintf(w, " (%s)", mdEscape(s.VerificationError))
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "- **Protocol:** %s %s\n", s.TLSVersion, s.CipherSuite)
		fmt.Fprintf(w, "- **SAN:** %s\n", mdEscape(strings.Join(s.DNSNames, ", ")))
		if o.Full {
			for i, c := range s.Chain {
				fmt.Fprintf(w, "- **Chain[%d]:** %s (issuer %s, expires %s)\n", i, mdEscape(c.Subject), mdEscape(c.Issuer), c.NotAfter.Format("2006-01-02"))
			}
		}
		fmt.Fprintln(w)
	}

	if h := d.HTTP; h != nil {
		fmt.Fprintln(w, "### HTTP")
		fmt.Fprintln(w)
		fmt.Fprintf(w, "- **HTTPS available:** %t\n", h.HTTPSAvailable)
		fmt.Fprintf(w, "- **HTTP redirects to HTTPS:** %s\n", bv(h.HTTPRedirectsHTTPS))
		if h.StatusCode > 0 {
			fmt.Fprintf(w, "- **Status:** %d\n- **Final URL:** %s\n", h.StatusCode, mdEscape(h.FinalURL))
		}
		if h.ContentType != "" {
			fmt.Fprintf(w, "- **Content-Type:** %s\n", mdEscape(h.ContentType))
		}
		if h.Server != "" {
			fmt.Fprintf(w, "- **Server header:** %s\n", mdEscape(h.Server))
		}
		fmt.Fprintln(w)
	}

	if len(r.Meta.Providers) > 0 {
		fmt.Fprintln(w, "### Providers")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Provider | IP | Status | Cached | Detail |")
		fmt.Fprintln(w, "|---|---|---|---|---|")
		for _, st := range r.Meta.Providers {
			fmt.Fprintf(w, "| %s | %s | %s | %t | %s |\n", st.Name, st.IP, st.Status, st.Cached, mdEscape(st.Error))
		}
		fmt.Fprintln(w)
	}
	if len(r.Meta.Warnings) > 0 {
		fmt.Fprintln(w, "### Warnings")
		fmt.Fprintln(w)
		for _, wm := range r.Meta.Warnings {
			fmt.Fprintf(w, "- %s\n", mdEscape(wm))
		}
		fmt.Fprintln(w)
	}
}
