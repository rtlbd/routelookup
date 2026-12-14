// Package tlscheck inspects a host's TLS certificate over an SSRF-safe
// connection. Certificate validity is evaluated explicitly so that invalid
// or expired certificates are still reported rather than hidden behind a
// handshake error. No application data is ever sent.
package tlscheck

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/rtlbd/routelookup/internal/netsafe"
)

// Certificate describes one certificate in the presented chain.
type Certificate struct {
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	SerialNumber      string    `json:"serial_number"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	IsCA              bool      `json:"is_ca"`
	SignatureAlg      string    `json:"signature_algorithm"`
	PublicKeyAlg      string    `json:"public_key_algorithm"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
}

// Info is the TLS inspection result.
type Info struct {
	Host              string        `json:"host"`
	IP                string        `json:"ip"`
	Port              int           `json:"port"`
	TLSVersion        string        `json:"tls_version"`
	CipherSuite       string        `json:"cipher_suite"`
	ALPN              string        `json:"alpn,omitempty"`
	Subject           string        `json:"subject"`
	Issuer            string        `json:"issuer"`
	DNSNames          []string      `json:"dns_names"`
	IPAddresses       []string      `json:"ip_addresses,omitempty"`
	ValidFrom         time.Time     `json:"valid_from"`
	ValidUntil        time.Time     `json:"valid_until"`
	DaysRemaining     int           `json:"days_remaining"`
	Expired           bool          `json:"expired"`
	ExpirationStatus  string        `json:"expiration_status"` // valid, expiring_soon, expired, not_yet_valid
	HostnameMatch     bool          `json:"hostname_match"`
	Trusted           bool          `json:"trusted"`
	VerificationError string        `json:"verification_error,omitempty"`
	Chain             []Certificate `json:"chain"`
}

// Checker performs TLS inspections.
type Checker struct {
	Dialer  *netsafe.Dialer
	Timeout time.Duration
	// Roots overrides the system trust store (tests).
	Roots *x509.CertPool
	Now   func() time.Time
}

// Check connects to host on port 443 using one of addrs (already resolved;
// they are re-validated by the dialer) and inspects the certificate.
func (c *Checker) Check(ctx context.Context, host string, addrs []netip.Addr) (*Info, error) {
	return c.CheckPort(ctx, host, addrs, 443)
}

// CheckPort is Check with an explicit port.
func (c *Checker) CheckPort(ctx context.Context, host string, addrs []netip.Addr, port int) (*Info, error) {
	if err := c.Dialer.Policy.CheckPort(port); err != nil {
		return nil, err
	}
	if err := c.Dialer.Policy.CheckHost(host); err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if len(addrs) == 0 {
		var err error
		if addrs, err = c.Dialer.SafeAddrs(ctx, host); err != nil {
			return nil, err
		}
	}
	raw, err := c.Dialer.DialAddrs(ctx, addrs, port)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}

	sni := host
	if _, err := netip.ParseAddr(host); err == nil {
		sni = "" // SNI must not be an IP literal
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: sni,
		// Verification is performed manually below so that untrusted or
		// expired certificates can still be described. Nothing is sent over
		// this connection after the handshake.
		InsecureSkipVerify: true, //nolint:gosec // see comment above
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("server presented no certificate")
	}

	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	leaf := st.PeerCertificates[0]
	info := &Info{
		Host:        host,
		IP:          remoteIP(raw.RemoteAddr()),
		Port:        port,
		TLSVersion:  tls.VersionName(st.Version),
		CipherSuite: tls.CipherSuiteName(st.CipherSuite),
		ALPN:        st.NegotiatedProtocol,
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		DNSNames:    append([]string{}, leaf.DNSNames...),
		ValidFrom:   leaf.NotBefore.UTC(),
		ValidUntil:  leaf.NotAfter.UTC(),
	}
	for _, ip := range leaf.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	info.DaysRemaining = int(leaf.NotAfter.Sub(now).Hours() / 24)
	switch {
	case now.Before(leaf.NotBefore):
		info.ExpirationStatus = "not_yet_valid"
	case now.After(leaf.NotAfter):
		info.Expired = true
		info.ExpirationStatus = "expired"
	case leaf.NotAfter.Sub(now) < 30*24*time.Hour:
		info.ExpirationStatus = "expiring_soon"
	default:
		info.ExpirationStatus = "valid"
	}
	info.HostnameMatch = leaf.VerifyHostname(host) == nil

	inter := x509.NewCertPool()
	for _, cert := range st.PeerCertificates[1:] {
		inter.AddCert(cert)
	}
	opts := x509.VerifyOptions{Roots: c.Roots, Intermediates: inter, CurrentTime: now}
	if sni != "" {
		opts.DNSName = host
	}
	if _, err := leaf.Verify(opts); err != nil {
		info.VerificationError = err.Error()
	} else {
		info.Trusted = true
	}
	for _, cert := range st.PeerCertificates {
		sum := sha256.Sum256(cert.Raw)
		info.Chain = append(info.Chain, Certificate{
			Subject:           cert.Subject.String(),
			Issuer:            cert.Issuer.String(),
			SerialNumber:      strings.ToUpper(cert.SerialNumber.Text(16)),
			NotBefore:         cert.NotBefore.UTC(),
			NotAfter:          cert.NotAfter.UTC(),
			IsCA:              cert.IsCA,
			SignatureAlg:      cert.SignatureAlgorithm.String(),
			PublicKeyAlg:      cert.PublicKeyAlgorithm.String(),
			FingerprintSHA256: hex.EncodeToString(sum[:]),
		})
	}
	return info, nil
}

func remoteIP(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	return a.String()
}
