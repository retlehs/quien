package tlsinfo

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/retlehs/quien/internal/retry"
	"golang.org/x/net/publicsuffix"
)

type CertInfo struct {
	Host string // the host that presented the certificate
	// ApexError is why the domain that was looked up couldn't be reached, if
	// the certificate is from its www host instead.
	ApexError string `json:",omitempty"`

	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	SANs      []string
	Serial    string
	SigAlgo   string
	KeyUsage  []string
	IsExpired bool
	DaysLeft  int
}

const timeout = 5 * time.Second

// LookupWithFallback is Lookup with retries. If a domain like example.com can't
// be reached at all, it tries www.example.com. Any other failure, such as a bad
// certificate, is the answer for that domain and is returned as is.
func LookupWithFallback(domain string) (*CertInfo, error) {
	return lookupWithFallback(domain, Lookup)
}

func lookupWithFallback(domain string, lookup func(string) (*CertInfo, error)) (*CertInfo, error) {
	var answered error // from any attempt that got as far as connecting
	cert, err := retry.Do(func() (*CertInfo, error) {
		cert, err := lookup(domain)
		if err != nil && !isUnreachable(err) {
			answered = err
		}
		return cert, err
	})
	if err == nil {
		return cert, nil
	}
	if answered != nil {
		return nil, answered
	}
	return tryWWW(domain, err, lookup)
}

// tryWWW looks up the www host of a domain that couldn't be reached. It returns
// apexErr if the domain isn't one that would have a www host.
func tryWWW(domain string, apexErr error, lookup func(string) (*CertInfo, error)) (*CertInfo, error) {
	if strings.HasPrefix(domain, "www.") || !isRegisteredDomain(domain) {
		return nil, apexErr
	}

	www := "www." + domain
	cert, err := lookup(www)
	if err != nil {
		if isUnreachable(err) {
			return nil, apexErr
		}
		return nil, fmt.Errorf("%w; %s: %w", apexErr, www, err)
	}
	cert.ApexError = apexErr.Error()
	return cert, nil
}

// isRegisteredDomain reports whether a domain is directly below a registry's
// suffix, like example.co.uk. Unlike resolver.RegistrableDomain, it doesn't
// count shared hosting suffixes like s3.amazonaws.com, which are subdomains.
func isRegisteredDomain(domain string) bool {
	suffix, icann := publicsuffix.PublicSuffix(domain)
	for !icann {
		_, parent, ok := strings.Cut(suffix, ".")
		if !ok {
			return false // unknown TLD or an IP address
		}
		suffix, icann = publicsuffix.PublicSuffix(parent)
	}
	label, ok := strings.CutSuffix(domain, "."+suffix)
	return ok && !strings.Contains(label, ".")
}

// isUnreachable reports whether an error happened before connecting, including
// when the host has no address.
func isUnreachable(err error) bool {
	opErr, ok := errors.AsType[*net.OpError](err)
	return ok && opErr.Op == "dial"
}

// Lookup performs a TLS handshake and returns certificate info.
func Lookup(domain string) (*CertInfo, error) {
	addr := net.JoinHostPort(domain, "443")

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: domain,
	})
	if isUnreachable(err) {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer func() { _ = conn.Close() }()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates presented")
	}

	cert := certs[0]
	now := time.Now()

	daysLeft := max(int(cert.NotAfter.Sub(now).Hours()/24), 0)

	info := &CertInfo{
		Host:      domain,
		Subject:   cert.Subject.CommonName,
		Issuer:    issuerName(cert),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		SANs:      cert.DNSNames,
		Serial:    cert.SerialNumber.Text(16),
		SigAlgo:   cert.SignatureAlgorithm.String(),
		IsExpired: now.After(cert.NotAfter),
		DaysLeft:  daysLeft,
	}

	info.KeyUsage = keyUsageStrings(cert)

	return info, nil
}

func keyUsageStrings(cert *x509.Certificate) []string {
	var usages []string
	for _, u := range cert.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			usages = append(usages, "Server Auth")
		case x509.ExtKeyUsageClientAuth:
			usages = append(usages, "Client Auth")
		default:
			usages = append(usages, fmt.Sprintf("ExtKeyUsage(%d)", u))
		}
	}
	return usages
}

func issuerName(cert *x509.Certificate) string {
	cn := cert.Issuer.CommonName
	org := strings.Join(cert.Issuer.Organization, ", ")
	switch {
	case org != "" && cn != "" && !strings.EqualFold(org, cn):
		return org + " " + cn
	case org != "":
		return org
	default:
		return cn
	}
}
