package tlsinfo

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIssuerName(t *testing.T) {
	tests := []struct {
		name string
		org  []string
		cn   string
		want string
	}{
		{"org and cn differ", []string{"Let's Encrypt"}, "E8", "Let's Encrypt E8"},
		{"cn only", nil, "R3", "R3"},
		{"org only", []string{"DigiCert Inc"}, "", "DigiCert Inc"},
		{"org equals cn", []string{"CloudFlare"}, "CloudFlare", "CloudFlare"},
		{"org equals cn case insensitive", []string{"Cloudflare"}, "CLOUDFLARE", "Cloudflare"},
		{"both empty", nil, "", ""},
		{"multiple orgs", []string{"Org A", "Org B"}, "CN", "Org A, Org B CN"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &x509.Certificate{
				Issuer: pkix.Name{
					Organization: tt.org,
					CommonName:   tt.cn,
				},
			}
			got := issuerName(cert)
			if got != tt.want {
				t.Errorf("issuerName() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTryWWW(t *testing.T) {
	apexErr := &net.OpError{Op: "dial", Err: errors.New("apex timeout")}
	wwwDown := &net.OpError{Op: "dial", Err: errors.New("www timeout")}
	badCert := errors.New("certificate has expired")

	tests := []struct {
		name     string
		domain   string
		wwwErr   error
		wantHost string
		wantErr  string
	}{
		{name: "www works", domain: "example.com", wantHost: "www.example.com"},
		{name: "second-level suffix", domain: "example.co.uk", wantHost: "www.example.co.uk"},
		{name: "both unreachable", domain: "example.com", wwwErr: wwwDown, wantErr: "dial: apex timeout"},
		{name: "www has a bad certificate", domain: "example.com", wwwErr: badCert, wantErr: "dial: apex timeout; www.example.com: certificate has expired"},
		{name: "subdomain", domain: "mail.example.com", wantErr: "dial: apex timeout"},
		{name: "registrable name starting with www", domain: "www.com", wantErr: "dial: apex timeout"},
		{name: "hosting suffix", domain: "s3.amazonaws.com", wantErr: "dial: apex timeout"},
		{name: "IP address", domain: "192.0.2.1", wantErr: "dial: apex timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, err := tryWWW(tt.domain, apexErr, func(host string) (*CertInfo, error) {
				if tt.wwwErr != nil {
					return nil, tt.wwwErr
				}
				return &CertInfo{Host: host}, nil
			})
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Errorf("got %+v, %v; want error %q", cert, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cert.Host != tt.wantHost || cert.ApexError != apexErr.Error() {
				t.Errorf("got %+v, want host %q and the apex error", cert, tt.wantHost)
			}
		})
	}
}

func TestIsRegisteredDomain(t *testing.T) {
	for domain, want := range map[string]bool{
		"example.com":         true,
		"example.co.uk":       true,
		"xn--bcher-kva.de":    true,
		"github.io":           true, // a registered domain that's also a hosting suffix
		"amazonaws.com":       true,
		"mail.example.com":    false,
		"foo.github.io":       false,
		"s3.amazonaws.com":    false,
		"foo.run.app":         false,
		"foo.r.appspot.com":   false,
		"com":                 false,
		"co.uk":               false,
		"example.unknown-tld": false,
		"localhost":           false,
		"192.0.2.1":           false,
		"2001:db8::1":         false,
	} {
		if got := isRegisteredDomain(domain); got != want {
			t.Errorf("isRegisteredDomain(%q) = %v, want %v", domain, got, want)
		}
	}
}

func TestLookupWithFallback(t *testing.T) {
	unreachable := &net.OpError{Op: "dial", Err: errors.New("i/o timeout")}
	badCert := errors.New("certificate has expired")

	tests := []struct {
		name     string
		attempts []error // for the apex, in order
		wantHost string
		wantErr  error
	}{
		{"works", []error{nil}, "example.com", nil},
		{"works on the last attempt", []error{unreachable, unreachable, nil}, "example.com", nil},
		{"never reached", []error{unreachable, unreachable, unreachable}, "www.example.com", nil},
		{"answered once", []error{badCert, unreachable, unreachable}, "", badCert},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel() // waits between attempts
			calls := 0
			cert, err := lookupWithFallback("example.com", func(host string) (*CertInfo, error) {
				if host == "example.com" {
					calls++
					if err := tt.attempts[calls-1]; err != nil {
						return nil, err
					}
				}
				return &CertInfo{Host: host}, nil
			})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && cert.Host != tt.wantHost {
				t.Errorf("Host = %q, want %q", cert.Host, tt.wantHost)
			}
			if calls != len(tt.attempts) {
				t.Errorf("tried the apex %d times, want %d", calls, len(tt.attempts))
			}
		})
	}
}

func TestIsUnreachable(t *testing.T) {
	dial := func(addr string) error {
		_, err := tls.DialWithDialer(&net.Dialer{Timeout: 200 * time.Millisecond}, "tcp", addr, nil)
		return err
	}

	server := httptest.NewTLSServer(nil)
	defer server.Close()
	if err := dial(server.Listener.Addr().String()); err == nil || isUnreachable(err) {
		t.Errorf("untrusted certificate: err = %v, want one that counts as reachable", err)
	}

	// Accepts connections but never answers, then closes them.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(ln.Addr().String()); err == nil || isUnreachable(err) {
		t.Errorf("no handshake: err = %v, want one that counts as reachable", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Read(make([]byte, 1))    // wait until it's fully connected
			_ = conn.(*net.TCPConn).SetLinger(0) // reset instead of a clean close
			_ = conn.Close()
		}
	}()
	if err := dial(ln.Addr().String()); err == nil || isUnreachable(err) {
		t.Errorf("reset: err = %v, want one that counts as reachable", err)
	}

	_ = ln.Close()
	if err := dial(ln.Addr().String()); !isUnreachable(err) {
		t.Errorf("closed port: err = %v, want unreachable", err)
	}
	if err := (&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host"}}); !isUnreachable(err) {
		t.Errorf("no address: err = %v, want unreachable", err)
	}
}

func TestCertInfoJSON(t *testing.T) {
	out, err := json.Marshal(CertInfo{Host: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); !strings.Contains(got, `"Host":"example.com"`) || strings.Contains(got, "ApexError") {
		t.Errorf("want Host and no ApexError: %s", got)
	}
}
