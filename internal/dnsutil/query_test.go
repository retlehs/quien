package dnsutil

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// startDNSServer runs a local DNS server on the same port for UDP and TCP. A
// nil tcp handler means it only answers UDP.
func startDNSServer(t *testing.T, udp, tcp mdns.HandlerFunc) string {
	t.Helper()
	conn, ln := listen(t, tcp != nil)
	udpServer := &mdns.Server{PacketConn: conn, Handler: udp}
	go func() { _ = udpServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = udpServer.Shutdown() })

	if ln != nil {
		tcpServer := &mdns.Server{Listener: ln, Handler: tcp}
		go func() { _ = tcpServer.ActivateAndServe() }()
		t.Cleanup(func() { _ = tcpServer.Shutdown() })
	}
	return conn.LocalAddr().String()
}

func listen(t *testing.T, withTCP bool) (net.PacketConn, net.Listener) {
	t.Helper()
	// The port picked for UDP is occasionally taken for TCP.
	for range 10 {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if !withTCP {
			return conn, nil
		}
		if ln, err := net.Listen("tcp", conn.LocalAddr().String()); err == nil {
			return conn, ln
		}
		_ = conn.Close()
	}
	t.Fatal("no port free for both UDP and TCP")
	return nil, nil
}

func setTimeouts(t *testing.T, d time.Duration) {
	t.Helper()
	oldUDP, oldTCP := udpTimeout, tcpTimeout
	udpTimeout, tcpTimeout = d, d
	t.Cleanup(func() { udpTimeout, tcpTimeout = oldUDP, oldTCP })
}

func silentHandler(mdns.ResponseWriter, *mdns.Msg) {}

// txtHandler answers with 20 long TXT records, too many for a UDP response.
func txtHandler(truncated bool) mdns.HandlerFunc {
	return func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Truncated = truncated
		for range 20 {
			m.Answer = append(m.Answer, &mdns.TXT{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat("x", 100)},
			})
		}
		_ = w.WriteMsg(m)
	}
}

func emptyHandler(truncated bool, rcode int) mdns.HandlerFunc {
	return func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetRcode(r, rcode)
		m.Truncated = truncated
		_ = w.WriteMsg(m)
	}
}

func TestQueryRetriesOverTCP(t *testing.T) {
	tests := []struct {
		name string
		udp  mdns.HandlerFunc
	}{
		{"truncated", emptyHandler(true, mdns.RcodeSuccess)},
		{"oversized and truncated", txtHandler(true)}, // Tailscale
		{"oversized", txtHandler(false)},
		{"no response", silentHandler}, // also Tailscale
	}
	setTimeouts(t, 200*time.Millisecond)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := startDNSServer(t, tt.udp, txtHandler(false))
			rr, err := Query("example.com.", mdns.TypeTXT, addr)
			if err != nil {
				t.Fatal(err)
			}
			if len(rr) != 20 {
				t.Errorf("got %d records, want 20", len(rr))
			}
		})
	}
}

func TestQueryWithoutTCP(t *testing.T) {
	// A response that fits doesn't need TCP.
	addr := startDNSServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Answer = []mdns.RR{&mdns.TXT{
			Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
			Txt: []string{"small"},
		}}
		_ = w.WriteMsg(m)
	}, nil)
	if rr, err := Query("example.com.", mdns.TypeTXT, addr); err != nil || len(rr) != 1 {
		t.Errorf("got %v, %v; want one record", rr, err)
	}

	// One that doesn't fit is an error, not an empty answer.
	addr = startDNSServer(t, txtHandler(true), nil)
	_, err := Query("example.com.", mdns.TypeTXT, addr)
	if err == nil {
		t.Fatal("expected an error when the TCP retry fails")
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("error should leave out addresses: %v", err)
	}
}

func TestQueryTimeout(t *testing.T) {
	setTimeouts(t, 100*time.Millisecond)
	addr := startDNSServer(t, silentHandler, silentHandler)
	_, err := Query("example.com.", mdns.TypeTXT, addr)
	if err == nil || err.Error() != "TCP retry: i/o timeout" {
		t.Errorf("err = %v, want TCP retry: i/o timeout", err)
	}
}

func TestQueryRcodes(t *testing.T) {
	addr := startDNSServer(t, emptyHandler(false, mdns.RcodeNameError), nil)
	if _, err := Query("example.com.", mdns.TypeTXT, addr); !errors.Is(err, ErrNXDomain) {
		t.Errorf("NXDOMAIN: err = %v, want ErrNXDomain", err)
	}

	addr = startDNSServer(t, emptyHandler(false, mdns.RcodeServerFailure), nil)
	if _, err := Query("example.com.", mdns.TypeTXT, addr); err == nil || errors.Is(err, ErrNXDomain) {
		t.Errorf("SERVFAIL: err = %v, want an error other than ErrNXDomain", err)
	}
}
