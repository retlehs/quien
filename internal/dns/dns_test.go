package dns

import (
	"net"
	"slices"
	"testing"

	mdns "github.com/miekg/dns"
)

// startTruncatingDNSServer spins up a local UDP+TCP DNS server that returns
// a truncated UDP response (TC flag set, empty answer) but a full answer
// over TCP.
func startTruncatingDNSServer(t *testing.T, domain string, records []string) string {
	t.Helper()

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddr := udpConn.LocalAddr().String()

	tcpLn, err := net.Listen("tcp", udpAddr)
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}

	// TCP handler — returns all records.
	tcpHandler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == mdns.TypeTXT {
			for _, rec := range records {
				m.Answer = append(m.Answer, &mdns.TXT{
					Hdr: mdns.RR_Header{Name: domain, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
					Txt: []string{rec},
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	// UDP handler — always sets TC (truncated) flag with an empty answer.
	udpHandler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
	})

	tcpServer := &mdns.Server{Listener: tcpLn, Handler: tcpHandler, Net: "tcp"}
	udpServer := &mdns.Server{PacketConn: udpConn, Handler: udpHandler, Net: "udp"}

	go func() { _ = tcpServer.ActivateAndServe() }()
	go func() { _ = udpServer.ActivateAndServe() }()

	t.Cleanup(func() {
		_ = tcpServer.Shutdown()
		_ = udpServer.Shutdown()
	})

	return udpAddr
}

func TestQueryTCPFallbackOnTruncation(t *testing.T) {
	domain := "example.com."
	txtRecords := []string{
		"v=spf1 include:_spf.google.com ~all",
		"google-site-verification=abc123",
		"MS=ms12345",
	}
	resolver := startTruncatingDNSServer(t, domain, txtRecords)

	rr, err := query(domain, mdns.TypeTXT, resolver)
	if err != nil {
		t.Fatalf("query returned error: %v", err)
	}

	if len(rr) != len(txtRecords) {
		t.Errorf("expected %d TXT records, got %d", len(txtRecords), len(rr))
	}
}

func TestQueryUDPSuccessSkipsTCPFallback(t *testing.T) {
	domain := "small.example."
	txt := "v=spf1 -all"

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == mdns.TypeTXT {
			m.Answer = append(m.Answer, &mdns.TXT{
				Hdr: mdns.RR_Header{Name: domain, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
				Txt: []string{txt},
			})
		}
		_ = w.WriteMsg(m)
	})
	server := &mdns.Server{PacketConn: conn, Handler: handler, Net: "udp"}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	addr := conn.LocalAddr().String()
	rr, err := query(domain, mdns.TypeTXT, addr)
	if err != nil {
		t.Fatalf("query returned error: %v", err)
	}
	if len(rr) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(rr))
	}
}

func TestParseHTTPS(t *testing.T) {
	hdr := mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeHTTPS, Class: mdns.ClassINET, Ttl: 300}

	service := &mdns.HTTPS{
		Hdr:      hdr,
		Priority: 2,
		Target:   ".",
		Value: []mdns.SVCBKeyValue{
			&mdns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
			&mdns.SVCBPort{Port: 8443},
			&mdns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("192.0.2.1")}},
			&mdns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::1")}},
			&mdns.SVCBECHConfig{ECH: []byte{0x00, 0x01}},
			&mdns.SVCBMandatory{Code: []mdns.SVCBKey{mdns.SVCB_ALPN}},
		}}
	alias := &mdns.HTTPS{
		Hdr:      hdr,
		Priority: 0,
		Target:   "svc.example.net."}

	// Pass the higher-priority record first to confirm sorting by priority.
	got := parseHTTPS([]mdns.RR{service, alias})

	if len(got) != 2 {
		t.Fatalf("expected 2 records, got %d", len(got))
	}

	// Alias (priority 0) should sort ahead of the service record.
	if got[0].Priority != 0 || got[0].Target != "svc.example.net" {
		t.Errorf("record[0] = %+v, want alias mode targeting svc.example.net", got[0])
	}

	svc := got[1]
	if svc.Priority != 2 {
		t.Errorf("priority = %d, want 2", svc.Priority)
	}
	if svc.Target != "." {
		t.Errorf("target = %q, want \".\" (self)", svc.Target)
	}
	if want := []string{"h3", "h2"}; !slices.Equal(svc.ALPN, want) {
		t.Errorf("alpn = %v, want %v", svc.ALPN, want)
	}
	if svc.Port != 8443 {
		t.Errorf("port = %d, want 8443", svc.Port)
	}
	if want := []string{"192.0.2.1"}; !slices.Equal(svc.IPv4Hint, want) {
		t.Errorf("ipv4hint = %v, want %v", svc.IPv4Hint, want)
	}
	if want := []string{"2001:db8::1"}; !slices.Equal(svc.IPv6Hint, want) {
		t.Errorf("ipv6hint = %v, want %v", svc.IPv6Hint, want)
	}
	if svc.ECHConfig != "AAE=" {
		t.Errorf("ech config = %q, want base64 of {0x00,0x01}", svc.ECHConfig)
	}
	if want := []string{"mandatory=alpn"}; !slices.Equal(svc.Params, want) {
		t.Errorf("params = %v, want %v", svc.Params, want)
	}
}

func TestParseHTTPSIgnoresNonHTTPS(t *testing.T) {
	a := &mdns.A{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.1"),
	}
	if got := parseHTTPS([]mdns.RR{a}); got != nil {
		t.Errorf("expected nil for non-HTTPS records, got %v", got)
	}
}

func TestDecodeRNAME(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		want        string
		wantErr     bool
		errContains string
	}{
		{"simple name", "name.domain.com.", "name@domain.com", false, ""},
		{"escaped dots", "test\\.dot\\.period.domain.test.", "test.dot.period@domain.test", false, ""},
		{"escaped backslash before dot", "test\\\\.domain.com.", "test\\@domain.com", false, ""},
		{"missing @ separator", "nodotinname", "", true, "invalid RNAME: must contain both local-part and domain"},
		{"empty input", "", "", true, "invalid RNAME: must contain both local-part and domain"},
		{"single label", "singlelabel.", "", true, "invalid RNAME: must contain both local-part and domain"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeRNAME(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("decodeRNAME(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if err != nil && tt.errContains != "" && err.Error() != tt.errContains {
				t.Errorf("decodeRNAME(%q) error = %v, want error containing %q", tt.input, err, tt.errContains)
			}
			if got != tt.want {
				t.Errorf("decodeRNAME(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestIsDelegated(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		name := r.Question[0].Name
		switch name {
		case "delegated.test.":
			m.Answer = append(m.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns1.example.",
			})
		case "missing.test.", "own-zone.test.":
			m.Rcode = mdns.RcodeNameError
			owner := "test."
			if name == "own-zone.test." {
				owner = name
			}
			m.Ns = append(m.Ns, &mdns.SOA{
				Hdr:  mdns.RR_Header{Name: owner, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 60},
				Ns:   "ns1.example.",
				Mbox: "admin.example.",
			})
		case "broken.test.":
			m.Rcode = mdns.RcodeServerFailure
		case "referral.test.", "parent-referral.test.":
			owner := "test."
			if name == "referral.test." {
				owner = name
			}
			m.Ns = append(m.Ns, &mdns.NS{
				Hdr: mdns.RR_Header{Name: owner, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns1.example.",
			})
		}
		_ = w.WriteMsg(m)
	})
	server := &mdns.Server{PacketConn: conn, Handler: handler, Net: "udp"}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	tests := []struct {
		domain  string
		want    bool
		wantErr bool
	}{
		{"delegated.test", true, false},
		{"missing.test", false, false},
		{"own-zone.test", true, false},
		{"no-ns-records.test", false, false},
		{"broken.test", false, true},
		{"referral.test", true, false},
		{"parent-referral.test", false, true},
	}
	for _, tt := range tests {
		got, err := isDelegated(tt.domain, conn.LocalAddr().String())
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("isDelegated(%q) = %v, %v; want %v, error: %v", tt.domain, got, err, tt.want, tt.wantErr)
		}
	}
}
