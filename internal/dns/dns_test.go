package dns

import (
	"net"
	"slices"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/retlehs/quien/internal/dnsutil"
)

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

	if err := server.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if _, err := isDelegated("delegated.test", conn.LocalAddr().String()); err == nil {
		t.Error("an unreachable resolver should be an error, not undelegated")
	}
}

func TestLookupReportsFailures(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		switch q := r.Question[0]; {
		case q.Name == "missing.test.":
			m.Rcode = mdns.RcodeNameError
		case q.Qtype == mdns.TypeTXT, q.Qtype == mdns.TypePTR:
			m.Rcode = mdns.RcodeServerFailure
		case q.Qtype == mdns.TypeA:
			m.Answer = append(m.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 1),
			})
		}
		_ = w.WriteMsg(m)
	})
	server := &mdns.Server{PacketConn: conn, Handler: handler, Net: "udp"}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	t.Setenv(dnsutil.ResolverEnvVar, conn.LocalAddr().String())

	records, err := Lookup("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(records.Errors) != 2 || records.Errors["TXT"] == "" || records.Errors["PTR"] == "" {
		t.Errorf("Errors = %v, want only TXT and PTR", records.Errors)
	}

	records, err = Lookup("missing.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(records.Errors) != 0 {
		t.Errorf("Errors = %v, want none for a name that doesn't exist", records.Errors)
	}
}

func TestLookupCAA(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		caa := func(owner, tag, value string) *mdns.CAA {
			return &mdns.CAA{
				Hdr:  mdns.RR_Header{Name: owner, Rrtype: mdns.TypeCAA, Class: mdns.ClassINET, Ttl: 60},
				Flag: 128, Tag: tag, Value: value,
			}
		}
		switch name := strings.ToLower(r.Question[0].Name); name {
		case "example.test.":
			m.Answer = []mdns.RR{caa(name, "issuewild", ";"), caa(name, "issue", "b.example"), caa(name, "issue", "a.example")}
		case "alias.other.test.":
			m.Answer = []mdns.RR{&mdns.CNAME{
				Hdr:    mdns.RR_Header{Name: name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
				Target: "example.test.",
			}, caa("example.test.", "issue", "a.example")}
		case "alias.example.test.":
			// The target has no records, but its parent does.
			m.Answer = []mdns.RR{&mdns.CNAME{
				Hdr:    mdns.RR_Header{Name: name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
				Target: "www.other.example.",
			}}
		case "unresolved.example.test.", "loop.example.test.":
			// The resolver leaves the CNAME for the client to follow.
			target := "own-caa.example."
			if name == "loop.example.test." {
				target = name
			}
			m.Answer = []mdns.RR{&mdns.CNAME{
				Hdr:    mdns.RR_Header{Name: name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
				Target: target,
			}}
		case "own-caa.example.":
			m.Answer = []mdns.RR{caa(name, "issue", "target.example")}
		case "binary.test.":
			m.Answer = []mdns.RR{caa(name, "issue", "a\\\\b\n\x1b\xff")} // sent as a\b
		case "other.example.":
			m.Answer = []mdns.RR{caa(name, "issue", "wrong.example")}
		case "test.":
			m.Answer = []mdns.RR{caa(name, "issue", "tld.example")}
		case "broken.test.":
			m.Rcode = mdns.RcodeServerFailure
		case "missing.example.test.":
			m.Rcode = mdns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	server := &mdns.Server{PacketConn: conn, Handler: handler, Net: "udp"}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	tld := []CAARecord{{128, "issue", "tld.example"}}
	all := []CAARecord{{128, "issue", "a.example"}, {128, "issue", "b.example"}, {128, "issuewild", ";"}}
	tests := []struct {
		domain  string
		want    []CAARecord
		from    string
		wantErr string
	}{
		{"example.test.", all, "", ""},
		{"a.b.example.test.", all, "example.test", ""},
		{"alias.other.test.", []CAARecord{{128, "issue", "a.example"}}, "example.test", ""},
		{"alias.example.test.", all, "example.test", ""}, // not the target's parent
		{"unresolved.example.test.", []CAARecord{{128, "issue", "target.example"}}, "own-caa.example", ""},
		{"loop.example.test.", nil, "", "too many CNAMEs"},
		{"binary.test.", []CAARecord{{128, "issue", `a\\b\010\027\255`}}, "", ""},
		{"missing.example.test.", all, "example.test", ""},
		{"www.missing.example.test.", all, "example.test", ""},
		{"none.test.", tld, "test", ""},
		{"none.invalid.", nil, "", ""},
		{"broken.test.", nil, "", "DNS query failed: SERVFAIL"},
		{"sub.broken.test.", nil, "", "broken.test: DNS query failed: SERVFAIL"},
	}
	for _, tt := range tests {
		got, from, err := lookupCAA(tt.domain, conn.LocalAddr().String())
		gotErr := ""
		if err != nil {
			gotErr = err.Error()
		}
		if !slices.Equal(got, tt.want) || from != tt.from || gotErr != tt.wantErr {
			t.Errorf("lookupCAA(%q) = %v, %q, %q; want %v, %q, %q", tt.domain, got, from, gotErr, tt.want, tt.from, tt.wantErr)
		}
	}

	t.Setenv(dnsutil.ResolverEnvVar, conn.LocalAddr().String())
	records, err := Lookup("Example.test") // owner names can differ in case
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(records.CAA, all) || records.CAAFrom != "" {
		t.Errorf("Lookup: CAA = %v from %q, want %v", records.CAA, records.CAAFrom, all)
	}
	records, err = Lookup("www.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(records.CAA, all) || records.CAAFrom != "example.test" {
		t.Errorf("Lookup: CAA = %v from %q, want %v from example.test", records.CAA, records.CAAFrom, all)
	}
	records, err = Lookup("broken.test")
	if err != nil {
		t.Fatal(err)
	}
	if records.Errors["CAA"] == "" {
		t.Error("Lookup should report a failed CAA lookup")
	}
}
