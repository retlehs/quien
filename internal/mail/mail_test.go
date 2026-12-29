package mail

import (
	"net"
	"reflect"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/retlehs/quien/internal/dnsutil"
)

func TestMergeDKIMSelectors(t *testing.T) {
	tests := []struct {
		name     string
		user     []string
		defaults []string
		want     []string
	}{
		{
			name:     "no user selectors keeps defaults in order",
			defaults: []string{"default", "google", "selector1"},
			want:     []string{"default", "google", "selector1"},
		},
		{
			name:     "user selectors come first",
			user:     []string{"foo", "bar"},
			defaults: []string{"default", "google"},
			want:     []string{"foo", "bar", "default", "google"},
		},
		{
			name:     "dedupes case-insensitively, preserving user spelling",
			user:     []string{"Google", "custom"},
			defaults: []string{"default", "google"},
			want:     []string{"Google", "custom", "default"},
		},
		{
			name:     "trims whitespace and drops empty entries",
			user:     []string{"  foo  ", "", "   "},
			defaults: []string{"default"},
			want:     []string{"foo", "default"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeDKIMSelectors(tc.user, tc.defaults)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("mergeDKIMSelectors(%v, %v) = %v, want %v", tc.user, tc.defaults, got, tc.want)
			}
		})
	}
}

// startDKIMServer spins up a UDP DNS server that returns a TXT record for each
// selector in records, and NXDOMAIN otherwise.
func startDKIMServer(t *testing.T, domain string, records map[string]string) string {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		suffix := "._domainkey." + domain + "."
		if q.Qtype == mdns.TypeTXT && strings.HasSuffix(q.Name, suffix) {
			sel := strings.TrimSuffix(q.Name, suffix)
			if val, ok := records[sel]; ok {
				m.Answer = append(m.Answer, &mdns.TXT{
					Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
					Txt: []string{val},
				})
			} else {
				m.Rcode = mdns.RcodeNameError
			}
		}
		_ = w.WriteMsg(m)
	})

	server := &mdns.Server{PacketConn: conn, Handler: handler, Net: "udp"}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	return conn.LocalAddr().String()
}

func TestLookupDKIMUserSelectorHit(t *testing.T) {
	domain := "example.com"
	resolver := startDKIMServer(t, domain, map[string]string{
		"custom": "v=DKIM1; k=rsa; p=PUBKEY",
	})

	got, err := lookupDKIM(domain, []string{"custom", "default"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 DKIM record, got %d", len(got))
	}
	if got[0].Selector != "custom" {
		t.Errorf("selector: got %q, want %q", got[0].Selector, "custom")
	}
	if !strings.Contains(strings.ToLower(got[0].Value), "v=dkim1") {
		t.Errorf("value missing v=dkim1: %q", got[0].Value)
	}
}

func TestLookupDKIMPreservesSelectorOrder(t *testing.T) {
	domain := "example.com"
	resolver := startDKIMServer(t, domain, map[string]string{
		"google":  "v=DKIM1; k=rsa; p=A",
		"custom":  "v=DKIM1; k=rsa; p=B",
		"default": "v=DKIM1; k=rsa; p=C",
	})

	// Order: user-supplied "custom" first, then built-ins "default", "google".
	selectors := mergeDKIMSelectors([]string{"custom"}, []string{"default", "google"})
	got, err := lookupDKIM(domain, selectors, resolver)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"custom", "default", "google"}
	if len(got) != len(want) {
		t.Fatalf("expected %d records, got %d", len(want), len(got))
	}
	for i, sel := range want {
		if got[i].Selector != sel {
			t.Errorf("position %d: got %q, want %q", i, got[i].Selector, sel)
		}
	}
}

func TestSelectorsFromEnv(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want []string
	}{
		{name: "unset", env: "", want: nil},
		{name: "single value", env: "foo", want: []string{"foo"}},
		{name: "comma separated", env: "foo,bar,baz", want: []string{"foo", "bar", "baz"}},
		{name: "trims whitespace and drops empties", env: " foo , , bar ,", want: []string{"foo", "bar"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(DKIMSelectorsEnvVar, tc.env)
			got := selectorsFromEnv()
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("selectorsFromEnv() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLookupDKIMSkipsNonDKIMTXT(t *testing.T) {
	domain := "example.com"
	resolver := startDKIMServer(t, domain, map[string]string{
		"foo": "not a dkim record",
		"bar": "v=DKIM1; k=rsa; p=PUBKEY",
	})

	got, err := lookupDKIM(domain, []string{"foo", "bar"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 DKIM record, got %d", len(got))
	}
	if got[0].Selector != "bar" {
		t.Errorf("selector: got %q, want %q", got[0].Selector, "bar")
	}
}

func TestLookupDKIMVersionTag(t *testing.T) {
	tests := []struct {
		name string
		txt  string
		want bool
	}{
		{name: "no version", txt: "k=rsa; t=s; p=PUBKEY", want: true},
		{name: "only a key", txt: "p=PUBKEY", want: true},
		{name: "spaces around version", txt: "v = DKIM1; p=PUBKEY", want: true},
		{name: "no version and no key", txt: "k=rsa; t=s", want: false},
		{name: "SPF", txt: "v=spf1 include:example.net -all", want: false},
		{name: "DMARC", txt: "v=DMARC1; p=none", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			domain := "example.com"
			resolver := startDKIMServer(t, domain, map[string]string{"s1": tc.txt})

			got, err := lookupDKIM(domain, []string{"s1"}, resolver)
			if err != nil {
				t.Fatal(err)
			}
			var want []DKIMRecord
			if tc.want {
				want = []DKIMRecord{{Selector: "s1", Value: tc.txt}}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("lookupDKIM() = %v, want %v", got, want)
			}
		})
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
		switch q := r.Question[0]; q.Name {
		case "example.test.", "_dmarc.example.test.", "k1._domainkey.example.test.":
			m.Rcode = mdns.RcodeServerFailure
		case "google._domainkey.example.test.":
			m.Answer = append(m.Answer, &mdns.TXT{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
				Txt: []string{"v=DKIM1; p=KEY"},
			})
		default: // including BIMI
			m.Rcode = mdns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	server := &mdns.Server{PacketConn: conn, Handler: handler, Net: "udp"}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	t.Setenv(dnsutil.ResolverEnvVar, conn.LocalAddr().String())
	t.Setenv(DKIMSelectorsEnvVar, "")

	records, err := Lookup("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(records.Errors) != 3 {
		t.Errorf("Errors = %v, want only MX, DMARC and DKIM", records.Errors)
	}
	for _, name := range []string{"MX", "DMARC", "DKIM"} {
		if !strings.Contains(records.Errors[name], "SERVFAIL") {
			t.Errorf("Errors[%s] = %q, want SERVFAIL", name, records.Errors[name])
		}
	}
	if len(records.DKIM) != 1 {
		t.Errorf("DKIM = %v, want the selector that worked", records.DKIM)
	}
	if records.SPFAnalysis == nil || len(records.SPFAnalysis.Errors) == 0 {
		t.Error("a failed SPF lookup should be reported in SPFAnalysis")
	}
}
