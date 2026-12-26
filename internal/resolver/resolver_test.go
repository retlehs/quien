package resolver

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/retlehs/quien/internal/model"
	"github.com/retlehs/quien/internal/rdap"
)

func TestMergeFromWhois_FillsEmptyFields(t *testing.T) {
	// RDAP returned only the basics — no contacts, no registrar.
	info := &model.DomainInfo{
		DomainName: "example.org",
		Status:     []string{"active"},
	}
	whoisCreated := time.Date(2003, 3, 28, 0, 0, 0, 0, time.UTC)
	whoisExpiry := time.Date(2035, 3, 28, 0, 0, 0, 0, time.UTC)
	w := &model.DomainInfo{
		Registrar:   "MarkMonitor Inc.",
		Status:      []string{"this should be ignored"},
		Nameservers: []string{"ns1.example.org", "ns2.example.org"},
		CreatedDate: whoisCreated,
		ExpiryDate:  whoisExpiry,
		Contacts: []model.Contact{
			{Role: "registrant", Organization: "Example Org"},
		},
	}

	mergeFromWhois(info, w)

	if info.Registrar != "MarkMonitor Inc." {
		t.Errorf("Registrar = %q, want MarkMonitor Inc.", info.Registrar)
	}
	if !reflect.DeepEqual(info.Status, []string{"active"}) {
		t.Errorf("Status = %v, want [active] (RDAP value preserved)", info.Status)
	}
	if !reflect.DeepEqual(info.Nameservers, []string{"ns1.example.org", "ns2.example.org"}) {
		t.Errorf("Nameservers = %v", info.Nameservers)
	}
	if !info.CreatedDate.Equal(whoisCreated) {
		t.Errorf("CreatedDate = %v, want %v", info.CreatedDate, whoisCreated)
	}
	if !info.ExpiryDate.Equal(whoisExpiry) {
		t.Errorf("ExpiryDate = %v, want %v", info.ExpiryDate, whoisExpiry)
	}
	if len(info.Contacts) != 1 || info.Contacts[0].Organization != "Example Org" {
		t.Errorf("Contacts = %v", info.Contacts)
	}
}

func TestMergeFromWhois_RDAPWinsWhereBothHaveData(t *testing.T) {
	rdapCreated := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	whoisCreated := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	info := &model.DomainInfo{
		DomainName:  "example.com",
		Registrar:   "RDAP Registrar",
		Status:      []string{"clientHold"},
		Nameservers: []string{"a.iana-servers.net"},
		CreatedDate: rdapCreated,
		Contacts: []model.Contact{
			{Role: "registrant", Name: "From RDAP"},
		},
	}
	w := &model.DomainInfo{
		Registrar:   "WHOIS Registrar",
		Status:      []string{"ok"},
		Nameservers: []string{"x.example"},
		CreatedDate: whoisCreated,
		Contacts: []model.Contact{
			{Role: "registrant", Name: "From WHOIS"},
		},
	}

	mergeFromWhois(info, w)

	if info.Registrar != "RDAP Registrar" {
		t.Errorf("Registrar = %q, RDAP should win", info.Registrar)
	}
	if !reflect.DeepEqual(info.Status, []string{"clientHold"}) {
		t.Errorf("Status = %v, RDAP should win", info.Status)
	}
	if !reflect.DeepEqual(info.Nameservers, []string{"a.iana-servers.net"}) {
		t.Errorf("Nameservers = %v, RDAP should win", info.Nameservers)
	}
	if !info.CreatedDate.Equal(rdapCreated) {
		t.Errorf("CreatedDate = %v, RDAP should win", info.CreatedDate)
	}
	if info.Contacts[0].Name != "From RDAP" {
		t.Errorf("Contacts[0].Name = %q, RDAP should win", info.Contacts[0].Name)
	}
}

func TestMergeFromWhois_PropagatesExtensions(t *testing.T) {
	info := &model.DomainInfo{DomainName: "auda.org.au"}
	w := &model.DomainInfo{
		Extensions:       map[string]string{"Registrant": "Example Pty Ltd", "Type": "Company"},
		ExtensionSection: "Eligibility",
	}

	mergeFromWhois(info, w)

	if len(info.Extensions) != 2 {
		t.Errorf("Extensions len = %d, want 2", len(info.Extensions))
	}
	if info.Extensions["Registrant"] != "Example Pty Ltd" {
		t.Errorf("Extensions[Registrant] = %q, want Example Pty Ltd", info.Extensions["Registrant"])
	}
	if info.ExtensionSection != "Eligibility" {
		t.Errorf("ExtensionSection = %q, want Eligibility", info.ExtensionSection)
	}
}

func TestMergeFromWhois_EmptyWhoisIsNoOp(t *testing.T) {
	info := &model.DomainInfo{
		DomainName: "example.com",
		Registrar:  "Some Registrar",
		Status:     []string{"ok"},
	}
	before := *info

	mergeFromWhois(info, &model.DomainInfo{})

	if !reflect.DeepEqual(*info, before) {
		t.Errorf("empty WHOIS modified info: got %+v, want %+v", *info, before)
	}
}

func TestCombine(t *testing.T) {
	const domain = "example.dev"
	const refused = "Requests of this client are not permitted."
	dialErr := errors.New("no such host")
	record := &model.DomainInfo{DomainName: domain}

	const (
		found = iota
		notFound
		inconclusive
	)
	tests := []struct {
		name      string
		rdapInfo  *model.DomainInfo
		rdapErr   error
		whoisRaw  string
		whoisErr  error
		delegated bool
		dnsErr    error
		want      int
	}{
		{name: "RDAP record, WHOIS unreachable", rdapInfo: record, whoisErr: dialErr, want: found},
		{name: "RDAP record beats WHOIS not found", rdapInfo: record, whoisRaw: "No match", want: found},
		{name: "RDAP not found, WHOIS record", rdapErr: rdap.ErrNotFound, whoisRaw: "Registrar: Example Inc.", want: found},

		{name: "RDAP not found, WHOIS unreachable", rdapErr: rdap.ErrNotFound, whoisErr: dialErr, want: notFound},
		{name: "RDAP not found, WHOIS refused", rdapErr: rdap.ErrNotFound, whoisRaw: refused, want: notFound},
		{name: "WHOIS not found", whoisRaw: "Status: AVAILABLE", want: notFound},

		{name: "RDAP not found, WHOIS has parent record", rdapErr: rdap.ErrNotFound, whoisRaw: "Domain: DEV\nRegistrar: Example Inc.", want: notFound},
		{name: "RDAP not found, WHOIS has parent record, delegated", rdapErr: rdap.ErrNotFound, whoisRaw: "Domain: dev\nRegistrar: Example Inc.", delegated: true, want: inconclusive},
		{name: "RDAP not found, WHOIS rate limited, delegated", rdapErr: rdap.ErrNotFound, whoisRaw: "Status: Query limit exceeded", delegated: true, want: inconclusive},
		{name: "WHOIS rate limited", whoisRaw: "Status: Query limit exceeded", want: inconclusive},
		{name: "WHOIS has parent record with trailing dot", whoisRaw: "Domain: DEV.\nRegistrar: Example Inc.", want: inconclusive},
		{name: "WHOIS has parent record", whoisRaw: "Domain: dev\nRegistrar: Example Inc.", want: inconclusive},
		{name: "RDAP not found, WHOIS unreachable, delegated", rdapErr: rdap.ErrNotFound, whoisErr: dialErr, delegated: true, want: inconclusive},
		{name: "RDAP not found, WHOIS refused, delegated", rdapErr: rdap.ErrNotFound, whoisRaw: refused, delegated: true, want: inconclusive},
		{name: "WHOIS not found, delegated", whoisRaw: "not found", delegated: true, want: inconclusive},
		{name: "WHOIS not found, DNS failed", whoisRaw: "not found", dnsErr: errors.New("SERVFAIL"), want: inconclusive},
		{name: "WHOIS refused", whoisRaw: refused, want: inconclusive},
		{name: "WHOIS unreachable", whoisErr: dialErr, want: inconclusive},
		{name: "RDAP failed, WHOIS unreachable", rdapErr: errors.New("RDAP returned status 500"), whoisErr: dialErr, want: inconclusive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isDelegated := func(string) (bool, error) { return tt.delegated, tt.dnsErr }
			info, err := combine(domain, tt.rdapInfo, tt.rdapErr, tt.whoisRaw, tt.whoisErr, isDelegated)

			got := inconclusive
			if err == nil && info != nil {
				got = found
			} else if e, ok := errors.AsType[*NotFoundError](err); ok {
				got = notFound
				if e.Domain != domain {
					t.Errorf("Domain = %q, want %q", e.Domain, domain)
				}
			}
			if got != tt.want {
				t.Errorf("got %d, want %d (info: %v, err: %v)", got, tt.want, info, err)
			}
		})
	}
}

func TestCombine_OnlyMergesRecords(t *testing.T) {
	for name, whoisRaw := range map[string]string{
		"parent record": "Domain: AC.UK.\nRegistrar: Parent Inc.\nStatus: active",
		"available":     "Domain: example.ac.uk\nStatus: AVAILABLE",
		"rate limited":  "Status: Query limit exceeded",
	} {
		t.Run(name, func(t *testing.T) {
			rdapInfo := &model.DomainInfo{DomainName: "example.ac.uk"}
			info, err := combine("example.ac.uk", rdapInfo, nil, whoisRaw, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if info.Registrar != "" || len(info.Status) != 0 {
				t.Errorf("merged from a response that isn't a record: %+v", info)
			}
		})
	}
}
