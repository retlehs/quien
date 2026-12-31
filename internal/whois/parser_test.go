package whois

import (
	"testing"
	"time"
)

func TestParse_StandardResponse(t *testing.T) {
	raw := `Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.iana.org
Registrar URL: http://www.iana.org
Updated Date: 2024-08-14T07:01:38Z
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2025-08-13T04:00:00Z
Registrar: RESERVED-Internet Assigned Numbers Authority
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
DNSSEC: signedDelegation`

	info := Parse(raw)

	if info.DomainName != "EXAMPLE.COM" {
		t.Errorf("DomainName = %q, want %q", info.DomainName, "EXAMPLE.COM")
	}
	if info.Registrar != "RESERVED-Internet Assigned Numbers Authority" {
		t.Errorf("Registrar = %q", info.Registrar)
	}
	if len(info.Status) != 2 {
		t.Errorf("Status count = %d, want 2", len(info.Status))
	}
	if info.Status[0] != "clientDeleteProhibited" {
		t.Errorf("Status[0] = %q, want clientDeleteProhibited", info.Status[0])
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count = %d, want 2", len(info.Nameservers))
	}
	if !info.DNSSEC {
		t.Error("DNSSEC should be true for signedDelegation")
	}
	if info.CreatedDate.Year() != 1995 {
		t.Errorf("CreatedDate year = %d, want 1995", info.CreatedDate.Year())
	}
	if info.ExpiryDate.Year() != 2025 {
		t.Errorf("ExpiryDate year = %d, want 2025", info.ExpiryDate.Year())
	}
	if info.RawResponse != raw {
		t.Error("RawResponse should contain the original response")
	}
}

func TestParse_AlternativeDateFormats(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantYear int
	}{
		{
			name:     "ISO with timezone offset",
			raw:      "Creation Date: 2020-05-10T12:00:00+0000",
			wantYear: 2020,
		},
		{
			name:     "ISO with Z",
			raw:      "Creation Date: 2019-03-15T08:30:00Z",
			wantYear: 2019,
		},
		{
			name:     "date only",
			raw:      "Creation Date: 2018-07-22",
			wantYear: 2018,
		},
		{
			name:     "datetime with space",
			raw:      "Creation Date: 2017-01-05 14:30:00",
			wantYear: 2017,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := Parse(tt.raw)
			if info.CreatedDate.IsZero() {
				t.Fatal("CreatedDate is zero")
			}
			if info.CreatedDate.Year() != tt.wantYear {
				t.Errorf("year = %d, want %d", info.CreatedDate.Year(), tt.wantYear)
			}
		})
	}
}

func TestParse_Contacts(t *testing.T) {
	raw := `Domain Name: test.com
Registrant Name: John Doe
Registrant Organization: Example Inc
Registrant Email: john@example.com
Admin Name: Jane Admin
Admin Email: jane@example.com
Tech Name: Tech Support
Tech Phone: +1.5551234567`

	info := Parse(raw)

	if len(info.Contacts) != 3 {
		t.Fatalf("Contacts count = %d, want 3", len(info.Contacts))
	}

	reg := info.Contacts[0]
	if reg.Role != "registrant" {
		t.Errorf("Contact[0] role = %q, want registrant", reg.Role)
	}
	if reg.Name != "John Doe" {
		t.Errorf("Registrant name = %q", reg.Name)
	}
	if reg.Organization != "Example Inc" {
		t.Errorf("Registrant org = %q", reg.Organization)
	}
	if reg.Email != "john@example.com" {
		t.Errorf("Registrant email = %q", reg.Email)
	}

	admin := info.Contacts[1]
	if admin.Name != "Jane Admin" {
		t.Errorf("Admin name = %q", admin.Name)
	}

	tech := info.Contacts[2]
	if tech.Phone != "+1.5551234567" {
		t.Errorf("Tech phone = %q", tech.Phone)
	}
}

func TestParse_StatusURLStripping(t *testing.T) {
	raw := `Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited`

	info := Parse(raw)

	if len(info.Status) != 1 {
		t.Fatalf("Status count = %d, want 1", len(info.Status))
	}
	if info.Status[0] != "clientTransferProhibited" {
		t.Errorf("Status = %q, want clientTransferProhibited", info.Status[0])
	}
}

func TestParse_EmptyResponse(t *testing.T) {
	info := Parse("")

	if info.DomainName != "" {
		t.Errorf("DomainName should be empty, got %q", info.DomainName)
	}
	if !info.CreatedDate.IsZero() {
		t.Error("CreatedDate should be zero")
	}
}

func TestParse_DNSSECVariants(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"DNSSEC: signedDelegation", true},
		{"DNSSEC: yes", true},
		{"DNSSEC: signed", true},
		{"DNSSEC: unsigned", false},
		{"DNSSEC: no", false},
		{"", false},
	}

	for _, tt := range tests {
		info := Parse(tt.raw)
		if info.DNSSEC != tt.want {
			t.Errorf("Parse(%q).DNSSEC = %v, want %v", tt.raw, info.DNSSEC, tt.want)
		}
	}
}

func TestParse_DuplicateNameservers(t *testing.T) {
	raw := `Name Server: ns1.example.com
Name Server: ns2.example.com
Name Server: ns1.example.com`

	info := Parse(raw)

	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count = %d, want 2 (deduped)", len(info.Nameservers))
	}
}

func TestParse_RegistryDates(t *testing.T) {
	tests := []struct {
		tld                       string
		raw                       string
		created, updated, expires string
	}{
		{
			tld:     "at",
			raw:     "changed:           20241113 19:36:02\nregistered:        20001204 00:00:00",
			created: "2000-12-04T00:00:00Z",
			updated: "2024-11-13T19:36:02Z",
		},
		{
			tld:     "cn",
			raw:     "Registration Time: 2003-03-17 12:20:05\nExpiration Time: 2027-03-17 12:48:36",
			created: "2003-03-17T12:20:05Z",
			expires: "2027-03-17T12:48:36Z",
		},
		{
			tld:     "ee",
			raw:     "registered: 2010-07-04 04:34:46 +03:00\nchanged:    2026-10-19 19:45:09 +03:00\nexpire:     2027-11-09",
			created: "2010-07-04T01:34:46Z",
			updated: "2026-10-19T16:45:09Z",
			expires: "2027-11-09T00:00:00Z",
		},
		{
			// The registrar's record comes after the domain's.
			tld:     "fr",
			raw:     "created:     2000-07-26T22:00:00Z\nExpiry Date: 2027-12-30T17:16:48Z\n\nregistrar:   MARKMONITOR Inc.\nregistered:  2002-01-07T00:00:00Z",
			created: "2000-07-26T22:00:00Z",
			expires: "2027-12-30T17:16:48Z",
		},
		{
			tld:     "hk",
			raw:     "Domain Name Commencement Date: 06-04-2004\nExpiry Date: 31-03-2027",
			created: "2004-04-06T00:00:00Z",
			expires: "2027-03-31T00:00:00Z",
		},
		{
			tld:     "hu",
			raw:     "record created: 2000-03-03",
			created: "2000-03-03T00:00:00Z",
		},
		{
			tld:     "il",
			raw:     "assigned:     05-06-1999\nvalidity:     05-06-2027",
			created: "1999-06-05T00:00:00Z",
			expires: "2027-06-05T00:00:00Z",
		},
		{
			tld:     "kz",
			raw:     "Domain created.........: 1999-06-07 14:01:43 (GMT+0:00)\nLast modified..........: 2012-11-28 04:16:59 (GMT+0:00)\nExpiration date........: 2027-06-06 19:00:00 (GMT+0:00)",
			created: "1999-06-07T14:01:43Z",
			updated: "2012-11-28T04:16:59Z",
			expires: "2027-06-06T19:00:00Z",
		},
		{
			// The contact's record comes after the domain's.
			tld:     "mk",
			raw:     "registered:   13.05.2008 14:00:00\nchanged:      17.04.2014 12:50:32\nexpire:       13.05.2027\n\ncontact:      UNET-C1\ncreated:      17.04.2014 12:50:22",
			created: "2008-05-13T14:00:00Z",
			updated: "2014-04-17T12:50:32Z",
			expires: "2027-05-13T00:00:00Z",
		},
		{
			tld:     "mx",
			raw:     "Created On:        2003-02-24\nExpiration Date:   2027-02-23\nLast Updated On:   2026-01-25",
			created: "2003-02-24T00:00:00Z",
			updated: "2026-01-25T00:00:00Z",
			expires: "2027-02-23T00:00:00Z",
		},
		{
			tld:     "pt",
			raw:     "Creation Date: 09/01/2003 00:00:00\nExpiration Date: 28/02/2027 23:59:00",
			created: "2003-01-09T00:00:00Z",
			expires: "2027-02-28T23:59:00Z",
		},
		{
			tld:     "rs",
			raw:     "Registration date: 10.03.2008 12:31:19\nModification date: 17.02.2026 22:18:21\nExpiration date: 10.03.2027 12:31:19",
			created: "2008-03-10T12:31:19Z",
			updated: "2026-02-17T22:18:21Z",
			expires: "2027-03-10T12:31:19Z",
		},
		{
			tld:     "sk",
			raw:     "Created:                      2003-07-24\nValid Until:                  2027-07-24",
			created: "2003-07-24T00:00:00Z",
			expires: "2027-07-24T00:00:00Z",
		},
		{
			tld:     "tr",
			raw:     "Created on..............: 2001-Aug-23.\nExpires on..............: 2027-Aug-22.",
			created: "2001-08-23T00:00:00Z",
			expires: "2027-08-22T00:00:00Z",
		},
	}

	format := func(d time.Time) string {
		if d.IsZero() {
			return ""
		}
		return d.UTC().Format(time.RFC3339)
	}
	for _, tt := range tests {
		t.Run(tt.tld, func(t *testing.T) {
			info := Parse(tt.raw)
			if got := format(info.CreatedDate); got != tt.created {
				t.Errorf("CreatedDate = %q, want %q", got, tt.created)
			}
			if got := format(info.UpdatedDate); got != tt.updated {
				t.Errorf("UpdatedDate = %q, want %q", got, tt.updated)
			}
			if got := format(info.ExpiryDate); got != tt.expires {
				t.Errorf("ExpiryDate = %q, want %q", got, tt.expires)
			}
		})
	}
}

func TestLooksEmpty_DottedLabels(t *testing.T) {
	raw := "Domain Name............: example.kz\n\nName Server............: ns1.example.com\n\nDomain status..........: ok - Normal state."
	if LooksEmpty(raw) {
		t.Error("LooksEmpty = true for a .kz record")
	}
}

func TestParse_SIExpire(t *testing.T) {
	raw := `domain:     example.si
created:    2023-01-02
expire:     2027-01-02`

	info := Parse(raw)
	if got := info.ExpiryDate.Format(time.DateOnly); got != "2027-01-02" {
		t.Errorf("ExpiryDate = %s, want 2027-01-02", got)
	}
}

func TestParse_ITStyleFields(t *testing.T) {
	raw := `Domain:             example.it
Status:             ok
Created:            1998-10-29 00:00:00
Last Update:        2026-03-05 00:53:35
Expire Date:        2027-02-17`

	info := Parse(raw)

	if info.DomainName != "example.it" {
		t.Errorf("DomainName = %q, want example.it", info.DomainName)
	}
	if info.CreatedDate.Year() != 1998 {
		t.Errorf("CreatedDate year = %d, want 1998", info.CreatedDate.Year())
	}
	if info.UpdatedDate.Year() != 2026 {
		t.Errorf("UpdatedDate year = %d, want 2026", info.UpdatedDate.Year())
	}
	if info.ExpiryDate.Year() != 2027 {
		t.Errorf("ExpiryDate year = %d, want 2027", info.ExpiryDate.Year())
	}
}

func TestParse_NicITSectionedFormat(t *testing.T) {
	raw := `Domain:             example.it
Status:             ok

Registrant
  Organization:     hidden

Admin Contact
  Name:             alice hidden
  Organization:     hidden

Technical Contacts
  Name:             bob hidden
  Organization:     hidden

Registrar
  Organization:     NameCase GmbH
  Name:             NAMECASE-REG
  DNSSEC:           no

Nameservers
  ns1.nidomans.com
  ns2.nidomans.com`

	info := Parse(raw)

	if info.Registrar != "NameCase GmbH" {
		t.Errorf("Registrar = %q, want NameCase GmbH (registrar org should beat registrant org)", info.Registrar)
	}
	if len(info.Nameservers) != 2 || info.Nameservers[0] != "ns1.nidomans.com" {
		t.Errorf("Nameservers = %v, want [ns1.nidomans.com ns2.nidomans.com]", info.Nameservers)
	}
	// Section-prefixed aliases should disambiguate name fields too.
	var admin, tech *string
	for i := range info.Contacts {
		switch info.Contacts[i].Role {
		case "admin":
			admin = &info.Contacts[i].Name
		case "tech":
			tech = &info.Contacts[i].Name
		}
	}
	if admin == nil || *admin != "alice hidden" {
		t.Errorf("admin contact name = %v, want alice hidden", admin)
	}
	if tech == nil || *tech != "bob hidden" {
		t.Errorf("tech contact name = %v, want bob hidden", tech)
	}
}

func TestParse_StateFieldDoesNotPolluteStatus(t *testing.T) {
	// Indented "State: CA" inside a contact block (US state, not domain
	// status) must not end up in info.Status.
	raw := `Domain Name: example.com
Domain Status: ok
Registrant Name: Foo
  State: CA
  Country: US`

	info := Parse(raw)

	for _, s := range info.Status {
		if s == "CA" {
			t.Errorf("info.Status contains %q — geographic State leaked into Status", s)
		}
	}
}

func TestParseDate(t *testing.T) {
	tests := []struct {
		input string
		want  time.Time
	}{
		{"", time.Time{}},
		{"not-a-date", time.Time{}},
		{"2024-01-15", time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC)},
		{"2024-01-15T10:30:00Z", time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)},
	}

	for _, tt := range tests {
		got := parseDate(tt.input)
		if !got.Equal(tt.want) {
			t.Errorf("parseDate(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}
