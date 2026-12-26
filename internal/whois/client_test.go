package whois

import "testing"

func TestLooksEmpty_ITWhoisResponse(t *testing.T) {
	resp := `Domain:             example.it
Status:             ok
Created:            1998-10-29 00:00:00
Last Update:        2026-03-05 00:53:35
Expire Date:        2027-02-17`

	if LooksEmpty(resp) {
		t.Fatal("LooksEmpty returned true for a valid .it WHOIS response")
	}
}

func TestResponseClassification(t *testing.T) {
	tests := []struct {
		name     string
		resp     string
		empty    bool
		notFound bool
	}{
		{"com", "No match for domain \"EXAMPLE.COM\".", true, true},
		{"xyz", "The queried object does not exist: DOMAIN NOT FOUND", true, true},
		{"xyz without the second phrase", "The queried object does not exist", true, true},
		{"mx", "No_Se_Encontro_El_Objeto/Object_Not_Found", true, true},
		{"ru", "No entries found for the selected source(s).", true, true},
		{"us", "No Data Found", true, true},
		{"il", "% No data was found to match the request criteria.", true, true},
		{"no object", "No Object Found", true, true},
		{"lu", "% No such domain", true, true},
		{"rs", "%ERROR:103: Domain is not registered", true, true},
		{"bg", "DOMAIN NAME: example.bg\nregistration status: available", true, true},
		{"pk", "Domain: example.pk\nStatus: Not Registered, and may be available if valid", true, true},
		{"eu available", "Domain: example.eu\nScript: LATIN\nStatus: AVAILABLE", true, true},
		{"be available", "Domain:\texample.be\nStatus:\tAVAILABLE", true, true},
		{"it available", "Domain:             example.it\nStatus:             AVAILABLE", true, true},
		{"lt available", "Domain:\t\t\texample.lt\nStatus:\t\t\tavailable", true, true},
		{"de free", "Domain: example.de\nStatus: free", true, true},
		{"za available", "<pre>\nAvailable\nDomain: example.za", true, true},
		{"at comment", "% nothing found", true, true},
		{"hk", "The domain has not been registered.", true, true},
		{"radix", ">>> Domain example.online is available for registration", true, true},
		{"edu names the domain", "Domain Name: example.edu\nThe domain name you requested was not found in our database.", true, true},
		{"empty registrar field", "No match for example.com\nRegistrar:", true, true},

		{"ch refused", "Requests of this client are not permitted. Please use https://www.nic.ch/whois/ for queries.", true, false},
		{"rate limited", "WHOIS LIMIT EXCEEDED - SEE WWW.PIR.ORG/WHOIS FOR DETAILS", true, false},
		{"limit in status field", "Status: Query limit exceeded", true, false},
		{"limit after echoed domain", "Domain: example.com\nToo many requests", true, false},
		{"refusal beats not-found wording", "Access denied. Domain not found.", true, false},
		{"record mentioning limits", "Domain: example.com\nRegistrar: Example Inc.\nIf you see \"limit exceeded\", try later.", false, false},
		{"blank", "", true, false},

		{"be registered", "Domain:\texample.be\nStatus:\tNOT AVAILABLE", false, false},
		{"de registered", "Domain: example.de\nStatus: connect", false, false},
		{"kr padded keys", "query : example.kr\n\nDomain Name                 : example.kr\nRegistered Date             : 1999. 07. 28.", false, false},
		{"gg values on the next line", "Domain:\n     example.gg\n\nRegistrar:\n     Example Inc.\n\nName servers:\n     ns1.example.com", false, false},
		{"phrase in legal text", "Domain Name: example.com\nRegistrar: Example Inc.\nData not found here may be redacted.", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LooksEmpty(tt.resp); got != tt.empty {
				t.Errorf("LooksEmpty = %v, want %v", got, tt.empty)
			}
			if got := LooksNotFound(tt.resp); got != tt.notFound {
				t.Errorf("LooksNotFound = %v, want %v", got, tt.notFound)
			}
		})
	}
}
