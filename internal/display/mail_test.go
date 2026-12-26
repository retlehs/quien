package display

import (
	"strings"
	"testing"

	"github.com/retlehs/quien/internal/mail"
)

func TestRenderMailFailedLookups(t *testing.T) {
	out := RenderMail(&mail.Records{
		SPFAnalysis: &mail.SPFAnalysis{Errors: []string{"spf timeout"}},
		Errors:      map[string]string{"MX": "mx timeout", "DMARC": "dmarc timeout", "DKIM": "dkim timeout", "BIMI": "bimi timeout"},
	}, nil, 0)

	for _, want := range []string{"mx timeout", "spf timeout", "dmarc timeout", "dkim timeout", "bimi timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"not found", "No MX records found", "no records found"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("failed lookups shouldn't show %q\n%s", unwanted, out)
		}
	}
}
