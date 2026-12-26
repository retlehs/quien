package display

import (
	"strings"
	"testing"

	"github.com/retlehs/quien/internal/tlsinfo"
)

func TestRenderTLSFallback(t *testing.T) {
	out := RenderTLS(&tlsinfo.CertInfo{Host: "www.example.com", Subject: "example.com", ApexError: "i/o timeout"})
	for _, want := range []string{"www.example.com", "Couldn't reach example.com", "i/o timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}

	out = RenderTLS(&tlsinfo.CertInfo{Host: "example.com", Subject: "example.com"})
	if strings.Contains(out, "Couldn't reach") {
		t.Errorf("shouldn't warn when the domain was reached\n%s", out)
	}
}
