package mail

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/retlehs/quien/internal/dnsutil"
)

// DKIMSelectorsEnvVar holds a comma-separated list of DKIM selectors that are
// probed in addition to the built-in common-selector list.
const DKIMSelectorsEnvVar = "QUIEN_DKIM_SELECTORS"

type Records struct {
	MX          []MXRecord
	MXResolved  []dnsutil.HostResolution `json:",omitempty"`
	SPF         string
	SPFAnalysis *SPFAnalysis `json:",omitempty"`
	DMARC       string
	DKIM        []DKIMRecord
	BIMI        *BIMIRecord `json:",omitempty"`
	// Errors has the lookups that failed: MX, DMARC, DKIM or BIMI. SPF errors
	// are in SPFAnalysis.
	Errors dnsutil.LookupErrors `json:",omitempty"`
}

type MXRecord struct {
	Host     string
	Priority uint16
}

type DKIMRecord struct {
	Selector string
	Value    string
}

type BIMIRecord struct {
	Raw     string   `json:",omitempty"`
	LogoURL string   `json:",omitempty"`
	VMCURL  string   `json:",omitempty"`
	VMC     *VMCInfo `json:",omitempty"`
}

type VMCInfo struct {
	Subject    string `json:",omitempty"`
	Issuer     string `json:",omitempty"`
	NotBefore  time.Time
	NotAfter   time.Time
	IsExpired  bool   `json:",omitempty"`
	DaysLeft   int    `json:",omitempty"`
	ChainValid bool   `json:",omitempty"`
	HasBIMIEKU bool   `json:",omitempty"`
	Error      string `json:",omitempty"`
}

// Common DKIM selectors used by popular email providers
var dkimSelectors = []string{
	"default",
	"google",
	"selector1", // Microsoft
	"selector2", // Microsoft
	"k1",        // Mailchimp
	"mandrill",
	"s1",
	"s2",
	"mail",
	"dkim",
	"sm1",  // Salesforce
	"sm2",  // Salesforce
	"sig1", // Hubspot
}

// LookupOptions tunes Lookup behavior.
type LookupOptions struct {
	// DKIMSelectors are user-supplied selectors probed in addition to the
	// built-in common-selector list. User selectors are probed first; the
	// merged list is deduped (case-insensitive, whitespace-trimmed).
	// When empty, QUIEN_DKIM_SELECTORS is consulted as a fallback.
	DKIMSelectors []string
}

// Lookup queries MX, SPF, DKIM, and DMARC records for the given domain.
// User selectors from QUIEN_DKIM_SELECTORS, if set, are probed alongside the
// built-in common-selector list.
func Lookup(domain string) (*Records, error) {
	return LookupWithOptions(domain, LookupOptions{})
}

// LookupWithOptions is Lookup with caller-controlled options. When
// opts.DKIMSelectors is empty, QUIEN_DKIM_SELECTORS is used as a fallback.
func LookupWithOptions(domain string, opts LookupOptions) (*Records, error) {
	resolver := findResolver()
	records := &Records{}

	// lookupTXT returns the first TXT record that starts with a version tag.
	lookupTXT := func(name, qname, version string) string {
		rr, err := dnsutil.Query(qname, mdns.TypeTXT, resolver)
		records.Errors.Add(name, err)
		for _, r := range rr {
			if txt, ok := r.(*mdns.TXT); ok {
				val := strings.Join(txt.Txt, "")
				if strings.HasPrefix(strings.ToLower(val), version) {
					return val
				}
			}
		}
		return ""
	}

	userSelectors := opts.DKIMSelectors
	if len(userSelectors) == 0 {
		userSelectors = selectorsFromEnv()
	}

	// MX
	mxRecords, err := dnsutil.Query(domain+".", mdns.TypeMX, resolver)
	records.Errors.Add("MX", err)
	for _, r := range mxRecords {
		if mx, ok := r.(*mdns.MX); ok {
			records.MX = append(records.MX, MXRecord{
				Host:     strings.TrimSuffix(mx.Mx, "."),
				Priority: mx.Preference,
			})
		}
	}
	sort.Slice(records.MX, func(i, j int) bool {
		return records.MX[i].Priority < records.MX[j].Priority
	})

	// SPF — analyze and walk include/redirect chain. AnalyzeSPF collects all
	// v=spf1 records at the root so multi-record (PermError) is detected.
	analysis := AnalyzeSPF(domain, nil)
	if len(analysis.Records) > 0 {
		records.SPF = analysis.Records[0]
		records.SPFAnalysis = analysis
	} else if len(analysis.Errors) > 0 {
		records.SPFAnalysis = analysis
	}

	records.DMARC = lookupTXT("DMARC", "_dmarc."+domain+".", "v=dmarc1")

	if bimi := lookupTXT("BIMI", "default._bimi."+domain+".", "v=bimi1"); bimi != "" {
		records.BIMI = parseBIMI(bimi)
	}
	if records.BIMI != nil && records.BIMI.VMCURL != "" {
		records.BIMI.VMC = fetchVMC(records.BIMI.VMCURL)
	}

	// DKIM — probe merged selector list in parallel
	records.DKIM, err = lookupDKIM(domain, mergeDKIMSelectors(userSelectors, dkimSelectors), resolver)
	records.Errors.Add("DKIM", err)

	return records, nil
}

// selectorsFromEnv parses QUIEN_DKIM_SELECTORS into a slice. The env var is a
// comma-separated list; whitespace is trimmed and empty entries are dropped.
func selectorsFromEnv() []string {
	raw := strings.TrimSpace(os.Getenv(DKIMSelectorsEnvVar))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// mergeDKIMSelectors returns user selectors first, then defaults, deduped
// (case-insensitive after trimming) and dropping any empty entries.
func mergeDKIMSelectors(user, defaults []string) []string {
	merged := make([]string, 0, len(user)+len(defaults))
	seen := map[string]struct{}{}
	for _, src := range [][]string{user, defaults} {
		for _, s := range src {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			key := strings.ToLower(s)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, s)
		}
	}
	return merged
}

// isDKIMRecord reports whether s is a DKIM key record. RFC 6376 §3.6.1 only
// recommends the v= tag (it defaults to DKIM1), so a record without one counts
// if it has the required p= tag.
func isDKIMRecord(s string) bool {
	s = strings.ToLower(s)
	if strings.Contains(s, "v=dkim1") {
		return true
	}
	hasKey := false
	for part := range strings.SplitSeq(s, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "v":
			return strings.TrimSpace(v) == "dkim1"
		case "p":
			hasKey = true
		}
	}
	return hasKey
}

// lookupDKIM probes each selector concurrently and returns matching DKIM key
// records in selector-order. The records are valid even if there's an error,
// which means some selectors couldn't be checked.
func lookupDKIM(domain string, selectors []string, resolver string) ([]DKIMRecord, error) {
	if len(selectors) == 0 {
		return nil, nil
	}
	results := make([][]DKIMRecord, len(selectors))
	errs := make([]error, len(selectors))
	var wg sync.WaitGroup
	for i, sel := range selectors {
		wg.Add(1)
		go func(i int, sel string) {
			defer wg.Done()
			qname := sel + "._domainkey." + domain + "."
			rr, err := dnsutil.Query(qname, mdns.TypeTXT, resolver)
			if err != nil {
				if !errors.Is(err, dnsutil.ErrNXDomain) {
					errs[i] = err
				}
				return
			}
			for _, r := range rr {
				txt, ok := r.(*mdns.TXT)
				if !ok {
					continue
				}
				val := strings.Join(txt.Txt, "")
				if isDKIMRecord(val) {
					results[i] = append(results[i], DKIMRecord{Selector: sel, Value: val})
				}
			}
		}(i, sel)
	}
	wg.Wait()

	var out []DKIMRecord
	for _, r := range results {
		out = append(out, r...)
	}
	errs = slices.DeleteFunc(errs, func(err error) bool { return err == nil })
	if len(errs) > 0 {
		return out, fmt.Errorf("%d of %d selectors: %w", len(errs), len(selectors), errs[0])
	}
	return out, nil
}

func findResolver() string {
	return dnsutil.FindResolver()
}
