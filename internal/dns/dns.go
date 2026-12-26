package dns

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/retlehs/quien/internal/dnsutil"
)

type Records struct {
	A          []string
	AAAA       []string
	CNAME      []string
	HTTPS      []HTTPSRecord
	MX         []MXRecord
	NS         []string
	NSResolved []dnsutil.HostResolution `json:",omitempty"`
	TXT        []string
	CAA        []CAARecord
	// CAAFrom is the domain the CAA records belong to, if it isn't the one
	// looked up.
	CAAFrom string `json:",omitempty"`
	PTR     []PTRRecord
	SOA     *SOARecord
	DNSSEC  bool
	// Errors has the record types whose lookup failed. If a type isn't here and
	// has no records, the domain has none.
	Errors dnsutil.LookupErrors `json:",omitempty"`
}

// HTTPSRecord is an HTTPS (SVCB-family) resource record (RFC 9460).
// Priority 0 is alias mode; a non-zero priority is service mode and
// carries the SvcParams below. A Target of "." means the owner name.
type HTTPSRecord struct {
	Priority  uint16
	Target    string
	ALPN      []string
	Port      uint16
	IPv4Hint  []string
	IPv6Hint  []string
	ECHConfig string   // base64 ECHConfigList, empty when absent
	Params    []string // other/unknown SvcParams as "key=value"
}

// CAARecord says which certificate authorities may issue certificates (RFC 8659).
type CAARecord struct {
	Flag  uint8
	Tag   string // usually issue, issuewild or iodef
	Value string
}

type PTRRecord struct {
	IP       string
	Hostname string
}

type MXRecord struct {
	Host     string
	Priority uint16
}

type SOARecord struct {
	PrimaryNS  string
	AdminEmail string
	Serial     uint32
	Refresh    uint32
	Retry      uint32
	Expire     uint32
	MinTTL     uint32
}

// LookupIPAddrs queries only A and AAAA records for the given domain.
func LookupIPAddrs(domain string) (a []string, aaaa []string, err error) {
	if !strings.HasSuffix(domain, ".") {
		domain = domain + "."
	}

	resolver := findResolver()
	aRR, aErr := dnsutil.Query(domain, mdns.TypeA, resolver)
	if aErr == nil {
		for _, r := range aRR {
			if rec, ok := r.(*mdns.A); ok {
				a = append(a, rec.A.String())
			}
		}
	}

	aaaaRR, aaaaErr := dnsutil.Query(domain, mdns.TypeAAAA, resolver)
	if aaaaErr == nil {
		for _, r := range aaaaRR {
			if rec, ok := r.(*mdns.AAAA); ok {
				aaaa = append(aaaa, rec.AAAA.String())
			}
		}
	}

	if aErr != nil && aaaaErr != nil {
		return nil, nil, fmt.Errorf("a lookup failed: %v; aaaa lookup failed: %v", aErr, aaaaErr)
	}

	return a, aaaa, nil
}

// Lookup queries common DNS record types for the given domain.
func Lookup(domain string) (*Records, error) {
	// Ensure domain has trailing dot for DNS queries
	if !strings.HasSuffix(domain, ".") {
		domain = domain + "."
	}

	resolver := findResolver()
	records := &Records{}

	lookup := func(qtype uint16) []mdns.RR {
		rr, err := dnsutil.Query(domain, qtype, resolver)
		records.Errors.Add(mdns.TypeToString[qtype], err)
		return rr
	}

	// Query each record type
	for _, r := range lookup(mdns.TypeA) {
		if a, ok := r.(*mdns.A); ok {
			records.A = append(records.A, a.A.String())
		}
	}

	for _, r := range lookup(mdns.TypeAAAA) {
		if aaaa, ok := r.(*mdns.AAAA); ok {
			records.AAAA = append(records.AAAA, aaaa.AAAA.String())
		}
	}

	for _, r := range lookup(mdns.TypeCNAME) {
		if cname, ok := r.(*mdns.CNAME); ok {
			records.CNAME = append(records.CNAME, strings.TrimSuffix(cname.Target, "."))
		}
	}

	records.HTTPS = parseHTTPS(lookup(mdns.TypeHTTPS))

	for _, r := range lookup(mdns.TypeMX) {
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

	for _, r := range lookup(mdns.TypeNS) {
		if ns, ok := r.(*mdns.NS); ok {
			records.NS = append(records.NS, strings.TrimSuffix(ns.Ns, "."))
		}
	}
	sort.Strings(records.NS)

	for _, r := range lookup(mdns.TypeTXT) {
		if txt, ok := r.(*mdns.TXT); ok {
			records.TXT = append(records.TXT, strings.Join(txt.Txt, ""))
		}
	}

	var err error
	records.CAA, records.CAAFrom, err = lookupCAA(domain, resolver)
	records.Errors.Add("CAA", err)

	// PTR — reverse DNS for each A/AAAA record
	for _, ip := range slices.Concat(records.A, records.AAAA) {
		host, err := reverseLookup(ip, resolver)
		records.Errors.Add("PTR", err)
		if host != "" {
			records.PTR = append(records.PTR, PTRRecord{IP: ip, Hostname: host})
		}
	}

	for _, r := range lookup(mdns.TypeSOA) {
		if soa, ok := r.(*mdns.SOA); ok {
			admin, err := decodeRNAME(soa.Mbox)
			if err != nil {
				admin = strings.TrimSuffix(soa.Mbox, ".")
			}
			records.SOA = &SOARecord{
				PrimaryNS:  strings.TrimSuffix(soa.Ns, "."),
				AdminEmail: admin,
				Serial:     soa.Serial,
				Refresh:    soa.Refresh,
				Retry:      soa.Retry,
				Expire:     soa.Expire,
				MinTTL:     soa.Minttl,
			}
		}
	}

	// DNSSEC — check for DNSKEY records
	records.DNSSEC = len(lookup(mdns.TypeDNSKEY)) > 0

	return records, nil
}

// lookupCAA returns the CAA records that apply to a fully qualified domain. A
// domain without any uses its closest parent's, up to and including the TLD,
// even if the domain itself doesn't exist yet. The second result is the domain
// the records belong to, if different.
func lookupCAA(domain, resolver string) ([]CAARecord, string, error) {
	for name := domain; name != ""; _, name, _ = strings.Cut(name, ".") {
		found, err := queryCAA(name, resolver)
		if err != nil {
			if name != domain {
				err = fmt.Errorf("%s: %w", strings.TrimSuffix(name, "."), err)
			}
			return nil, "", err
		}
		if len(found) == 0 {
			continue
		}

		var from string
		// Not always name, which can be a CNAME.
		if owner := found[0].Hdr.Name; !strings.EqualFold(owner, domain) {
			from = strings.TrimSuffix(owner, ".")
		}
		records := make([]CAARecord, len(found))
		for i, caa := range found {
			records[i] = CAARecord{Flag: caa.Flag, Tag: caa.Tag, Value: escapeBytes(caa.Value)}
		}
		slices.SortFunc(records, func(a, b CAARecord) int {
			return cmp.Or(cmp.Compare(a.Tag, b.Tag), cmp.Compare(a.Value, b.Value))
		})
		return records, from, nil
	}
	return nil, "", nil
}

// queryCAA returns the CAA records at a name, following CNAMEs the resolver
// didn't. It returns none if the name doesn't exist.
func queryCAA(name, resolver string) ([]*mdns.CAA, error) {
	for range 8 {
		rr, err := dnsutil.Query(name, mdns.TypeCAA, resolver)
		if errors.Is(err, dnsutil.ErrNXDomain) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}

		var records []*mdns.CAA
		target := ""
		for _, r := range rr {
			switch r := r.(type) {
			case *mdns.CAA:
				records = append(records, r)
			case *mdns.CNAME:
				target = r.Target // the last one ends the chain
			}
		}
		if len(records) > 0 || target == "" {
			return records, nil
		}
		name = target
	}
	return nil, errors.New("too many CNAMEs")
}

// escapeBytes writes anything but printable ASCII as \DDD, and a backslash as
// \\. The DNS library already does this for TXT records, but not CAA values.
func escapeBytes(s string) string {
	var b strings.Builder
	for i := range len(s) {
		switch c := s[i]; {
		case c == '\\':
			b.WriteString(`\\`)
		case c < ' ' || c > '~':
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// parseHTTPS extracts the SvcParams from HTTPS (SVCB) resource records into a
// display-friendly form. Well-known keys (ALPN, port, IP hints, ECH) get their
// own fields; anything else is preserved verbatim in Params.
func parseHTTPS(rr []mdns.RR) []HTTPSRecord {
	var out []HTTPSRecord
	for _, r := range rr {
		h, ok := r.(*mdns.HTTPS)
		if !ok {
			continue
		}
		rec := HTTPSRecord{Priority: h.Priority, Target: h.Target}
		if rec.Target != "." {
			rec.Target = strings.TrimSuffix(rec.Target, ".")
		}
		for _, kv := range h.Value {
			switch v := kv.(type) {
			case *mdns.SVCBAlpn:
				rec.ALPN = v.Alpn
			case *mdns.SVCBPort:
				rec.Port = v.Port
			case *mdns.SVCBIPv4Hint:
				for _, ip := range v.Hint {
					rec.IPv4Hint = append(rec.IPv4Hint, ip.String())
				}
			case *mdns.SVCBIPv6Hint:
				for _, ip := range v.Hint {
					rec.IPv6Hint = append(rec.IPv6Hint, ip.String())
				}
			case *mdns.SVCBECHConfig:
				rec.ECHConfig = v.String()
			default:
				rec.Params = append(rec.Params, kv.Key().String()+"="+kv.String())
			}
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Priority < out[j].Priority
	})
	return out
}

// IsDelegated reports whether a domain has nameservers in DNS. An error means
// the answer is unknown.
func IsDelegated(domain string) (bool, error) {
	return isDelegated(domain, findResolver())
}

func isDelegated(domain, resolver string) (bool, error) {
	domain = mdns.Fqdn(domain)
	resp, err := dnsutil.Exchange(domain, mdns.TypeNS, resolver)
	if err != nil {
		return false, err
	}
	// An SOA or NS record for the domain itself means it has its own zone, even
	// if its nameservers don't answer NS queries properly.
	for _, rr := range resp.Ns {
		switch rr.(type) {
		case *mdns.SOA, *mdns.NS:
			if strings.EqualFold(rr.Header().Name, domain) {
				return true, nil
			}
		}
	}
	switch resp.Rcode {
	case mdns.RcodeNameError:
		return false, nil
	case mdns.RcodeSuccess:
		for _, rr := range resp.Answer {
			if _, ok := rr.(*mdns.NS); ok {
				return true, nil
			}
		}
		if dnsutil.IsReferral(resp) {
			return false, dnsutil.ErrReferral
		}
		return false, nil
	default:
		// SERVFAIL is common for registered domains with broken nameservers.
		return false, fmt.Errorf("DNS query failed: %s", mdns.RcodeToString[resp.Rcode])
	}
}

func reverseLookup(ip string, resolver string) (string, error) {
	arpa, err := mdns.ReverseAddr(ip)
	if err != nil {
		return "", err
	}
	rr, err := dnsutil.Query(arpa, mdns.TypePTR, resolver)
	if err != nil {
		return "", err
	}
	for _, r := range rr {
		if ptr, ok := r.(*mdns.PTR); ok {
			return strings.TrimSuffix(ptr.Ptr, "."), nil
		}
	}
	return "", nil
}

func findResolver() string {
	return dnsutil.FindResolver()
}

// decodeRNAME decodes a DNS SOA RNAME field to its original mailbox format.
// The first unescaped dot separates the local-part from the domain.
// Escaped dots (\.) in the local-part become literal dots in the email address.
// This is a best-effort decoder; exotic escape sequences beyond \. are uncommon.
func decodeRNAME(rname string) (string, error) {
	rname = strings.TrimSuffix(rname, ".")

	// Find the first unescaped dot. A dot is escaped only if preceded by an
	// odd number of backslashes (e.g. \. is escaped, \\. is not).
	boundary := -1
	for i := 0; i < len(rname); i++ {
		if rname[i] == '.' {
			bs := 0
			for j := i - 1; j >= 0 && rname[j] == '\\'; j-- {
				bs++
			}
			if bs%2 == 0 {
				boundary = i
				break
			}
		}
	}

	if boundary <= 0 || boundary >= len(rname)-1 {
		return "", fmt.Errorf("invalid RNAME: must contain both local-part and domain")
	}

	localPart := strings.ReplaceAll(rname[:boundary], "\\.", ".")
	localPart = strings.ReplaceAll(localPart, "\\\\", "\\")
	domain := rname[boundary+1:]

	return localPart + "@" + domain, nil
}
