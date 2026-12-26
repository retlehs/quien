package whois

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	defaultPort    = "43"
	connectTimeout = 10 * time.Second
	readTimeout    = 10 * time.Second
)

// Query performs a raw WHOIS lookup for the given domain, applying any
// TLD-specific server and query-format overrides from tlds.go.
func Query(domain string) (string, error) {
	server := Server(domain)
	wire := domain
	if cfg, ok := tlds[tldOf(domain)]; ok && cfg.queryFormat != nil {
		wire = cfg.queryFormat(domain)
	}
	return queryRaw(server, wire)
}

// QueryServer performs a WHOIS lookup against a specific server, sending
// the domain as-is. Used for IANA discovery and referral follow-ups, where
// TLD-specific query rewriting does not apply.
func QueryServer(domain, server string) (string, error) {
	return queryRaw(server, domain)
}

func queryRaw(server, wire string) (string, error) {
	addr := net.JoinHostPort(server, defaultPort)

	conn, err := net.DialTimeout("tcp", addr, connectTimeout)
	if err != nil {
		return "", fmt.Errorf("connecting to %s: %w", server, err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))

	_, err = fmt.Fprintf(conn, "%s\r\n", wire)
	if err != nil {
		return "", fmt.Errorf("sending query: %w", err)
	}

	resp, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("reading response: %w", err)
	}

	return string(resp), nil
}

// QueryWithReferral queries WHOIS and follows a single referral if present.
func QueryWithReferral(domain string) (string, error) {
	resp, err := Query(domain)
	if err != nil {
		return "", err
	}

	referral := extractReferral(resp)
	if referral == "" {
		return resp, nil
	}

	// Don't follow referral to the same server we just queried
	currentServer := Server(domain)
	if strings.EqualFold(referral, currentServer) {
		return resp, nil
	}

	// Query the referral server for more detailed info
	detailed, err := QueryServer(domain, referral)
	if err != nil {
		return resp, nil
	}

	// If the referral response looks empty/useless, keep the original
	if LooksEmpty(detailed) {
		return resp, nil
	}

	return detailed, nil
}

// notFoundPhrases are the ways registries say a domain isn't registered.
var notFoundPhrases = []string{
	"does not exist",
	"no match",
	"not found",
	"not_found", // .mx
	"no entries found",
	"no data found",
	"no data was found", // .il
	"no object found",
	"nothing found",                 // .at
	"no such domain",                // .lu
	"domain is not registered",      // .rs
	"has not been registered",       // .hk
	"is available for registration", // .my, .in, Radix TLDs
}

// refusalPhrases mean the server didn't look the domain up. Keep these specific:
// legal text often mentions query limits in general terms.
var refusalPhrases = []string{
	"limit exceeded",
	"quota exceeded",
	"rate exceeded",
	"maximum query rate reached", // .lu
	"too many queries",
	"too many requests",
	"access denied",
}

// registrationFields only have a value when a domain is registered.
var registrationFields = []string{
	"creation date",
	"created",
	"registration date",
	"registered date", // .kr
	"registered on",
	"updated date",
	"last update",
	"last updated",
	"expiry date",
	"expire date",
	"expiration date",
	"expires on",
	"expires",
	"paid-till",
	"registrar",
	"name server",
	"nameserver",
	"nameservers",
	"nserver",
}

// domainFields can also appear in responses for unregistered domains.
var domainFields = []string{
	"domain name",
	"domain",
	"status",
	"domain status",
}

// LooksEmpty checks if a WHOIS response has no useful domain data. That alone
// doesn't mean the domain is unregistered: the server may have refused or
// rate-limited the query. Use LooksNotFound to tell the two apart.
func LooksEmpty(resp string) bool {
	kv := extractKeyValues(resp)
	if firstValue(kv, registrationFields...) != "" {
		return false
	}
	return LooksNotFound(resp) || looksRefused(resp) || firstValue(kv, domainFields...) == ""
}

// LooksNotFound checks if a WHOIS response says the domain isn't registered.
func LooksNotFound(resp string) bool {
	kv := extractKeyValues(resp)
	// Records can contain these phrases in legal text or contact details.
	if firstValue(kv, registrationFields...) != "" {
		return false
	}
	if looksRefused(resp) {
		return false
	}
	lower := strings.ToLower(resp)
	if containsAny(lower, notFoundPhrases) {
		return true
	}
	for _, status := range allValues(kv, "status", "registration status") {
		status = strings.ToLower(status)
		// Match exactly: .be uses "NOT AVAILABLE" for registered domains.
		if status == "available" || status == "free" || strings.HasPrefix(status, "not registered") {
			return true
		}
	}
	for line := range strings.SplitSeq(lower, "\n") {
		if strings.TrimSpace(line) == "available" { // .za
			return true
		}
	}
	return false
}

func looksRefused(resp string) bool {
	return containsAny(strings.ToLower(resp), refusalPhrases)
}

func containsAny(s string, phrases []string) bool {
	return slices.ContainsFunc(phrases, func(phrase string) bool {
		return strings.Contains(s, phrase)
	})
}

func extractReferral(resp string) string {
	for line := range strings.SplitSeq(resp, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "registrar whois server:") ||
			strings.HasPrefix(lower, "whois server:") ||
			strings.HasPrefix(lower, "refer:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				if server := cleanReferralHost(parts[1]); server != "" {
					return server
				}
			}
		}
	}
	return ""
}

// cleanReferralHost normalizes a referral value into a bare hostname suitable
// for dialing on port 43. Handles case-insensitive schemes, paths/queries, and
// explicit :port suffixes (which would otherwise double-port via JoinHostPort).
// WHOIS is always port 43 in practice, so any explicit port is discarded.
func cleanReferralHost(s string) string {
	s = strings.TrimSpace(s)
	// Strip scheme (case-insensitive), e.g. "HTTPS://".
	if i := strings.Index(strings.ToLower(s), "://"); i != -1 && i < 10 {
		s = s[i+3:]
	}
	// Strip path, query, fragment, or trailing whitespace.
	if i := strings.IndexAny(s, "/?# "); i != -1 {
		s = s[:i]
	}
	// Strip explicit ":port" (hostnames cannot contain ':', and WHOIS
	// referrals never use IPv6 literals).
	if i := strings.Index(s, ":"); i != -1 {
		s = s[:i]
	}
	return s
}
