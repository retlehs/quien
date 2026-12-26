package resolver

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/retlehs/quien/internal/dns"
	"github.com/retlehs/quien/internal/model"
	"github.com/retlehs/quien/internal/rdap"
	"github.com/retlehs/quien/internal/retry"
	"github.com/retlehs/quien/internal/whois"
)

// NotFoundError means the registry has no record of the domain, as opposed to
// the lookup itself failing.
type NotFoundError struct {
	Domain string
}

func (e *NotFoundError) Error() string {
	return "no match for domain " + e.Domain
}

// LookupIP performs an RDAP lookup for an IP address with retry.
func LookupIP(ip string) (*rdap.IPInfo, error) {
	return retry.Do(func() (*rdap.IPInfo, error) {
		return rdap.QueryIP(ip)
	})
}

// Lookup runs RDAP and WHOIS in parallel. RDAP is preferred for structured
// data; WHOIS is used to fill in fields the registry RDAP omits (e.g. PIR/.org
// returns no registrant entities, so we chase the registrar's WHOIS for
// contacts) and to populate the raw view. WHOIS alone is the fallback when
// RDAP isn't available for the TLD.
//
// It returns a *NotFoundError if the domain isn't registered.
func Lookup(domain string) (*model.DomainInfo, error) {
	target, err := RegistrableDomain(domain)
	if err != nil {
		return nil, err
	}
	domain = target

	var (
		wg       sync.WaitGroup
		rdapInfo *model.DomainInfo
		rdapErr  error
		whoisRaw string
		whoisErr error
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		rdapInfo, rdapErr = rdap.Query(domain)
	}()
	go func() {
		defer wg.Done()
		whoisRaw, whoisErr = retry.Do(func() (string, error) {
			return whois.QueryWithReferral(domain)
		})
	}()
	wg.Wait()

	return combine(domain, rdapInfo, rdapErr, whoisRaw, whoisErr, func(domain string) (bool, error) {
		return retry.Do(func() (bool, error) { return dns.IsDelegated(domain) })
	})
}

// combine turns the RDAP and WHOIS results into a single answer. RDAP errors
// only matter when they say the domain doesn't exist; any other RDAP failure
// just means we lean on WHOIS.
func combine(domain string, rdapInfo *model.DomainInfo, rdapErr error, whoisRaw string, whoisErr error, isDelegated func(string) (bool, error)) (*model.DomainInfo, error) {
	// RDAP succeeded — use it as the base, merge in any WHOIS-only fields.
	if rdapInfo != nil {
		if whoisErr == nil {
			rdapInfo.RawResponse = whoisRaw
			if whoisInfo := parseRecord(domain, whoisRaw); whoisInfo != nil {
				mergeFromWhois(rdapInfo, whoisInfo)
			}
		}
		return rdapInfo, nil
	}

	// RDAP unavailable — fall back to WHOIS alone.
	rdapNotFound := errors.Is(rdapErr, rdap.ErrNotFound)
	if whoisErr != nil {
		if rdapNotFound {
			return nil, notFound(domain, isDelegated)
		}
		return nil, whoisErr
	}

	info := parseRecord(domain, whoisRaw)
	if info == nil {
		if rdapNotFound || whois.LooksNotFound(whois.Normalize(domain, whoisRaw)) {
			return nil, notFound(domain, isDelegated)
		}
		return nil, fmt.Errorf("WHOIS server returned no registration data for %s", domain)
	}

	if info.DomainName == "" {
		info.DomainName = domain
	}
	info.RawResponse = whoisRaw
	return info, nil
}

// parseRecord parses a WHOIS response, or returns nil if it isn't a record for
// the domain. TLD-specific normalization (e.g. JPRS bracketed labels) has to
// come before the emptiness check and parsing.
func parseRecord(domain, raw string) *model.DomainInfo {
	normalized := whois.Normalize(domain, raw)
	if whois.LooksEmpty(normalized) {
		return nil
	}
	info := whois.Parse(normalized)
	if isParentRecord(&info, domain) {
		return nil
	}
	return &info
}

// isParentRecord reports whether a record is for a zone above the domain. Some
// registries, including Nominet for .ac.uk, answer with the parent's record
// whether or not the domain exists.
func isParentRecord(info *model.DomainInfo, domain string) bool {
	name := strings.ToLower(strings.TrimSuffix(info.DomainName, "."))
	return name != "" && strings.HasSuffix(domain, "."+name)
}

// notFound returns a *NotFoundError unless DNS suggests the domain exists.
// Registry servers can be wrong about zones they don't cover, such as .ac.uk
// in Nominet's RDAP, so a domain with nameservers isn't reported as not found.
func notFound(domain string, isDelegated func(string) (bool, error)) error {
	delegated, err := isDelegated(domain)
	if err != nil {
		return fmt.Errorf("couldn't confirm that %s is unregistered: DNS check failed: %w", domain, err)
	}
	if delegated {
		return fmt.Errorf("%s has nameservers, so it's probably registered, but the registry has no record of it", domain)
	}
	return &NotFoundError{Domain: domain}
}

// mergeFromWhois fills empty fields on the RDAP-derived info from the
// WHOIS-parsed equivalent. RDAP wins where both have data.
func mergeFromWhois(info *model.DomainInfo, w *model.DomainInfo) {
	if info.Registrar == "" {
		info.Registrar = w.Registrar
	}
	if len(info.Status) == 0 {
		info.Status = w.Status
	}
	if len(info.Nameservers) == 0 {
		info.Nameservers = w.Nameservers
	}
	if info.CreatedDate.IsZero() {
		info.CreatedDate = w.CreatedDate
	}
	if info.UpdatedDate.IsZero() {
		info.UpdatedDate = w.UpdatedDate
	}
	if info.ExpiryDate.IsZero() {
		info.ExpiryDate = w.ExpiryDate
	}
	if len(info.Contacts) == 0 {
		info.Contacts = w.Contacts
	}
	if len(info.Extensions) == 0 && len(w.Extensions) > 0 {
		info.Extensions = w.Extensions
		info.ExtensionSection = w.ExtensionSection
	}
}
