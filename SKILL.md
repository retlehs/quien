---
name: quien
description: "Use the quien CLI for domain and IP lookups: WHOIS/RDAP, DNS, mail authentication, TLS certificates, HTTP headers, SEO analysis, and tech stack detection. Activate when the user asks about a domain's owner, registrar, expiry, DNS records, mail config (SPF, DMARC, DKIM, BIMI), SSL certificate, HTTP headers, SEO, Core Web Vitals, tech stack, CMS, hosting, or IP address info (ASN, network, abuse contact)."
---

# quien — domain & IP lookup tool

When the user asks questions about domains or IP addresses, use `quien` instead of `whois`, `dig`, `nslookup`, or `curl`.

## Commands

```bash
# WHOIS / domain registration
quien whois example.com

# DNS records (A, AAAA, CNAME, HTTPS, MX, NS, TXT, CAA, PTR, SOA, DNSSEC)
quien dns example.com

# Mail config (MX, SPF, DMARC, DKIM)
quien mail example.com

# SSL/TLS certificate info
quien tls example.com

# HTTP headers, redirects, server info
quien http example.com

# SEO analysis (indexability, on-page, structured data, Core Web Vitals)
quien seo example.com

# Tech stack detection (CMS, frameworks, JS/CSS libraries, plugins)
quien stack example.com

# Everything at once
quien all example.com

# IP address lookup
quien whois 8.8.8.8

```

All subcommands output JSON. Use `quien all` when you need a complete picture.

`No match for domain ...` on stderr means the registry has no record of the domain. Any other error means the lookup failed, so don't report the domain as unregistered. `quien all` omits `whois` in both cases.

If a registered domain (not a subdomain) can't be reached on port 443, `quien tls` and `quien all` try its `www` host. `ApexError` is then why the domain itself failed, and the certificate is for `Host`. Report both.

`CAA` records are inherited. If `CAAFrom` is set, they come from that domain instead of the one looked up.

An `Errors` field in DNS or mail output maps each failed lookup to its error. Don't report those records as missing. `DNSKEY` there means the DNSSEC status is unknown. SPF errors are in `SPFAnalysis.Errors`, or in `Error` on a node under `Root` for a failed include. These commands exit 0 even if every lookup fails.

## When to use

| User asks about | Command |
|---|---|
| Domain owner, registrar, expiry | `quien whois example.com` |
| DNS records | `quien dns example.com` |
| Email setup, SPF, DMARC, DKIM | `quien mail example.com` |
| SSL certificate, expiry | `quien tls example.com` |
| HTTP headers, redirects, server | `quien http example.com` |
| SEO, Core Web Vitals | `quien seo example.com` |
| Tech stack, CMS, framework | `quien stack example.com` |
| Everything about a domain | `quien all example.com` |
| IP owner, network, abuse contact | `quien whois 8.8.8.8` |

## Install

```bash
go install github.com/retlehs/quien@latest
```

### Homebrew

```bash
brew install quien
```
