package dnsutil

import (
	"errors"
	"fmt"
	"net"
	"time"

	mdns "github.com/miekg/dns"
)

// Variables so tests don't have to wait.
var (
	udpTimeout = 2 * time.Second
	tcpTimeout = 3 * time.Second
)

// ErrNXDomain means the name doesn't exist. It's an answer, not a failure.
var ErrNXDomain = errors.New("DNS query failed: NXDOMAIN")

// LookupErrors maps the name of a failed lookup, usually a record type, to why
// it failed.
type LookupErrors map[string]string

// Add records err unless it's nil or ErrNXDomain.
func (e *LookupErrors) Add(name string, err error) {
	if err == nil || errors.Is(err, ErrNXDomain) {
		return
	}
	if *e == nil {
		*e = LookupErrors{}
	}
	(*e)[name] = err.Error()
}

// Query returns the answer records for a fully qualified name.
func Query(name string, qtype uint16, resolver string) ([]mdns.RR, error) {
	resp, err := Exchange(name, qtype, resolver)
	if err != nil {
		return nil, err
	}
	switch resp.Rcode {
	case mdns.RcodeSuccess:
		return resp.Answer, nil
	case mdns.RcodeNameError:
		return nil, ErrNXDomain
	default:
		return nil, fmt.Errorf("DNS query failed: %s", mdns.RcodeToString[resp.Rcode])
	}
}

// Exchange sends a query for a fully qualified name and returns the whole
// response, whatever its status. It uses UDP, then TCP if the response doesn't
// arrive intact.
func Exchange(name string, qtype uint16, resolver string) (*mdns.Msg, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(name, qtype)
	msg.RecursionDesired = true

	udp := &mdns.Client{Timeout: udpTimeout}
	resp, _, err := udp.Exchange(msg, resolver)
	if err == nil && !resp.Truncated {
		return resp, nil
	}
	// Some resolvers, including Tailscale's, send more than the 512 bytes UDP
	// allows. The response is either cut off, which is a parse error, or lost
	// on the way, which is a timeout. Other network errors won't be better
	// over TCP.
	if netErr, ok := errors.AsType[net.Error](err); ok && !netErr.Timeout() {
		return nil, trimNetError(err)
	}

	tcp := &mdns.Client{Timeout: tcpTimeout, Net: "tcp"}
	resp, _, err = tcp.Exchange(msg, resolver)
	if err != nil {
		return nil, fmt.Errorf("TCP retry: %w", trimNetError(err))
	}
	return resp, nil
}

// trimNetError drops the local and remote addresses from a network error. The
// local port is different every time, which makes output hard to compare.
func trimNetError(err error) error {
	if opErr, ok := errors.AsType[*net.OpError](err); ok {
		return opErr.Err
	}
	return err
}
