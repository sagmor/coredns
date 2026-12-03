package grpc

import (
	"context"
	"errors"
	"fmt"

	"github.com/coredns/coredns/plugin/transfer"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

// Transfer implements transfer.Transferer using the upstream Query RPC. The
// transfer plugin checks the client's permissions and writes the DNS response.
func (g *GRPC) Transfer(zone string, serial uint32) (<-chan []dns.RR, error) {
	if !g.zoneTransfer {
		return nil, transfer.ErrNotAuthoritative
	}

	zone = dns.CanonicalName(zone)
	query := new(dns.Msg)
	if serial == 0 {
		query.SetAxfr(zone)
	} else {
		query.SetIxfr(zone, serial, ".", ".")
	}
	state := request.Request{Req: query}
	if !g.match(state) {
		return nil, transfer.ErrNotAuthoritative
	}

	// Transferer does not receive the caller's context. Bound the total time
	// across upstreams using the same timeout as ordinary gRPC queries.
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()

	var lastErr error
	for _, proxy := range g.list() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		reply, err := proxy.query(ctx, query)
		if err != nil {
			lastErr = err
			continue
		}
		records, err := transferRecords(state, reply, serial)
		if err == transfer.ErrNotAuthoritative {
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}
		batch := make(chan []dns.RR, 1)
		batch <- records
		close(batch)
		return batch, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, transfer.ErrNotAuthoritative
}

func transferRecords(state request.Request, reply *dns.Msg, serial uint32) ([]dns.RR, error) {
	if reply.Id != state.Req.Id || !state.Match(reply) || reply.Truncated {
		return nil, errors.New("invalid upstream transfer response")
	}
	switch reply.Rcode {
	case dns.RcodeNameError, dns.RcodeNotAuth, dns.RcodeNotImplemented, dns.RcodeRefused:
		return nil, transfer.ErrNotAuthoritative
	case dns.RcodeSuccess:
	default:
		return nil, fmt.Errorf("upstream transfer returned %s (%d)", dns.RcodeToString[reply.Rcode], reply.Rcode)
	}

	records := reply.Answer
	if len(records) == 0 {
		return nil, errors.New("upstream transfer response has no records")
	}
	soa, ok := records[0].(*dns.SOA)
	if !ok || dns.CanonicalName(soa.Hdr.Name) != state.Name() || soa.Hdr.Class != dns.ClassINET {
		return nil, errors.New("upstream transfer response must start with a zone SOA")
	}

	// An IXFR response consisting of one SOA means the client is up to date.
	// Compare serials in the 32-bit sequence space (RFC 1982).
	delta := soa.Serial - serial
	if serial != 0 && len(records) == 1 && (delta == 0 || delta > 1<<31) {
		return records, nil
	}
	last := records[len(records)-1]
	if len(records) < 2 || last.Header().Ttl != soa.Hdr.Ttl || !dns.IsDuplicate(soa, last) {
		return nil, errors.New("upstream transfer response must end with the opening SOA")
	}
	for _, rr := range records[1 : len(records)-1] {
		hdr := rr.Header()
		if hdr.Rrtype == dns.TypeSOA || hdr.Class != dns.ClassINET || !dns.IsSubDomain(state.Name(), hdr.Name) {
			return nil, fmt.Errorf("unexpected record in upstream full zone transfer: %s %s", hdr.Name, dns.Type(hdr.Rrtype))
		}
	}
	return records, nil
}
