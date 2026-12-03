package grpc

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/coredns/coredns/pb"
	"github.com/coredns/coredns/plugin/test"
	"github.com/coredns/coredns/plugin/transfer"

	"github.com/miekg/dns"
	grpcgo "google.golang.org/grpc"
)

type transferClient func(*dns.Msg) (*dns.Msg, error)

func (fn transferClient) Query(ctx context.Context, in *pb.DnsPacket, _ ...grpcgo.CallOption) (*pb.DnsPacket, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("no transfer deadline")
	}
	query := new(dns.Msg)
	if err := query.Unpack(in.GetMsg()); err != nil {
		return nil, err
	}
	reply, err := fn(query)
	if err != nil {
		return nil, err
	}
	wire, err := reply.Pack()
	return &pb.DnsPacket{Msg: wire}, err
}

func TestTransfer(t *testing.T) {
	const zone = "example.org."
	soa := test.SOA(zone + " 3600 IN SOA ns.example.org. admin.example.org. 2 7200 1800 86400 3600")
	a := test.A("www.example.org. 3600 IN A 192.0.2.1")
	full := []dns.RR{soa, a, soa}
	for _, tc := range []struct {
		name   string
		serial uint32
		want   []dns.RR
	}{
		{"AXFR", 0, full},
		{"IXFR fallback", 1, full},
		{"IXFR current", 2, []dns.RR{soa}},
		{"IXFR newer", 3, []dns.RR{soa}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGRPC()
			g.from, g.zoneTransfer, g.p = ".", true, new(sequential)
			g.proxies = []*Proxy{
				{client: transferClient(func(*dns.Msg) (*dns.Msg, error) {
					return nil, errors.New("upstream unavailable")
				})},
				{client: transferClient(func(q *dns.Msg) (*dns.Msg, error) {
					wantType := dns.TypeAXFR
					if tc.serial != 0 {
						wantType = dns.TypeIXFR
						if len(q.Ns) != 1 || q.Ns[0].(*dns.SOA).Serial != tc.serial {
							t.Fatalf("unexpected IXFR authority section: %v", q.Ns)
						}
					}
					if q.Question[0] != (dns.Question{Name: zone, Qtype: wantType, Qclass: dns.ClassINET}) {
						t.Fatalf("unexpected transfer question: %v", q.Question)
					}
					reply := new(dns.Msg).SetReply(q)
					reply.Answer = tc.want
					return reply, nil
				})},
			}

			batch, err := g.Transfer(zone, tc.serial)
			if err != nil {
				t.Fatal(err)
			}
			got := <-batch
			if _, ok := <-batch; ok {
				t.Fatal("expected a single closed batch")
			}
			if !slices.EqualFunc(got, tc.want, func(a, b dns.RR) bool { return a.String() == b.String() }) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTransferRefusal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		zone    string
		query   bool
	}{
		{"disabled", false, "example.org.", false},
		{"outside routing domain", true, "example.net.", false},
		{"excluded", true, "ignored.example.org.", false},
		{"not authoritative", true, "example.org.", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGRPC()
			g.from = "example.org."
			g.ignored = []string{"ignored.example.org."}
			g.zoneTransfer = tc.enabled
			called := false
			g.proxies = []*Proxy{{client: transferClient(func(q *dns.Msg) (*dns.Msg, error) {
				called = true
				return new(dns.Msg).SetRcode(q, dns.RcodeNotAuth), nil
			})}}
			if batch, err := g.Transfer(tc.zone, 0); batch != nil || err != transfer.ErrNotAuthoritative {
				t.Fatalf("got (%v, %v), want ErrNotAuthoritative", batch, err)
			}
			if called != tc.query {
				t.Fatalf("upstream called = %t, want %t", called, tc.query)
			}
		})
	}
}

func TestTransferRejectsIncompleteResponse(t *testing.T) {
	g := newGRPC()
	g.from, g.zoneTransfer = ".", true
	g.proxies = []*Proxy{{client: transferClient(func(q *dns.Msg) (*dns.Msg, error) {
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{test.SOA("example.org. 3600 IN SOA ns.example.org. admin.example.org. 2 7200 1800 86400 3600")}
		return reply, nil
	})}}
	if batch, err := g.Transfer("example.org.", 0); batch != nil || err == nil {
		t.Fatalf("got (%v, %v), want an error", batch, err)
	}
}

func TestTransferCannotBypassTransferPlugin(t *testing.T) {
	g := newGRPC()
	g.from, g.zoneTransfer = ".", true
	g.proxies = []*Proxy{{client: transferClient(func(*dns.Msg) (*dns.Msg, error) {
		t.Fatal("direct transfer was sent upstream")
		return nil, nil
	})}}
	for _, qtype := range []uint16{dns.TypeAXFR, dns.TypeIXFR} {
		query := new(dns.Msg).SetQuestion("example.org.", qtype)
		rcode, err := g.ServeDNS(t.Context(), &test.ResponseWriter{}, query)
		if err != nil || rcode != dns.RcodeRefused {
			t.Fatalf("got (%d, %v), want REFUSED", rcode, err)
		}
	}
}
