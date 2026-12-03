package test

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/coredns/coredns/pb"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
	"google.golang.org/grpc"
)

type grpcTransferServer struct {
	pb.UnimplementedDnsServiceServer
}

func (grpcTransferServer) Query(_ context.Context, in *pb.DnsPacket) (*pb.DnsPacket, error) {
	query := new(dns.Msg)
	if err := query.Unpack(in.GetMsg()); err != nil {
		return nil, err
	}
	reply := new(dns.Msg).SetReply(query)
	reply.Authoritative = true
	soa := test.SOA("example.org. 3600 IN SOA ns.example.org. admin.example.org. 2 7200 1800 86400 3600")
	reply.Answer = []dns.RR{soa}
	switch query.Question[0].Qtype {
	case dns.TypeIXFR:
		if query.Ns[0].(*dns.SOA).Serial == soa.Serial {
			break
		}
		fallthrough
	case dns.TypeAXFR:
		reply.Answer = append(reply.Answer, test.A("www.example.org. 3600 IN A 192.0.2.1"), soa)
	}
	wire, err := reply.Pack()
	return &pb.DnsPacket{Msg: wire}, err
}

func TestGRPCZoneTransfer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backend := grpc.NewServer()
	pb.RegisterDnsServiceServer(backend, grpcTransferServer{})
	go func() { _ = backend.Serve(listener) }()
	t.Cleanup(backend.Stop)

	config := fmt.Sprintf(`
example.org:0 {
	bind 127.0.0.1
	transfer {
		to 127.0.0.1
	}
	grpc . %s {
		zone_transfer
	}
}
`, listener.Addr())
	server, udp, tcp, err := CoreDNSServerAndPorts(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CoreDNSServerStop(server) })

	for _, tc := range []struct {
		name string
		q    *dns.Msg
		want int
	}{
		{"AXFR", new(dns.Msg).SetAxfr("example.org."), 3},
		{"IXFR fallback", new(dns.Msg).SetIxfr("example.org.", 1, ".", "."), 3},
		{"IXFR current", new(dns.Msg).SetIxfr("example.org.", 2, ".", "."), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transfer := new(dns.Transfer)
			batches, err := transfer.In(tc.q, tcp)
			if err != nil {
				t.Fatal(err)
			}
			var records []dns.RR
			for batch := range batches {
				if batch.Error != nil {
					t.Error(batch.Error)
				}
				records = append(records, batch.RR...)
			}
			if len(records) != tc.want || records[0].Header().Rrtype != dns.TypeSOA {
				t.Fatalf("got %v, want %d records starting with SOA", records, tc.want)
			}
		})
	}

	client := new(dns.Client)
	reply, _, err := client.Exchange(new(dns.Msg).SetAxfr("example.org."), udp)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Rcode != dns.RcodeRefused || len(reply.Answer) != 0 {
		t.Fatalf("expected UDP refusal, got %v", reply)
	}
}
