package server

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
	"gooddns/internal/upstream"
)

func chinaSet(t *testing.T) *chnroute.Set {
	t.Helper()
	set, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("parse China prefixes: %v", err)
	}
	return set
}

func fakeGroup(t *testing.T, answers ...string) (*upstream.Group, *atomic.Int32) {
	t.Helper()
	return fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, answer := range answers {
			rr, err := dns.NewRR(answer)
			if err != nil {
				t.Fatalf("parse fake answer %q: %v", answer, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	})
}

func fakeGroupHandler(t *testing.T, respond func(*dns.Msg) *dns.Msg) (*upstream.Group, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		requests.Add(1)
		_ = w.WriteMsg(respond(req))
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for fake upstream: %v", err)
	}
	addr := pc.LocalAddr().String()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		t.Fatalf("listen TCP for fake upstream: %v", err)
	}
	udpServer := &dns.Server{PacketConn: pc, Handler: mux, UDPSize: 4096}
	tcpServer := &dns.Server{Listener: listener, Handler: mux}
	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})
	return upstream.NewGroup([]string{addr}, time.Second), &requests
}

func testServer(t *testing.T, cn, foreign *upstream.Group, dropIPv6 bool) *Server {
	t.Helper()
	china := chinaSet(t)
	return New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute, DropIPv6: dropIPv6}, cn, foreign,
		func() *chnroute.Set { return china }, cache.New(32, time.Minute), nftset.NewWriter(nil, nil))
}

func request(qtype uint16) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", qtype)
	return msg
}

func TestHandleSelectsChinaAndForeign(t *testing.T) {
	tests := []struct {
		name      string
		cnIP      string
		foreignIP string
		want      string
	}{
		{"China answer", "1.1.1.1", "8.8.8.8", "1.1.1.1"},
		{"foreign answer", "8.8.8.8", "9.9.9.9", "9.9.9.9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cn, _ := fakeGroup(t, "test.com. 60 IN A "+tt.cnIP)
			foreign, _ := fakeGroup(t, "test.com. 60 IN A "+tt.foreignIP)
			resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeA))
			if len(resp.Answer) != 1 {
				t.Fatalf("answer count = %d, want 1: %v", len(resp.Answer), resp)
			}
			a, ok := resp.Answer[0].(*dns.A)
			if !ok || a.A.String() != tt.want {
				t.Fatalf("answer = %v, want A %s", resp.Answer[0], tt.want)
			}
		})
	}
}

func TestHandleUsesSuccessfulGroupWhenOtherFails(t *testing.T) {
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	dead := upstream.NewGroup([]string{"127.0.0.1:1"}, 100*time.Millisecond)
	resp := testServer(t, dead, foreign, false).Handle(request(dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatalf("response = %v, want successful foreign answer", resp)
	}
}

func TestHandleSERVFAILWhenBothFail(t *testing.T) {
	dead := upstream.NewGroup([]string{"127.0.0.1:1"}, 100*time.Millisecond)
	resp := testServer(t, dead, dead, false).Handle(request(dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("Rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
}

func TestHandleCachesAnswerAndSkipsFurtherUpstreamQueries(t *testing.T) {
	cn, cnRequests := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, foreignRequests := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)
	first := s.Handle(request(dns.TypeA))
	second := s.Handle(request(dns.TypeA))
	if len(first.Answer) != 1 || len(second.Answer) != 1 || s.cacheLen() != 1 {
		t.Fatalf("responses/cache = %v / %v / %d", first, second, s.cacheLen())
	}
	if cnRequests.Load() != 1 || foreignRequests.Load() != 1 {
		t.Fatalf("upstream request counts = cn:%d foreign:%d, want one each", cnRequests.Load(), foreignRequests.Load())
	}
}

func TestHandlePassesThroughAAAAAndDropIPv6PreservesCNAME(t *testing.T) {
	answer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		cname, _ := dns.NewRR("test.com. 60 IN CNAME edge.test.com.")
		aaaa, _ := dns.NewRR("edge.test.com. 60 IN AAAA 2001:db8::1")
		soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 3600 600 86400 60")
		msg.Answer = []dns.RR{cname, aaaa}
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, _ := fakeGroupHandler(t, answer)
	foreign, _ := fakeGroupHandler(t, answer)
	passthrough := testServer(t, cn, foreign, false).Handle(request(dns.TypeAAAA))
	if len(passthrough.Answer) != 2 || passthrough.Answer[1].Header().Rrtype != dns.TypeAAAA {
		t.Fatalf("passthrough answer = %v, want CNAME and AAAA", passthrough.Answer)
	}
	dropped := testServer(t, cn, foreign, true).Handle(request(dns.TypeAAAA))
	if len(dropped.Answer) != 1 || dropped.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("drop-ipv6 answer = %v, want CNAME only", dropped.Answer)
	}
	if len(dropped.Ns) != 1 || dropped.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("drop-ipv6 authority = %v, want SOA preserved", dropped.Ns)
	}
}

func TestDropIPv6FiltersAllSectionsAndSynthesizesSOA(t *testing.T) {
	answer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		cname, _ := dns.NewRR("test.com. 60 IN CNAME edge.test.com.")
		answerAAAA, _ := dns.NewRR("edge.test.com. 60 IN AAAA 2001:db8::1")
		authorityAAAA, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::2")
		additionalAAAA, _ := dns.NewRR("ns.test.com. 60 IN AAAA 2001:db8::3")
		msg.Answer = []dns.RR{cname, answerAAAA}
		msg.Ns = []dns.RR{authorityAAAA}
		msg.Extra = []dns.RR{additionalAAAA}
		return msg
	}
	cn, _ := fakeGroupHandler(t, answer)
	foreign, _ := fakeGroupHandler(t, answer)
	resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeAAAA))

	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeAAAA {
				t.Fatalf("AAAA record survived drop-ipv6: %v", rr)
			}
		}
	}
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("answer = %v, want the CNAME preserved", resp.Answer)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority = %v, want a synthesized SOA", resp.Ns)
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok || soa.Minttl != 60 {
		t.Fatalf("SOA = %#v, want minimum TTL 60", resp.Ns[0])
	}
	if soa.Hdr.Name != "test.com." {
		t.Fatalf("SOA owner = %q, want test.com.", soa.Hdr.Name)
	}
}

func TestBuildResponseAlwaysHasEDNSAndHonorsPackedLimit(t *testing.T) {
	upstreamResp := new(dns.Msg)
	upstreamResp.SetReply(request(dns.TypeA))
	for i := range 50 {
		rr, err := dns.NewRR(fmt.Sprintf("test.com. 60 IN A 192.0.2.%d", i+1))
		if err != nil {
			t.Fatal(err)
		}
		upstreamResp.Answer = append(upstreamResp.Answer, rr)
	}
	for _, size := range []uint16{0, 512, 1232, 4096} {
		req := request(dns.TypeA)
		if size > 0 {
			req.SetEdns0(size, false)
		}
		resp := buildResponse(req, upstreamResp, 0)
		packed, err := resp.Pack()
		if err != nil {
			t.Fatal(err)
		}
		limit := int(size)
		if limit == 0 {
			limit = dns.MinMsgSize
		}
		if len(packed) > limit {
			t.Errorf("size %d packed to %d bytes", size, len(packed))
		}
		if resp.IsEdns0() == nil {
			t.Errorf("size %d response missing OPT", size)
		}
		if size == 512 && !resp.Truncated {
			t.Error("512-byte response should set TC")
		}
	}
}

func TestHandleRejectsInvalidQuestion(t *testing.T) {
	s := testServer(t, nil, nil, false)
	if got := s.Handle(new(dns.Msg)); got.Rcode != dns.RcodeFormatError {
		t.Fatalf("Rcode = %s, want FORMERR", dns.RcodeToString[got.Rcode])
	}
	if got := s.Handle(nil); got.Rcode != dns.RcodeFormatError {
		t.Fatalf("nil request Rcode = %s, want FORMERR", dns.RcodeToString[got.Rcode])
	}
}

func TestServeStopsOnContextCancel(t *testing.T) {
	s := New(Options{UDPBinds: []string{"127.0.0.1:0"}, TCPBinds: []string{"127.0.0.1:0"}}, nil, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop after context cancellation")
	}
}
