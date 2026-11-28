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
	"gooddns/internal/config"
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

func listenUDPAndTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	// Bind TCP first, then claim the same port for UDP. Retrying avoids a
	// flake when another process grabs the TCP port between the two binds.
	for range 20 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen TCP for fake upstream: %v", err)
		}
		pc, err := net.ListenPacket("udp", listener.Addr().String())
		if err == nil {
			return pc, listener
		}
		_ = listener.Close()
	}
	t.Fatal("could not bind a UDP/TCP port pair for the fake upstream")
	return nil, nil
}

func fakeGroupHandler(t *testing.T, respond func(*dns.Msg) *dns.Msg) (*upstream.Group, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		requests.Add(1)
		_ = w.WriteMsg(respond(req))
	})
	pc, listener := listenUDPAndTCP(t)
	addr := listener.Addr().String()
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

func requestForName(name string, qtype uint16) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	return msg
}

func TestHandleNonAPrefersUsableAnswerOverCNFailure(t *testing.T) {
	cases := []struct {
		name   string
		rcode  int
		answer bool
	}{
		{"NODATA", dns.RcodeSuccess, false},
		{"NXDOMAIN", dns.RcodeNameError, false},
		{"REFUSED", dns.RcodeRefused, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cn, _ := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
				msg := new(dns.Msg)
				msg.SetReply(req)
				msg.Rcode = tc.rcode
				return msg
			})
			foreign, _ := fakeGroup(t, "test.com. 60 IN AAAA 2001:db8::1")
			resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeAAAA))
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("response = %v, want foreign AAAA answer", resp)
			}
			if _, ok := resp.Answer[0].(*dns.AAAA); !ok {
				t.Fatalf("answer = %v, want AAAA", resp.Answer[0])
			}
		})
	}
}

func TestHandleDoesNotShareCacheAcrossClasses(t *testing.T) {
	cn, cnRequests := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		ip, class := "1.1.1.1", "IN"
		if req.Question[0].Qclass == dns.ClassCHAOS {
			ip, class = "8.8.8.8", "CH"
		}
		rr, _ := dns.NewRR(fmt.Sprintf("test.com. 60 %s A %s", class, ip))
		msg.Answer = append(msg.Answer, rr)
		return msg
	})
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 9.9.9.9")
	s := testServer(t, cn, foreign, false)

	chaos := request(dns.TypeA)
	chaos.Question[0].Qclass = dns.ClassCHAOS
	first := s.Handle(chaos)
	in := s.Handle(request(dns.TypeA))

	if len(first.Answer) != 1 || first.Answer[0].Header().Class != dns.ClassCHAOS {
		t.Fatalf("CHAOS answer = %v", first.Answer)
	}
	if len(in.Answer) != 1 || in.Answer[0].Header().Class != dns.ClassINET {
		t.Fatalf("IN answer was polluted by CH entry: %v", in.Answer)
	}
	if got := in.Answer[0].(*dns.A).A.String(); got != "1.1.1.1" {
		t.Fatalf("IN answer = %s, want 1.1.1.1", got)
	}
	if cnRequests.Load() != 2 {
		t.Fatalf("cn upstream requests = %d, want 2 (CH must not satisfy IN)", cnRequests.Load())
	}
}

func TestHandleDropsUnrelatedARecordsBeforeSelection(t *testing.T) {
	cases := []struct {
		name    string
		answers []string
		want    string
	}{
		{
			name:    "unrelated owner only",
			answers: []string{"evil.test. 60 IN A 1.1.1.1"},
			want:    "8.8.8.8",
		},
		{
			name:    "unrelated owner mixed with correct owner",
			answers: []string{"evil.test. 60 IN A 1.1.1.1", "test.com. 60 IN A 1.1.1.2"},
			want:    "1.1.1.2",
		},
		{
			name:    "wrong class",
			answers: []string{"test.com. 60 CH A 1.1.1.1"},
			want:    "8.8.8.8",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cn, _ := fakeGroup(t, tc.answers...)
			foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
			resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeA))
			if len(resp.Answer) != 1 {
				t.Fatalf("answer = %v, want one A record", resp.Answer)
			}
			a, ok := resp.Answer[0].(*dns.A)
			if !ok || a.A.String() != tc.want {
				t.Fatalf("answer = %v, want %s", resp.Answer[0], tc.want)
			}
			if a.Hdr.Name != "test.com." || a.Hdr.Class != dns.ClassINET {
				t.Fatalf("answer owner/class = %s/%d, want test.com./IN", a.Hdr.Name, a.Hdr.Class)
			}
		})
	}
}

func TestHandlePreservesUpstreamTruncationAndSkipsCache(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		msg.Truncated = true
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	first := s.Handle(request(dns.TypeA))
	afterFirst := cnRequests.Load()
	second := s.Handle(request(dns.TypeA))
	if !first.Truncated || !second.Truncated {
		t.Fatalf("upstream TC bit was lost: first=%v second=%v", first.Truncated, second.Truncated)
	}
	if s.cacheLen() != 0 {
		t.Fatalf("cache length = %d, want truncated responses not cached", s.cacheLen())
	}
	if cnRequests.Load() <= afterFirst {
		t.Fatalf("cn upstream requests stayed at %d, want a second lookup", afterFirst)
	}
}

func TestHandleRejectsNonQueryMessages(t *testing.T) {
	s := testServer(t, nil, nil, false)
	response := request(dns.TypeA)
	response.Response = true
	if got := s.Handle(response); got.Rcode != dns.RcodeFormatError {
		t.Fatalf("QR=1 Rcode = %s, want FORMERR", dns.RcodeToString[got.Rcode])
	}
	update := request(dns.TypeA)
	update.Opcode = dns.OpcodeUpdate
	if got := s.Handle(update); got.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("UPDATE Rcode = %s, want NOTIMP", dns.RcodeToString[got.Rcode])
	}
}

func TestHandleLimitsInflightQueries(t *testing.T) {
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	handler := func(req *dns.Msg) *dns.Msg {
		started <- struct{}{}
		<-release
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(req.Question[0].Name + " 60 IN A 1.1.1.1")
		msg.Answer = append(msg.Answer, rr)
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	china := chinaSet(t)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute, MaxInflight: 1}, cn, foreign,
		func() *chnroute.Set { return china }, cache.New(32, time.Minute), nftset.NewWriter(nil, nil))

	done := make(chan *dns.Msg, 1)
	go func() { done <- s.Handle(requestForName("first.test.", dns.TypeA)) }()
	<-started

	blocked := s.Handle(requestForName("second.test.", dns.TypeA))
	if blocked.Rcode != dns.RcodeServerFailure {
		close(release)
		t.Fatalf("second query Rcode = %s, want SERVFAIL while in-flight limit is reached", dns.RcodeToString[blocked.Rcode])
	}

	close(release)
	select {
	case resp := <-done:
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("first response = %v", resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first query did not finish")
	}
}

func TestHandleKeepsCNAMEChainWhenSanitizingA(t *testing.T) {
	cn, _ := fakeGroup(t,
		"test.com. 60 IN CNAME edge.test.com.",
		"edge.test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeA))
	if len(resp.Answer) != 2 {
		t.Fatalf("answer = %v, want CNAME and A", resp.Answer)
	}
	a, ok := resp.Answer[1].(*dns.A)
	if !ok || a.A.String() != "1.1.1.1" {
		t.Fatalf("answer = %v, want A 1.1.1.1", resp.Answer)
	}
}

func TestBuildResponseRespectsLimitWithoutAnswers(t *testing.T) {
	req := request(dns.TypeA)
	upstreamResp := new(dns.Msg)
	upstreamResp.SetReply(req)
	for i := 0; i < 100; i++ {
		ns, err := dns.NewRR(fmt.Sprintf("test.com. 60 IN NS ns-%d.example.com.", i))
		if err != nil {
			t.Fatal(err)
		}
		upstreamResp.Ns = append(upstreamResp.Ns, ns)
	}
	resp := buildResponse(req, upstreamResp, 0)
	packed, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) > dns.MinMsgSize {
		t.Fatalf("packed = %d bytes, want <= %d", len(packed), dns.MinMsgSize)
	}
	if !resp.Truncated {
		t.Fatal("oversized authority-only response should set TC")
	}
}

func TestDropIPv6LeavesIPv4OnlyAnswersAlone(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		answer, _ := dns.NewRR("test.com. 60 IN NS ns1.test.com.")
		authority, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
		msg.Answer = []dns.RR{answer}
		msg.Ns = []dns.RR{authority}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeNS))
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeNS {
		t.Fatalf("NS answer was rewritten: %v", resp.Answer)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority was rewritten by drop-ipv6: %v", resp.Ns)
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok || soa.Ns != "ns.test.com." {
		t.Fatalf("authority = %v, want the upstream SOA, not a synthesized one", resp.Ns[0])
	}
}

func TestDropIPv6StripsANYAndSVCBHints(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"test.com. 60 IN A 1.1.1.1",
			"test.com. 60 IN AAAA 2001:db8::1",
			"test.com. 60 IN HTTPS 1 . ipv4hint=1.1.1.1 ipv6hint=2001:db8::2",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeANY))

	sawHTTPS := false
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Fatalf("AAAA survived drop-ipv6 on ANY: %v", rr)
		}
		https, ok := rr.(*dns.HTTPS)
		if !ok {
			continue
		}
		sawHTTPS = true
		sawIPv4 := false
		for _, kv := range https.Value {
			if kv.Key() == dns.SVCB_IPV6HINT {
				t.Fatalf("ipv6hint survived drop-ipv6: %v", rr)
			}
			if kv.Key() == dns.SVCB_IPV4HINT {
				sawIPv4 = true
			}
		}
		if !sawIPv4 {
			t.Fatal("ipv4hint was removed along with ipv6hint")
		}
	}
	if !sawHTTPS {
		t.Fatal("HTTPS record missing from the ANY answer")
	}
	// The answer is still positive (A survives), so it must not look like
	// NODATA by carrying a synthesized SOA for the whole name.
	if len(resp.Ns) != 0 {
		t.Fatalf("positive ANY answer carries a synthesized SOA: %v", resp.Ns)
	}
}

func TestDropIPv6HTTPSKeepsMandatoryConsistent(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("test.com. 60 IN HTTPS 1 . mandatory=ipv6hint,ipv4hint ipv4hint=1.1.1.1 ipv6hint=2001:db8::2")
		if err != nil {
			t.Fatalf("parse HTTPS: %v", err)
		}
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeHTTPS))
	if len(resp.Answer) != 1 {
		t.Fatalf("answer = %v, want the HTTPS record", resp.Answer)
	}
	https, ok := resp.Answer[0].(*dns.HTTPS)
	if !ok {
		t.Fatalf("answer = %T, want *dns.HTTPS", resp.Answer[0])
	}
	sawIPv4 := false
	for _, value := range https.Value {
		switch typed := value.(type) {
		case *dns.SVCBIPv6Hint:
			t.Fatalf("ipv6hint survived: %v", typed)
		case *dns.SVCBMandatory:
			for _, code := range typed.Code {
				if code == dns.SVCB_IPV6HINT {
					t.Fatalf("mandatory still lists ipv6hint after removal: %v", typed.Code)
				}
			}
		case *dns.SVCBIPv4Hint:
			sawIPv4 = true
		}
	}
	if !sawIPv4 {
		t.Fatal("ipv4hint was removed along with ipv6hint")
	}
	if len(resp.Ns) != 0 {
		t.Fatalf("positive HTTPS answer carries a synthesized SOA: %v", resp.Ns)
	}
	packed, err := resp.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	var parsed dns.Msg
	if err := parsed.Unpack(packed); err != nil {
		t.Fatalf("unpack rewritten HTTPS: %v", err)
	}
}

func TestDropIPv6DropsRRSIGForRemovedAAAA(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"test.com. 60 IN A 1.1.1.1",
			"test.com. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 12345 test.com. AAAA",
			"test.com. 60 IN AAAA 2001:db8::1",
			"test.com. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 12345 test.com. AAAA",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeANY))
	sawA, sawASig := false, false
	for _, rr := range resp.Answer {
		switch record := rr.(type) {
		case *dns.AAAA:
			t.Fatalf("AAAA survived: %v", rr)
		case *dns.RRSIG:
			if record.TypeCovered == dns.TypeAAAA {
				t.Fatalf("RRSIG for a stripped RRset survived: %v", rr)
			}
			if record.TypeCovered == dns.TypeA {
				sawASig = true
			}
		case *dns.A:
			sawA = true
		}
	}
	if !sawA || !sawASig {
		t.Fatalf("surviving A RRset lost data: A=%v RRSIG(A)=%v", sawA, sawASig)
	}
}

func TestDropIPv6SOAOnlyOnNegativeAnswers(t *testing.T) {
	tests := []struct {
		name    string
		rcode   int
		answers []string
		wantSOA bool
	}{
		{"refused", dns.RcodeRefused, nil, false},
		{"servfail", dns.RcodeServerFailure, nil, false},
		{"empty NODATA", dns.RcodeSuccess, nil, true},
		{"cname only", dns.RcodeSuccess, []string{"test.com. 60 IN CNAME edge.test.com."}, false},
		{"cname plus stripped AAAA", dns.RcodeSuccess, []string{
			"test.com. 60 IN CNAME edge.test.com.",
			"edge.test.com. 60 IN AAAA 2001:db8::1",
		}, true},
		{"nxdomain", dns.RcodeNameError, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := func(req *dns.Msg) *dns.Msg {
				msg := new(dns.Msg)
				msg.SetReply(req)
				msg.Rcode = tt.rcode
				for _, text := range tt.answers {
					rr, err := dns.NewRR(text)
					if err != nil {
						t.Fatalf("parse %q: %v", text, err)
					}
					msg.Answer = append(msg.Answer, rr)
				}
				return msg
			}
			cn, _ := fakeGroupHandler(t, handler)
			foreign, _ := fakeGroupHandler(t, handler)
			resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeAAAA))
			hasSOA := false
			for _, rr := range resp.Ns {
				if rr.Header().Rrtype == dns.TypeSOA {
					hasSOA = true
				}
			}
			if hasSOA != tt.wantSOA {
				t.Fatalf("SOA present = %v, want %v (rcode=%s answer=%v, authority=%v)",
					hasSOA, tt.wantSOA, dns.RcodeToString[resp.Rcode], resp.Answer, resp.Ns)
			}
		})
	}
}

func TestDropIPv6RewritesHintlessMandatoryConsistently(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"test.com. 60 IN AAAA 2001:db8::1",
			"test.com. 60 IN HTTPS 1 . mandatory=ipv6hint",
			"test.com. 60 IN RRSIG HTTPS 8 2 60 20300101000000 20200101000000 12345 test.com. AAAA",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, true).Handle(request(dns.TypeANY))
	for _, rr := range resp.Answer {
		switch record := rr.(type) {
		case *dns.AAAA:
			t.Fatalf("AAAA survived: %v", rr)
		case *dns.HTTPS:
			for _, value := range record.Value {
				if _, ok := value.(*dns.SVCBMandatory); ok {
					t.Fatalf("mandatory kept after its ipv6hint entry would be removed: %v", record)
				}
			}
		case *dns.RRSIG:
			if record.TypeCovered == dns.TypeHTTPS {
				t.Fatalf("RRSIG(HTTPS) survived the rewrite: %v", record)
			}
		}
	}
}

func TestDropIPv6SynthesizedSOAFitsWireLimit(t *testing.T) {
	// Four 61-byte labels plus the root keep the name within the 255-octet
	// wire limit; prefixing "hostmaster." then exceeds it.
	name := strings.Repeat(strings.Repeat("a", 61)+".", 4)
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR(name + " 60 IN AAAA 2001:db8::1")
		if err != nil {
			t.Fatalf("parse long AAAA: %v", err)
		}
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeAAAA)
	resp := testServer(t, cn, foreign, true).Handle(req)

	packed, err := resp.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	var parsed dns.Msg
	if err := parsed.Unpack(packed); err != nil {
		t.Fatalf("unpack synthesized response: %v", err)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority = %v, want a synthesized SOA", resp.Ns)
	}
}

func TestNftWriteClaimDeduplicatesAndReleases(t *testing.T) {
	s := &Server{}
	one := []net.IP{net.ParseIP("1.1.1.1")}
	two := []net.IP{net.ParseIP("8.8.8.8")}
	key, ok := s.nftWriteClaim(one, nil)
	if !ok {
		t.Fatal("first write of an IP set must not be skipped")
	}
	if _, ok := s.nftWriteClaim(one, nil); ok {
		t.Fatal("repeated write of the same IP set must be skipped")
	}
	// A failed write releases the claim so the next answer retries.
	s.nftWriteRelease(key)
	if _, ok := s.nftWriteClaim(one, nil); !ok {
		t.Fatal("released claim must be retried")
	}
	if _, ok := s.nftWriteClaim(nil, two); !ok {
		t.Fatal("a different IP set must be written")
	}
	if _, ok := s.nftWriteClaim(nil, nil); ok {
		t.Fatal("an empty IP set must not trigger a write")
	}
	// The same IP on the other side is a different target.
	other := &Server{}
	if _, ok := other.nftWriteClaim(one, nil); !ok {
		t.Fatal("cn set claim")
	}
	if _, ok := other.nftWriteClaim(nil, one); !ok {
		t.Fatal("foreign set must not share the cn claim")
	}
}

func TestNftWriteClaimCanonicalizesIPOrder(t *testing.T) {
	s := &Server{}
	one := net.ParseIP("1.1.1.1")
	two := net.ParseIP("8.8.8.8")
	if _, ok := s.nftWriteClaim([]net.IP{one, two}, nil); !ok {
		t.Fatal("first write")
	}
	if _, ok := s.nftWriteClaim([]net.IP{two, one}, nil); ok {
		t.Fatal("a permuted IP set produced a different dedup key")
	}
	if _, ok := s.nftWriteClaim([]net.IP{one, one, two}, nil); ok {
		t.Fatal("a duplicated IP produced a different dedup key")
	}
}

func TestWriteNFTIgnoresUnconfiguredSide(t *testing.T) {
	writer := nftset.NewWriter(nil, &config.NftSet{Family: "inet", Table: "gooddns_test_absent", Set: "absent"})
	s := &Server{nft: writer}
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	msg.Answer = []dns.RR{rr}
	// 1.1.1.1 is in the China test prefix, so the only non-empty side has no
	// configured target and must not consume a dedup claim.
	s.writeNFT(msg, chinaSet(t))
	if len(s.nftSeen) != 0 {
		t.Fatal("claimed a write for a side that has no configured nftables set")
	}
}

func TestWriteNFTSkipsDisabledWriter(t *testing.T) {
	s := &Server{nft: nftset.NewWriter(nil, nil)}
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	msg.Answer = []dns.RR{rr}
	s.writeNFT(msg, chinaSet(t))
	if len(s.nftSeen) != 0 {
		t.Fatal("disabled nftables writer still populated the dedup map")
	}
}

func TestWriteNFTRetriesAfterFailure(t *testing.T) {
	writer := nftset.NewWriter(&config.NftSet{Family: "inet", Table: "gooddns_test_absent", Set: "absent"}, nil)
	if !writer.Enabled() {
		t.Fatal("test writer must be enabled")
	}
	s := &Server{nft: writer}
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	msg.Answer = []dns.RR{rr}
	s.writeNFT(msg, chinaSet(t))
	if len(s.nftSeen) != 0 {
		t.Fatal("failed nftables write left a dedup claim, so it would not be retried")
	}
}

func TestHandleCapsUDPResponseToAdvertisedSize(t *testing.T) {
	answers := make([]string, 0, 300)
	for i := range 300 {
		answers = append(answers, fmt.Sprintf("test.com. 60 IN A 1.1.%d.%d", i/254, i%254+1))
	}
	cn, cnRequests := fakeGroup(t, answers...)
	foreign, _ := fakeGroup(t, answers...)
	s := testServer(t, cn, foreign, false)
	req := request(dns.TypeA)
	req.SetEdns0(65535, false)

	first := s.Handle(req)
	cached := s.Handle(req)
	if got := cnRequests.Load(); got != 1 {
		t.Fatalf("upstream queries = %d, want 1 (second answer must come from the cache)", got)
	}
	for name, resp := range map[string]*dns.Msg{"first": first, "cached": cached} {
		packed, err := resp.Pack()
		if err != nil {
			t.Fatalf("%s: pack: %v", name, err)
		}
		if len(packed) > ednsUDPSize {
			t.Fatalf("%s: response is %d bytes, want at most %d", name, len(packed), ednsUDPSize)
		}
		if !resp.Truncated {
			t.Fatalf("%s: oversized answer must set TC so the client retries over TCP", name)
		}
	}
}

func TestHandlePassesThroughNegativeAResponses(t *testing.T) {
	negative := func(rcode int, soa bool) *upstream.Group {
		g, _ := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = rcode
			if soa {
				rr, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
				msg.Ns = []dns.RR{rr}
			}
			return msg
		})
		return g
	}

	resp := testServer(t, negative(dns.RcodeNameError, false), negative(dns.RcodeNameError, false), false).Handle(request(dns.TypeA))
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("both groups NXDOMAIN: Rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}

	resp = testServer(t, negative(dns.RcodeSuccess, true), negative(dns.RcodeSuccess, true), false).Handle(request(dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("both groups NODATA: response = %v, want empty NOERROR", resp)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("NODATA authority = %v, want the upstream SOA", resp.Ns)
	}
}

func TestHandleRejectsTSIGRequests(t *testing.T) {
	s := testServer(t, nil, nil, false)
	req := request(dns.TypeA)
	req.SetTsig("key.test.", dns.HmacSHA256, 300, time.Now().Unix())
	if got := s.Handle(req); got.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("TSIG Rcode = %s, want NOTIMP", dns.RcodeToString[got.Rcode])
	}
}

func TestBuildResponseDropsUpstreamTSIG(t *testing.T) {
	req := request(dns.TypeA)
	upstreamResp := new(dns.Msg)
	upstreamResp.SetReply(req)
	upstreamResp.Extra = append(upstreamResp.Extra, &dns.TSIG{
		Hdr:        dns.RR_Header{Name: "key.test.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm:  dns.HmacSHA256,
		TimeSigned: 1,
		Fudge:      300,
	})
	resp := buildResponse(req, upstreamResp, 0)
	for _, rr := range resp.Extra {
		if rr.Header().Rrtype == dns.TypeTSIG {
			t.Fatalf("upstream TSIG was copied into the response: %v", rr)
		}
	}
}

func TestHandleDropsARecordsFromNegativeResponse(t *testing.T) {
	cn, _ := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	foreign, _ := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		return msg
	})
	s := testServer(t, cn, foreign, false)
	resp := s.Handle(request(dns.TypeA))
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("Rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeA {
			t.Fatalf("A record from a negative response was returned: %v", rr)
		}
	}
	if s.cacheLen() != 0 {
		t.Fatalf("negative response with an A record was cached")
	}
}

func TestHandlePassthroughDropsUnrelatedAnswerRecords(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		aaaa, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::1")
		unrelated, _ := dns.NewRR("evil.example. 60 IN A 203.0.113.9")
		msg.Answer = []dns.RR{aaaa, unrelated}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeAAAA))
	if len(resp.Answer) != 1 {
		t.Fatalf("passthrough answer = %v, want only the requested AAAA", resp.Answer)
	}
	if got := resp.Answer[0].Header(); got.Rrtype != dns.TypeAAAA || !strings.EqualFold(got.Name, "test.com.") {
		t.Fatalf("passthrough answer = %v, want test.com. AAAA", resp.Answer[0])
	}
}

func TestHandlePassthroughDropsWrongOwnerInOtherClass(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		good, _ := dns.NewRR("test.com. 60 CH A 203.0.113.1")
		wrongOwner, _ := dns.NewRR("other.example. 60 CH A 203.0.113.2")
		msg.Answer = []dns.RR{good, wrongOwner}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	req := request(dns.TypeA)
	req.Question[0].Qclass = dns.ClassCHAOS
	resp := testServer(t, cn, foreign, false).Handle(req)
	if len(resp.Answer) != 1 {
		t.Fatalf("CH passthrough answer = %v, want only test.com.", resp.Answer)
	}
	if got := resp.Answer[0].Header(); got.Class != dns.ClassCHAOS || !strings.EqualFold(got.Name, "test.com.") {
		t.Fatalf("CH passthrough answer = %v, want the queried owner in class CH", resp.Answer[0])
	}
}

func TestHandleDropsARecordBehindCNAMELoop(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		first, _ := dns.NewRR("test.com. 60 IN CNAME alias.test.com.")
		second, _ := dns.NewRR("alias.test.com. 60 IN CNAME test.com.")
		leaked, _ := dns.NewRR("alias.test.com. 60 IN A 203.0.113.66")
		msg.Answer = []dns.RR{first, second, leaked}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	resp := s.Handle(request(dns.TypeA))
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeA {
			t.Fatalf("A record from a CNAME loop was returned: %v", rr)
		}
	}
	if s.cacheLen() != 0 {
		t.Fatalf("CNAME loop answer was cached")
	}
}

func TestSplitByChinaIgnoresTruncatedResponse(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	msg.Answer = []dns.RR{rr}
	msg.Truncated = true
	cn, foreign := splitByChina(msg, chinaSet(t))
	if len(cn) != 0 || len(foreign) != 0 {
		t.Fatalf("splitByChina(truncated) = %v/%v, want no IPs", cn, foreign)
	}
}

func TestHandlePassthroughKeepsRequestedTypeAndChain(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		first, _ := dns.NewRR("test.com. 60 IN MX 10 mail.test.com.")
		second, _ := dns.NewRR("test.com. 60 IN MX 20 mail2.test.com.")
		unrelated, _ := dns.NewRR("test.com. 60 IN A 203.0.113.9")
		msg.Answer = []dns.RR{first, second, unrelated}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeMX))
	if len(resp.Answer) != 2 {
		t.Fatalf("MX passthrough answer = %v, want both MX records", resp.Answer)
	}
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype != dns.TypeMX {
			t.Fatalf("unexpected record in MX answer: %v", rr)
		}
	}
}

func TestHandlePassthroughKeepsEveryTypeForANY(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 203.0.113.1")
		txt, _ := dns.NewRR(`test.com. 60 IN TXT "hello"`)
		unrelated, _ := dns.NewRR("other.example. 60 IN A 203.0.113.2")
		msg.Answer = []dns.RR{a, txt, unrelated}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeANY))
	if len(resp.Answer) != 2 {
		t.Fatalf("ANY passthrough answer = %v, want the two test.com. records", resp.Answer)
	}
	for _, rr := range resp.Answer {
		if !strings.EqualFold(rr.Header().Name, "test.com.") {
			t.Fatalf("ANY passthrough kept a record for another owner: %v", rr)
		}
	}
}

func TestHandleDropsExtraRecordsNotJustifiedByAnswer(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		answer, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		poison, _ := dns.NewRR("evil.example. 60 IN A 203.0.113.9")
		wrongClass, _ := dns.NewRR("test.com. 60 CH A 203.0.113.10")
		msg.Answer = []dns.RR{answer}
		msg.Extra = []dns.RR{poison, wrongClass}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	check := func(resp *dns.Msg) {
		t.Helper()
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype == dns.TypeA {
				t.Fatalf("unrelated A record leaked in Extra: %v", rr)
			}
		}
	}
	check(s.Handle(request(dns.TypeA)))
	check(s.Handle(request(dns.TypeA))) // cache hit
}

func TestHandlePassthroughDropsAnswerDataInNegativeReply(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		leaked, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::bad")
		msg.Answer = []dns.RR{leaked}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeAAAA))
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("Rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Fatalf("AAAA record from an NXDOMAIN reply was returned: %v", rr)
		}
	}
}

func TestHandlePassthroughKeepsCNAMEChainInNegativeReply(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		cname, _ := dns.NewRR("test.com. 60 IN CNAME missing.test.com.")
		leaked, _ := dns.NewRR("missing.test.com. 60 IN AAAA 2001:db8::bad")
		msg.Answer = []dns.RR{cname, leaked}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeAAAA))
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("negative CNAME chain answer = %v, want only the CNAME", resp.Answer)
	}
}

func TestHandleADropsUnsolicitedAnswerTypes(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		ns, _ := dns.NewRR("test.com. 60 IN NS ns.attacker.example.")
		txt, _ := dns.NewRR(`test.com. 60 IN TXT "poison"`)
		extra, _ := dns.NewRR(`test.com. 60 IN TXT "extra"`)
		msg.Answer = []dns.RR{a, ns, txt}
		msg.Extra = []dns.RR{extra}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	check := func(resp *dns.Msg) {
		t.Helper()
		if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeA {
			t.Fatalf("answer = %v, want only the A record", resp.Answer)
		}
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype == dns.TypeTXT {
				t.Fatalf("unsolicited TXT leaked in Extra: %v", rr)
			}
		}
	}
	check(s.Handle(request(dns.TypeA)))
	check(s.Handle(request(dns.TypeA))) // cache hit
}

func TestHandleDropsUnrelatedAuthorityRecords(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		soa, _ := dns.NewRR("evil.example. 60 IN SOA ns.evil.example. hostmaster.evil.example. 1 2 3 4 60")
		ns, _ := dns.NewRR("com. 60 IN NS ns.evil.example.")
		msg.Answer = []dns.RR{a}
		msg.Ns = []dns.RR{soa, ns}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	check := func(resp *dns.Msg) {
		t.Helper()
		for _, rr := range resp.Ns {
			if strings.EqualFold(rr.Header().Name, "evil.example.") || rr.Header().Rrtype == dns.TypeNS {
				t.Fatalf("unrelated authority record leaked: %v", rr)
			}
		}
	}
	check(s.Handle(request(dns.TypeA)))
	check(s.Handle(request(dns.TypeA))) // cache hit
}

func TestSanitizeKeepsZoneNSECProof(t *testing.T) {
	question := dns.Question{Name: "missing.test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	msg := new(dns.Msg)
	msg.SetQuestion(question.Name, question.Qtype)
	msg.Rcode = dns.RcodeNameError
	soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
	nsec, _ := dns.NewRR("aaa.test.com. 60 IN NSEC bbb.test.com. A NS RRSIG NSEC")
	unrelated, _ := dns.NewRR("evil.example. 60 IN NSEC zzz.evil.example. A RRSIG NSEC")
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "aaa.test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60},
		TypeCovered: dns.TypeNSEC, Algorithm: dns.RSASHA256, Labels: 3, OrigTtl: 60, KeyTag: 1, SignerName: "test.com.", Signature: "AAAA",
	}
	msg.Ns = []dns.RR{soa, nsec, unrelated, sig}

	sanitized := sanitizeAResponse(msg, question)
	if sanitized == nil {
		t.Fatal("sanitizeAResponse returned nil")
	}
	var haveSOA, haveNSEC, haveRRSIG bool
	for _, rr := range sanitized.Ns {
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			haveSOA = strings.EqualFold(rr.Header().Name, "test.com.")
		case dns.TypeNSEC:
			if strings.EqualFold(rr.Header().Name, "evil.example.") {
				t.Fatalf("out-of-zone NSEC was kept: %v", rr)
			}
			haveNSEC = strings.EqualFold(rr.Header().Name, "aaa.test.com.")
		case dns.TypeRRSIG:
			haveRRSIG = true
		}
	}
	if !haveSOA || !haveNSEC || !haveRRSIG {
		t.Fatalf("authority after sanitize = %v, want SOA, zone NSEC and its RRSIG", sanitized.Ns)
	}
}

func TestWithinZoneUsesLabelBoundaries(t *testing.T) {
	tests := []struct {
		name, zone string
		want       bool
	}{
		{"test.com.", "test.com.", true},
		{"a.test.com.", "test.com.", true},
		{"nottest.com.", "test.com.", false},
		{"a.test.com.", ".", true},
		{"a.test.com.", "com.", true},
	}
	for _, tt := range tests {
		if got := withinZone(tt.name, tt.zone); got != tt.want {
			t.Fatalf("withinZone(%q, %q) = %v, want %v", tt.name, tt.zone, got, tt.want)
		}
	}
}

func TestAncestorNamesStopsAtRoot(t *testing.T) {
	got := ancestorNames([]string{"a.test.com."})
	for _, want := range []string{"a.test.com.", "test.com.", "com.", "."} {
		if _, ok := got[want]; !ok {
			t.Fatalf("ancestorNames missing %q: %v", want, got)
		}
	}
	if len(got) != 4 {
		t.Fatalf("ancestorNames = %v, want 4 entries", got)
	}
}

func TestSanitizeRejectsEscapedDotAncestor(t *testing.T) {
	question := dns.Question{Name: `foo\.test.com.`, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	msg := new(dns.Msg)
	msg.SetQuestion(question.Name, dns.TypeA)
	soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
	msg.Ns = []dns.RR{soa}

	sanitized := sanitizeAResponse(msg, question)
	if sanitized == nil {
		t.Fatal("sanitizeAResponse returned nil")
	}
	if len(sanitized.Ns) != 0 {
		t.Fatalf("authority = %v, want the non-ancestor SOA dropped", sanitized.Ns)
	}
}

// ecsQuery builds an A query whose EDNS0 options include an ECS subnet. The
// upstream answer can legitimately depend on that subnet, so the response must
// never be served from a cache shared with another subnet.
func ecsQuery(name, subnet string) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeA)
	req.SetEdns0(4096, false)
	req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP(subnet).To4(),
	})
	return req
}

func TestHandleDoesNotCacheECSQueries(t *testing.T) {
	cn, requests := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		ip := "1.1.1.1"
		if opt := req.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if ecs, ok := o.(*dns.EDNS0_SUBNET); ok && ecs.Address.Equal(net.ParseIP("2.2.2.0")) {
					ip = "9.9.9.9"
				}
			}
		}
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("test.com. 60 IN A " + ip)
		if err != nil {
			t.Fatalf("build fake answer: %v", err)
		}
		msg.Answer = append(msg.Answer, rr)
		return msg
	})
	foreign := upstream.NewGroup([]string{"127.0.0.1:1"}, 100*time.Millisecond)
	s := testServer(t, cn, foreign, false)

	first := s.Handle(ecsQuery("test.com.", "1.1.1.0"))
	if len(first.Answer) != 1 || first.Answer[0].(*dns.A).A.String() != "1.1.1.1" {
		t.Fatalf("first answer = %v, want 1.1.1.1", first.Answer)
	}
	second := s.Handle(ecsQuery("test.com.", "2.2.2.0"))
	if len(second.Answer) != 1 || second.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
		t.Fatalf("second answer = %v, want the 2.2.2.0 answer 9.9.9.9", second.Answer)
	}
	if got := requests.Load(); got < 2 {
		t.Fatalf("upstream requests = %d, want at least 2 (ECS must bypass the cache)", got)
	}
}

func TestHandleSeparatesCDCache(t *testing.T) {
	// A validating upstream may return data for a CD=1 query that it would
	// withhold for CD=0, so the two must not share a cache entry.
	cn, _ := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		ip := "1.1.1.1"
		if req.CheckingDisabled {
			ip = "9.9.9.9"
		}
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("test.com. 60 IN A " + ip)
		if err != nil {
			t.Fatalf("build fake answer: %v", err)
		}
		msg.Answer = append(msg.Answer, rr)
		return msg
	})
	foreign := upstream.NewGroup([]string{"127.0.0.1:1"}, 100*time.Millisecond)
	s := testServer(t, cn, foreign, false)

	cd := request(dns.TypeA)
	cd.CheckingDisabled = true
	first := s.Handle(cd)
	if len(first.Answer) != 1 || first.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
		t.Fatalf("CD=1 answer = %v, want 9.9.9.9", first.Answer)
	}
	second := s.Handle(request(dns.TypeA))
	if len(second.Answer) != 1 || second.Answer[0].(*dns.A).A.String() != "1.1.1.1" {
		t.Fatalf("CD=0 answer = %v, want 1.1.1.1", second.Answer)
	}
}

func TestHandleEchoesDOBit(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign := upstream.NewGroup([]string{"127.0.0.1:1"}, 100*time.Millisecond)
	s := testServer(t, cn, foreign, false)

	doQuery := func() *dns.Msg {
		req := request(dns.TypeA)
		req.SetEdns0(4096, true)
		return req
	}
	// First request is a cache miss, the second a cache hit: both must echo DO.
	for i := range 2 {
		resp := s.Handle(doQuery())
		opt := resp.IsEdns0()
		if opt == nil || !opt.Do() {
			t.Fatalf("request %d: response OPT = %v, want DO set", i+1, opt)
		}
	}
	plain := s.Handle(request(dns.TypeA))
	if opt := plain.IsEdns0(); opt == nil || opt.Do() {
		t.Fatalf("plain response OPT = %v, want DO clear", opt)
	}
}

func TestHandleEchoesDOBitOnError(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign := upstream.NewGroup([]string{"127.0.0.1:1"}, 100*time.Millisecond)
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA)
	req.SetEdns0(4096, true)
	req.Question = append(req.Question, req.Question[0]) // two questions -> FORMERR
	resp := s.Handle(req)
	if resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("Rcode = %s, want FORMERR", dns.RcodeToString[resp.Rcode])
	}
	if opt := resp.IsEdns0(); opt == nil || !opt.Do() {
		t.Fatalf("error response OPT = %v, want DO set", opt)
	}
}

func TestHandleRetriesOverTCPAfterUDPTimeout(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
			// Drop the UDP query so the only path to an answer is the TCP
			// retry, which must still have budget after the UDP timeout.
			return
		}
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		if err != nil {
			t.Errorf("build fake answer: %v", err)
			return
		}
		msg.Answer = append(msg.Answer, rr)
		_ = w.WriteMsg(msg)
	})
	pc, listener := listenUDPAndTCP(t)
	addr := listener.Addr().String()
	udpServer := &dns.Server{PacketConn: pc, Handler: mux, UDPSize: 4096}
	tcpServer := &dns.Server{Listener: listener, Handler: mux}
	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})

	const timeout = 200 * time.Millisecond
	g := upstream.NewGroup([]string{addr}, timeout)
	china := chinaSet(t)
	s := New(Options{UpstreamTimeout: timeout, CacheMaxTTL: time.Minute}, g, g,
		func() *chnroute.Set { return china }, cache.New(0, 0), nftset.NewWriter(nil, nil))

	resp := s.Handle(request(dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("response = %v, want the TCP answer after the UDP timeout", resp)
	}
	if got := resp.Answer[0].(*dns.A).A.String(); got != "1.1.1.1" {
		t.Fatalf("answer = %s, want 1.1.1.1", got)
	}
}

func TestWithinZoneHandlesEscapedDots(t *testing.T) {
	if withinZone(`foo\.test.com.`, "test.com.") {
		t.Fatal("foo\\.test.com. must not be treated as inside test.com.")
	}
	if withinZone("test.com.", `foo\.test.com.`) {
		t.Fatal("test.com. must not be an ancestor of foo\\.test.com.")
	}
	if !withinZone(`bar.foo\.test.com.`, `foo\.test.com.`) {
		t.Fatal("bar.foo\\.test.com. must be inside foo\\.test.com.")
	}
}
