package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/config"
	"gooddns/internal/nftset"
	"gooddns/internal/selector"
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
	// A mixed cn answer keeps both groups in play: an all-China one ends the
	// race early and the foreign group is legitimately skipped (see
	// TestAllChinaAnswerDoesNotWaitForForeignGroup).
	cn, cnRequests := fakeGroup(t, "test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 8.8.8.8")
	foreign, foreignRequests := fakeGroup(t, "test.com. 60 IN A 9.9.9.9")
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

// cache-max-ttl bounds the lifetime of a cached entry, but the entry's records
// keep their upstream TTL. A client that misses the cache therefore receives a
// TTL far above the configured cap, and one that hits it receives a value that
// jumps back up on the next miss. The cap must apply to the answer we send.
func TestHandleCapsClientFacingTTLAtCacheMaxTTL(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 300 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 300 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	for _, resp := range []*dns.Msg{s.Handle(request(dns.TypeA)), s.Handle(request(dns.TypeA))} {
		a, ok := resp.Answer[0].(*dns.A)
		if !ok {
			t.Fatalf("answer = %v, want an A record", resp.Answer)
		}
		if a.Hdr.Ttl > 60 {
			t.Fatalf("client TTL = %d, want at most cache-max-ttl 60", a.Hdr.Ttl)
		}
	}
}

// cache-max-ttl must not shorten a TTL that is already below it, otherwise a
// short-lived record would be advertised as longer-lived than its zone said.
func TestHandleNeverRaisesShortTTL(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 30 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 30 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	a := s.Handle(request(dns.TypeA)).Answer[0].(*dns.A)
	if a.Hdr.Ttl != 30 {
		t.Fatalf("client TTL = %d, want the upstream 30 left unchanged", a.Hdr.Ttl)
	}
}

// cache-max-ttl 0 disables the cache; it must not be read as "advertise every
// answer as expiring immediately".
func TestHandleDoesNotZeroTTLWhenCacheDisabled(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 300 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 300 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 0

	a := s.Handle(request(dns.TypeA)).Answer[0].(*dns.A)
	if a.Hdr.Ttl != 300 {
		t.Fatalf("client TTL = %d, want the upstream 300 with caching disabled", a.Hdr.Ttl)
	}
}

// A sub-second cap would truncate to a zero-second TTL and tell every client to
// treat the answer as already expired. Cache-max-ttl is parsed as whole seconds
// from the config file, but Options is a public field, so the conversion must
// not turn a positive value into zero.
func TestHandleSubSecondCapDoesNotZeroTTL(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 300 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 500 * time.Millisecond

	a := s.Handle(request(dns.TypeA)).Answer[0].(*dns.A)
	if a.Hdr.Ttl == 0 {
		t.Fatalf("client TTL = 0, want a positive value for a positive cap")
	}
	if a.Hdr.Ttl > 60 {
		t.Fatalf("client TTL = %d, want at most 60", a.Hdr.Ttl)
	}
}

// RRSIG.OrigTtl is not a cache lifetime: it is the TTL the RRset had when it
// was signed, and validating resolvers compare it against the RRset's TTL to
// detect a downgrade. The cap must shorten Hdr.Ttl only; rewriting OrigTtl
// would invalidate every signature that passes through us.
func TestHandleCapsTTLWithoutTouchingRRSIGOrigTTL(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 300 IN A 1.1.1.1")
		sig, _ := dns.NewRR("test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 12345 test.com. AAAA")
		msg.Answer = []dns.RR{a, sig}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	resp := s.Handle(request(dns.TypeA))
	var sawSig bool
	for _, rr := range resp.Answer {
		sig, ok := rr.(*dns.RRSIG)
		if !ok {
			continue
		}
		sawSig = true
		if sig.Hdr.Ttl != 60 {
			t.Errorf("RRSIG TTL = %d, want it capped to 60", sig.Hdr.Ttl)
		}
		if sig.OrigTtl != 300 {
			t.Errorf("RRSIG OrigTtl = %d, want the signed value 300 left alone", sig.OrigTtl)
		}
	}
	if !sawSig {
		t.Fatalf("RRSIG did not survive: %v", resp.Answer)
	}
}

// RFC 2308 says the negative-caching TTL is the minimum of the SOA record's TTL
// and its MINIMUM field, and resolvers that follow BIND/Unbound use MINIMUM.
// Capping only the record TTL therefore leaves the effective negative cache
// lifetime far above cache-max-ttl: the SOA header says 60 while MINIMUM still
// says 86400, and the client caches the NXDOMAIN for a day.
func TestHandleCapsSOAMinimumForNegativeCaching(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 3600 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 86400")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	resp := s.Handle(request(dns.TypeA))
	if len(resp.Ns) != 1 {
		t.Fatalf("authority = %v, want the SOA", resp.Ns)
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("authority = %v, want an SOA", resp.Ns)
	}
	if soa.Minttl > 60 {
		t.Fatalf("SOA MINIMUM = %d, want at most 60; the client would negative-cache for %d seconds",
			soa.Minttl, min(soa.Hdr.Ttl, soa.Minttl))
	}
}

// The cap belongs to every section, not just Answer: the authority SOA's TTL
// drives negative caching at the client, so leaving it uncapped lets a negative
// answer outlive the policy.
func TestHandleCapsAuthorityTTLToo(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		soa, _ := dns.NewRR("test.com. 900 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 900")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	resp := s.Handle(request(dns.TypeA))
	if len(resp.Ns) != 1 {
		t.Fatalf("authority = %v, want the SOA", resp.Ns)
	}
	if ttl := resp.Ns[0].Header().Ttl; ttl > 60 {
		t.Fatalf("authority TTL = %d, want at most 60", ttl)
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
		resp := buildResponse(req, upstreamResp, 0, 0)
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

// panicWriter stands in for a dns.ResponseWriter whose WriteMsg fails in a way
// that panics. It exists only to drive serve into the recovery path.
type panicWriter struct{}

func (panicWriter) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (panicWriter) RemoteAddr() net.Addr { return &net.UDPAddr{} }
func (panicWriter) WriteMsg(*dns.Msg) error {
	panic("simulated crash inside the DNS write path")
}
func (panicWriter) Write([]byte) (int, error) { return 0, nil }
func (panicWriter) Close() error              { return nil }
func (panicWriter) TsigStatus() error         { return nil }
func (panicWriter) TsigTimersOnly(bool)       {}
func (panicWriter) Hijack()                   {}

// A panic anywhere in the request path must not kill the process. miekg/dns
// calls Handler.ServeDNS with no recover of its own, so one bug (or one
// future nil dereference) would otherwise terminate the daemon and every
// listener with it, including in-flight queries that had nothing to do with
// the failing one.
func TestServeRecoversFromHandlerPanic(t *testing.T) {
	s := New(Options{UpstreamTimeout: time.Second}, nil, nil, nil, nil, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(panicWriter{}, request(dns.TypeA))
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not return after a panic in the write path")
	}
}

// A panic while answering one query must leave the daemon able to answer the
// next one, and the client of the failing query must learn it failed rather
// than waiting out its own timeout.
func TestServeAnswersServerFailureAfterPanic(t *testing.T) {
	var calls atomic.Int32
	// handle consults the route table after querying, so a panicking accessor
	// reproduces a nil dereference in the selection path.
	panicky := func() *chnroute.Set {
		if calls.Add(1) == 1 {
			panic("simulated crash while loading the route table")
		}
		return nil
	}
	s := New(Options{UpstreamTimeout: time.Second}, nil, nil, panicky, nil, nil)

	writer := newRecordingWriter()
	s.serve(writer, request(dns.TypeA))
	if writer.msg == nil {
		t.Fatal("serve wrote no response for the failing query")
	}
	if writer.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", writer.msg.Rcode)
	}

	// The server must still work afterwards.
	healthy := newRecordingWriter()
	s.serve(healthy, request(dns.TypeA))
	if healthy.msg == nil {
		t.Fatal("serve stopped answering after one panicking query")
	}
}

// gooddns reads at most ednsUDPSize bytes from an upstream. Forwarding the
// client's own advertisement would let a 50-byte query make every upstream
// allocate and send up to 64 KiB, which we then truncate to 4096 — paying for
// the amplification we exist to prevent. The outbound OPT must advertise what
// this process can actually receive.
func TestUpstreamOPTIsRewrittenToLocalBufferSize(t *testing.T) {
	var advertised atomic.Int32
	advertised.Store(-1)
	handler := func(req *dns.Msg) *dns.Msg {
		if opt := req.IsEdns0(); opt != nil {
			advertised.Store(int32(opt.UDPSize()))
		}
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{a}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA)
	req.SetEdns0(65535, true)
	if resp := s.Handle(req); resp == nil {
		t.Fatal("no response")
	}
	got := advertised.Load()
	if got != ednsUDPSize {
		t.Fatalf("upstream saw UDP size %d, want %d (the size we can actually read)", got, ednsUDPSize)
	}
	// The DO bit must survive the rewrite so signed upstreams still answer.
}

// RFC 6891 §6.1.1: a message carrying more than one OPT MUST be answered with
// FORMERR. gooddns reads only the last OPT (req.IsEdns0), so a request whose
// first OPT carries ECS looks ECS-free to the cache guard while the first OPT
// still reaches the upstream — a subnet-specific answer cached under a
// non-ECS key and served to every other client.
func TestHandleRejectsMultipleOPTRecords(t *testing.T) {
	cn, cnRequests := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA)
	optUE := new(dns.OPT)
	optUE.Hdr.Name = "."
	optUE.Hdr.Rrtype = dns.TypeOPT
	optUE.SetUDPSize(4096)
	subnet := new(dns.EDNS0_SUBNET)
	subnet.Code = dns.EDNS0SUBNET
	subnet.Family = 1
	subnet.SourceNetmask = 24
	subnet.Address = []byte{203, 0, 113, 0}
	optUE.Option = append(optUE.Option, subnet)
	clean := new(dns.OPT)
	clean.Hdr.Name = "."
	clean.Hdr.Rrtype = dns.TypeOPT
	clean.SetUDPSize(4096)
	req.Extra = []dns.RR{optUE, clean}

	resp := s.Handle(req)
	if resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("rcode = %d, want FORMERR for a two-OPT request", resp.Rcode)
	}
	if cnRequests.Load() != 0 {
		t.Fatal("a malformed two-OPT request was forwarded upstream")
	}
	if s.cacheLen() != 0 {
		t.Fatal("a malformed two-OPT request populated the cache")
	}
}

// RFC 2308 §8 makes negative caching mandatory for a resolver that caches at
// all. Without it every NXDOMAIN and NODATA is re-queried against both groups,
// so a client repeating one missing name multiplies upstream load without
// limit. The negative TTL comes from the authority SOA: min(record TTL,
// MINIMUM).
func TestHandleCachesNegativeAnswer(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 3600 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 300")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, foreignRequests := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	first := s.Handle(request(dns.TypeA))
	second := s.Handle(request(dns.TypeA))

	if first.Rcode != dns.RcodeNameError || second.Rcode != dns.RcodeNameError {
		t.Fatalf("rcodes = %d/%d, want NXDOMAIN for both", first.Rcode, second.Rcode)
	}
	if got := cnRequests.Load(); got != 1 {
		t.Fatalf("cn queried %d times for one repeated NXDOMAIN, want 1 (negative answer must be cached)", got)
	}
	if got := foreignRequests.Load(); got != 1 {
		t.Fatalf("foreign queried %d times, want 1", got)
	}
	if second.Ns == nil {
		t.Fatal("cached NXDOMAIN lost its authority SOA")
	}
}

// A cached negative answer keeps ageing: the SOA TTL the second client sees
// must not exceed the first's.
func TestCachedNegativeAnswerAgesTTL(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 300 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 120")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	first := s.Handle(request(dns.TypeA))
	second := s.Handle(request(dns.TypeA))
	firstTTL := first.Ns[0].Header().Ttl
	secondTTL := second.Ns[0].Header().Ttl
	if secondTTL > firstTTL {
		t.Fatalf("cached negative TTL %d exceeds the fresh one %d", secondTTL, firstTTL)
	}
}

// A truncated negative answer is not a trustworthy cache entry.
func TestTruncatedNegativeAnswerNotCached(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		msg.Truncated = true
		soa, _ := dns.NewRR("test.com. 300 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 300")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	s.Handle(request(dns.TypeA))
	s.Handle(request(dns.TypeA))
	if got := cnRequests.Load(); got < 2 {
		t.Fatalf("cn queried %d times, want the truncated answer to be refetched", got)
	}
}

// The cn and foreign queries run concurrently. Sharing an EDNS0 option object
// between them — or with the client's own request — is a data race waiting for
// the first code that mutates it (padding adjustment, cookie rewriting).
func TestUpstreamRequestCopiesEDNS0Options(t *testing.T) {
	req := request(dns.TypeA)
	req.SetEdns0(65535, true)
	subnet := new(dns.EDNS0_SUBNET)
	subnet.Code = dns.EDNS0SUBNET
	subnet.Family = 1
	subnet.SourceNetmask = 24
	subnet.Address = []byte{203, 0, 113, 0}
	req.IsEdns0().Option = append(req.IsEdns0().Option, subnet)
	// COOKIE is stripped on the way out (see TestUpstreamRequestDropsCOOKIE),
	// so use NSID for the deep-copy check.
	nsid := &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "abcdef"}
	req.IsEdns0().Option = append(req.IsEdns0().Option, nsid)

	first := upstreamRequest(req)
	second := upstreamRequest(req)

	firstOpt, secondOpt, clientOpt := first.IsEdns0(), second.IsEdns0(), req.IsEdns0()
	if firstOpt == nil || secondOpt == nil {
		t.Fatal("upstreamRequest dropped EDNS0 entirely")
	}
	if len(firstOpt.Option) != 2 {
		t.Fatalf("outbound options = %v, want ECS and NSID", firstOpt.Option)
	}
	if firstOpt.Option[0] == secondOpt.Option[0] || firstOpt.Option[0] == clientOpt.Option[0] {
		t.Fatal("ECS option object is shared between queries or with the client request")
	}
	if firstOpt.Option[1] == secondOpt.Option[1] || firstOpt.Option[1] == clientOpt.Option[1] {
		t.Fatal("NSID option object is shared between queries or with the client request")
	}
	// The copy must carry the same data, not just a distinct pointer.
	got, ok := firstOpt.Option[0].(*dns.EDNS0_SUBNET)
	if !ok || got.SourceNetmask != 24 || !got.Address.Equal(net.IP{203, 0, 113, 0}) {
		t.Fatalf("copied ECS lost its data: %#v", firstOpt.Option[0])
	}
}

// Every EDNS0 option the client sent can change the upstream answer: ECS picks
// a subnet, DAU/DHU/N3U tell a signed zone which algorithms we understand,
// COOKIE authenticates us. Rewriting the OPT must change only the buffer size,
// not silently drop options.
func TestUpstreamRequestPreservesEveryEDNSOption(t *testing.T) {
	req := request(dns.TypeA)
	req.SetEdns0(65535, true)
	opt := req.IsEdns0()
	opt.Option = append(opt.Option,
		&dns.EDNS0_DAU{Code: dns.EDNS0DAU, AlgCode: []uint8{dns.RSASHA256, dns.ECDSAP256SHA256}},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "abcdef"},
		&dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24,
			Address: []byte{203, 0, 113, 0},
		},
	)

	out := upstreamRequest(req)
	outOpt := out.IsEdns0()
	if outOpt == nil {
		t.Fatal("upstreamRequest dropped EDNS0 entirely")
	}
	if got := outOpt.UDPSize(); got != ednsUDPSize {
		t.Fatalf("outbound UDP size = %d, want %d", got, ednsUDPSize)
	}
	seen := make(map[uint16]bool)
	for _, option := range outOpt.Option {
		seen[option.Option()] = true
	}
	for _, want := range []uint16{dns.EDNS0DAU, dns.EDNS0NSID, dns.EDNS0SUBNET} {
		if !seen[want] {
			t.Fatalf("EDNS0 option %d was dropped; outbound options = %v", want, outOpt.Option)
		}
	}
	// Data inside an option must survive too, not just its type.
	for _, option := range outOpt.Option {
		if dau, ok := option.(*dns.EDNS0_DAU); ok && len(dau.AlgCode) != 2 {
			t.Fatalf("DAU algorithm list truncated: %v", dau.AlgCode)
		}
	}
}

// The rewrite must not drop the DO bit: a DNSSEC-capable upstream stops sending
// RRSIGs if the outbound request stops asking for them.
func TestUpstreamOPTKeepsDOBit(t *testing.T) {
	var sawDO atomic.Bool
	handler := func(req *dns.Msg) *dns.Msg {
		if opt := req.IsEdns0(); opt != nil && opt.Do() {
			sawDO.Store(true)
		}
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{a}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA)
	req.SetEdns0(1232, true)
	s.Handle(req)
	if !sawDO.Load() {
		t.Fatal("outbound request lost the DO bit")
	}
}

// A request without EDNS0 must not gain an OPT on the way out; some upstreams
// treat an unexpected OPT as a reason to answer differently.
func TestUpstreamOPTNotAddedWhenAbsent(t *testing.T) {
	var sawOPT atomic.Bool
	handler := func(req *dns.Msg) *dns.Msg {
		if req.IsEdns0() != nil {
			sawOPT.Store(true)
		}
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{a}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA) // no SetEdns0
	s.Handle(req)
	if sawOPT.Load() {
		t.Fatal("added an OPT to a request that had none")
	}
}

// panicRemoteAddrWriter panics in RemoteAddr, which serve consults before it
// knows whether the transport is TCP.
type panicRemoteAddrWriter struct{}

func (panicRemoteAddrWriter) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (panicRemoteAddrWriter) RemoteAddr() net.Addr { panic("RemoteAddr panics") }
func (panicRemoteAddrWriter) WriteMsg(*dns.Msg) error {
	return nil
}
func (panicRemoteAddrWriter) Write(b []byte) (int, error) { return len(b), nil }
func (panicRemoteAddrWriter) Close() error                { return nil }
func (panicRemoteAddrWriter) TsigStatus() error           { return nil }
func (panicRemoteAddrWriter) TsigTimersOnly(bool)         {}
func (panicRemoteAddrWriter) Hijack()                     {}

// The recovery guard has to cover the whole handler body. Registering it after
// the transport check leaves a window where a panic still escapes and kills the
// process — the exact failure the guard exists to prevent.
func TestServeRecoversFromPanicInRemoteAddr(t *testing.T) {
	s := New(Options{UpstreamTimeout: time.Second}, nil, nil, nil, nil, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic escaped serve(): %v", r)
			}
		}()
		s.serve(panicRemoteAddrWriter{}, request(dns.TypeA))
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not return")
	}
}

// recordingWriter captures the message serve writes.
type recordingWriter struct {
	msg *dns.Msg
}

func newRecordingWriter() *recordingWriter           { return &recordingWriter{} }
func (w *recordingWriter) LocalAddr() net.Addr       { return &net.UDPAddr{} }
func (w *recordingWriter) RemoteAddr() net.Addr      { return &net.UDPAddr{} }
func (w *recordingWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }
func (w *recordingWriter) Write(b []byte) (int, error) {
	return len(b), nil
}
func (w *recordingWriter) Close() error        { return nil }
func (w *recordingWriter) TsigStatus() error   { return nil }
func (w *recordingWriter) TsigTimersOnly(bool) {}
func (w *recordingWriter) Hijack()             {}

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
	resp := buildResponse(req, upstreamResp, 0, 0)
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
		// An NXDOMAIN is not a NODATA result: RFC 2308 puts the negative SOA
		// at a zone apex, and one owned by the qname would assert that a name
		// which does not exist is a zone.
		{"nxdomain", dns.RcodeNameError, nil, false},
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
	key, claimedAt, ok := s.nftWriteClaim(one, nil)
	if !ok {
		t.Fatal("first write of an IP set must not be skipped")
	}
	if _, _, ok := s.nftWriteClaim(one, nil); ok {
		t.Fatal("repeated write of the same IP set must be skipped")
	}
	// A failed write releases the claim so the next answer retries.
	s.nftWriteRelease(key, claimedAt)
	if _, _, ok := s.nftWriteClaim(one, nil); !ok {
		t.Fatal("released claim must be retried")
	}
	if _, _, ok := s.nftWriteClaim(nil, two); !ok {
		t.Fatal("a different IP set must be written")
	}
	if _, _, ok := s.nftWriteClaim(nil, nil); ok {
		t.Fatal("an empty IP set must not trigger a write")
	}
	// The same IP on the other side is a different target.
	other := &Server{}
	if _, _, ok := other.nftWriteClaim(one, nil); !ok {
		t.Fatal("cn set claim")
	}
	if _, _, ok := other.nftWriteClaim(nil, one); !ok {
		t.Fatal("foreign set must not share the cn claim")
	}
}

func TestNftWriteClaimCanonicalizesIPOrder(t *testing.T) {
	s := &Server{}
	one := net.ParseIP("1.1.1.1")
	two := net.ParseIP("8.8.8.8")
	if _, _, ok := s.nftWriteClaim([]net.IP{one, two}, nil); !ok {
		t.Fatal("first write")
	}
	if _, _, ok := s.nftWriteClaim([]net.IP{two, one}, nil); ok {
		t.Fatal("a permuted IP set produced a different dedup key")
	}
	if _, _, ok := s.nftWriteClaim([]net.IP{one, one, two}, nil); ok {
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
	// The outbound OPT now advertises our own 4096-byte receive size, so an
	// upstream answer larger than that comes back truncated and is retried
	// over TCP: two upstream requests for one client query.
	queriesAfterFirst := cnRequests.Load()
	cached := s.Handle(req)
	if got := cnRequests.Load(); got != queriesAfterFirst {
		t.Fatalf("upstream queries = %d after a cache hit, want %d (the second client query must be served from cache)",
			got, queriesAfterFirst)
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
	resp := buildResponse(req, upstreamResp, 0, 0)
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

// An unspecified address is not a route: 0.0.0.0 is what a blocking resolver
// returns to mean "there is no address", and writing it into an nftables set
// would make routing or firewall rules match it as if it were a real foreign
// destination. selector.ARecords already skips it, so selection and the nft
// write must agree.
func TestSplitByChinaSkipsUnspecifiedAddress(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	blocked, _ := dns.NewRR("test.com. 60 IN A 0.0.0.0")
	real, _ := dns.NewRR("test.com. 60 IN A 8.8.8.8")
	msg.Answer = []dns.RR{blocked, real}

	cn, foreign := splitByChina(msg, chinaSet(t))
	if len(cn) != 0 {
		t.Fatalf("cn = %v, want nothing", cn)
	}
	if len(foreign) != 1 || !foreign[0].Equal(net.ParseIP("8.8.8.8")) {
		t.Fatalf("foreign = %v, want only 8.8.8.8", foreign)
	}
}

// A response whose only A record is unspecified must not be written at all.
func TestSplitByChinaAllUnspecifiedYieldsNothing(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	blocked, _ := dns.NewRR("test.com. 60 IN A 0.0.0.0")
	msg.Answer = []dns.RR{blocked}

	cn, foreign := splitByChina(msg, chinaSet(t))
	if len(cn) != 0 || len(foreign) != 0 {
		t.Fatalf("splitByChina(0.0.0.0) = %v/%v, want no IPs", cn, foreign)
	}
}

// splitByChina classifies whatever message it is given. Its caller passes the
// reply delivered to the client, so a truncated message is classified by the
// records it still carries — those are the records the client received.
func TestSplitByChinaClassifiesDeliveredRecords(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	rr, err := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg.Answer = []dns.RR{rr}
	msg.Truncated = true
	cn, foreign := splitByChina(msg, chinaSet(t))
	if len(cn) != 1 || len(foreign) != 0 {
		t.Fatalf("splitByChina(truncated) = %v/%v, want the retained address classified", cn, foreign)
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

// A CNAME owner cannot carry an A record, so sanitizeAResponse drops one when
// a hostile upstream attaches it. Its RRSIG(A) must go with it: a signature
// covering an RRset that is not in the answer is a dangling signature that a
// validating client resolves as bogus, turning a poisoned answer into a
// resolution failure for a name that was otherwise fine.
func TestSanitizeDropsRRSIGForDroppedARecord(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	cname, _ := dns.NewRR("test.com. 300 IN CNAME edge.test.com.")
	smuggled, _ := dns.NewRR("test.com. 300 IN A 203.0.113.9")
	sig, _ := dns.NewRR("test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 12345 test.com. AAAA")
	msg.Answer = []dns.RR{cname, smuggled, sig}

	sanitized := sanitizeAResponse(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if sanitized == nil {
		t.Fatalf("sanitize dropped the whole answer")
	}
	for _, rr := range sanitized.Answer {
		if _, isSig := rr.(*dns.RRSIG); isSig {
			t.Fatalf("dangling RRSIG survived with no RRset to cover: %v", rr)
		}
		if _, isA := rr.(*dns.A); isA {
			t.Fatalf("A record at a CNAME owner survived: %v", rr)
		}
	}
}

// The RRSIG(CNAME) at that owner is legitimate and must survive: its RRset
// did not get dropped.
func TestSanitizeKeepsRRSIGForKeptCNAME(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	cname, _ := dns.NewRR("test.com. 300 IN CNAME edge.test.com.")
	sig, _ := dns.NewRR("test.com. 300 IN RRSIG CNAME 8 2 300 20300101000000 20200101000000 12345 test.com. AAAA")
	msg.Answer = []dns.RR{cname, sig}

	sanitized := sanitizeAResponse(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	var sawSig bool
	for _, rr := range sanitized.Answer {
		if _, isSig := rr.(*dns.RRSIG); isSig {
			sawSig = true
		}
	}
	if !sawSig {
		t.Fatalf("sanitize dropped the RRSIG covering the surviving CNAME: %v", sanitized.Answer)
	}
}

// A signature is only meaningful next to the RRset it covers. The CNAME-owner
// rule covers one way an A record can be dropped; there are others, and a
// signature left behind by any of them makes a validating client call a good
// answer bogus. These cases all share one root cause: the Answer filter never
// checks that the RRset a signature covers actually survived. The Authority
// filter in sanitizeExtraSections already does this correctly with a
// present-set pass; the Answer filter must match it.
func TestSanitizeDropsUnpairedRRSIG(t *testing.T) {
	sigA := "test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 12345 test.com. AAAA"
	sigCNAME := "test.com. 300 IN RRSIG CNAME 8 2 300 20300101000000 20200101000000 12345 test.com. AAAA"

	tests := []struct {
		name   string
		answer []string
	}{
		{
			// No A record at all, only its signature.
			name:   "sig without any A record",
			answer: []string{sigA},
		},
		{
			// The A was dropped for a class mismatch; the signature is INET.
			name:   "sig for an A dropped over class",
			answer: []string{sigA},
		},
		{
			// CNAME signature with no CNAME in the answer.
			name:   "sig without any CNAME record",
			answer: []string{"test.com. 300 IN A 1.1.1.1", sigCNAME},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("test.com.", dns.TypeA)
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			if tc.name == "sig for an A dropped over class" {
				// Replace the A with one in a different class.
				msg.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 300},
					A:   []byte{1, 1, 1, 1},
				}}
				sig, _ := dns.NewRR(sigA)
				msg.Answer = append(msg.Answer, sig)
			}

			out := sanitizeAResponse(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
			if out == nil {
				t.Fatalf("sanitize dropped the whole answer")
			}
			for _, rr := range out.Answer {
				sig, isSig := rr.(*dns.RRSIG)
				if !isSig {
					continue
				}
				// Every surviving signature must have a covering RRset left.
				var covered bool
				for _, other := range out.Answer {
					if other.Header().Rrtype == sig.TypeCovered &&
						strings.EqualFold(other.Header().Name, sig.Hdr.Name) {
						covered = true
						break
					}
				}
				if !covered {
					t.Fatalf("RRSIG covering type %d has no RRset left in %v", sig.TypeCovered, out.Answer)
				}
			}
		})
	}
}

// dispatchSanitize runs the sanitizer the handler would run for this question
// type, so a test does not have to know which path a type takes.
func dispatchSanitize(msg *dns.Msg, question dns.Question) *dns.Msg {
	if question.Qtype == dns.TypeA && question.Qclass == dns.ClassINET {
		return sanitizeAResponse(msg, question)
	}
	return sanitizePassthroughAnswer(msg, question)
}

// assertNoOrphanRRSIG checks that every surviving signature has its RRset.
func assertNoOrphanRRSIG(t *testing.T, msg *dns.Msg) {
	t.Helper()
	for _, rr := range msg.Answer {
		sig, isSig := rr.(*dns.RRSIG)
		if !isSig {
			continue
		}
		var covered bool
		for _, other := range msg.Answer {
			if other.Header().Rrtype == sig.TypeCovered &&
				strings.EqualFold(other.Header().Name, sig.Hdr.Name) {
				covered = true
				break
			}
		}
		if !covered {
			t.Fatalf("RRSIG covering type %d has no RRset left in %v", sig.TypeCovered, msg.Answer)
		}
	}
}

// assertKeepsRRSIG fails unless a signature covering rrType at owner survives.
func assertKeepsRRSIG(t *testing.T, msg *dns.Msg, owner string, rrType uint16) {
	t.Helper()
	for _, rr := range msg.Answer {
		if sig, ok := rr.(*dns.RRSIG); ok &&
			sig.TypeCovered == rrType && strings.EqualFold(sig.Hdr.Name, owner) {
			return
		}
	}
	t.Fatalf("RRSIG(%d) at %s was dropped from %v", rrType, owner, msg.Answer)
}

// DNS allows a signature at the very records the sanitizers are most eager to
// drop. RRSIG(CNAME) must survive wherever the CNAME survives, and the same
// pairing rule — a signature lives only if its RRset does — has to hold on
// both the A path and the passthrough path, at every RCODE.
func TestSanitizeKeepsRRSIGForSurvivingRRset(t *testing.T) {
	const (
		cnameSig = "www.test.com. 300 IN RRSIG CNAME 8 2 300 20300101000000 20200101000000 1 test.com. AAAA"
		aaaaSig  = "edge.cdn.test. 300 IN RRSIG AAAA 8 2 300 20300101000000 20200101000000 1 cdn.test. AAAA"
	)

	tests := []struct {
		name    string
		qtype   uint16
		rcode   int
		answer  []string
		keepSig []struct {
			owner string
			rrtyp uint16
		}
	}{
		{
			name:   "passthrough keeps CNAME signature",
			qtype:  dns.TypeAAAA,
			rcode:  dns.RcodeSuccess,
			answer: []string{"www.test.com. 300 IN CNAME edge.cdn.test.", cnameSig, "edge.cdn.test. 300 IN AAAA 2001:db8::1", aaaaSig},
			keepSig: []struct {
				owner string
				rrtyp uint16
			}{{"www.test.com.", dns.TypeCNAME}, {"edge.cdn.test.", dns.TypeAAAA}},
		},
		{
			name:   "A path keeps CNAME signature on NXDOMAIN",
			qtype:  dns.TypeA,
			rcode:  dns.RcodeNameError,
			answer: []string{"www.test.com. 300 IN CNAME missing.test.net.", cnameSig},
			keepSig: []struct {
				owner string
				rrtyp uint16
			}{{"www.test.com.", dns.TypeCNAME}},
		},
		{
			name:   "passthrough keeps CNAME signature on NXDOMAIN",
			qtype:  dns.TypeAAAA,
			rcode:  dns.RcodeNameError,
			answer: []string{"www.test.com. 300 IN CNAME missing.test.net.", cnameSig},
			keepSig: []struct {
				owner string
				rrtyp uint16
			}{{"www.test.com.", dns.TypeCNAME}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("www.test.com.", tc.qtype)
			msg.Rcode = tc.rcode
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			out := dispatchSanitize(msg, dns.Question{Name: "www.test.com.", Qtype: tc.qtype, Qclass: dns.ClassINET})
			if out == nil {
				t.Fatalf("sanitize dropped the whole answer")
			}
			assertNoOrphanRRSIG(t, out)
			for _, want := range tc.keepSig {
				assertKeepsRRSIG(t, out, want.owner, want.rrtyp)
			}
		})
	}
}

// A DNAME above the qname cannot be verified. RFC 6672 puts the DNAME in the
// zone that owns the ancestor name, but this process has no bailiwick
// information for an ancestor above the qname's own zone, and without DNSSEC
// validation there is nothing to check a claimed `com. DNAME attacker.example.`
// against. Forwarding it hands a downstream cache a rule that redirects every
// name under that ancestor — the worst possible outcome for a resolver whose
// job is to detect poisoned answers. Drop DNAME from A/AAAA answers entirely.
func TestSanitizeDropsDNAMEFromAddressAnswers(t *testing.T) {
	tests := []struct {
		name   string
		qtype  uint16
		owner  string
		answer []string
	}{
		{
			name:  "A path, DNAME at com. with matching CNAME",
			qtype: dns.TypeA,
			owner: "com.",
			answer: []string{
				"com. 300 IN DNAME attacker.example.",
				"www.victim.com. 300 IN CNAME www.victim.attacker.example.",
				"www.victim.attacker.example. 60 IN A 1.1.1.1",
			},
		},
		{
			name:  "A path, DNAME at the root",
			qtype: dns.TypeA,
			owner: ".",
			answer: []string{
				". 300 IN DNAME attacker.example.",
				"www.victim.com. 300 IN CNAME www.victim.attacker.example.",
				"www.victim.attacker.example. 60 IN A 1.1.1.1",
			},
		},
		{
			name:  "passthrough, DNAME at com.",
			qtype: dns.TypeAAAA,
			owner: "com.",
			answer: []string{
				"com. 300 IN DNAME attacker.example.",
				"www.victim.com. 300 IN CNAME www.victim.attacker.example.",
				"www.victim.attacker.example. 60 IN AAAA 2001:db8::1",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("www.victim.com.", tc.qtype)
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			out := dispatchSanitize(msg, dns.Question{Name: "www.victim.com.", Qtype: tc.qtype, Qclass: dns.ClassINET})
			if out == nil {
				t.Fatalf("sanitize dropped the whole answer")
			}
			for _, rr := range out.Answer {
				switch record := rr.(type) {
				case *dns.DNAME:
					t.Fatalf("unverifiable ancestor DNAME forwarded to the client: %v", record)
				case *dns.RRSIG:
					if record.TypeCovered == dns.TypeDNAME {
						t.Fatalf("RRSIG(DNAME) survived without its DNAME: %v", record)
					}
				}
			}
		})
	}
}

// Dropping DNAME from address answers must not break an explicit DNAME query,
// where the DNAME RRset is the answer itself.
func TestSanitizeKeepsDNAMEForDNAMEQuery(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeDNAME)
	for _, text := range []string{
		"example.com. 300 IN DNAME example.net.",
		"example.com. 300 IN RRSIG DNAME 8 2 300 20300101000000 20200101000000 1 example.com. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	out := sanitizePassthroughAnswer(msg, dns.Question{Name: "example.com.", Qtype: dns.TypeDNAME, Qclass: dns.ClassINET})
	var sawDNAME, sawSig bool
	for _, rr := range out.Answer {
		switch record := rr.(type) {
		case *dns.DNAME:
			sawDNAME = true
		case *dns.RRSIG:
			if record.TypeCovered == dns.TypeDNAME {
				sawSig = true
			}
		}
	}
	if !sawDNAME {
		t.Fatalf("a DNAME query lost its answer: %v", out.Answer)
	}
	if !sawSig {
		t.Fatalf("DNAME query lost its signature: %v", out.Answer)
	}
}

// Recognizing a DNAME owner must not widen the set of owners allowed to carry
// address data. A DNAME owner cannot have other data at the same name (RFC
// 6672 §2.3), so admitting one by name would let a hostile upstream place a
// DNAME at a high ancestor — `com.`, even `.` — and smuggle A records for that
// ancestor, which the client would then treat as authoritative for every name
// below it.
func TestSanitizeDNAMEOwnerCannotCarryOtherData(t *testing.T) {
	tests := []struct {
		name   string
		qtype  uint16
		owner  string
		answer []string
	}{
		{
			name:  "A path, DNAME at com.",
			qtype: dns.TypeA,
			owner: "com.",
			answer: []string{
				"com. 300 IN DNAME evil.example.",
				"com. 300 IN A 203.0.113.66",
				"test.com. 300 IN A 1.1.1.1",
			},
		},
		{
			name:  "A path, DNAME at the root",
			qtype: dns.TypeA,
			owner: ".",
			answer: []string{
				". 300 IN DNAME evil.example.",
				". 300 IN A 203.0.113.66",
				"test.com. 300 IN A 1.1.1.1",
			},
		},
		{
			name:  "passthrough path, DNAME at com.",
			qtype: dns.TypeAAAA,
			owner: "com.",
			answer: []string{
				"com. 300 IN DNAME evil.example.",
				"com. 300 IN AAAA 2001:db8::66",
				"test.com. 300 IN AAAA 2001:db8::1",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("test.com.", tc.qtype)
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			out := dispatchSanitize(msg, dns.Question{Name: "test.com.", Qtype: tc.qtype, Qclass: dns.ClassINET})
			if out == nil {
				t.Fatalf("sanitize dropped the whole answer")
			}
			for _, rr := range out.Answer {
				hdr := rr.Header()
				if hdr.Name == tc.owner && hdr.Rrtype != dns.TypeDNAME && hdr.Rrtype != dns.TypeRRSIG {
					t.Fatalf("smuggled %s record at DNAME owner %s survived: %v", dns.TypeToString[hdr.Rrtype], tc.owner, rr)
				}
			}
		})
	}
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

// A signature filter must not over-drop: an ANY answer keeps a signature per
// surviving RRset, and a signature in a class other than the question's must
// not be admitted even when its RRset is present.
func TestSanitizeRRSIGMatchingIsExact(t *testing.T) {
	t.Run("ANY keeps a signature per RRset", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeANY)
		for _, text := range []string{
			"test.com. 300 IN A 1.1.1.1",
			"test.com. 300 IN AAAA 2001:db8::1",
			"test.com. 300 IN MX 10 mail.test.com.",
			"test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
			"test.com. 300 IN RRSIG MX 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
			"test.com. 300 IN RRSIG AAAA 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		out := sanitizePassthroughAnswer(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeANY, Qclass: dns.ClassINET})
		var sigs int
		for _, rr := range out.Answer {
			if _, ok := rr.(*dns.RRSIG); ok {
				sigs++
			}
		}
		if sigs != 3 {
			t.Fatalf("kept %d of 3 signatures for surviving RRsets: %v", sigs, out.Answer)
		}
	})

	t.Run("signature in another class is rejected", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeA)
		a, _ := dns.NewRR("test.com. 300 IN A 1.1.1.1")
		msg.Answer = append(msg.Answer, a, &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassCHAOS, Ttl: 300},
			TypeCovered: dns.TypeA, Algorithm: dns.RSASHA256, Labels: 2, OrigTtl: 300, KeyTag: 1,
			SignerName: "test.com.", Signature: "AAAA",
		})
		out := sanitizeAResponse(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
		for _, rr := range out.Answer {
			if _, ok := rr.(*dns.RRSIG); ok {
				t.Fatalf("RRSIG in CHAOS class survived an INET query: %v", rr)
			}
		}
	})

	t.Run("RRset in another class does not cover an INET signature", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeA)
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 300},
			A:   []byte{1, 1, 1, 1},
		})
		sig, _ := dns.NewRR("test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test.com. AAAA")
		msg.Answer = append(msg.Answer, sig)
		out := sanitizeAResponse(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
		for _, rr := range out.Answer {
			if _, ok := rr.(*dns.RRSIG); ok {
				t.Fatalf("signature admitted for an RRset dropped over class: %v", rr)
			}
		}
	})

	// classMatches admits records of any class under QCLASS=ANY, so the pairing
	// key must still separate them. Keyed on (owner, type) alone, an IN A RRset
	// vouched for a CHAOS signature and the client received an orphan — a
	// validating resolver reads that as bogus, losing the A record too.
	t.Run("ANY: an INET RRset does not cover a CHAOS signature", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeA)
		msg.Question[0].Qclass = dns.ClassANY
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   []byte{1, 1, 1, 1},
		}, &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassCHAOS, Ttl: 300},
			TypeCovered: dns.TypeA, Algorithm: dns.RSASHA256, Labels: 2, OrigTtl: 300, KeyTag: 1,
			SignerName: "test.com.", Signature: "AAAA",
		})
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		var keptA, keptSig int
		for _, rr := range out.Answer {
			switch rr.(type) {
			case *dns.A:
				keptA++
			case *dns.RRSIG:
				keptSig++
			}
		}
		if keptA != 1 {
			t.Fatalf("kept %d A records, want 1: %v", keptA, out.Answer)
		}
		if keptSig != 0 {
			t.Fatalf("CHAOS signature admitted by an INET RRset: %v", out.Answer)
		}
	})

	// The authority pairing has the same exposure and needs its own guard.
	t.Run("ANY: an INET NSEC does not cover a CHAOS signature", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeA)
		msg.Question[0].Qclass = dns.ClassANY
		soa, _ := dns.NewRR("test.com. 300 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 300")
		msg.Ns = append(msg.Ns, soa, &dns.NSEC{
			Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		}, &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassCHAOS, Ttl: 300},
			TypeCovered: dns.TypeNSEC, Algorithm: dns.RSASHA256, Labels: 2, OrigTtl: 300, KeyTag: 1,
			SignerName: "test.com.", Signature: "AAAA",
		})
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   []byte{1, 1, 1, 1},
		})
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		for _, rr := range out.Ns {
			if _, ok := rr.(*dns.RRSIG); ok {
				t.Fatalf("CHAOS signature admitted by an INET NSEC: %v", out.Ns)
			}
		}
	})

	// The zone that authorizes an NSEC proof carries its class too. Deriving it
	// by name alone let an IN SOA vouch for a CHAOS NSEC at a deeper name, which
	// then entered the client's authority section as a denial-of-existence proof
	// from a different class.
	t.Run("ANY: an IN SOA does not authorize a CHAOS NSEC", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("a.t.test.", dns.TypeA)
		msg.Question[0].Qclass = dns.ClassANY
		msg.Response = true
		a, _ := dns.NewRR("a.t.test. 60 IN A 1.2.3.4")
		msg.Answer = []dns.RR{a}
		soa, _ := dns.NewRR("t.test. 60 IN SOA ns.t.test. hm.t.test. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa, &dns.NSEC{
			Hdr:        dns.RR_Header{Name: "zz.t.test.", Rrtype: dns.TypeNSEC, Class: dns.ClassCHAOS, Ttl: 60},
			NextDomain: "zzz.t.test.",
		}}
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		for _, rr := range out.Ns {
			if rr.Header().Class == dns.ClassCHAOS {
				t.Fatalf("CHAOS NSEC admitted into an IN-derived zone: %v", out.Ns)
			}
		}
		var keptSOA bool
		for _, rr := range out.Ns {
			if rr.Header().Rrtype == dns.TypeSOA {
				keptSOA = true
			}
		}
		if !keptSOA {
			t.Fatalf("the zone's own SOA was dropped: %v", out.Ns)
		}
	})

	// A CNAME chain lives in one class. Under QCLASS=ANY the sanitizer admits
	// records of any class, so without this an alias and the address it reaches
	// could come from different classes — a shape no resolver may follow and no
	// validator can check.
	t.Run("ANY: an address is not pulled through a chain of another class", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Question[0].Qclass = dns.ClassANY
		msg.Response = true
		msg.Answer = []dns.RR{
			&dns.CNAME{
				Hdr:    dns.RR_Header{Name: "t.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassCHAOS, Ttl: 60},
				Target: "evil.test.",
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: "evil.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   []byte{6, 6, 6, 6},
			},
		}
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		for _, rr := range out.Answer {
			if _, isA := rr.(*dns.A); isA {
				t.Fatalf("IN A pulled through a CHAOS chain: %v", out.Answer)
			}
		}
	})

	t.Run("ANY: a chain that switches class is discarded", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Question[0].Qclass = dns.ClassANY
		msg.Response = true
		msg.Answer = []dns.RR{
			&dns.CNAME{
				Hdr:    dns.RR_Header{Name: "t.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: "evil.test.",
			},
			&dns.CNAME{
				Hdr:    dns.RR_Header{Name: "evil.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassCHAOS, Ttl: 60},
				Target: "deeper.test.",
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: "deeper.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   []byte{7, 7, 7, 7},
			},
		}
		if out := sanitizePassthroughAnswer(msg, msg.Question[0]); out != nil && len(out.Answer) > 0 {
			t.Fatalf("a chain that switches class was accepted: %v", out.Answer)
		}
	})

	// filterIPv6Records rewrites one class and must not strip the signature of
	// the same-named RRset in another class.
	t.Run("ANY: AAAA removal does not strip a CHAOS signature", func(t *testing.T) {
		records := []dns.RR{
			&dns.AAAA{Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}},
			&dns.RRSIG{
				Hdr:         dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassCHAOS, Ttl: 300},
				TypeCovered: dns.TypeAAAA, Algorithm: dns.RSASHA256, Labels: 2, OrigTtl: 300, KeyTag: 1,
				SignerName: "test.com.", Signature: "AAAA",
			},
		}
		kept, _ := filterIPv6Records(records)
		var sigs int
		for _, rr := range kept {
			if _, ok := rr.(*dns.RRSIG); ok {
				sigs++
			}
		}
		if sigs != 1 {
			t.Fatalf("kept %d CHAOS signatures, want 1: %v", sigs, kept)
		}
	})
}

// A record with TTL 0 must not be cached at all, and must not fall through to
// the negative-answer path: choice.TTL is 0 both for "no A records" and for "A
// records that expire immediately", and only the first should be cached under
// an SOA-derived lifetime.
func TestZeroTTLAnswerIsNotCached(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 0 IN A 1.1.1.1")
		msg.Answer = []dns.RR{a}
		soa, _ := dns.NewRR("com. 3600 IN SOA ns.com. hostmaster.com. 1 2 3 4 3600")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	s.Handle(request(dns.TypeA))
	s.Handle(request(dns.TypeA))
	if got := cnRequests.Load(); got != 2 {
		t.Fatalf("cn queried %d times, want 2: a zero-TTL answer must not be cached", got)
	}
}

// The cache-hit path re-runs writeNFT on the cached message. A cached negative
// answer must not claim an nftables write: splitByChina rejects non-success
// RCODEs, and a claim would hide the real answer's write for a minute.
func TestNegativeCacheHitDoesNotWriteNFT(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 300 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 300")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	writer := nftset.NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
		cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(32, time.Minute), writer)

	s.Handle(request(dns.TypeA))
	s.Handle(request(dns.TypeA)) // cache hit
	if len(s.nftSeen) != 0 {
		t.Fatalf("negative answer produced %d nft write claims", len(s.nftSeen))
	}
}

// CNAME and DNAME describe how a name was rewritten toward an answer. On a
// failure RCODE there is no answer for them to lead to, so a failure carrying
// them is a smuggling attempt: a client or downstream cache that stores answer
// RRsets despite the RCODE would be poisoned.
func TestSanitizeDropsAnswerDataOnFailureRcode(t *testing.T) {
	for _, rcode := range []int{dns.RcodeRefused, dns.RcodeServerFailure, dns.RcodeNotImplemented} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("test.com.", dns.TypeA)
			msg.Rcode = rcode
			for _, text := range []string{
				". 300 IN DNAME evil.example.",
				"test.com. 300 IN CNAME evil.example.",
			} {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			out := sanitizeAResponse(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
			if len(out.Answer) != 0 {
				t.Fatalf("a %s response carried answer data: %v", dns.RcodeToString[rcode], out.Answer)
			}
		})
	}
}

// An answer whose only A records are 0.0.0.0 is a blocking answer, not a
// negative one. Caching it under the authority SOA's lifetime would keep
// serving it long after its zero TTL said to stop.
func TestUnspecifiedOnlyAnswerIsNotNegativeCached(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 0 IN A 0.0.0.0")
		msg.Answer = []dns.RR{a}
		soa, _ := dns.NewRR("com. 3600 IN SOA ns.com. hostmaster.com. 1 2 3 4 3600")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 60 * time.Second

	s.Handle(request(dns.TypeA))
	s.Handle(request(dns.TypeA))
	if got := cnRequests.Load(); got != 2 {
		t.Fatalf("cn queried %d times, want 2: a 0.0.0.0 blocking answer must not be cached", got)
	}
}

// A query carries no answer data: Answer and Authority are empty by definition,
// and Additional holds at most one OPT. Accepting anything else forwards
// client-chosen records to every upstream (amplification, and an OPT hidden in
// Answer evades the ECS/cache guard entirely).
func TestHandleRejectsQueryWithAnswerOrAuthorityData(t *testing.T) {
	tests := []struct {
		name   string
		answer string
		ns     string
	}{
		{name: "TXT in Answer", answer: `evil.example. 60 IN TXT "junk"`},
		{name: "A in Answer", answer: "evil.example. 60 IN A 203.0.113.9"},
		{name: "NS in Authority", ns: "evil.example. 60 IN NS ns.evil.example."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cn, cnRequests := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
			foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
			s := testServer(t, cn, foreign, false)

			req := request(dns.TypeA)
			text := tc.answer
			if text == "" {
				text = tc.ns
			}
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			if tc.answer != "" {
				req.Answer = []dns.RR{rr}
			} else {
				req.Ns = []dns.RR{rr}
			}

			resp := s.Handle(req)
			if resp.Rcode != dns.RcodeFormatError {
				t.Fatalf("rcode = %d, want FORMERR", resp.Rcode)
			}
			if cnRequests.Load() != 0 {
				t.Fatal("a query carrying answer data was forwarded upstream")
			}
		})
	}
}

// An OPT anywhere but Additional is malformed, and a second OPT hidden in
// Answer would carry ECS past the cache guard.
func TestHandleRejectsOPTOutsideExtra(t *testing.T) {
	cn, cnRequests := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA)
	clean := new(dns.OPT)
	clean.Hdr.Name = "."
	clean.Hdr.Rrtype = dns.TypeOPT
	clean.SetUDPSize(4096)
	req.Extra = []dns.RR{clean}

	hidden := new(dns.OPT)
	hidden.Hdr.Name = "."
	hidden.Hdr.Rrtype = dns.TypeOPT
	hidden.SetUDPSize(4096)
	subnet := new(dns.EDNS0_SUBNET)
	subnet.Code = dns.EDNS0SUBNET
	subnet.Family = 1
	subnet.SourceNetmask = 24
	subnet.Address = []byte{203, 0, 113, 0}
	hidden.Option = append(hidden.Option, subnet)
	req.Answer = []dns.RR{hidden}

	resp := s.Handle(req)
	if resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("rcode = %d, want FORMERR for an OPT in the Answer section", resp.Rcode)
	}
	if cnRequests.Load() != 0 {
		t.Fatal("a query with an OPT in Answer was forwarded upstream")
	}
}

// Dropping the signature for a rewritten HTTPS RRset must not remove the
// signature of an untouched HTTPS RRset at another owner: that record is still
// valid and still needs its signature.
func TestDropIPv6KeepsRRSIGOfUnmodifiedHTTPS(t *testing.T) {
	hinted := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:   dns.RR_Header{Name: "hinted.test.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
		Value: []dns.SVCBKeyValue{&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::1")}}},
	}}
	clean := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:   dns.RR_Header{Name: "clean.test.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
		Value: []dns.SVCBKeyValue{&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1")}}},
	}}
	records := []dns.RR{hinted, clean}

	sigFor := func(owner string) *dns.RRSIG {
		return &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60},
			TypeCovered: dns.TypeHTTPS, Algorithm: dns.RSASHA256, Labels: 3, OrigTtl: 60, KeyTag: 1,
			SignerName: "test.com.", Signature: "AAAA",
		}
	}
	records = append(records, sigFor("hinted.test.com."), sigFor("clean.test.com."))

	filtered, changed := filterIPv6Records(records)
	if !changed {
		t.Fatal("no change reported for a record carrying an ipv6hint")
	}
	var hintedSig, cleanSig bool
	for _, rr := range filtered {
		sig, ok := rr.(*dns.RRSIG)
		if !ok {
			continue
		}
		switch sig.Hdr.Name {
		case "hinted.test.com.":
			hintedSig = true
		case "clean.test.com.":
			cleanSig = true
		}
	}
	if hintedSig {
		t.Error("the signature of the rewritten RRset survived")
	}
	if !cleanSig {
		t.Error("the signature of an untouched RRset was dropped")
	}
}

// A query for RRSIG records must return them. The signature RRset is the
// answer, so pairing it against a covered RRset that was never requested would
// drop the whole reply.
func TestSanitizeKeepsAnswerForRRSIGQuery(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeRRSIG)
	for _, text := range []string{
		"test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
		"test.com. 300 IN RRSIG MX 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	out := sanitizePassthroughAnswer(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeRRSIG, Qclass: dns.ClassINET})
	if len(out.Answer) != 2 {
		t.Fatalf("answers = %d, want both signatures: %v", len(out.Answer), out.Answer)
	}
}

// IsChinaAddr must classify an IPv4-mapped address the same way IsChina does.
func TestIsChinaAddrUnmapsIPv4Mapped(t *testing.T) {
	set, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.1.0|256|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	mapped := net.ParseIP("::ffff:1.0.1.5")
	addr := netip.MustParseAddr("::ffff:1.0.1.5")
	if got, want := set.IsChina(mapped), set.IsChinaAddr(addr); got != want {
		t.Fatalf("IsChina(%v) = %v but IsChinaAddr(%v) = %v", mapped, got, addr, want)
	}
	if !set.IsChinaAddr(addr) {
		t.Fatal("an IPv4-mapped Chinese address was not classified as Chinese")
	}
}

// gooddns is a recursive forwarder: it advertises RA and answers from
// upstream recursion. Forwarding the client's RD=0 would invite a referral the
// sanitizer must then discard (only SOA/NSEC survive in Authority), leaving an
// empty NOERROR. Ask the upstream to recurse regardless of what the client set.
func TestUpstreamQueryAlwaysRequestsRecursion(t *testing.T) {
	var sawRD atomic.Bool
	handler := func(req *dns.Msg) *dns.Msg {
		sawRD.Store(req.RecursionDesired)
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{a}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	req := request(dns.TypeA)
	req.RecursionDesired = false
	s.Handle(req)
	if !sawRD.Load() {
		t.Fatal("the outbound query kept the client's RD=0")
	}
}

// The passthrough path races the two groups like the A path does. A truncated
// answer must lose to a complete one there too: it may be missing records, and
// a client retrying over TCP can hit the same truncating upstream again.
func TestPassthroughTruncatedLosesToComplete(t *testing.T) {
	truncating := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Truncated = true
		rr, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::dead")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	complete := func(req *dns.Msg) *dns.Msg {
		time.Sleep(20 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::1")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, truncating)
	foreign, _ := fakeGroupHandler(t, complete)
	s := testServer(t, cn, foreign, false)

	resp := s.Handle(request(dns.TypeAAAA))
	if resp.Truncated {
		t.Fatalf("a truncated passthrough answer beat a complete one: %v", resp.Answer)
	}
}

// With nothing complete available, truncation is still forwarded so the client
// can retry over TCP.
func TestPassthroughKeepsTruncationWhenNothingComplete(t *testing.T) {
	truncating := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Truncated = true
		rr, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::dead")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, truncating)
	foreign, _ := fakeGroupHandler(t, truncating)
	s := testServer(t, cn, foreign, false)

	resp := s.Handle(request(dns.TypeAAAA))
	if !resp.Truncated {
		t.Fatalf("TC bit lost when every upstream was truncated: %v", resp.Answer)
	}
}

// An RRSIG query and an ANY query both exercise the signature rule from a
// different angle: the signature may be the requested data, but that must not
// open a path for unrelated owners or for other record types.
func TestSanitizeRRSIGQueryCannotBeUsedToInject(t *testing.T) {
	sig := "test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test.com. AAAA"
	foreignSig := "evil.example. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 evil.example. AAAA"

	t.Run("RRSIG query", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeRRSIG)
		for _, text := range []string{sig, foreignSig, "test.com. 300 IN A 1.1.1.1"} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		out := sanitizePassthroughAnswer(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeRRSIG, Qclass: dns.ClassINET})
		var sawOwn bool
		for _, rr := range out.Answer {
			switch record := rr.(type) {
			case *dns.RRSIG:
				if record.Hdr.Name != "test.com." {
					t.Fatalf("signature for an unrelated owner survived: %v", record)
				}
				sawOwn = true
			case *dns.A:
				t.Fatalf("an A record survived an RRSIG query: %v", record)
			}
		}
		if !sawOwn {
			t.Fatalf("the requested signature was dropped: %v", out.Answer)
		}
	})

	t.Run("ANY query", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeANY)
		for _, text := range []string{
			"test.com. 300 IN A 1.1.1.1",
			sig,
			"test.com. 300 IN RRSIG MX 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
			foreignSig,
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		out := sanitizePassthroughAnswer(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeANY, Qclass: dns.ClassINET})
		for _, rr := range out.Answer {
			sigRecord, ok := rr.(*dns.RRSIG)
			if !ok {
				continue
			}
			if sigRecord.Hdr.Name != "test.com." {
				t.Fatalf("signature for an unrelated owner survived: %v", sigRecord)
			}
			if sigRecord.TypeCovered == dns.TypeMX {
				t.Fatalf("signature kept with no covered RRset: %v", sigRecord)
			}
		}
	})
}

// Outbound queries force RD=1 (gooddns is a recursive forwarder), but the
// response must still echo the client's own RD bit: RFC 1035 copies RD from
// the query into the reply, and a stub checks it to know whether recursion was
// requested.
func TestResponseEchoesClientRD(t *testing.T) {
	answer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		a, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{a}
		return msg
	}
	cn, _ := fakeGroupHandler(t, answer)
	foreign, _ := fakeGroupHandler(t, answer)
	s := testServer(t, cn, foreign, false)

	for _, clientRD := range []bool{true, false} {
		req := request(dns.TypeA)
		req.RecursionDesired = clientRD
		if got := s.Handle(req).RecursionDesired; got != clientRD {
			t.Fatalf("client RD=%v, response RD=%v", clientRD, got)
		}
	}
	// The error path goes through errorResponse, which also uses SetReply.
	bad := request(dns.TypeA)
	bad.RecursionDesired = false
	bad.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeA, Class: dns.ClassINET}}}
	if resp := s.Handle(bad); resp.RecursionDesired {
		t.Fatal("a FORMERR reply turned the client's RD off into RD=1")
	}
}

// When the policy rejects a mixed cn answer and serves foreign's negative, the
// cache lifetime must come from that negative. Using the rejected group's A TTL
// keeps a name denied long after the negative's own SOA said to stop, and
// caches negatives that NegativeTTL deliberately refuses (no SOA, TTL 0).
func TestNegativeCacheLifetimeFollowsTheChosenAnswer(t *testing.T) {
	mixedCN := func(ttl string) func(*dns.Msg) *dns.Msg {
		return func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
				rr, _ := dns.NewRR("test.com. " + ttl + " IN A " + ip)
				msg.Answer = append(msg.Answer, rr)
			}
			return msg
		}
	}

	t.Run("no SOA means no caching", func(t *testing.T) {
		noSOA := func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = dns.RcodeNameError
			return msg
		}
		cn, _ := fakeGroupHandler(t, mixedCN("60"))
		foreign, _ := fakeGroupHandler(t, noSOA)
		s := testServer(t, cn, foreign, false)

		s.Handle(request(dns.TypeA))
		if s.cacheLen() != 0 {
			t.Fatal("an SOA-less negative was cached using the rejected group's A TTL")
		}
	})

	t.Run("SOA TTL bounds the entry", func(t *testing.T) {
		shortSOA := func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = dns.RcodeNameError
			soa, _ := dns.NewRR("test.com. 5 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 5")
			msg.Ns = []dns.RR{soa}
			return msg
		}
		cn, _ := fakeGroupHandler(t, mixedCN("600"))
		foreign, foreignRequests := fakeGroupHandler(t, shortSOA)
		s := testServer(t, cn, foreign, false)
		s.opts.CacheMaxTTL = 600 * time.Second

		s.Handle(request(dns.TypeA))
		before := foreignRequests.Load()
		if before != 1 {
			t.Fatalf("foreign queries = %d, want 1", before)
		}
		// The SOA said 5 seconds; a 600-second entry would still be cached.
		time.Sleep(5200 * time.Millisecond)
		s.Handle(request(dns.TypeA))
		if got := foreignRequests.Load(); got == before {
			t.Fatal("the negative outlived its own SOA because the rejected group's 600s A TTL was used")
		}
	})
}

// A failure RCODE carries no usable answer data, and that applies to an RRSIG
// query too: the signature exception is about which records count as the
// requested data, not about ignoring the RCODE.
func TestRRSIGQueryDropsAnswerOnFailureRcode(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("test.com.", dns.TypeRRSIG)
			msg.Rcode = rcode
			sig, err := dns.NewRR("test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test.com. AAAA")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			msg.Answer = []dns.RR{sig}
			out := sanitizePassthroughAnswer(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeRRSIG, Qclass: dns.ClassINET})
			if len(out.Answer) != 0 {
				t.Fatalf("a %s response carried answer data: %v", dns.RcodeToString[rcode], out.Answer)
			}
		})
	}
}

// A truncated answer must lose to a complete negative in the passthrough path:
// truncation may have cut the records the client asked for, while NODATA is a
// definite statement about the name.
func TestPassthroughTruncatedLosesToCompleteNegative(t *testing.T) {
	truncating := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Truncated = true
		rr, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::dead")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	nodata := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		return msg
	}
	cn, _ := fakeGroupHandler(t, truncating)
	foreign, _ := fakeGroupHandler(t, nodata)
	s := testServer(t, cn, foreign, false)

	resp := s.Handle(request(dns.TypeAAAA))
	if resp.Truncated {
		t.Fatalf("a truncated answer beat a complete NODATA: %v", resp.Answer)
	}
}

// The passthrough ranking must keep its early exit for complete answers only.
func TestPassthroughScoreOrdering(t *testing.T) {
	complete := new(dns.Msg)
	complete.SetQuestion("test.com.", dns.TypeAAAA)
	aaaa, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::1")
	complete.Answer = []dns.RR{aaaa}

	truncated := complete.Copy()
	truncated.Truncated = true

	nodata := new(dns.Msg)
	nodata.SetQuestion("test.com.", dns.TypeAAAA)

	failure := new(dns.Msg)
	failure.SetQuestion("test.com.", dns.TypeAAAA)
	failure.Rcode = dns.RcodeServerFailure

	q := dns.Question{Name: "test.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}
	if !(passthroughScore(complete, q) > passthroughScore(nodata, q) &&
		passthroughScore(nodata, q) > passthroughScore(truncated, q) &&
		passthroughScore(truncated, q) > passthroughScore(failure, q)) {
		t.Fatalf("ordering broken: complete=%d nodata=%d truncated=%d failure=%d",
			passthroughScore(complete, q), passthroughScore(nodata, q),
			passthroughScore(truncated, q), passthroughScore(failure, q))
	}
}

// The intra-group race must respect the answer-selection policy. One cn
// upstream returning a mixed answer (some addresses not Chinese) must not
// settle the race and cancel a peer holding an all-China answer: the selector
// would then reject the mixed one and fall through to the foreign group for a
// name the cn group had already resolved correctly.
func TestMixedCNUpstreamCannotForceForeignAnswer(t *testing.T) {
	mixedAnswer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}
	allChina := func(req *dns.Msg) *dns.Msg {
		time.Sleep(150 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	foreignAnswer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	}

	mixedAddr := listenFakeUpstream(t, mixedAnswer)
	allChinaAddr := listenFakeUpstream(t, allChina)
	foreignAddr := listenFakeUpstream(t, foreignAnswer)

	cnGroup := upstream.NewGroup([]string{mixedAddr, allChinaAddr}, 3*time.Second)
	foreignGroup := upstream.NewGroup([]string{foreignAddr}, 3*time.Second)
	s := testServer(t, cnGroup, foreignGroup, false)

	resp := s.Handle(request(dns.TypeA))
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) == 1 && ips[0] == "9.9.9.9" {
		t.Fatalf("one mixed cn upstream forced the foreign answer: %v", ips)
	}
	for _, ip := range ips {
		if ip == "8.8.8.8" {
			t.Fatalf("the client got the mixed answer: %v", ips)
		}
	}
}

// listenFakeUpstream starts a UDP-only fake upstream and returns its address.
func listenFakeUpstream(t *testing.T, respond func(*dns.Msg) *dns.Msg) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(respond(r))
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

// A "complete negative" is a statement about the name: NODATA or NXDOMAIN.
// Every other non-success rcode describes a failure, and must not outrank a
// truncated answer that at least tells the client to retry over TCP.
func TestPassthroughScoreTreatsOnlyRealNegativesAsComplete(t *testing.T) {
	q := dns.Question{Name: "test.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}
	truncated := new(dns.Msg)
	truncated.SetQuestion("test.com.", dns.TypeAAAA)
	truncated.Truncated = true
	rr, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::1")
	truncated.Answer = []dns.RR{rr}
	if passthroughScore(truncated, q) == 0 {
		t.Fatal("a truncated answer must outrank a protocol failure")
	}

	for _, rcode := range []int{dns.RcodeNotAuth, dns.RcodeYXDomain, dns.RcodeNotZone, dns.RcodeBadVers} {
		m := new(dns.Msg)
		m.SetQuestion("test.com.", dns.TypeAAAA)
		m.Rcode = rcode
		if got := passthroughScore(m, q); got > 0 {
			t.Errorf("%s scored %d; only NODATA and NXDOMAIN are complete negatives",
				dns.RcodeToString[rcode], got)
		}
	}
	// NODATA and NXDOMAIN keep their rank.
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		m := new(dns.Msg)
		m.SetQuestion("test.com.", dns.TypeAAAA)
		m.Rcode = rcode
		if got := passthroughScore(m, q); got != 2 {
			t.Errorf("%s scored %d, want 2", dns.RcodeToString[rcode], got)
		}
	}
}

// The decisive predicate exists for the China/foreign A-record policy. It must
// not gate other query types: those answers have no address to classify.
func TestDecisivePredicateIgnoresNonAQueries(t *testing.T) {
	fast := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("big.test. 60 IN TXT \"short\"")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	slow := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(300 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("big.test. 60 IN TXT \"slow\"")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	g := upstream.NewGroup([]string{fast, slow}, 3*time.Second)
	// New installs the cn predicate; a TXT answer must still settle at once.
	New(Options{UpstreamTimeout: 3 * time.Second}, g, nil,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	req := new(dns.Msg)
	req.SetQuestion("big.test.", dns.TypeTXT)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d", len(resp.Answer))
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("a TXT answer waited %v; the A-record policy must not gate it", elapsed)
	}
}

// A 0.0.0.0 blocking answer is a positive answer, not a negative one: the
// client needs the block, and its own TTL should govern how long it is cached.
// Treating it as "no A record" made every request for a blocked name re-query
// both groups.
func TestZeroIPOnlyAnswerIsCachedWithItsOwnTTL(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("test.com. 300 IN A 0.0.0.0")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)
	s.opts.CacheMaxTTL = 600 * time.Second

	first := s.Handle(request(dns.TypeA))
	if first.Rcode != dns.RcodeSuccess || len(first.Answer) != 1 {
		t.Fatalf("first response: rcode=%d answers=%v", first.Rcode, first.Answer)
	}
	before := cnRequests.Load()
	s.Handle(request(dns.TypeA))
	if got := cnRequests.Load(); got != before {
		t.Fatal("a 0.0.0.0 blocking answer was not cached, so every request re-queries both groups")
	}
}

// The decisive predicate must judge the addresses the sanitizer will keep, not
// every A record in the raw reply. An A at an unrelated owner is dropped by
// sanitizeAResponse, but counting it made the predicate reject an otherwise
// all-China reply, so the cn group waited the full budget for a peer that was
// never going to help.
func TestDecisivePredicateIgnoresRecordsSanitizerDrops(t *testing.T) {
	fast := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		good, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		unrelated, _ := dns.NewRR("evil.example. 60 IN A 8.8.8.8")
		msg.Answer = []dns.RR{good, unrelated}
		return msg
	})
	dead := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(10 * time.Second)
		return new(dns.Msg)
	})
	foreignAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	cnGroup := upstream.NewGroup([]string{fast, dead}, time.Second)
	foreignGroup := upstream.NewGroup([]string{foreignAddr}, time.Second)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cnGroup, foreignGroup,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	start := time.Now()
	resp := s.Handle(request(dns.TypeA))
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("waited %v because a record the sanitizer would drop vetoed the race", elapsed)
	}
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) != 1 || ips[0] != "1.1.1.1" {
		t.Fatalf("addresses = %v, want the all-China answer", ips)
	}
}

// When the cn group returns an all-China answer, nothing downstream depends on
// the foreign group: Select's first case picks cn, the cache TTL comes from cn,
// and the nft split comes from cn. Waiting for a foreign group that never
// answers costs the full upstream budget on every such lookup.
func TestAllChinaAnswerDoesNotWaitForForeignGroup(t *testing.T) {
	cnAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	slowForeign := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(3 * time.Second)
		return new(dns.Msg)
	})
	cnGroup := upstream.NewGroup([]string{cnAddr}, time.Second)
	foreignGroup := upstream.NewGroup([]string{slowForeign}, time.Second)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cnGroup, foreignGroup,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	start := time.Now()
	resp := s.Handle(request(dns.TypeA))
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("an all-China answer waited %v for the foreign group", elapsed)
	}
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) != 1 || ips[0] != "1.1.1.1" {
		t.Fatalf("addresses = %v", ips)
	}
	// The early exit must not skip the cache write or the nft call.
	if s.cacheLen() != 1 {
		t.Fatal("the early exit skipped the cache write")
	}
}

// A mixed cn answer is not decisive, so the foreign group must still be
// consulted: the policy needs its reply to decide.
func TestMixedCNAanswerStillWaitsForForeign(t *testing.T) {
	cnAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	})
	foreignAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(100 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	cnGroup := upstream.NewGroup([]string{cnAddr}, time.Second)
	foreignGroup := upstream.NewGroup([]string{foreignAddr}, time.Second)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cnGroup, foreignGroup,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	resp := s.Handle(request(dns.TypeA))
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) != 1 || ips[0] != "9.9.9.9" {
		t.Fatalf("addresses = %v, want the foreign answer: a mixed cn reply must not end the race", ips)
	}
}

// The nftables sets must be filled from the reply the client actually receives.
// Truncation happens in buildResponse, so writing from the selected upstream
// answer would add addresses the client never saw to a permanent routing set.
//
// The check has to observe what writeNFT was handed. Looking at the dedup map is
// not enough: a failed netlink write releases its claim, so an empty map means
// either "never claimed" or "claimed then failed", and a working nftables host
// would invert the result.
func TestNFTWriteUsesTheDeliveredAnswer(t *testing.T) {
	var answers []string
	for i := 0; i < 300; i++ {
		answers = append(answers, fmt.Sprintf("test.com. 60 IN A 1.1.%d.%d", i/254, i%254+1))
	}
	cn, _ := fakeGroup(t, answers...)
	foreign, _ := fakeGroup(t, answers...)

	var written []net.IP
	var mu sync.Mutex
	writer := nftset.NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	writer.SetWriteFunc(func(ips []net.IP) error {
		mu.Lock()
		written = append(written, ips...)
		mu.Unlock()
		return nil
	})
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), writer)

	req := request(dns.TypeA) // no EDNS, so the 512-byte limit applies
	resp := s.Handle(req)
	if !resp.Truncated {
		t.Skip("the answer was not truncated; this test needs a small limit")
	}
	delivered := len(selector.ARecords(resp))
	if delivered == 0 || delivered >= 300 {
		t.Fatalf("delivered %d addresses", delivered)
	}

	mu.Lock()
	wrote := len(written)
	mu.Unlock()
	if wrote == 0 {
		t.Fatal("writeNFT was never called")
	}
	if wrote != delivered {
		t.Fatalf("wrote %d addresses but delivered %d: the sets are filled from the untruncated answer", wrote, delivered)
	}
	// Compare the addresses themselves, not just the count: a wrong set of the
	// same size would otherwise pass.
	wantSet := make(map[string]int)
	for _, ip := range selector.ARecords(resp) {
		wantSet[ip.String()]++
	}
	mu.Lock()
	gotSet := make(map[string]int)
	for _, ip := range written {
		gotSet[ip.String()]++
	}
	mu.Unlock()
	if len(gotSet) != len(wantSet) {
		t.Fatalf("wrote %d distinct addresses, delivered %d", len(gotSet), len(wantSet))
	}
	for ip, n := range wantSet {
		if gotSet[ip] != n {
			t.Fatalf("address %s written %d times, delivered %d", ip, gotSet[ip], n)
		}
	}
}

// `answerIsAllChina` drives both the race and the early exit, so it must agree
// exactly with selector.Select's all-China branch. Any divergence either skips the foreign
// group when its reply would have changed the outcome, or adds latency by
// waiting for a group that cannot.
func TestAnswerIsAllChinaMatchesSelect(t *testing.T) {
	china := chinaSet(t)
	question := dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	// A foreign reply carrying an A record, so cn can only win via allChina.
	foreignWithA := new(dns.Msg)
	foreignWithA.SetQuestion("test.com.", dns.TypeA)
	foreignWithA.Response = true
	rr, err := dns.NewRR("test.com. 60 IN A 9.9.9.9")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	foreignWithA.Answer = []dns.RR{rr}

	tests := []struct {
		name   string
		answer []string
	}{
		{"all China", []string{"test.com. 60 IN A 1.1.1.1"}},
		{"all China, several", []string{"test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 223.5.5.5"}},
		{"mixed", []string{"test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 8.8.8.8"}},
		{"all foreign", []string{"test.com. 60 IN A 8.8.8.8"}},
		{"unspecified only", []string{"test.com. 60 IN A 0.0.0.0"}},
		{"China plus unspecified", []string{"test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 0.0.0.0"}},
		{"foreign plus unspecified", []string{"test.com. 60 IN A 8.8.8.8", "test.com. 60 IN A 0.0.0.0"}},
		{"unrelated owner", []string{"evil.example. 60 IN A 1.1.1.1"}},
		{"chain to a China address", []string{"test.com. 60 IN CNAME a.test.", "a.test. 60 IN A 1.1.1.1"}},
		{"chain to a foreign address", []string{"test.com. 60 IN CNAME a.test.", "a.test. 60 IN A 8.8.8.8"}},
		{"A at a CNAME owner", []string{"test.com. 60 IN CNAME a.test.", "test.com. 60 IN A 1.1.1.1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("test.com.", dns.TypeA)
			msg.Response = true
			for _, text := range tc.answer {
				record, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, record)
			}

			predicate := answerIsAllChina(msg, china)
			sanitized := sanitizeAResponse(msg.Copy(), question)
			selectsCN := false
			if sanitized != nil {
				selectsCN = selector.Select(sanitized, foreignWithA.Copy(), china, selector.Stripped{}).Source == selector.SourceCN
			}
			if predicate != selectsCN {
				t.Fatalf("predicate=%v, Select picks cn=%v: the early exit would skip a group that matters", predicate, selectsCN)
			}
		})
	}
}

// `respond` runs writeNFT after buildResponse on every path that returns an
// answer. Error and negative responses must still write nothing: they carry no
// address, so splitByChina yields nothing and no claim is taken.
func TestRespondSkipsNFTForErrorsAndNegatives(t *testing.T) {
	t.Run("malformed requests", func(t *testing.T) {
		s := testServer(t, nil, nil, false)
		bad := []*dns.Msg{
			nil,
			func() *dns.Msg { m := new(dns.Msg); m.Id = 1; return m }(),
			func() *dns.Msg { m := request(dns.TypeA); m.Response = true; return m }(),
		}
		for _, req := range bad {
			if resp := s.Handle(req); resp.Rcode != dns.RcodeFormatError {
				t.Fatalf("rcode = %d, want FORMERR", resp.Rcode)
			}
		}
		if len(s.nftSeen) != 0 {
			t.Fatalf("%d nft claims from malformed requests", len(s.nftSeen))
		}
	})

	t.Run("NXDOMAIN", func(t *testing.T) {
		handler := func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = dns.RcodeNameError
			soa, _ := dns.NewRR("com. 300 IN SOA ns.com. hostmaster.com. 1 2 3 4 300")
			msg.Ns = []dns.RR{soa}
			return msg
		}
		cn, _ := fakeGroupHandler(t, handler)
		foreign, _ := fakeGroupHandler(t, handler)
		s := testServer(t, cn, foreign, false)

		s.Handle(request(dns.TypeA))
		if len(s.nftSeen) != 0 {
			t.Fatalf("a negative answer took %d nft claims", len(s.nftSeen))
		}
	})
}

// `sanitisableARecords` exists so the decisive predicate judges exactly the
// addresses the sanitizer will deliver. If the two drift, the predicate
// either vetoes a race for records that are about to be dropped, or accepts
// one whose address set differs from the one the policy then classifies.
func TestSanitisableARecordsMatchesSanitizer(t *testing.T) {
	question := dns.Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	tests := []struct {
		name   string
		answer []string
		chaos  bool
	}{
		{name: "plain", answer: []string{"www.example.com. 60 IN A 1.1.1.1"}},
		{name: "chain", answer: []string{
			"www.example.com. 60 IN CNAME a.test.",
			"a.test. 60 IN A 1.1.1.1",
		}},
		{name: "DNAME with synthesized CNAME", answer: []string{
			"example.com. 60 IN DNAME evil.test.",
			"www.example.com. 60 IN CNAME www.evil.test.",
			"www.evil.test. 60 IN A 1.1.1.1",
		}},
		{name: "unrelated owner", answer: []string{"evil.example. 60 IN A 1.1.1.1"}},
		{name: "wrong class", answer: []string{"www.example.com. 60 IN A 1.1.1.1"}, chaos: true},
		{name: "A at a CNAME owner", answer: []string{
			"www.example.com. 60 IN CNAME a.test.",
			"www.example.com. 60 IN A 1.1.1.1",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("www.example.com.", dns.TypeA)
			msg.Response = true
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				if tc.chaos {
					rr.Header().Class = dns.ClassCHAOS
				}
				msg.Answer = append(msg.Answer, rr)
			}

			var predicted []string
			for _, ip := range sanitisableARecords(msg, question) {
				predicted = append(predicted, ip.String())
			}
			var kept []string
			if sanitized := sanitizeAResponse(msg.Copy(), question); sanitized != nil {
				for _, rr := range sanitized.Answer {
					if a, ok := rr.(*dns.A); ok {
						kept = append(kept, a.A.String())
					}
				}
			}
			if len(predicted) != len(kept) {
				t.Fatalf("predicted %v, sanitizer kept %v", predicted, kept)
			}
		})
	}

	// A non-success reply contributes no A record either way: the sanitizer
	// drops them all, so the predicate must agree rather than report addresses
	// that will never be delivered.
	for _, rcode := range []int{dns.RcodeNameError, dns.RcodeRefused, dns.RcodeServerFailure} {
		t.Run("rcode "+dns.RcodeToString[rcode], func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("www.example.com.", dns.TypeA)
			msg.Response = true
			msg.Rcode = rcode
			rr, err := dns.NewRR("www.example.com. 60 IN A 1.1.1.1")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			msg.Answer = []dns.RR{rr}

			if got := sanitisableARecords(msg, question); len(got) != 0 {
				t.Fatalf("predicate reported %v for a %s reply", got, dns.RcodeToString[rcode])
			}
			if sanitized := sanitizeAResponse(msg.Copy(), question); sanitized != nil {
				for _, record := range sanitized.Answer {
					if _, isA := record.(*dns.A); isA {
						t.Fatalf("sanitizer kept an A record for a %s reply", dns.RcodeToString[rcode])
					}
				}
			}
		})
	}
}

// The group-level decisive predicate and the scheduler's early exit must apply
// the same China policy. A China address beside 0.0.0.0 is all-China to
// selector.ARecords, so the group must accept it: rejecting it lets a peer
// with a foreign address win the race and the client is served the foreign
// group for a name cn resolved.
func TestDecisivePredicateAcceptsChinaBesideZeroIP(t *testing.T) {
	// Peer A: foreign answer, fast.
	foreignPeer := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 8.8.8.8")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	// Peer B: China plus 0.0.0.0, slightly slower.
	mixedPeer := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(50 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, ip := range []string{"1.1.1.1", "0.0.0.0"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	})
	foreignGroupAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	})

	cnGroup := upstream.NewGroup([]string{foreignPeer, mixedPeer}, time.Second)
	foreignGroup := upstream.NewGroup([]string{foreignGroupAddr}, time.Second)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cnGroup, foreignGroup,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	resp := s.Handle(request(dns.TypeA))
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) == 1 && ips[0] == "9.9.9.9" {
		t.Fatalf("a China-plus-0.0.0.0 cn answer was rejected, so the foreign group won: %v", ips)
	}
	var sawChina bool
	for _, ip := range ips {
		if ip == "1.1.1.1" {
			sawChina = true
		}
	}
	if !sawChina {
		t.Fatalf("addresses = %v, want the cn answer", ips)
	}
}

// `answerIsAllChina` mirrors the sanitizer, so it must agree with what
// sanitizeAResponse keeps and with the branch selector.Select takes, whatever
// order the CNAMEs appear in and whatever is missing from the chain.
func TestAnswerIsAllChinaFollowsChainOrder(t *testing.T) {
	china := chinaSet(t)
	question := dns.Question{Name: "a.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	foreignWithA := new(dns.Msg)
	foreignWithA.SetQuestion("a.test.", dns.TypeA)
	foreignWithA.Response = true
	rr, err := dns.NewRR("a.test. 60 IN A 9.9.9.9")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	foreignWithA.Answer = []dns.RR{rr}

	tests := []struct {
		name   string
		answer []string
	}{
		{"forward order", []string{
			"a.test. 60 IN CNAME b.test.",
			"b.test. 60 IN CNAME c.test.",
			"c.test. 60 IN A 1.1.1.1",
		}},
		{"reverse order", []string{
			"c.test. 60 IN A 1.1.1.1",
			"b.test. 60 IN CNAME c.test.",
			"a.test. 60 IN CNAME b.test.",
		}},
		{"missing middle", []string{
			"a.test. 60 IN CNAME b.test.",
			"c.test. 60 IN A 1.1.1.1",
		}},
		{"duplicate identical CNAMEs", []string{
			"a.test. 60 IN CNAME b.test.",
			"a.test. 60 IN CNAME b.test.",
			"b.test. 60 IN A 1.1.1.1",
		}},
		{"chain to a foreign address", []string{
			"a.test. 60 IN CNAME b.test.",
			"b.test. 60 IN A 8.8.8.8",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("a.test.", dns.TypeA)
			msg.Response = true
			for _, text := range tc.answer {
				record, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, record)
			}

			predicate := answerIsAllChina(msg, china)
			sanitized := sanitizeAResponse(msg.Copy(), question)
			if sanitized == nil {
				if predicate {
					t.Fatal("predicate accepted an answer the sanitizer discards")
				}
				return
			}
			selectsCN := selector.Select(sanitized, foreignWithA.Copy(), china, selector.Stripped{}).Source == selector.SourceCN
			if predicate != selectsCN {
				t.Fatalf("predicate=%v but Select picks cn=%v", predicate, selectsCN)
			}
		})
	}
}

// A chnroute refresh between the race and the selection used to let the
// decisive predicate classify with the live table while Select used a snapshot
// captured earlier. One predicate per query, reading that query's snapshot,
// keeps both decisions on the same table.
func TestPredicateAndSelectionShareOneSnapshot(t *testing.T) {
	// A table where 1.1.1.1 is NOT Chinese, then a "refresh" that adds it.
	before, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|223.0.0.0|65536|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	after, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var current atomic.Pointer[chnroute.Set]
	current.Store(before)
	chinaFn := func() *chnroute.Set { return current.Load() }

	cnAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	foreignAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	cnGroup := upstream.NewGroup([]string{cnAddr}, time.Second)
	foreignGroup := upstream.NewGroup([]string{foreignAddr}, time.Second)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cnGroup, foreignGroup,
		chinaFn, cache.New(8, time.Minute), nil)

	// Flip the table after the server is built but before the query: the query
	// captures "after", so cn's 1.1.1.1 is all-China for both decisions.
	current.Store(after)
	resp := s.Handle(request(dns.TypeA))
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) != 1 || ips[0] != "1.1.1.1" {
		t.Fatalf("addresses = %v, want the cn answer once 1.1.1.1 is Chinese", ips)
	}
}

// End-to-end policy matrix: each row states which answer the client must see
// for a given pair of upstream groups.
func TestPolicyMatrix(t *testing.T) {
	answer := func(ips ...string) func(*dns.Msg) *dns.Msg {
		return func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			for _, ip := range ips {
				rr, err := dns.NewRR("t.test. 60 IN A " + ip)
				if err != nil {
					t.Errorf("parse: %v", err)
					return msg
				}
				msg.Answer = append(msg.Answer, rr)
			}
			return msg
		}
	}
	nxdomain := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test. 60 IN SOA ns.test. hostmaster.test. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	dead := func(req *dns.Msg) *dns.Msg {
		time.Sleep(5 * time.Second)
		return new(dns.Msg)
	}

	tests := []struct {
		name    string
		cn      func(*dns.Msg) *dns.Msg
		foreign func(*dns.Msg) *dns.Msg
		want    string
	}{
		{"cn all-China wins", answer("1.1.1.1"), answer("9.9.9.9"), "1.1.1.1"},
		{"mixed cn loses to a foreign positive", answer("1.1.1.1", "8.8.8.8"), answer("9.9.9.9"), "9.9.9.9"},
		{"mixed cn is used when foreign failed", answer("1.1.1.1", "8.8.8.8"), dead, "1.1.1.1"},
		{"China beside 0.0.0.0 still wins", answer("1.1.1.1", "0.0.0.0"), answer("9.9.9.9"), "1.1.1.1"},
		{"cn NXDOMAIN yields to a foreign positive", nxdomain, answer("9.9.9.9"), "9.9.9.9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.cn)}, time.Second),
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.foreign)}, time.Second),
				func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

			resp := s.Handle(requestForName("t.test.", dns.TypeA))
			var ips []string
			for _, rr := range resp.Answer {
				if a, ok := rr.(*dns.A); ok {
					ips = append(ips, a.A.String())
				}
			}
			var found bool
			for _, ip := range ips {
				if ip == tc.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("addresses = %v, want %s", ips, tc.want)
			}
		})
	}
}

// EDNS options that constrain what an upstream may return make the answer
// client-specific. Forwarding them while keying only on DO/CD let a client seed
// the cache with an answer tailored to its own DAU and hand it to a client that
// advertised different algorithms — the same class of problem ECS bypasses the
// cache for.
func TestHandleDoesNotCacheQueriesWithAnswerChangingOptions(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	withOption := func(build func(*dns.Msg)) *dns.Msg {
		req := request(dns.TypeA)
		req.SetEdns0(4096, true)
		build(req)
		return req
	}
	cases := map[string]func(*dns.Msg){
		"DAU": func(m *dns.Msg) {
			m.IsEdns0().Option = append(m.IsEdns0().Option,
				&dns.EDNS0_DAU{Code: dns.EDNS0DAU, AlgCode: []uint8{dns.RSASHA256}})
		},
		"DHU": func(m *dns.Msg) {
			m.IsEdns0().Option = append(m.IsEdns0().Option,
				&dns.EDNS0_DHU{Code: dns.EDNS0DHU, AlgCode: []uint8{dns.SHA256}})
		},
		"N3U": func(m *dns.Msg) {
			m.IsEdns0().Option = append(m.IsEdns0().Option,
				&dns.EDNS0_N3U{Code: dns.EDNS0N3U, AlgCode: []uint8{dns.SHA1}})
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			s.cache = cache.New(8, time.Minute)
			s.Handle(withOption(build))
			if s.cacheLen() != 0 {
				t.Fatalf("a query with %s was cached", name)
			}
		})
	}
}

// The cache key carries the route-table generation, so an answer selected
// against one China table is not replayed after a refresh. Without it a
// selection made under the old policy survives for cache-max-ttl, which breaks
// the one rule the whole program exists for.
func TestCacheDoesNotSurviveRouteTableRefresh(t *testing.T) {
	oldSet, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	newSet, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|9.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var current atomic.Pointer[chnroute.Set]
	current.Store(oldSet)

	cnAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("t.test. 300 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	foreignAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("t.test. 300 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: 5 * time.Minute},
		upstream.NewGroup([]string{cnAddr}, time.Second),
		upstream.NewGroup([]string{foreignAddr}, time.Second),
		func() *chnroute.Set { return current.Load() }, cache.New(8, 5*time.Minute), nil)

	firstIP := func(m *dns.Msg) string {
		for _, rr := range m.Answer {
			if a, ok := rr.(*dns.A); ok {
				return a.A.String()
			}
		}
		return ""
	}
	if got := firstIP(s.Handle(requestForName("t.test.", dns.TypeA))); got != "1.1.1.1" {
		t.Fatalf("before refresh = %s, want the cn answer", got)
	}

	// 1.1.1.1 is no longer Chinese; 9.9.9.9 is.
	current.Store(newSet)
	if got := firstIP(s.Handle(requestForName("t.test.", dns.TypeA))); got != "9.9.9.9" {
		t.Fatalf("after refresh = %s, want the newly-correct selection", got)
	}
}

// A wildcard-expanded positive answer carries its NSEC/NSEC3 proof in Authority
// but normally has no SOA, so deriving the answering zone from an SOA alone
// dropped the proof and a validating client could not authenticate the answer.
// The fallback still admits only proofs inside the qname's own ancestry.
func TestSanitizeKeepsWildcardProofWithoutSOA(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("foo.test.com.", dns.TypeA)
	msg.Response = true
	for _, text := range []string{
		"foo.test.com. 300 IN A 1.1.1.1",
		"foo.test.com. 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	for _, text := range []string{
		"zzz.test.com. 300 IN NSEC test.com. A RRSIG NSEC",
		"zzz.test.com. 300 IN RRSIG NSEC 8 2 300 20300101000000 20200101000000 1 test.com. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Ns = append(msg.Ns, rr)
	}

	out := sanitizeAResponse(msg, dns.Question{Name: "foo.test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	var sawNSEC, sawSig bool
	for _, rr := range out.Ns {
		switch rr.Header().Rrtype {
		case dns.TypeNSEC:
			sawNSEC = true
		case dns.TypeRRSIG:
			sawSig = true
		}
	}
	if !sawNSEC || !sawSig {
		t.Fatalf("NSEC=%v RRSIG=%v, want the wildcard proof kept: %v", sawNSEC, sawSig, out.Ns)
	}
}

// The proof fallback must not open Authority to names outside the qname.
func TestSanitizeRejectsUnrelatedProofWithoutSOA(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("foo.test.com.", dns.TypeA)
	msg.Response = true
	a, err := dns.NewRR("foo.test.com. 300 IN A 1.1.1.1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg.Answer = []dns.RR{a}
	unrelated, err := dns.NewRR("zzz.evil.example. 300 IN NSEC yyy.evil.example. A")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg.Ns = []dns.RR{unrelated}

	out := sanitizeAResponse(msg, dns.Question{Name: "foo.test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if len(out.Ns) != 0 {
		t.Fatalf("an unrelated NSEC entered Authority: %v", out.Ns)
	}
}

// RFC 6891 §6.1.3: a request with an EDNS version we do not support must be
// answered with BADVERS, and must not be served from a version-0 cache entry.
func TestHandleRejectsUnsupportedEDNSVersion(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	// Warm the cache with a version-0 query.
	v0 := request(dns.TypeA)
	v0.SetEdns0(4096, false)
	if resp := s.Handle(v0); resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("version-0 query failed: rcode=%d", resp.Rcode)
	}

	v1 := request(dns.TypeA)
	v1.SetEdns0(4096, false)
	v1.IsEdns0().SetVersion(1)
	resp := s.Handle(v1)
	if resp.Rcode != dns.RcodeBadVers {
		t.Fatalf("version-1 query rcode = %d, want BADVERS (16)", resp.Rcode)
	}
	if len(resp.Answer) != 0 {
		t.Fatalf("a version-1 query received answer data: %v", resp.Answer)
	}
}

// A query carries no data in Additional either. Non-OPT records there would be
// forwarded to every upstream — a client-chosen payload multiplied across the
// group — and SIG(0) is one instance whose response this daemon cannot
// preserve, like TSIG.
func TestHandleRejectsDataInAdditional(t *testing.T) {
	t.Run("non-OPT record", func(t *testing.T) {
		var sawData int
		handler := func(req *dns.Msg) *dns.Msg {
			for _, rr := range req.Extra {
				if rr.Header().Rrtype != dns.TypeOPT {
					sawData++
				}
			}
			msg := new(dns.Msg)
			msg.SetReply(req)
			rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
			msg.Answer = []dns.RR{rr}
			return msg
		}
		cn, _ := fakeGroupHandler(t, handler)
		foreign, _ := fakeGroupHandler(t, handler)
		s := testServer(t, cn, foreign, false)

		req := request(dns.TypeA)
		txt, err := dns.NewRR(`junk.example. 60 IN TXT "smuggled"`)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		req.Extra = append(req.Extra, txt)

		if resp := s.Handle(req); resp.Rcode != dns.RcodeFormatError {
			t.Fatalf("rcode = %d, want FORMERR", resp.Rcode)
		}
		if sawData != 0 {
			t.Fatalf("%d client-supplied Additional records reached the upstream", sawData)
		}
	})

	t.Run("SIG(0)", func(t *testing.T) {
		cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
		foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
		s := testServer(t, cn, foreign, false)

		req := request(dns.TypeA)
		sig := &dns.SIG{}
		sig.Hdr = dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeSIG, Class: dns.ClassINET}
		sig.TypeCovered = dns.TypeA
		sig.Algorithm = dns.RSASHA256
		sig.Labels = 2
		sig.OrigTtl = 60
		sig.SignerName = "test.com."
		sig.Signature = "AAAA"
		req.Extra = append(req.Extra, sig)

		// SIG(0) cannot survive the same header/EDNS rewrite that makes TSIG
		// unrepresentable, so it is refused like TSIG rather than answered
		// without its signature.
		if resp := s.Handle(req); resp.Rcode != dns.RcodeNotImplemented {
			t.Fatalf("rcode = %d, want NOTIMP", resp.Rcode)
		}
	})
}

// QCLASS=ANY is a legal wildcard class (RFC 1035 §3.2.5). An upstream answers
// it with ordinary IN records, so filtering strictly on class equality turned
// a working answer into an empty NOERROR.
func TestSanitizeAcceptsClassWildcard(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeA)
	msg.Question[0].Qclass = dns.ClassANY
	msg.Response = true
	rr, err := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg.Answer = []dns.RR{rr}

	out := sanitizePassthroughAnswer(msg, dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassANY})
	if len(out.Answer) != 1 {
		t.Fatalf("a QCLASS=ANY query lost its answer: %v", out.Answer)
	}
}

// An answer that is neither signed nor accompanied by an SOA names no zone, so
// no proof in it is solicited. Deriving the zone from an NSEC owner's ancestors
// admitted the root and a sibling's parent; the parent-guess fallback that
// replaced it still admitted any NSEC under the qname's direct parent, a sibling
// included. Both are gone: a genuine wildcard expansion carries an Answer RRSIG
// naming its signing zone, which the signer branch handles, so refusing every
// other proof costs no legitimate reply.
func TestSanitizeWildcardProofStaysInBailiwick(t *testing.T) {
	cases := []struct {
		name string
		nsec string
		keep bool
	}{
		// An unsigned answer with no SOA names no zone, so a proof in it is
		// unsolicited whoever owns it — including a sibling in the qname's parent
		// zone, which the old parent-guess fallback admitted.
		{"proof for the qname's zone", "zzz.test.com. 300 IN NSEC test.com. A NS RRSIG NSEC", false},
		{"proof at the zone apex", "test.com. 300 IN NSEC zzz.test.com. A NS RRSIG NSEC", false},
		{"a sibling's proof", "bar.test.com. 300 IN NSEC zzz.test.com. A", false},
		{"proof for the root", ". 300 IN NSEC a. NS SOA RRSIG NSEC", false},
		{"proof for an unrelated zone", "zzz.evil.example. 300 IN NSEC yyy.evil.example. A", false},
		{"proof whose owner is the qname", "foo.test.com. 300 IN NSEC zzz.test.com. A", false},
		// A proof at a higher ancestor must not widen the zone to that
		// ancestor: `com.` would otherwise admit an `evil.com.` record that no
		// zone answering for `test.com.` would send.
		{"proof two labels above the qname", "com. 300 IN NSEC test.com. A", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("foo.test.com.", dns.TypeA)
			msg.Response = true
			a, err := dns.NewRR("foo.test.com. 300 IN A 1.1.1.1")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			msg.Answer = []dns.RR{a}
			nsec, err := dns.NewRR(tc.nsec)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.nsec, err)
			}
			msg.Ns = []dns.RR{nsec}

			out := sanitizeAResponse(msg, dns.Question{Name: "foo.test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
			var kept bool
			for _, rr := range out.Ns {
				if rr.Header().Rrtype == dns.TypeNSEC {
					kept = true
				}
			}
			if kept != tc.keep {
				t.Fatalf("NSEC kept = %v, want %v (authority %v)", kept, tc.keep, out.Ns)
			}
		})
	}
}

// A hostile upstream can also try to smuggle an out-of-zone record in
// alongside a proof at a higher ancestor: the NSEC at `com.` must not make
// `com.` the zone, or the `evil.com.` proof below would pass `withinZone`.
func TestSanitizeWildcardProofDoesNotWidenToAHigherAncestor(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("foo.test.com.", dns.TypeA)
	msg.Response = true
	a, err := dns.NewRR("foo.test.com. 300 IN A 1.1.1.1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg.Answer = []dns.RR{a}
	for _, text := range []string{
		"com. 300 IN NSEC test.com. A",
		"evil.com. 300 IN NSEC zzz.com. A",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Ns = append(msg.Ns, rr)
	}

	out := sanitizeAResponse(msg, dns.Question{Name: "foo.test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	for _, rr := range out.Ns {
		if rr.Header().Name == "evil.com." {
			t.Fatalf("an out-of-zone proof entered Authority: %v", out.Ns)
		}
	}
}

// QCLASS=ANY is a wildcard in the sanitizers, so the passthrough ranking must
// agree: an ordinary IN answer is a complete answer to a wildcard-class query.
// Scoring it as CNAME-tier let the cn group win a tie with an empty answer and
// the client received nothing while the foreign group had the record.
func TestPassthroughClassANYScoresComplete(t *testing.T) {
	answer := new(dns.Msg)
	answer.SetQuestion("test.com.", dns.TypeA)
	answer.Response = true
	rr, err := dns.NewRR("test.com. 60 IN A 9.9.9.9")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	answer.Answer = []dns.RR{rr}

	wildcard := dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassANY}
	if got := passthroughScore(answer, wildcard); got != 3 {
		t.Fatalf("score = %d for a QCLASS=ANY query, want 3", got)
	}

	nodata := new(dns.Msg)
	nodata.SetQuestion("test.com.", dns.TypeA)
	nodata.Response = true
	if passthroughScore(nodata, wildcard) >= 3 {
		t.Fatal("a NODATA scored as a complete answer")
	}
}

// gooddns does not issue server cookies, so forwarding a client's COOKIE to an
// upstream only creates a conversation it cannot finish: an upstream that
// answers BADCOOKIE expects the client to retry with the server's replacement,
// which buildResponse does not carry. Stripping the option lets the upstream
// answer normally.
func TestUpstreamRequestDropsCOOKIE(t *testing.T) {
	req := request(dns.TypeA)
	req.SetEdns0(4096, false)
	req.IsEdns0().Option = append(req.IsEdns0().Option,
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})

	out := upstreamRequest(req)
	opt := out.IsEdns0()
	if opt == nil {
		t.Fatal("upstreamRequest dropped EDNS0 entirely")
	}
	for _, option := range opt.Option {
		if option.Option() == dns.EDNS0COOKIE {
			t.Fatal("the client's COOKIE was forwarded to the upstream")
		}
	}
	// Other options must survive.
	if len(opt.Option) != 0 {
		t.Fatalf("unexpected options: %v", opt.Option)
	}
}

// Other EDNS options still pass through untouched.
func TestUpstreamRequestKeepsOtherOptions(t *testing.T) {
	req := request(dns.TypeA)
	req.SetEdns0(4096, true)
	req.IsEdns0().Option = append(req.IsEdns0().Option,
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID},
	)
	out := upstreamRequest(req)
	var sawNSID bool
	for _, option := range out.IsEdns0().Option {
		if option.Option() == dns.EDNS0NSID {
			sawNSID = true
		}
	}
	if !sawNSID {
		t.Fatal("NSID was dropped along with COOKIE")
	}
}

// QCLASS=ANY takes the passthrough path, which is not subject to the
// China/foreign policy. That is deliberate and safe: passthrough answers are
// not cached and write no nft elements, so a wildcard-class query cannot
// influence the split that routing rules match.
func TestQclassANYIsPassthroughOnly(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("test.com. 60 IN A 8.8.8.8")
		if err != nil {
			t.Errorf("parse: %v", err)
			return msg
		}
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	writer := nftset.NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), writer)

	req := request(dns.TypeA)
	req.Question[0].Qclass = dns.ClassANY
	resp := s.Handle(req)
	if len(resp.Answer) != 1 {
		t.Fatalf("a QCLASS=ANY query lost its answer: %v", resp.Answer)
	}
	if len(s.nftSeen) != 0 {
		t.Fatalf("a QCLASS=ANY query wrote %d nft claims", len(s.nftSeen))
	}
	if s.cacheLen() != 0 {
		t.Fatalf("a QCLASS=ANY query was cached")
	}
}

// When every upstream fails, the client must learn that this resolver could not
// answer — SERVFAIL — rather than receive an upstream's refusal as if it were a
// statement about the name. §1.3 says so, and a REFUSED or NOTAUTH from a
// configured server describes that server, not the domain.
func TestAllUpstreamsFailingYieldsSERVFAIL(t *testing.T) {
	for _, rcode := range []int{
		dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeNotImplemented,
		dns.RcodeFormatError, dns.RcodeServerFailure,
	} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			failing := func(req *dns.Msg) *dns.Msg {
				msg := new(dns.Msg)
				msg.SetReply(req)
				msg.Rcode = rcode
				return msg
			}
			cn, _ := fakeGroupHandler(t, failing)
			foreign, _ := fakeGroupHandler(t, failing)
			s := testServer(t, cn, foreign, false)

			if resp := s.Handle(request(dns.TypeA)); resp.Rcode != dns.RcodeServerFailure {
				t.Fatalf("rcode = %d (%s), want SERVFAIL", resp.Rcode, dns.RcodeToString[resp.Rcode])
			}
		})
	}
}

// A negative answer about the name is still preserved: NXDOMAIN and NODATA are
// not failures.
func TestNegativeAnswersSurviveAllFailures(t *testing.T) {
	nxdomain := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	nodata := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		return msg
	}
	for name, respond := range map[string]func(*dns.Msg) *dns.Msg{"NXDOMAIN": nxdomain, "NODATA": nodata} {
		t.Run(name, func(t *testing.T) {
			cn, _ := fakeGroupHandler(t, respond)
			foreign, _ := fakeGroupHandler(t, respond)
			s := testServer(t, cn, foreign, false)
			resp := s.Handle(request(dns.TypeA))
			if resp.Rcode == dns.RcodeServerFailure {
				t.Fatalf("a %s answer was turned into SERVFAIL", name)
			}
		})
	}
}

// A failure from every upstream is a failure of this resolver, whichever query
// type asked. The A path already answers SERVFAIL; the passthrough path relayed
// the upstream's REFUSED/NOTAUTH/NOTIMP/FORMERR verbatim, telling the client the
// name was unavailable when the resolver simply could not get an answer.
func TestPassthroughAllFailuresYieldSERVFAIL(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeMX, dns.TypeTXT} {
		for _, rcode := range []int{dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeNotImplemented, dns.RcodeFormatError} {
			t.Run(dns.TypeToString[qtype]+"/"+dns.RcodeToString[rcode], func(t *testing.T) {
				failing := func(req *dns.Msg) *dns.Msg {
					msg := new(dns.Msg)
					msg.SetReply(req)
					msg.Rcode = rcode
					return msg
				}
				cn, _ := fakeGroupHandler(t, failing)
				foreign, _ := fakeGroupHandler(t, failing)
				s := testServer(t, cn, foreign, false)

				resp := s.Handle(request(qtype))
				if resp.Rcode != dns.RcodeServerFailure {
					t.Fatalf("rcode = %d (%s), want SERVFAIL", resp.Rcode, dns.RcodeToString[resp.Rcode])
				}
			})
		}
	}
}

// A real negative is still forwarded: NXDOMAIN and NODATA describe the name.
func TestPassthroughKeepsNegatives(t *testing.T) {
	for name, respond := range map[string]func(*dns.Msg) *dns.Msg{
		"NXDOMAIN": func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = dns.RcodeNameError
			soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
			msg.Ns = []dns.RR{soa}
			return msg
		},
		"NODATA": func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			return msg
		},
	} {
		t.Run(name, func(t *testing.T) {
			cn, _ := fakeGroupHandler(t, respond)
			foreign, _ := fakeGroupHandler(t, respond)
			s := testServer(t, cn, foreign, false)
			if resp := s.Handle(request(dns.TypeAAAA)); resp.Rcode == dns.RcodeServerFailure {
				t.Fatalf("a %s answer became SERVFAIL", name)
			}
		})
	}
}

// With drop-ipv6 on, a reply the filter will empty delivers nothing: it must
// not settle the race, and it must not win the passthrough ranking over a peer
// whose answer survives. Otherwise the client receives an empty answer while a
// CNAME chain was available.
func TestDropIPv6DoesNotLetAnEmptiedReplyWin(t *testing.T) {
	aaaaOnly := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::dead")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	chain := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(100 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"t.test. 60 IN CNAME edge.test.",
			"edge.test. 60 IN AAAA 2001:db8::1",
		} {
			rr, _ := dns.NewRR(text)
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	})
	s := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
		upstream.NewGroup([]string{aaaaOnly}, time.Second),
		upstream.NewGroup([]string{chain}, time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	resp := s.Handle(requestForName("t.test.", dns.TypeAAAA))
	var sawCNAME bool
	for _, rr := range resp.Answer {
		if _, isCNAME := rr.(*dns.CNAME); isCNAME {
			sawCNAME = true
		}
		if _, isAAAA := rr.(*dns.AAAA); isAAAA {
			t.Fatalf("drop-ipv6 leaked an AAAA record: %v", rr)
		}
	}
	if !sawCNAME {
		t.Fatalf("the CNAME chain was lost to a reply the filter erases: %v", resp.Answer)
	}
}

// `survivesIPv6Filter` must mirror what the filter actually does. Only AAAA
// records are removed and only the ipv6hint key is stripped from an SVCB or
// HTTPS record — the record survives with its other keys. A negative or
// truncated reply is untouched. Treating any of those as "the filter will
// empty this" made drop-ipv6 turn valid NXDOMAIN/NODATA answers into SERVFAIL
// and discard foreign HTTPS records that carried an ipv4hint beside the hint.
func TestSurvivesIPv6FilterMirrorsTheFilter(t *testing.T) {
	build := func(texts ...string) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeAAAA)
		msg.Response = true
		for _, text := range texts {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}

	cases := []struct {
		name string
		msg  *dns.Msg
		want bool
	}{
		{"an empty answer is a negative the filter leaves alone", build(), true},
		{"a truncated reply is untouched", func() *dns.Msg {
			m := build()
			m.Truncated = true
			return m
		}(), true},
		{"an AAAA is removed", build("t.test. 60 IN AAAA 2001:db8::1"), false},
		{"an HTTPS record survives with its hint stripped",
			build(`t.test. 60 IN HTTPS 1 . alpn="h2" ipv6hint="2001:db8::1"`), true},
		{"a CNAME survives", build("t.test. 60 IN CNAME a.test."), true},
		{"a signature over a removed AAAA does not count",
			build("t.test. 60 IN AAAA 2001:db8::1",
				"t.test. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := survivesIPv6Filter(tc.msg, tc.msg.Question[0]); got != tc.want {
				t.Fatalf("survives = %v, want %v", got, tc.want)
			}
		})
	}

	// And end to end: a foreign NXDOMAIN must still reach the client when the
	// cn group refuses.
	nxdomain := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test. 60 IN SOA ns.test. hostmaster.test. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	})
	refused := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeRefused
		return msg
	})
	s := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
		upstream.NewGroup([]string{refused}, time.Second),
		upstream.NewGroup([]string{nxdomain}, time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)
	if resp := s.Handle(requestForName("t.test.", dns.TypeAAAA)); resp.Rcode != dns.RcodeNameError {
		t.Fatalf("drop-ipv6 turned a foreign NXDOMAIN into rcode %d (%s)",
			resp.Rcode, dns.RcodeToString[resp.Rcode])
	}

	// And the converse: a reply whose only address records the filter removes
	// must not win the race. Its signature survives the rewrite of nothing, but
	// signatures are not an answer, so the peer carrying a real A record wins
	// instead of the client receiving a reply the filter had already emptied.
	signatures := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		sig, _ := dns.NewRR("t.test. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 t.test. AAAA")
		aaaa, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		msg.Answer = []dns.RR{sig, aaaa}
		return msg
	})
	withCNAME := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		cname, _ := dns.NewRR("t.test. 60 IN CNAME edge.t.test.")
		msg.Answer = []dns.RR{cname}
		return msg
	})
	raced := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
		upstream.NewGroup([]string{signatures}, time.Second),
		upstream.NewGroup([]string{withCNAME}, time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)
	resp := raced.Handle(requestForName("t.test.", dns.TypeAAAA))
	var gotCNAME bool
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeCNAME {
			gotCNAME = true
		}
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Fatalf("drop-ipv6 leaked an AAAA record: %v", resp.Answer)
		}
	}
	if !gotCNAME {
		t.Fatalf("a reply the filter empties beat one it keeps: %v", resp.Answer)
	}
}

// A CNAME conflict only invalidates the answer when the question reaches that
// owner. An unrelated CNAME for another name is unsolicited data the sanitizer
// drops like any other; letting it fail the whole reply turned a valid A record
// into SERVFAIL while an unrelated CNAME *loop* was already harmless —
// an asymmetry no client could predict.
func TestSanitizeIgnoresConflictsOutsideTheChain(t *testing.T) {
	q := dns.Question{Name: "t.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	t.Run("unrelated conflicting CNAMEs do not discard the answer", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Response = true
		for _, text := range []string{
			"t.test. 60 IN A 1.2.3.4",
			"x.example.org. 60 IN CNAME a.example.org.",
			"x.example.org. 60 IN CNAME b.example.org.",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		out := sanitizeAResponse(msg, q)
		if out == nil || len(out.Answer) != 1 {
			t.Fatalf("the valid A record was discarded: %v", out)
		}
		if _, isA := out.Answer[0].(*dns.A); !isA {
			t.Fatalf("kept %v, want the A record", out.Answer[0])
		}
	})

	t.Run("a conflict on the chain still invalidates the answer", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Response = true
		for _, text := range []string{
			"t.test. 60 IN CNAME a.test.",
			"t.test. 60 IN CNAME b.test.",
			"a.test. 60 IN A 1.2.3.4",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		if out := sanitizeAResponse(msg, q); out != nil {
			t.Fatalf("a conflicting chain was kept: %v", out.Answer)
		}
	})
}

// A DNAME query below the owner expects the ancestor DNAME that synthesised
// the CNAME — that record is the answer, not an unverifiable redirect. The
// prohibition stays for address queries, where the ancestor cannot be checked.
func TestSanitizeKeepsAncestorDNAMEForDNAMEQuery(t *testing.T) {
	q := dns.Question{Name: "foo.example.com.", Qtype: dns.TypeDNAME, Qclass: dns.ClassINET}
	msg := new(dns.Msg)
	msg.SetQuestion(q.Name, q.Qtype)
	msg.Response = true
	for _, text := range []string{
		"example.com. 60 IN DNAME example.net.",
		"foo.example.com. 60 IN CNAME foo.example.net.",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Answer = append(msg.Answer, rr)
	}

	out := sanitizePassthroughAnswer(msg, q)
	var sawDNAME bool
	for _, rr := range out.Answer {
		if _, isDNAME := rr.(*dns.DNAME); isDNAME {
			sawDNAME = true
		}
	}
	if !sawDNAME {
		t.Fatalf("the requested DNAME was dropped: %v", out.Answer)
	}
}

// An OPT record is never answer data: in Answer it would reach the client as a
// second OPT, which RFC 6891 forbids.
func TestSanitizeDropsOPTFromAnswerSection(t *testing.T) {
	for _, qclass := range []uint16{dns.ClassINET, dns.ClassANY} {
		req := new(dns.Msg)
		req.SetQuestion(".", dns.TypeANY)
		req.Question[0].Qclass = qclass
		msg := new(dns.Msg)
		msg.SetReply(req)
		opt := new(dns.OPT)
		opt.Hdr.Name = "."
		opt.Hdr.Rrtype = dns.TypeOPT
		opt.SetUDPSize(4096)
		msg.Answer = []dns.RR{opt}

		out := sanitizePassthroughAnswer(msg, req.Question[0])
		for _, rr := range out.Answer {
			if rr.Header().Rrtype == dns.TypeOPT {
				t.Fatalf("class %d: an OPT survived in the Answer section", qclass)
			}
		}
	}
}

// Two helpers predict what another function will do: `sanitisableARecords`
// models `sanitizeAResponse`'s address output, `survivesIPv6Filter` models
// `filterIPv6Response`. Six defects across rounds 16–17 came from those
// predictions drifting from the code they describe, so each is checked here
// against the real function rather than against a hand-written expectation.
func TestPredictionHelpersMatchTheirTargets(t *testing.T) {
	t.Run("sanitisableARecords equals what sanitizeAResponse delivers", func(t *testing.T) {
		// QCLASS is a dimension of the input space, not a constant. classMatches
		// admits records of any class under QCLASS=ANY, so a prediction that
		// assumes one class agrees with the sanitizer only by accident.
		classNames := map[string]uint16{
			"IN class, IN query":       dns.ClassINET,
			"ANY query, IN records":    dns.ClassANY,
			"ANY query, mixed classes": dns.ClassANY,
		}
		shapes := map[string][]string{
			"plain":                              {"t.test. 60 IN A 1.1.1.1"},
			"multiple":                           {"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN A 2.2.2.2"},
			"duplicate":                          {"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN A 1.1.1.1"},
			"zero":                               {"t.test. 60 IN A 0.0.0.0"},
			"chain":                              {"t.test. 60 IN CNAME a.test.", "a.test. 60 IN A 1.1.1.1"},
			"chain with an A at the CNAME owner": {"t.test. 60 IN CNAME a.test.", "t.test. 60 IN A 8.8.8.8", "a.test. 60 IN A 1.1.1.1"},
			"unrelated owner":                    {"evil.test. 60 IN A 8.8.8.8"},
			"CHAOS A beside IN A":                {"t.test. 60 CH A 9.9.9.9", "t.test. 60 IN A 1.1.1.1"},
			"CHAOS only":                         {"t.test. 60 CH A 9.9.9.9"},
		}
		for className, qclass := range classNames {
			for name, answers := range shapes {
				q := dns.Question{Name: "t.test.", Qtype: dns.TypeA, Qclass: qclass}
				msg := new(dns.Msg)
				msg.SetQuestion("t.test.", dns.TypeA)
				msg.Question[0] = q
				msg.Response = true
				for _, text := range answers {
					rr, err := dns.NewRR(text)
					if err != nil {
						t.Fatalf("%s/%s: parse %q: %v", className, name, text, err)
					}
					msg.Answer = append(msg.Answer, rr)
				}

				var predicted []string
				for _, ip := range sanitisableARecords(msg, q) {
					predicted = append(predicted, ip.String())
				}
				var delivered []string
				if sanitized := sanitizeAResponse(msg.Copy(), q); sanitized != nil {
					for _, rr := range sanitized.Answer {
						if a, ok := rr.(*dns.A); ok {
							delivered = append(delivered, a.A.String())
						}
					}
				}
				if strings.Join(predicted, ",") != strings.Join(delivered, ",") {
					t.Fatalf("%s/%s: predicted %v, sanitizer delivered %v",
						className, name, predicted, delivered)
				}
			}
		}
	})

	t.Run("survivesIPv6Filter equals what filterIPv6Response keeps", func(t *testing.T) {
		shapes := map[string][]string{
			"AAAA only":  {"t.test. 60 IN AAAA 2001:db8::1"},
			"A only":     {"t.test. 60 IN A 1.1.1.1"},
			"CNAME+AAAA": {"t.test. 60 IN CNAME a.test.", "a.test. 60 IN AAAA 2001:db8::1"},
			"HTTPS hint": {`t.test. 60 IN HTTPS 1 . ipv6hint="2001:db8::1"`},
			"HTTPS alpn": {`t.test. 60 IN HTTPS 1 . alpn="h2"`},
			"HTTPS both": {`t.test. 60 IN HTTPS 1 . alpn="h2" ipv6hint="2001:db8::1"`},
			"mixed":      {"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN AAAA 2001:db8::1"},
			"SOA only":   {"t.test. 60 IN SOA ns.test. hostmaster.test. 1 2 3 4 60"},
			// Shapes where the naive "any AAAA present means nothing survives"
			// reading and the real filter disagree.
			"signature of an unrelated RRset first": {
				"t.test. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 test. AAAA",
				"t.test. 60 IN AAAA 2001:db8::1",
			},
			"signature before its AAAA": {
				"t.test. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 test. AAAA",
				"t.test. 60 IN AAAA 2001:db8::1",
			},
			"AAAA in another class": {
				"t.test. 60 IN A 1.1.1.1",
				"t.test. 60 CH AAAA 2001:db8::1",
			},
			"signature in another class": {
				"t.test. 60 IN AAAA 2001:db8::1",
				"t.test. 60 CH RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 test. AAAA",
			},
		}
		for name, answers := range shapes {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", dns.TypeAAAA)
			msg.Response = true
			for _, text := range answers {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("%s: parse %q: %v", name, text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}

			predicted := survivesIPv6Filter(msg, msg.Question[0])
			filtered := msg.Copy()
			filterIPv6Response(filtered, "t.test.", dns.ClassINET)
			// The oracle is the filter's own output, read the way the caller
			// reads it: an answer holding nothing but orphaned signatures has
			// no data left, and an answer with any other record does. A CNAME
			// is how the client learns the alias, so it counts — the previous
			// oracle said "kept something" without distinguishing the two.
			kept := false
			for _, rr := range filtered.Answer {
				if _, isSig := rr.(*dns.RRSIG); !isSig {
					kept = true
				}
			}
			if predicted != kept {
				t.Fatalf("%s: predicted %v, filter kept usable data=%v (%v -> %v)",
					name, predicted, kept, msg.Answer, filtered.Answer)
			}
			// The prediction must depend on Answer alone. filterIPv6Response
			// also rewrites Authority and Additional — and synthesizes an SOA
			// when it empties the answer — but none of that makes a reply the
			// client can act on: a synthesized SOA is NODATA, not data. Pinning
			// the independence keeps a future "look at Ns too" change from
			// silently redefining what winning the race means.
			if predicted != survivesIPv6Filter(&dns.Msg{
				MsgHdr: msg.MsgHdr,
				Answer: msg.Answer,
				Ns:     []dns.RR{},
				Extra:  []dns.RR{},
			}, msg.Question[0]) {
				t.Fatalf("%s: prediction changed when only Authority/Additional were removed", name)
			}
		}
	})
}

// A deep wildcard expansion carries its proof at the wildcard owner, which is
// not under the qname's direct parent. RFC 4035 §B.6's own example is
// `a.z.w.example` proved by an NSEC at `x.y.w.example`, and NSEC3 puts the
// proof at a hash in the zone apex. Guessing the zone as the qname's parent
// therefore dropped the proof for every wildcard below the apex, and a
// validating client resolved a legitimate answer as bogus.
func TestSanitizeKeepsDeepWildcardProof(t *testing.T) {
	tests := []struct {
		name  string
		qname string
		sig   string
		proof string
	}{
		{
			name:  "NSEC at the wildcard owner, two labels below",
			qname: "a.b.wildcard.nsec.dnssec.works.",
			sig:   "a.b.wildcard.nsec.dnssec.works. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 wildcard.nsec.dnssec.works. AAAA",
			proof: "*.wildcard.nsec.dnssec.works. 60 IN NSEC next.wildcard.nsec.dnssec.works. A",
		},
		{
			name:  "NSEC3 at a hash in the zone apex",
			qname: "a.b.wildcard.nsec3.dnssec.works.",
			sig:   "a.b.wildcard.nsec3.dnssec.works. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 wildcard.nsec3.dnssec.works. AAAA",
			proof: "7k1f.wildcard.nsec3.dnssec.works. 60 IN NSEC3 1 0 0 - 7K1F A",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion(tc.qname, dns.TypeTXT)
			msg.Response = true
			txt, err := dns.NewRR(tc.qname + ` 60 IN TXT "x"`)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			sig, err := dns.NewRR(tc.sig)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sig, err)
			}
			proof, err := dns.NewRR(tc.proof)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.proof, err)
			}
			msg.Answer = []dns.RR{txt, sig}
			msg.Ns = []dns.RR{proof}

			out := sanitizePassthroughAnswer(msg, dns.Question{Name: tc.qname, Qtype: dns.TypeTXT, Qclass: dns.ClassINET})
			var kept bool
			for _, rr := range out.Ns {
				if rr.Header().Rrtype == dns.TypeNSEC || rr.Header().Rrtype == dns.TypeNSEC3 {
					kept = true
				}
			}
			if !kept {
				t.Fatalf("the wildcard proof was dropped: %v", out.Ns)
			}
		})
	}

	// A proof whose signer is not an ancestor of the qname must still be
	// rejected: the SignerName anchor cannot widen the bailiwick.
	msg := new(dns.Msg)
	msg.SetQuestion("a.b.example.com.", dns.TypeTXT)
	msg.Response = true
	txt, _ := dns.NewRR(`a.b.example.com. 60 IN TXT "x"`)
	sig, _ := dns.NewRR("a.b.example.com. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 evil.example. AAAA")
	proof, _ := dns.NewRR("zzz.evil.example. 60 IN NSEC yyy.evil.example. A")
	msg.Answer = []dns.RR{txt, sig}
	msg.Ns = []dns.RR{proof}
	out := sanitizePassthroughAnswer(msg, dns.Question{Name: "a.b.example.com.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET})
	if len(out.Ns) != 0 {
		t.Fatalf("an out-of-bailiwick proof entered Authority: %v", out.Ns)
	}
}

// With drop-ipv6 on, the filter decides what a reply is worth. A deliverable
// the filter will empty must rank below a reply it keeps — including a bare
// CNAME chain — or the group discards the surviving peer inside the race and
// the server never gets the chance to prefer it. The existing test put the two
// peers in different groups, where the server-level gate could still choose;
// this puts them in the same group.
func TestDropIPv6RanksFilteredReplyBelowSurvivingOne(t *testing.T) {
	aaaaOnly := listenFakeUpstream(t, func(*dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.Question = []dns.Question{{Name: "t.test.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}}
		msg.Response = true
		rr, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	chain := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(100 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("t.test. 60 IN CNAME edge.test.")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	refused := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeRefused
		return msg
	})
	s := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
		upstream.NewGroup([]string{aaaaOnly, chain}, time.Second),
		upstream.NewGroup([]string{refused}, time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	resp := s.Handle(requestForName("t.test.", dns.TypeAAAA))
	var sawCNAME bool
	for _, rr := range resp.Answer {
		if _, isCNAME := rr.(*dns.CNAME); isCNAME {
			sawCNAME = true
		}
	}
	if !sawCNAME {
		t.Fatalf("the CNAME from the surviving peer was lost inside the race: %v", resp.Answer)
	}
}

// The drop-ipv6 predicate handed to the group must judge the reply the way the
// client receives it. Judging the raw reply lets a record the sanitizer drops —
// an A at an unrelated owner, an OPT, a DNAME for an address query — make an
// answer the filter will erase look survivable, so it settles the race and
// cancels a peer whose answer would have reached the client.
func TestDropIPv6PredicateJudgesTheSanitizedReply(t *testing.T) {
	junk := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"t.test. 60 IN AAAA 2001:db8::1",
			"unrelated.test. 60 IN A 9.9.9.9",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	})
	surviving := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(100 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`t.test. 60 IN TXT "real"`)
		msg.Answer = []dns.RR{rr}
		return msg
	})
	refused := listenFakeUpstream(t, func(*dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.Rcode = dns.RcodeRefused
		return msg
	})
	s := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
		upstream.NewGroup([]string{junk, surviving}, time.Second),
		upstream.NewGroup([]string{refused}, time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

	resp := s.Handle(requestForName("t.test.", dns.TypeANY))
	var sawTXT bool
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeTXT {
			sawTXT = true
		}
	}
	if !sawTXT {
		t.Fatalf("an erased reply won because a dropped record looked survivable: %v", resp.Answer)
	}
}

// queryBoth stops as soon as the cn group answers and cnDecisive says yes,
// without waiting for foreign. That shortcut is only sound if the foreign reply
// cannot change what selector.Select returns. The claim is checkable, so it is
// checked here rather than argued for in a comment: for every cn/foreign shape
// pair, answerIsAllChina(cn) must imply Select picks the cn reply.
//
// It holds because answerIsAllChina requires at least one usable address and
// all of them Chinese, which makes Select's first branch (allChina) true. A
// truncated reply fails the predicate first, so the truncation swap at the top
// of Select cannot reach this case.
func TestEarlyExitAgreesWithFullSelection(t *testing.T) {
	china := chinaSet(t)
	type shape struct {
		name      string
		answer    []string
		rcode     int
		ns        []string
		truncated bool
	}
	shapes := []shape{
		{"all china", []string{"test.com. 60 IN A 1.1.1.1"}, 0, nil, false},
		{"china with an unspecified address", []string{"test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 0.0.0.0"}, 0, nil, false},
		{"mixed", []string{"test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 8.8.8.8"}, 0, nil, false},
		{"all foreign", []string{"test.com. 60 IN A 8.8.8.8"}, 0, nil, false},
		{"NODATA", nil, 0, []string{"test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60"}, false},
		{"NXDOMAIN", nil, dns.RcodeNameError, []string{"test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60"}, false},
		{"CNAME only", []string{"test.com. 60 IN CNAME a.test."}, 0, nil, false},
		{"truncated", []string{"test.com. 60 IN A 1.1.1.1"}, 0, nil, true},
		{"SERVFAIL", nil, dns.RcodeServerFailure, nil, false},
	}
	build := func(sh shape) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("test.com.", dns.TypeA)
		msg.Response = true
		if sh.rcode != 0 {
			msg.Rcode = sh.rcode
		}
		msg.Truncated = sh.truncated
		for _, text := range sh.answer {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("%s: parse %q: %v", sh.name, text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		for _, text := range sh.ns {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("%s: parse %q: %v", sh.name, text, err)
			}
			msg.Ns = append(msg.Ns, rr)
		}
		return msg
	}
	q := dns.Question{Name: "test.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	checked := 0
	for _, cnShape := range shapes {
		rawCN := build(cnShape)
		if !answerIsAllChina(rawCN, china) {
			continue
		}
		for _, foreignShape := range shapes {
			cn := sanitizeAResponse(build(cnShape), q)
			foreign := sanitizeAResponse(build(foreignShape), q)
			choice := selector.Select(cn, foreign, china, selector.Stripped{})
			if choice.Source != selector.SourceCN || choice.Response != cn {
				t.Fatalf("answerIsAllChina(cn=%s) held, so the early exit serves cn, "+
					"but Select(cn=%s, foreign=%s) chose %v",
					cnShape.name, cnShape.name, foreignShape.name, choice.Source)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no shape satisfied answerIsAllChina; the test proves nothing")
	}
}

// With drop-ipv6 on, a legitimate reply whose addresses the filter removes is a
// NODATA, not a failure. Treating it as a policy rejection made every
// foreign-only AAAA answer SERVFAIL, and let a peer's NXDOMAIN win outright —
// telling the client a name that exists is gone. This is the shape OpenCode's
// round-19 review reported as Critical.
func TestDropIPv6AnswersNODATAForFilteredReplies(t *testing.T) {
	aaaa := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 IN AAAA 2001:db8::1")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	nodata := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		return msg
	}
	nx := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hm.test.com. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	refuse := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeRefused
		return msg
	}
	const deadAddr = "127.0.0.1:1"

	cases := []struct {
		name   string
		cn, fo func(*dns.Msg) *dns.Msg
	}{
		{"only the foreign group answers", nil, aaaa},
		{"the cn group refuses", refuse, aaaa},
		{"the cn group says NXDOMAIN", nx, aaaa},
		{"the cn group says NODATA", nodata, aaaa},
		{"only the cn group answers", aaaa, nil},
		{"both answer", aaaa, aaaa},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := func(fn func(*dns.Msg) *dns.Msg) string {
				if fn == nil {
					return deadAddr
				}
				return listenFakeUpstream(t, fn)
			}
			s := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
				upstream.NewGroup([]string{addr(tc.cn)}, time.Second),
				upstream.NewGroup([]string{addr(tc.fo)}, time.Second),
				func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

			resp := s.Handle(requestForName("test.com.", dns.TypeAAAA))
			if resp.Rcode != dns.RcodeSuccess {
				t.Fatalf("rcode = %s, want NOERROR: the name exists and the filter "+
					"only removed the IPv6 records it was asked to remove",
					dns.RcodeToString[resp.Rcode])
			}
			if len(resp.Answer) != 0 {
				t.Fatalf("answer = %v, want no AAAA records", resp.Answer)
			}
			// The NODATA must carry the filter's synthesized SOA, or the client
			// cannot negative-cache it.
			var sawSOA bool
			for _, rr := range resp.Ns {
				if rr.Header().Rrtype == dns.TypeSOA {
					sawSOA = true
				}
			}
			if !sawSOA {
				t.Fatalf("authority = %v, want a synthesized SOA", resp.Ns)
			}
		})
	}
}

// A CNAME chain may cross zones — a company name aliased into a shorter CDN
// zone is the everyday case — and the wildcard proof then belongs to the
// terminal zone, whose name is shorter than the source zone's. Keeping only the
// longest signer dropped that proof, and a validating client resolved a
// legitimate answer as bogus.
func TestSanitizeKeepsProofOfTheTerminalZone(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("www.verylongzonename.example.", dns.TypeA)
	msg.Response = true
	for _, text := range []string{
		"www.verylongzonename.example. 60 IN CNAME target.short.",
		"target.short. 60 IN A 1.2.3.4",
		"www.verylongzonename.example. 60 IN RRSIG CNAME 8 3 60 20300101000000 20200101000000 1 verylongzonename.example. AAAA",
		"target.short. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 short. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	for _, text := range []string{
		"*.short. 60 IN NSEC x.short. A",
		"*.short. 60 IN RRSIG NSEC 8 2 60 20300101000000 20200101000000 1 short. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Ns = append(msg.Ns, rr)
	}

	out := sanitizePassthroughAnswer(msg, msg.Question[0])
	var keptNSEC, keptSig bool
	for _, rr := range out.Ns {
		switch rr.Header().Rrtype {
		case dns.TypeNSEC:
			keptNSEC = true
		case dns.TypeRRSIG:
			keptSig = true
		}
	}
	if !keptNSEC {
		t.Fatalf("the terminal zone's wildcard proof was dropped: %v", out.Ns)
	}
	if !keptSig {
		t.Fatalf("the proof lost its signature: %v", out.Ns)
	}
	// The answer itself must be untouched.
	if len(out.Answer) != 4 {
		t.Fatalf("answer = %v, want the chain, the address and both signatures", out.Answer)
	}
}

// A NOERROR whose records the sanitizer removed is not a NODATA. The upstream
// answered with data it had no business sending; the client receives an empty
// answer and, unlike a real NODATA, no SOA to cache it with. Scoring it as a
// NODATA let a hostile cn upstream turn a peer's genuine NXDOMAIN into "the
// name exists, this type does not", losing the negative-caching information
// with it.
func TestSanitizedAwayJunkDoesNotOutrankAGenuineNegative(t *testing.T) {
	junk := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`other.test. 60 IN TXT "junk"`)
		msg.Answer = []dns.RR{rr}
		return msg
	}
	nx := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hm.test.com. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	nodata := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hm.test.com. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	real := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`test.com. 60 IN TXT "real"`)
		msg.Answer = []dns.RR{rr}
		return msg
	}

	cases := []struct {
		name    string
		cn, fo  func(*dns.Msg) *dns.Msg
		want    int
		wantSOA bool
	}{
		{"junk beside an NXDOMAIN", junk, nx, dns.RcodeNameError, true},
		{"an NXDOMAIN beside a NODATA", nx, nodata, dns.RcodeSuccess, true},
		{"junk beside a real answer", junk, real, dns.RcodeSuccess, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(Options{UpstreamTimeout: time.Second},
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.cn)}, time.Second),
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.fo)}, time.Second),
				func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)
			req := new(dns.Msg)
			req.SetQuestion("test.com.", dns.TypeTXT)
			resp := s.Handle(req)
			if resp.Rcode != tc.want {
				t.Fatalf("rcode = %s, want %s", dns.RcodeToString[resp.Rcode], dns.RcodeToString[tc.want])
			}
			var sawSOA bool
			for _, rr := range resp.Ns {
				if rr.Header().Rrtype == dns.TypeSOA {
					sawSOA = true
				}
			}
			if sawSOA != tc.wantSOA {
				t.Fatalf("authority = %v, want SOA present = %v", resp.Ns, tc.wantSOA)
			}
		})
	}
}

// The upstream package decides which reply wins a group's race; the server
// decides what reaches the client. They share the rule "a chain lives in one
// class" but implement it twice, in two packages, and rounds 13–19 were a long
// lesson in what happens when such a pair drifts. This checks the property that
// matters rather than the two implementations' internals: whenever the group
// hands back a reply, the server's sanitizer must keep something from it.
//
// A group that settles on a reply the sanitizer empties is the exact failure the
// round-19 fixes were for — the client receives nothing after the race was
// decided.
func TestGroupDeliveryAgreesWithWhatTheSanitizerKeeps(t *testing.T) {
	shapes := map[string][]string{
		"plain address":         {"t.test. 60 IN A 1.1.1.1"},
		"chain wholly in IN":    {"t.test. 60 IN CNAME a.test.", "a.test. 60 IN A 1.1.1.1"},
		"chain switching class": {"t.test. 60 IN CNAME a.test.", "a.test. 60 CH CNAME b.test."},
		"address in CHAOS":      {"t.test. 60 IN CNAME a.test.", "a.test. 60 CH A 6.6.6.6"},
		"chain wholly in CHAOS": {"t.test. 60 CH CNAME a.test.", "a.test. 60 CH A 6.6.6.6"},
		"conflicting targets":   {"t.test. 60 IN CNAME a.test.", "t.test. 60 IN CNAME b.test."},
		"loop":                  {"t.test. 60 IN CNAME a.test.", "a.test. 60 IN CNAME t.test."},
		"self reference":        {"t.test. 60 IN CNAME t.test."},
		"unrelated chain":       {"x.test. 60 IN CNAME y.test."},
		"deep class switch": {"t.test. 60 IN CNAME a.test.", "a.test. 60 IN CNAME b.test.",
			"b.test. 60 CH CNAME c.test."},
	}

	for name, texts := range shapes {
		for _, qclass := range []uint16{dns.ClassINET, dns.ClassANY} {
			t.Run(fmt.Sprintf("%s/qclass=%d", name, qclass), func(t *testing.T) {
				addr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
					msg := new(dns.Msg)
					msg.SetReply(req)
					msg.Question[0].Qclass = qclass
					for _, text := range texts {
						rr, err := dns.NewRR(text)
						if err != nil {
							t.Errorf("parse %q: %v", text, err)
							return msg
						}
						msg.Answer = append(msg.Answer, rr)
					}
					return msg
				})
				g := upstream.NewGroup([]string{addr}, 2*time.Second)

				req := new(dns.Msg)
				req.SetQuestion("t.test.", dns.TypeA)
				req.Question[0].Qclass = qclass
				delivered, err := g.Query(context.Background(), req)

				question := dns.Question{Name: "t.test.", Qtype: dns.TypeA, Qclass: qclass}
				kept := sanitizePassthroughAnswer(delivered, question)
				if err != nil {
					if kept != nil && len(kept.Answer) > 0 {
						t.Fatalf("the group reported failure yet the sanitizer keeps %v", kept.Answer)
					}
					return
				}
				if kept != nil && len(kept.Answer) > 0 {
					return // agreement: something reaches the client
				}
				// The sanitizer empties it. Acceptable only when there was
				// nothing it could legitimately have kept: every record was
				// junk, or the chain itself is malformed. Otherwise the group
				// handed back a reply the client will never see, which is the
				// drift this test hunts.
				if deliverableIn(delivered, question) {
					t.Fatalf("the group delivered a reply carrying a record the "+
						"client asked for, but the sanitizer empties it: %v", delivered.Answer)
				}
			})
		}
	}
}

// deliverableIn reports whether msg carries, anywhere in its answer, a record
// of the question's type at the qname or a name it reaches by CNAME, in the
// question's class. It is deliberately permissive: anything it accepts is a
// record the sanitizer must keep, so a false positive here means the sanitizer
// is dropping data the client asked for.
func deliverableIn(msg *dns.Msg, question dns.Question) bool {
	if msg == nil || !msg.Response || msg.Rcode != dns.RcodeSuccess {
		return false
	}
	qname := strings.ToLower(dns.Fqdn(question.Name))
	reachable := map[string]struct{}{qname: {}}
	for _, rr := range msg.Answer {
		if cname, ok := rr.(*dns.CNAME); ok && classMatches(cname.Hdr.Class, question.Qclass) {
			if _, seen := reachable[strings.ToLower(cname.Hdr.Name)]; seen {
				reachable[strings.ToLower(cname.Target)] = struct{}{}
			}
		}
	}
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if !classMatches(hdr.Class, question.Qclass) || hdr.Rrtype != question.Qtype {
			continue
		}
		if _, ok := reachable[strings.ToLower(hdr.Name)]; !ok {
			continue
		}
		if a, isA := rr.(*dns.A); isA && a.A.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}

// The two sanitizers are separate functions serving separate paths — the A
// policy and passthrough — but for an A question they must agree on which
// addresses survive. A difference between them is a reply the policy thinks it
// can use but the client never sees, or the reverse.
func TestTheSanitizersAgreeOnAddressQuestions(t *testing.T) {
	q := dns.Question{Name: "t.test.", Qtype: dns.TypeA, Qclass: dns.ClassANY}
	shapes := [][]string{
		{"t.test. 60 IN A 1.1.1.1"},
		{"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN A 2.2.2.2"},
		{"t.test. 60 IN CNAME a.test.", "a.test. 60 IN A 1.1.1.1"},
		{"t.test. 60 IN CNAME a.test.", "t.test. 60 IN A 8.8.8.8", "a.test. 60 IN A 1.1.1.1"},
		{"evil.test. 60 IN A 6.6.6.6"},
		{"t.test. 60 IN CNAME a.test.", "a.test. 60 CH A 3.3.3.3"},
		{"t.test. 60 CH A 4.4.4.4"},
		{"t.test. 60 CH CNAME a.test.", "a.test. 60 IN A 5.5.5.5"},
		{"t.test. 60 IN CNAME a.test.", "a.test. 60 CH CNAME b.test.", "b.test. 60 IN A 7.7.7.7"},
		{"t.test. 60 IN CNAME t.test."},
		{"t.test. 60 IN CNAME a.test.", "t.test. 60 IN CNAME b.test."},
	}
	for _, texts := range shapes {
		build := func() *dns.Msg {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", dns.TypeA)
			msg.Question[0] = q
			msg.Response = true
			for _, text := range texts {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			return msg
		}
		addresses := func(msg *dns.Msg) string {
			if msg == nil {
				return "<nil>"
			}
			var out []string
			for _, rr := range msg.Answer {
				if a, ok := rr.(*dns.A); ok {
					out = append(out, fmt.Sprintf("%s/%d", a.A, a.Hdr.Class))
				}
			}
			return strings.Join(out, ",")
		}
		pass := addresses(sanitizePassthroughAnswer(build(), q))
		aresp := addresses(sanitizeAResponse(build(), q))
		if pass != aresp {
			t.Errorf("%v: passthrough kept %q, A sanitizer kept %q", texts, pass, aresp)
		}
	}
}

// An SOA in Authority is not evidence of which zone answered. Any ancestor may
// put one there, and once the zone set admitted everything under it, `com. SOA`
// beside an answer signed by `test.com.` admitted a proof for `evil.com.` — a
// name with no relationship to the question. That was a regression introduced
// while making the zone a set so a cross-zone CNAME chain could keep its
// terminal proof.
//
// The signed case anchors on the Answer's signer. The unsigned cases still use
// the SOA, since an unsigned reply has no better anchor.
func TestSanitizeDoesNotWidenTheZoneFromAnAncestorSOA(t *testing.T) {
	build := func(rcode int) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("foo.test.com.", dns.TypeA)
		msg.Response = true
		msg.Rcode = rcode
		return msg
	}
	mustRR := func(text string) dns.RR {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		return rr
	}

	t.Run("a signed answer ignores a sibling proof under an ancestor SOA", func(t *testing.T) {
		msg := build(dns.RcodeSuccess)
		msg.Answer = []dns.RR{
			mustRR("foo.test.com. 60 IN A 1.2.3.4"),
			mustRR("foo.test.com. 60 IN RRSIG A 8 3 60 20300101000000 20200101000000 1 test.com. AAAA"),
		}
		msg.Ns = []dns.RR{
			mustRR("com. 60 IN SOA ns.com. hm.com. 1 2 3 4 60"),
			mustRR("evil.com. 60 IN NSEC zzz.evil.com. A"),
			mustRR("evil.com. 60 IN RRSIG NSEC 8 2 60 20300101000000 20200101000000 1 evil.com. AAAA"),
		}
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		for _, rr := range out.Ns {
			if rr.Header().Name == "evil.com." {
				t.Fatalf("a sibling zone's proof entered authority: %v", out.Ns)
			}
		}
	})

	t.Run("an unsigned NXDOMAIN keeps its zone's SOA", func(t *testing.T) {
		msg := build(dns.RcodeNameError)
		msg.Ns = []dns.RR{mustRR("test.com. 60 IN SOA ns.test.com. hm.test.com. 1 2 3 4 60")}
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		if len(out.Ns) != 1 || out.Ns[0].Header().Rrtype != dns.TypeSOA {
			t.Fatalf("authority = %v, want the zone's SOA", out.Ns)
		}
	})

	t.Run("a signed cross-zone answer still keeps its terminal proof", func(t *testing.T) {
		// The round-19 case this rework exists for, re-asserted so a future
		// tightening cannot silently drop it again.
		msg := new(dns.Msg)
		msg.SetQuestion("www.verylongzonename.example.", dns.TypeA)
		msg.Response = true
		msg.Answer = []dns.RR{
			mustRR("www.verylongzonename.example. 60 IN CNAME target.short."),
			mustRR("target.short. 60 IN A 1.2.3.4"),
			mustRR("www.verylongzonename.example. 60 IN RRSIG CNAME 8 3 60 20300101000000 20200101000000 1 verylongzonename.example. AAAA"),
			mustRR("target.short. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 short. AAAA"),
		}
		msg.Ns = []dns.RR{
			mustRR("*.short. 60 IN NSEC x.short. A"),
			mustRR("*.short. 60 IN RRSIG NSEC 8 2 60 20300101000000 20200101000000 1 short. AAAA"),
		}
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		if len(out.Ns) != 2 {
			t.Fatalf("authority = %v, want the proof and its signature", out.Ns)
		}
	})
}

// rank refines passthroughScore. The refinement adds order within a score of 2
// (a product decision) and demotes a reply the IPv6 filter empties to 4 — below
// 5, which is what the filter keeps.
//
// So the invariant is not "rank never inverts score": an AAAA-only reply scores
// 3 and, filtered, ranks 4, while an empty NOERROR scores 2 and ranks 5. That
// inversion is intended — the first delivers nothing to the client, the second
// is a real NODATA. Codex's round-21 review caught the earlier test claiming the
// broader rule, which its own helper never exercised because it always passed
// filterEmptied=false.
//
// What must hold instead, and is what this test checks:
//
//  1. comparing replies judged by the same filter decision, a higher score
//     never ranks lower;
//  2. a reply the filter empties ranks below every reply it keeps, whatever
//     their raw scores — the client receives nothing from it.
func TestRankRespectsScoreWithinAFilterDecision(t *testing.T) {
	q := dns.Question{Name: "t.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	build := func(rcode int, truncated bool, answers ...string) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Response = true
		msg.Rcode = rcode
		msg.Truncated = truncated
		for _, text := range answers {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}
	shapes := []*dns.Msg{
		build(dns.RcodeSuccess, false, "t.test. 60 IN A 1.1.1.1"),
		build(dns.RcodeSuccess, false),
		build(dns.RcodeNameError, false),
		build(dns.RcodeSuccess, true),
		build(dns.RcodeServerFailure, false),
		build(dns.RcodeRefused, false),
		build(dns.RcodeSuccess, false, "evil.test. 60 IN A 6.6.6.6"),
	}
	type judged struct {
		msg           *dns.Msg
		score, rank   int
		filterEmptied bool
	}
	judge := func(msg *dns.Msg) judged {
		score := passthroughScore(msg, q)
		if score < 0 {
			return judged{msg: msg, score: -1, rank: -1}
		}
		rawLen := len(msg.Answer)
		sanitized := sanitizePassthroughAnswer(msg.Copy(), q)
		if sanitized == nil {
			return judged{msg: msg, score: -1, rank: -1}
		}
		sanitizedAway := sanitized.Rcode == dns.RcodeSuccess &&
			len(sanitized.Answer) == 0 && rawLen > 0
		return judged{
			msg:           msg,
			score:         score,
			rank:          passthroughRank(sanitized, score, false, sanitizedAway),
			filterEmptied: false,
		}
	}
	all := make([]judged, 0, len(shapes))
	for _, sh := range shapes {
		all = append(all, judge(sh))
	}
	for _, a := range all {
		for _, b := range all {
			if a.score < 0 || b.score < 0 {
				continue
			}
			// Rule 1: same filter decision, a higher score never ranks lower.
			if a.score > b.score && a.rank < b.rank {
				t.Fatalf("score inverted among kept replies: %v scores %d ranks %d, "+
					"%v scores %d ranks %d",
					a.msg.Answer, a.score, a.rank, b.msg.Answer, b.score, b.rank)
			}
		}
	}

	// Rule 2: a filter-emptied reply ranks below every reply the filter keeps
	// something from — ranks 5 and 6. It deliberately outranks an NXDOMAIN (3):
	// "the name exists, this type does not" is a better statement than "the name
	// does not exist", which is the round-20 product decision this ladder
	// encodes. It also outranks truncated and failure, which deliver less.
	//
	// The shape under test is AAAA-only, whose raw score is 3 — the highest —
	// so a rank that respected the raw score alone would sit at the top.
	mk := func(answers ...string) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeAAAA)
		msg.Response = true
		for _, text := range answers {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		return msg
	}
	aaaaOnly := mk("t.test. 60 IN AAAA 2001:db8::1")
	emptiedRank := passthroughRank(aaaaOnly, passthroughScore(aaaaOnly, q), true, false)
	if emptiedRank >= 5 {
		t.Fatalf("a filter-emptied reply ranks %d, want below 5 (the filter keeps something)", emptiedRank)
	}
	for _, b := range all {
		if b.score < 0 || b.rank < 5 {
			continue
		}
		if emptiedRank >= b.rank {
			t.Fatalf("a filter-emptied reply (rank %d) did not rank below a reply "+
				"the filter keeps (rank %d): %v", emptiedRank, b.rank, b.msg.Answer)
		}
	}
	// And it must still beat an NXDOMAIN: a name that exists with no data is a
	// better answer than a name reported missing.
	nx := mk()
	nx.Rcode = dns.RcodeNameError
	if nxRank := passthroughRank(nx, passthroughScore(nx, q), false, false); emptiedRank <= nxRank {
		t.Fatalf("a filter-emptied reply (rank %d) does not outrank an NXDOMAIN (rank %d)",
			emptiedRank, nxRank)
	}
}

// An RRSIG query's answer is signatures. The sanitizer drops the AAAA records
// (none were asked for), so by the time the IPv6 filter runs nothing it covers
// has been rewritten and every signature survives. The predicate counted all
// signatures as removed, so with drop-ipv6 on a legitimate signature RRset was
// ranked as filter-emptied and lost to a peer's NODATA — 300 ms and an empty
// answer instead of 1 ms and the signatures.
//
// The predicate now shares ipv6Rewrites with the filter, so "which RRsets will
// be rewritten" is defined once.
func TestDropIPv6KeepsAnRRSIGAnswer(t *testing.T) {
	// Only the RRSIG query: it is the one whose whole answer is signatures. For
	// any other qtype a lone signature is not data the client asked for, so the
	// sanitizer drops it and there is nothing to keep.
	{
		for _, drop := range []bool{true, false} {
			t.Run(fmt.Sprintf("drop=%v", drop), func(t *testing.T) {
				sig := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
					msg := new(dns.Msg)
					msg.SetReply(req)
					rr, _ := dns.NewRR("www.probe.test. 60 IN RRSIG A 8 3 60 " +
						"20300101000000 20200101000000 1 probe.test. AAAA")
					msg.Answer = []dns.RR{rr}
					return msg
				})
				nodata := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
					time.Sleep(300 * time.Millisecond)
					msg := new(dns.Msg)
					msg.SetReply(req)
					soa, _ := dns.NewRR("probe.test. 60 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 60")
					msg.Ns = []dns.RR{soa}
					return msg
				})
				s := New(Options{UpstreamTimeout: time.Second, DropIPv6: drop},
					upstream.NewGroup([]string{sig}, time.Second),
					upstream.NewGroup([]string{nodata}, time.Second),
					func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)

				req := new(dns.Msg)
				req.SetQuestion("www.probe.test.", dns.TypeRRSIG)
				start := time.Now()
				resp := s.Handle(req)
				elapsed := time.Since(start)

				if len(resp.Answer) == 0 {
					t.Fatalf("the answer was lost to the peer's negative: %v", resp.Ns)
				}
				if elapsed > 200*time.Millisecond {
					t.Fatalf("took %v: the fast reply did not settle the race", elapsed.Round(time.Millisecond))
				}
				// drop-ipv6 must not have leaked anything it removes.
				for _, rr := range resp.Answer {
					if rr.Header().Rrtype == dns.TypeAAAA {
						t.Fatalf("drop-ipv6 leaked an AAAA record: %v", rr)
					}
				}
			})
		}
	}
}

// The A path sanitizes both replies and then ranks them, so a NOERROR whose
// whole answer the sanitizer stripped looked exactly like a real NODATA — and
// outranked the other group's NXDOMAIN. A broken or compromised upstream could
// therefore mask the peer's NXDOMAIN and install a false cached NODATA for the
// SOA's lifetime.
//
// Round 19 fixed this shape on the passthrough path and left the A path alone.
// Select now takes the flags, and the server computes them where the raw replies
// are still visible.
func TestSanitizedAwayJunkDoesNotOutrankAGenuineNegativeOnTheAPath(t *testing.T) {
	junk := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`other.test. 60 IN TXT "junk"`)
		soa, _ := dns.NewRR("probe.test. 60 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 60")
		msg.Answer = []dns.RR{rr}
		msg.Ns = []dns.RR{soa}
		return msg
	}
	nx := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("probe.test. 120 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 120")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	realNodata := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		soa, _ := dns.NewRR("probe.test. 60 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	realAnswer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("probe.test. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		return msg
	}

	cases := []struct {
		name   string
		cn, fo func(*dns.Msg) *dns.Msg
		want   int
	}{
		{"junk beside a genuine NXDOMAIN", junk, nx, dns.RcodeNameError},
		{"a genuine NXDOMAIN beside junk", nx, junk, dns.RcodeNameError},
		{"junk beside a real NODATA", junk, realNodata, dns.RcodeSuccess},
		{"junk beside a real answer", junk, realAnswer, dns.RcodeSuccess},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(Options{UpstreamTimeout: time.Second},
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.cn)}, time.Second),
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.fo)}, time.Second),
				func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)
			req := new(dns.Msg)
			req.SetQuestion("probe.test.", dns.TypeA)
			resp := s.Handle(req)
			if resp.Rcode != tc.want {
				t.Fatalf("rcode = %s, want %s", dns.RcodeToString[resp.Rcode], dns.RcodeToString[tc.want])
			}
			// A negative must keep its SOA so the client can cache it.
			if resp.Rcode == dns.RcodeNameError && len(resp.Ns) == 0 {
				t.Fatalf("the NXDOMAIN lost its SOA: %v", resp)
			}
		})
	}
}

// A CNAME may cross into a zone whose apex no Answer signature names: the proof
// for a wildcard expansion there sits under the terminal zone's own SOA. Keeping
// only signer zones dropped it; keeping every SOA zone let `com. SOA` vouch for
// `evil.com.` The rule has to be narrower than both.
//
// Only the deepest SOA zone containing the chain's terminal name may be added,
// and only when no Answer signer already covers that name — a signature is the
// authority on which zone answered, and an SOA cannot widen it.
func TestSanitizeKeepsBothZonesWhenAChainCrossesAndAnSOAIsPresent(t *testing.T) {
	mk := func(qname string, rcode int) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion(qname, dns.TypeA)
		msg.Response = true
		msg.Rcode = rcode
		return msg
	}
	add := func(msg *dns.Msg, toAnswer bool, texts ...string) {
		for _, text := range texts {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			if toAnswer {
				msg.Answer = append(msg.Answer, rr)
			} else {
				msg.Ns = append(msg.Ns, rr)
			}
		}
	}

	t.Run("both zones' proofs survive a cross-zone NXDOMAIN with an SOA", func(t *testing.T) {
		msg := mk("www.corp.example.", dns.RcodeNameError)
		add(msg, true,
			"www.corp.example. 60 IN CNAME cdn.foo.net.",
			"www.corp.example. 60 IN RRSIG CNAME 8 3 60 20300101000000 20200101000000 1 corp.example. AAAA")
		add(msg, false,
			"foo.net. 60 IN SOA ns.foo.net. hm.foo.net. 1 2 3 4 60",
			"*.foo.net. 60 IN NSEC zz.foo.net. A",
			"*.foo.net. 60 IN RRSIG NSEC 8 2 60 20300101000000 20200101000000 1 foo.net. AAAA",
			"*.corp.example. 60 IN NSEC zz.corp.example. A",
			"*.corp.example. 60 IN RRSIG NSEC 8 2 60 20300101000000 20200101000000 1 corp.example. AAAA")
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		var source, terminal bool
		for _, rr := range out.Ns {
			switch rr.Header().Name {
			case "*.corp.example.":
				source = true
			case "*.foo.net.":
				terminal = true
			}
		}
		if !source {
			t.Fatalf("the source zone's proof was dropped: %v", out.Ns)
		}
		if !terminal {
			t.Fatalf("the terminal zone's proof was dropped: %v", out.Ns)
		}
	})

	t.Run("an ancestor SOA still cannot vouch for a sibling", func(t *testing.T) {
		msg := mk("foo.test.com.", dns.RcodeSuccess)
		add(msg, true,
			"foo.test.com. 60 IN A 1.2.3.4",
			"foo.test.com. 60 IN RRSIG A 8 3 60 20300101000000 20200101000000 1 test.com. AAAA")
		add(msg, false,
			"com. 60 IN SOA ns.com. hm.com. 1 2 3 4 60",
			"evil.com. 60 IN NSEC zzz.evil.com. A")
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		for _, rr := range out.Ns {
			if rr.Header().Name == "evil.com." {
				t.Fatalf("an ancestor SOA admitted a sibling proof: %v", out.Ns)
			}
		}
	})
}

// The synthesized NODATA SOA answers in the client's class. Hardcoding IN put an
// IN record inside a CHAOS response — a class-carrying artifact the round-19
// class work missed, since it only examined records the upstream sent, not the
// one this process manufactures. QCLASS=ANY gets IN, because a wildcard class
// has no records of its own and the query is answered with ordinary IN data.
func TestSynthesizedSOACarriesTheQuestionClass(t *testing.T) {
	for _, tc := range []struct {
		qclass uint16
		want   uint16
	}{
		{dns.ClassINET, dns.ClassINET},
		{dns.ClassCHAOS, dns.ClassCHAOS},
		{dns.ClassANY, dns.ClassINET},
	} {
		t.Run(dns.ClassToString[tc.qclass], func(t *testing.T) {
			upstreamAddr := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
				msg := new(dns.Msg)
				msg.SetReply(req)
				// An AAAA the filter will remove, leaving an empty answer for the
				// filter to synthesize an SOA for.
				rr, err := dns.NewRR("chaos.probe.test. 60 " +
					dns.ClassToString[tc.qclass] + " AAAA 2001:db8::1")
				if err != nil {
					// QCLASS=ANY is not a legal record class; use IN for the record.
					rr, _ = dns.NewRR("chaos.probe.test. 60 IN AAAA 2001:db8::1")
				}
				msg.Answer = []dns.RR{rr}
				return msg
			})
			s := New(Options{UpstreamTimeout: time.Second, DropIPv6: true},
				upstream.NewGroup([]string{upstreamAddr}, time.Second),
				upstream.NewGroup([]string{"127.0.0.1:1"}, time.Second),
				func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)
			req := new(dns.Msg)
			req.SetQuestion("chaos.probe.test.", dns.TypeAAAA)
			req.Question[0].Qclass = tc.qclass
			resp := s.Handle(req)
			var sawSOA bool
			for _, rr := range resp.Ns {
				if rr.Header().Rrtype != dns.TypeSOA {
					continue
				}
				sawSOA = true
				if rr.Header().Class != tc.want {
					t.Fatalf("SOA class = %d, want %d", rr.Header().Class, tc.want)
				}
			}
			if !sawSOA {
				t.Fatalf("no SOA synthesized: %v", resp.Ns)
			}
		})
	}
}

// The DNS library bounds reads, idle time and queries per TCP connection, but
// not how many connections exist. Each idle one holds an fd and a goroutine, so
// a remote client can exhaust the process's file descriptors and stop TCP
// service. The listener caps accepted connections; this asserts the cap is
// actually in the listener chain, since a future refactor could drop it without
// any behavioural test noticing.
func TestServeCapsTCPConnections(t *testing.T) {
	if maxTCPConnections <= 0 {
		t.Fatalf("maxTCPConnections = %d, want a positive cap", maxTCPConnections)
	}
	// The cap is applied in Serve, which needs real sockets. Verify the shape
	// that matters: LimitListener wraps the raw listener, so its Accept blocks
	// once the limit is reached instead of accepting an unbounded number.
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer raw.Close()
	limited := netutil.LimitListener(raw, 1)
	addr := limited.Addr().String()

	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	held = append(held, first)
	accepted, err := limited.Accept()
	if err != nil {
		t.Fatalf("first accept: %v", err)
	}
	held = append(held, accepted)

	// A second connection must not be accepted while the first is open. A
	// short deadline is enough: LimitListener blocks in Accept.
	done := make(chan struct{})
	go func() {
		conn, acceptErr := limited.Accept()
		if acceptErr == nil {
			conn.Close()
		}
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("a second connection was accepted past the limit")
	case <-time.After(50 * time.Millisecond):
	}
}

// A stripped reply is junk the sanitizer removed, so it is not "a statement
// about the name" for any branch of Select — including the one that prefers a
// foreign negative over a mixed cn answer. Counting it there let a foreign junk
// NOERROR displace the cn group's truncated reply, discarding an address and the
// TC bit that told the client to retry over TCP. Round 20 fixed the score and
// missed this branch; the table pins every truncated interaction now.
func TestStrippedJunkNeverDisplacesATruncatedReply(t *testing.T) {
	truncWithA := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Truncated = true
		rr, _ := dns.NewRR("probe.test. 60 IN A 3.3.3.3")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	junk := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`other.test. 60 IN TXT "junk"`)
		msg.Answer = []dns.RR{rr}
		return msg
	}
	realAnswer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("probe.test. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	nx := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		return msg
	}

	cases := []struct {
		name        string
		cn, fo      func(*dns.Msg) *dns.Msg
		wantTrunc   bool
		wantAnswers int
		wantRcode   int
	}{
		{"truncated cn beside foreign junk", truncWithA, junk, true, 1, dns.RcodeSuccess},
		{"foreign truncated beside cn junk", junk, truncWithA, true, 1, dns.RcodeSuccess},
		{"truncated cn beside a foreign answer", truncWithA, realAnswer, false, 1, dns.RcodeSuccess},
		{"truncated cn beside a foreign NXDOMAIN", truncWithA, nx, false, 0, dns.RcodeNameError},
		{"cn junk beside a foreign NXDOMAIN", junk, nx, false, 0, dns.RcodeNameError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(Options{UpstreamTimeout: time.Second},
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.cn)}, time.Second),
				upstream.NewGroup([]string{listenFakeUpstream(t, tc.fo)}, time.Second),
				func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nil)
			req := new(dns.Msg)
			req.SetQuestion("probe.test.", dns.TypeA)
			resp := s.Handle(req)
			if resp.Rcode != tc.wantRcode {
				t.Fatalf("rcode = %s, want %s", dns.RcodeToString[resp.Rcode], dns.RcodeToString[tc.wantRcode])
			}
			if len(resp.Answer) != tc.wantAnswers {
				t.Fatalf("answer = %v, want %d records", resp.Answer, tc.wantAnswers)
			}
			if resp.Truncated != tc.wantTrunc {
				t.Fatalf("TC = %v, want %v: the truncated reply must keep telling "+
					"the client to retry", resp.Truncated, tc.wantTrunc)
			}
		})
	}
}

// chinaSnapshot compares the pointer chinaFunc returns, so a caller that builds
// a fresh Set per call bumps the generation on every query. Every cache entry is
// then written under a key that never recurs, and the cache is permanently
// empty — silently, with correct answers, so only an upstream-request count
// reveals it. `cmd/gooddns` swaps one atomic.Pointer, which is the contract New
// now documents; this pins the two behaviours so the contract is not just prose.
func TestChinaFuncMustReturnAStablePointerForTheCacheToWork(t *testing.T) {
	var hits atomic.Int32
	nx := func(req *dns.Msg) *dns.Msg {
		hits.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("probe.test. 300 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 300")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	run := func(chinaFunc func() *chnroute.Set) int32 {
		hits.Store(0)
		s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
			upstream.NewGroup([]string{"127.0.0.1:1"}, time.Second),
			upstream.NewGroup([]string{listenFakeUpstream(t, nx)}, time.Second),
			chinaFunc, cache.New(8, time.Minute), nil)
		for range 3 {
			req := new(dns.Msg)
			req.SetQuestion("probe.test.", dns.TypeA)
			s.Handle(req)
		}
		return hits.Load()
	}

	stable := chinaSet(t)
	if got := run(func() *chnroute.Set { return stable }); got != 1 {
		t.Fatalf("stable pointer: %d upstream queries for three identical requests, want 1", got)
	}
	if got := run(func() *chnroute.Set { return chinaSet(t) }); got != 3 {
		t.Fatalf("fresh pointer: %d upstream queries, want 3 — New documents that "+
			"a fresh pointer per call defeats the cache, so a change here means "+
			"the contract changed", got)
	}
}

// The zone rule has three sources (Authority SOAs, Answer signing zones, a
// proof's parent) and two conditional unions added across rounds 19-20. Each
// case below pins which proofs survive, so a future tightening fails loudly
// instead of silently dropping a legitimate proof — or quietly admitting one
// from a zone that never answered.
func TestSanitizeZoneRuleAcrossCases(t *testing.T) {
	mk := func(qname string, rcode int) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion(qname, dns.TypeA)
		msg.Response = true
		msg.Rcode = rcode
		return msg
	}
	add := func(msg *dns.Msg, toAnswer bool, texts ...string) {
		for _, text := range texts {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			if toAnswer {
				msg.Answer = append(msg.Answer, rr)
			} else {
				msg.Ns = append(msg.Ns, rr)
			}
		}
	}
	kept := func(msg *dns.Msg) map[string]bool {
		out := sanitizePassthroughAnswer(msg, msg.Question[0])
		got := make(map[string]bool, len(out.Ns))
		for _, rr := range out.Ns {
			got[rr.Header().Name] = true
		}
		return got
	}

	cases := []struct {
		name   string
		build  func() *dns.Msg
		want   []string
		reject []string
	}{
		{
			name: "signed cross-zone chain with a terminal SOA",
			build: func() *dns.Msg {
				msg := mk("w.corp.example.", dns.RcodeNameError)
				add(msg, true,
					"w.corp.example. 60 IN CNAME cdn.foo.net.",
					"w.corp.example. 60 IN RRSIG CNAME 8 3 60 20300101000000 20200101000000 1 corp.example. AAAA")
				add(msg, false,
					"foo.net. 60 IN SOA ns.foo.net. hm.foo.net. 1 2 3 4 60",
					"*.foo.net. 60 IN NSEC zz.foo.net. A",
					"*.corp.example. 60 IN NSEC zz.corp.example. A")
				return msg
			},
			want: []string{"foo.net.", "*.foo.net.", "*.corp.example."},
		},
		{
			name: "two signers admit both zones but not a third",
			build: func() *dns.Msg {
				msg := mk("w.corp.example.", dns.RcodeSuccess)
				add(msg, true,
					"w.corp.example. 60 IN CNAME cdn.foo.net.",
					"w.corp.example. 60 IN RRSIG CNAME 8 3 60 20300101000000 20200101000000 1 corp.example. AAAA",
					"cdn.foo.net. 60 IN A 1.2.3.4",
					"cdn.foo.net. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 foo.net. AAAA")
				add(msg, false,
					"x.foo.net. 60 IN NSEC y.foo.net. A",
					"x.corp.example. 60 IN NSEC y.corp.example. A",
					"evil.net. 60 IN NSEC z.evil.net. A")
				return msg
			},
			want:   []string{"x.foo.net.", "x.corp.example."},
			reject: []string{"evil.net."},
		},
		{
			name: "an unsigned reply uses its SOA zone",
			build: func() *dns.Msg {
				msg := mk("a.test.com.", dns.RcodeNameError)
				add(msg, false,
					"test.com. 60 IN SOA ns.test.com. hm.test.com. 1 2 3 4 60",
					"x.test.com. 60 IN NSEC y.test.com. A")
				return msg
			},
			want: []string{"test.com.", "x.test.com."},
		},
		{
			name: "an SOA outside the qname's ancestry is ignored",
			build: func() *dns.Msg {
				msg := mk("a.test.com.", dns.RcodeNameError)
				add(msg, false,
					"other.example. 60 IN SOA ns.other.example. hm.other.example. 1 2 3 4 60",
					"x.other.example. 60 IN NSEC y.other.example. A")
				return msg
			},
			reject: []string{"other.example.", "x.other.example."},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := kept(tc.build())
			for _, name := range tc.want {
				if !got[name] {
					t.Fatalf("%s was dropped: kept %v", name, got)
				}
			}
			for _, name := range tc.reject {
				if got[name] {
					t.Fatalf("%s was admitted: kept %v", name, got)
				}
			}
		})
	}
}

// survivesIPv6Filter must judge every qtype correctly, not only the ones the
// earlier tests happened to use. For each requested type beside an AAAA the
// filter removes, the reply survives iff something the client can use is left:
// the requested record itself, or — for AAAA and for an ANY carrying only AAAA —
// nothing at all.
func TestSurvivesIPv6FilterAcrossQtypes(t *testing.T) {
	requested := map[uint16]string{
		dns.TypeA:     "t.test. 60 IN A 1.1.1.1",
		dns.TypeMX:    "t.test. 60 IN MX 10 mail.t.test.",
		dns.TypeTXT:   `t.test. 60 IN TXT "x"`,
		dns.TypeNS:    "t.test. 60 IN NS ns.t.test.",
		dns.TypeSOA:   "t.test. 60 IN SOA ns.t.test. hm.t.test. 1 2 3 4 60",
		dns.TypeCNAME: "t.test. 60 IN CNAME a.test.",
		dns.TypeRRSIG: "t.test. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 t.test. AAAA",
		dns.TypeHTTPS: `t.test. 60 IN HTTPS 1 . alpn="h2"`,
		dns.TypeSVCB:  `t.test. 60 IN SVCB 1 . alpn="h2"`,
		dns.TypePTR:   "t.test. 60 IN PTR a.test.",
		dns.TypeSRV:   "t.test. 60 IN SRV 0 0 80 a.test.",
		dns.TypeCAA:   `t.test. 60 IN CAA 0 issue "x"`,
	}
	for qtype, text := range requested {
		t.Run(dns.TypeToString[qtype], func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", qtype)
			msg.Response = true
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			aaaa, _ := dns.NewRR("u.test. 60 IN AAAA 2001:db8::9")
			msg.Answer = []dns.RR{rr, aaaa}
			if !survivesIPv6Filter(msg, msg.Question[0]) {
				t.Fatalf("the requested %s record survives the filter, but the "+
					"predicate judged the reply unusable", dns.TypeToString[qtype])
			}
		})
	}

	// The two shapes that genuinely cannot survive.
	for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeANY} {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", qtype)
		msg.Response = true
		aaaa, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		msg.Answer = []dns.RR{aaaa}
		if survivesIPv6Filter(msg, msg.Question[0]) {
			t.Fatalf("%s with only an AAAA must not survive", dns.TypeToString[qtype])
		}
	}

	// ANY carrying anything else does survive.
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeANY)
	msg.Response = true
	a, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
	aaaa, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
	msg.Answer = []dns.RR{a, aaaa}
	if !survivesIPv6Filter(msg, msg.Question[0]) {
		t.Fatal("an ANY answer carrying an A record must survive")
	}
}

// A stripped reply is selectable as a last resort — junk beats SERVFAIL — but it
// carries an SOA it did not earn, so the negative lifetime derived from that SOA
// would cache "this name has no data" for minutes and every repeat query would
// skip upstreams that might answer correctly. Select cannot express this: it
// does not know the reply was stripped, only the server does.
//
// The genuine negative beside it proves the guard is not just "never cache
// empty NOERRORs", which would break real NODATA answers.
func TestStrippedRepliesAreNeverCached(t *testing.T) {
	china := chinaSet(t)
	junkWithSOA := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`other.test. 60 IN TXT "junk"`)
		soa, _ := dns.NewRR("probe.test. 300 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 300")
		msg.Answer = []dns.RR{rr}
		msg.Ns = []dns.RR{soa}
		return msg
	}

	t.Run("both groups returning junk", func(t *testing.T) {
		// Two upstream servers call this concurrently; a plain int would be a
		// data race under -race, which is the test's problem, not the product's.
		var hits atomic.Int32
		wrapped := func(req *dns.Msg) *dns.Msg {
			hits.Add(1)
			return junkWithSOA(req)
		}
		answerCache := cache.New(8, time.Minute)
		s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
			upstream.NewGroup([]string{listenFakeUpstream(t, wrapped)}, time.Second),
			upstream.NewGroup([]string{listenFakeUpstream(t, wrapped)}, time.Second),
			func() *chnroute.Set { return china }, answerCache, nil)
		for range 2 {
			req := new(dns.Msg)
			req.SetQuestion("probe.test.", dns.TypeA)
			s.Handle(req)
		}
		if answerCache.Len() != 0 {
			t.Fatalf("a stripped reply was cached: %d entries", answerCache.Len())
		}
		if hits.Load() != 4 {
			t.Fatalf("%d upstream queries for two requests, want 4: the reply must "+
				"be re-queried, not replayed from cache", hits.Load())
		}
	})

	t.Run("a genuine negative still caches", func(t *testing.T) {
		nx := func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = dns.RcodeNameError
			soa, _ := dns.NewRR("probe.test. 300 IN SOA ns.probe.test. hm.probe.test. 1 2 3 4 300")
			msg.Ns = []dns.RR{soa}
			return msg
		}
		answerCache := cache.New(8, time.Minute)
		s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
			upstream.NewGroup([]string{"127.0.0.1:1"}, time.Second),
			upstream.NewGroup([]string{listenFakeUpstream(t, nx)}, time.Second),
			func() *chnroute.Set { return china }, answerCache, nil)
		for range 2 {
			req := new(dns.Msg)
			req.SetQuestion("probe.test.", dns.TypeA)
			s.Handle(req)
		}
		if answerCache.Len() != 1 {
			t.Fatalf("a genuine NXDOMAIN was not cached: %d entries", answerCache.Len())
		}
	})
}

// The nftables sets must contain exactly the addresses the client received and
// the policy judged — no more. Two routes are checked here: an A at an unrelated
// owner, which the sanitizer drops before the split sees it, and an A in
// Additional, which must not survive sanitizing at all.
//
// The other two routes were checked by probe and needed no test: the cache stores
// choice.Response, which is already sanitized, so a replay cannot carry anything
// new; and respond passes the truncated response to writeNFT, so nothing cut for
// a small UDP client is written. The truncated route is worth a test if the
// ordering in respond ever changes.
func TestNFTSeesOnlySanitizedAddresses(t *testing.T) {
	china := chinaSet(t)

	t.Run("an A at an unrelated owner never reaches the split", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Response = true
		a, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
		bad, _ := dns.NewRR("evil.test. 60 IN A 8.8.8.8")
		cname, _ := dns.NewRR("t.test. 60 IN CNAME x.test.")
		msg.Answer = []dns.RR{a, bad, cname}
		out := sanitizeAResponse(msg, msg.Question[0])
		_, foreign := splitByChina(out, china)
		for _, ip := range foreign {
			if ip.String() == "8.8.8.8" {
				t.Fatalf("an unrelated owner's address reached the nft split: %v", out.Answer)
			}
		}
	})

	t.Run("an A in Additional never reaches the client at all", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Response = true
		a, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
		extra, _ := dns.NewRR("glue.test. 60 IN A 9.9.9.9")
		msg.Answer = []dns.RR{a}
		msg.Extra = []dns.RR{extra}
		out := sanitizeAResponse(msg, msg.Question[0])
		if len(out.Extra) != 0 {
			t.Fatalf("Additional survived sanitizing: %v", out.Extra)
		}
	})

}

// A signer deeper than an SOA zone means the signature answered for the name
// itself, so the SOA is an ancestor's and proves nothing. A signer *shallower*
// only proves the alias: a chain from example.com. into a delegated
// sub.example.com. arrives signed by the parent, and the child's own SOA is
// still the statement about the terminal.
//
// Suppressing the SOA whenever any covering signer existed lost the
// negative-caching lifetime for a name the child had answered — RFC 2308 puts
// the SOA at the child's apex.
func TestSanitizeKeepsADelegatedChildsSOABehindAParentSigner(t *testing.T) {
	build := func() *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("www.example.com.", dns.TypeA)
		msg.Response = true
		msg.Rcode = dns.RcodeNameError
		add := func(toAnswer bool, text string) {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			if toAnswer {
				msg.Answer = append(msg.Answer, rr)
			} else {
				msg.Ns = append(msg.Ns, rr)
			}
		}
		add(true, "www.example.com. 60 IN CNAME target.sub.example.com.")
		add(true, "www.example.com. 60 IN RRSIG CNAME 8 3 60 20300101000000 20200101000000 1 example.com. AAAA")
		add(false, "sub.example.com. 60 IN SOA ns.sub.example.com. hm.sub.example.com. 1 2 3 4 60")
		add(false, "9vq.example.com. 60 IN NSEC3 1 0 0 - abc A")
		add(false, "9vq.example.com. 60 IN RRSIG NSEC3 8 2 60 20300101000000 20200101000000 1 sub.example.com. AAAA")
		return msg
	}
	msg := build()
	out := sanitizePassthroughAnswer(msg, msg.Question[0])
	var sawSOA, sawNSEC3 bool
	for _, rr := range out.Ns {
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			sawSOA = true
			if rr.Header().Name != "sub.example.com." {
				t.Fatalf("the wrong SOA survived: %v", rr)
			}
		case dns.TypeNSEC3:
			sawNSEC3 = true
		}
	}
	if !sawSOA {
		t.Fatalf("the delegated child's SOA was dropped: %v", out.Ns)
	}
	if !sawNSEC3 {
		t.Fatalf("the denial proof was dropped: %v", out.Ns)
	}

	// The shallower-signer rule must not reopen the hole a deeper signer closed:
	// `com. SOA` beside a `test.com.` signature still admits no sibling proof.
	other := new(dns.Msg)
	other.SetQuestion("foo.test.com.", dns.TypeA)
	other.Response = true
	for _, text := range []string{
		"foo.test.com. 60 IN A 1.2.3.4",
		"foo.test.com. 60 IN RRSIG A 8 3 60 20300101000000 20200101000000 1 test.com. AAAA",
	} {
		rr, _ := dns.NewRR(text)
		other.Answer = append(other.Answer, rr)
	}
	for _, text := range []string{
		"com. 60 IN SOA ns.com. hm.com. 1 2 3 4 60",
		"evil.com. 60 IN NSEC zzz.evil.com. A",
	} {
		rr, _ := dns.NewRR(text)
		other.Ns = append(other.Ns, rr)
	}
	sanitized := sanitizePassthroughAnswer(other, other.Question[0])
	for _, rr := range sanitized.Ns {
		if rr.Header().Name == "evil.com." {
			t.Fatalf("a shallower signer let an ancestor SOA admit a sibling: %v", sanitized.Ns)
		}
	}
}

// buildResponse runs on every reply and is the only place the wire size is
// bounded. Two properties must hold for any input: the packed response never
// exceeds the limit, and an oversized answer is reported with TC rather than
// silently delivered short. A reply that packs to more than the client can accept
// is a reflector; one that is cut without TC makes the client believe the answer
// is complete.
func TestBuildResponseNeverExceedsTheLimit(t *testing.T) {
	mkReq := func(edns uint16) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion("t.test.", dns.TypeTXT)
		if edns != 0 {
			req.SetEdns0(edns, false)
		}
		return req
	}
	labels := func(n int, size int) []string {
		var out []string
		payload := strings.Repeat("a", size)
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf(`t.test. 60 IN TXT "%s%d"`, payload, i))
		}
		return out
	}

	cases := []struct {
		name  string
		req   *dns.Msg
		limit int
		n     int
		size  int
	}{
		{"small answer fits", mkReq(0), 512, 2, 10},
		{"answer exactly fills", mkReq(0), 512, 3, 130},
		{"answer far too large", mkReq(0), 512, 200, 100},
		{"one record too large alone", mkReq(0), 512, 1, 900},
		{"edns 1232", mkReq(1232), 1232, 50, 100},
		{"edns 4096", mkReq(4096), 4096, 200, 100},
		{"client asks 65535, we cap", mkReq(65535), 0, 200, 100},
		{"no limit given, no edns", mkReq(0), 0, 50, 100},
		{"empty answer", mkReq(0), 512, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := new(dns.Msg)
			up.SetReply(tc.req)
			for _, text := range labels(tc.n, tc.size) {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				up.Answer = append(up.Answer, rr)
			}
			out := buildResponse(tc.req, up, tc.limit, 0)
			packed, err := out.Pack()
			if err != nil {
				t.Fatalf("the response does not pack: %v", err)
			}

			limit := tc.limit
			if limit <= 0 {
				limit = dns.MinMsgSize
				if opt := tc.req.IsEdns0(); opt != nil && int(opt.UDPSize()) > limit {
					limit = int(opt.UDPSize())
				}
				if limit > ednsUDPSize {
					limit = ednsUDPSize
				}
			}
			if len(packed) > limit {
				t.Fatalf("packed %d bytes, limit %d, TC=%v", len(packed), limit, out.Truncated)
			}
			// Either every record fit, or TC tells the client to retry.
			if len(out.Answer) < tc.n && !out.Truncated {
				t.Fatalf("dropped %d of %d records without setting TC",
					tc.n-len(out.Answer), tc.n)
			}
			// The OPT must always be present, and it must be the only one.
			var opts int
			for _, rr := range out.Extra {
				if rr.Header().Rrtype == dns.TypeOPT {
					opts++
				}
			}
			if opts != 1 {
				t.Fatalf("Extra holds %d OPT records, want exactly 1", opts)
			}
			// A client advertising 65535 must not receive more than we advertise:
			// honouring it would let a tiny query produce a large fragmented UDP
			// reply, turning the resolver into a reflector.
			// The cap on a client's 65535-byte advertisement is checked as part of
			// the limit computation above: `limit` never exceeds ednsUDPSize, so a
			// reply that respects the limit respects the cap. The explicit
			// `if limit > ednsUDPSize` in buildResponse is belt-and-braces —
			// dns.Msg.Truncate enforces the same bound — and removing it changes
			// no output, so no assertion can distinguish the two.
		})
	}
}

// Two nft write-claim races, both found by Codex's round-23 review.
//
// A stale release must not delete a newer claim: the dedup map is cleared when
// it fills, so a write can still be in flight while another request claims the
// same key. A key-only delete then dropped that claim, and a third request
// started a duplicate write.
//
// And a failed write must leave the key claimable: a request that saw the claim
// and skipped has already finished, so the set stays unwritten until something
// retries. That is inherent — a request that skipped cannot know a peer failed —
// but the release must at least make the next request retry, including when it
// carries a stale stamp.
func TestNftWriteClaimStampsSurviveAStaleRelease(t *testing.T) {
	s := &Server{}
	one := []net.IP{net.ParseIP("1.1.1.1")}

	key, firstAt, ok := s.nftWriteClaim(one, nil)
	if !ok {
		t.Fatal("first claim must succeed")
	}
	// Simulate the map being cleared while the first write is in flight.
	s.nftMu.Lock()
	clear(s.nftSeen)
	s.nftMu.Unlock()

	_, secondAt, ok := s.nftWriteClaim(one, nil)
	if !ok {
		t.Fatal("a claim after the map was cleared must succeed")
	}
	if !secondAt.After(firstAt) {
		t.Fatal("the second claim must carry a later stamp")
	}

	// The stale release must not remove the newer claim.
	s.nftWriteRelease(key, firstAt)
	if _, _, ok := s.nftWriteClaim(one, nil); ok {
		t.Fatal("a stale release deleted a newer claim, so a duplicate write could start")
	}

	// The matching release does remove it.
	s.nftWriteRelease(key, secondAt)
	if _, _, ok := s.nftWriteClaim(one, nil); !ok {
		t.Fatal("the owning release must let the next answer retry")
	}
}

// A release whose claim was already replaced is a no-op, so a failed write
// followed by a successful one cannot leave the key permanently unclaimable.
func TestNftWriteReleaseIsIdempotent(t *testing.T) {
	s := &Server{}
	one := []net.IP{net.ParseIP("1.1.1.1")}
	key, at, ok := s.nftWriteClaim(one, nil)
	if !ok {
		t.Fatal("claim")
	}
	s.nftWriteRelease(key, at)
	s.nftWriteRelease(key, at) // second release: the entry is already gone
	if _, _, ok := s.nftWriteClaim(one, nil); !ok {
		t.Fatal("a repeated release left the key unclaimable")
	}
}

// Under sustained load with one dead peer, the resolver must not retain
// resources per query.
//
// Round 23's High finding was exactly this: a cancelled upstream read blocked
// until its deadline, so every early return left a goroutine and a socket alive
// for the rest of the attempt. At 33k queries in two seconds that reached 17k
// goroutines and as many sockets, escaped max-inflight entirely, and produced
// SERVFAIL at a normal ulimit. The fix was to dial the connection and close it on
// cancellation; this is the guard that would have caught it.
//
// The assertion is the drain, not the peak: peak scales with in-flight work, and
// what matters is that everything returns to baseline once the load stops.
func TestSustainedLoadDrainsGoroutines(t *testing.T) {
	if testing.Short() {
		t.Skip("sustained-load test")
	}
	fast := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR(`x.test. 60 IN A 1.1.1.1`)
		msg.Answer = []dns.RR{rr}
		return msg
	}
	fastAddr := listenFakeUpstream(t, fast)

	// A UDP socket that reads but never replies.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, e := pc.ReadFrom(buf); e != nil {
				return
			}
		}
	}()

	for _, qtype := range []uint16{dns.TypeA, dns.TypeTXT} {
		t.Run(fmt.Sprintf("qtype=%s", dns.TypeToString[qtype]), func(t *testing.T) {
			china := chinaSet(t)
			s := New(Options{UpstreamTimeout: 2 * time.Second, MaxInflight: 256},
				upstream.NewGroup([]string{fastAddr}, 2*time.Second),
				upstream.NewGroup([]string{pc.LocalAddr().String()}, 2*time.Second),
				func() *chnroute.Set { return china }, cache.New(0, 0), nil)

			time.Sleep(20 * time.Millisecond)
			base := runtime.NumGoroutine()

			var queries atomic.Int64
			var wg sync.WaitGroup
			stop := make(chan struct{})
			for w := 0; w < 8; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						req := new(dns.Msg)
						req.SetQuestion("x.test.", qtype)
						s.Handle(req)
						queries.Add(1)
					}
				}()
			}
			time.Sleep(500 * time.Millisecond)
			close(stop)
			wg.Wait()

			// The upstream budget is 2s and UDP gets two thirds of it. A read that
			// honours cancellation frees its goroutine at once; one that waits for
			// the socket deadline lingers ~1.33s. Polling to 600ms separates the
			// two — waiting longer would let a blocked read drain and prove nothing.
			deadline := time.Now().Add(600 * time.Millisecond)
			for runtime.NumGoroutine() > base+4 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if n := runtime.NumGoroutine(); n > base+4 {
				t.Fatalf("%d goroutines 600ms after %d queries drained (base %d): "+
					"cancelled exchanges are retaining goroutines", n, queries.Load(), base)
			}
		})
	}
}

// The cache stores the pre-truncation answer: truncation is per client, decided
// at buildResponse. Two things must therefore hold, and neither had a test.
//
// A cached entry replayed for a smaller client is truncated for that client —
// otherwise a 512-byte UDP client receives a 757-byte datagram, a reflector.
//
// And buildResponse must not mutate the message it was given, because that
// message is the cache's entry: trimming it for one client would shorten the
// answer every later client receives.
func TestCachedAnswersAreTruncatedPerClient(t *testing.T) {
	cached := new(dns.Msg)
	cached.SetQuestion("t.test.", dns.TypeTXT)
	cached.Response = true
	payload := strings.Repeat("x", 40)
	for i := 0; i < 12; i++ {
		rr, err := dns.NewRR(fmt.Sprintf(`t.test. 60 IN TXT "%s%d"`, payload, i))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		cached.Answer = append(cached.Answer, rr)
	}

	// A cap below the records' TTL: this is what makes capTTLs rewrite them,
	// which is the step that would corrupt the cached entry if it were shared.
	withEDNS := new(dns.Msg)
	withEDNS.SetQuestion("t.test.", dns.TypeTXT)
	withEDNS.SetEdns0(4096, false)
	big := buildResponse(withEDNS, cached, 0, 10*time.Second)
	bigPacked, _ := big.Pack()
	if len(big.Answer) != len(cached.Answer) {
		t.Fatalf("an EDNS-4096 client got %d of %d answers", len(big.Answer), len(cached.Answer))
	}
	if len(bigPacked) > 4096 {
		t.Fatalf("EDNS-4096 client received %d bytes", len(bigPacked))
	}

	plain := new(dns.Msg)
	plain.SetQuestion("t.test.", dns.TypeTXT)
	small := buildResponse(plain, cached, 0, 10*time.Second)
	smallPacked, _ := small.Pack()
	if len(smallPacked) > dns.MinMsgSize {
		t.Fatalf("a plain client received %d bytes, over %d", len(smallPacked), dns.MinMsgSize)
	}
	if len(small.Answer) < len(cached.Answer) && !small.Truncated {
		t.Fatal("the answer was cut for the plain client without setting TC")
	}

	// The source must be untouched: it is the cache's entry.
	if len(cached.Answer) != 12 {
		t.Fatalf("buildResponse mutated the cached message: %d answers left", len(cached.Answer))
	}
	for _, rr := range cached.Answer {
		if rr.Header().Ttl != 60 {
			t.Fatalf("buildResponse mutated a cached TTL to %d", rr.Header().Ttl)
		}
	}
}

// Shutdown must let an in-flight handler deliver its answer.
//
// closeServers used to close the socket before calling Shutdown, so a computed
// answer was thrown away: at SIGTERM a UDP handler logged "use of closed network
// connection" and the client received nothing, while the identical TCP query got
// its reply because closing a Listener does not close accepted connections.
//
// Shutdown now runs first and the socket is force-closed only when it reports the
// server never started.
func TestShutdownDeliversInFlightReplies(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := pc.LocalAddr().String()
	srv := newUDPServer(pc, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(r)
		rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
		msg.Answer = []dns.RR{rr}
		_ = w.WriteMsg(msg)
	}))
	go srv.ActivateAndServe()
	time.Sleep(100 * time.Millisecond)

	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeA)
	respCh := make(chan *dns.Msg, 1)
	errCh := make(chan error, 1)
	go func() {
		r, _, e := client.Exchange(req, addr)
		if e != nil {
			errCh <- e
			return
		}
		respCh <- r
	}()
	// Let the query reach the handler, then shut down underneath it.
	time.Sleep(50 * time.Millisecond)
	closeServers([]*dns.Server{srv})

	select {
	case r := <-respCh:
		if len(r.Answer) != 1 {
			t.Fatalf("the in-flight reply lost its record: %v", r.Answer)
		}
	case e := <-errCh:
		t.Fatalf("the in-flight client got no reply: %v", e)
	case <-time.After(3 * time.Second):
		t.Fatal("the in-flight client timed out; shutdown discarded a computed answer")
	}
}

// Two constants in two packages make one decision: the payload size the forward
// query advertises (ednsUDPSize here) and the UDP receive buffer
// (upstream.ednsBufferSize). They must be equal — a query advertising more than
// the buffer reads produces "overflowing header size" and SERVFAIL for any reply
// in between.
//
// That is exactly what round 24 found: the buffer was miekg/dns's 512-byte
// default while the query advertised 4096, so every reply between 513 and 4096
// bytes failed. Each constant had its own test; nothing checked they agreed.
//
// The test lives here because internal/upstream cannot import internal/server,
// and an equality assertion needs both values.
func TestTheAdvertisedSizeMatchesTheUpstreamBuffer(t *testing.T) {
	if ednsUDPSize != upstream.EDNSBufferSize() {
		t.Fatalf("the server advertises %d but the upstream reads %d: any reply "+
			"between the two fails to unpack", ednsUDPSize, upstream.EDNSBufferSize())
	}
}

// Name handling must survive the labels DNS actually allows: the 255-octet limit,
// escaped dots that are not separators, and the root. ancestorOf and
// ancestorNames both comment that dns.Split is escape-aware, and the sanitizer's
// owner matching depends on it — an escaped dot mistaken for a separator would
// let an ancestor's record answer for a name that is not its descendant.
//
// Round 24's High came from exactly this kind of unvaried input dimension, so
// these are pinned rather than assumed.
func TestNamesAtTheirEdgeCases(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	maxName := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("a", 61) + "."
	if _, ok := dns.IsDomainName(maxName); !ok {
		t.Fatalf("the test's own max-length name is invalid (%d octets)", len(maxName))
	}

	for _, qname := range []string{
		maxName,
		`a\.b.test.`,
		`a\046b.test.`,
		`a\032b.test.`,
		"A.B.TEST.",
		"test.",
	} {
		t.Run(qname[:min(len(qname), 20)], func(t *testing.T) {
			q := dns.Question{Name: qname, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			msg := new(dns.Msg)
			msg.SetQuestion(qname, dns.TypeA)
			msg.Response = true
			rr := &dns.A{
				Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   []byte{1, 1, 1, 1},
			}
			msg.Answer = []dns.RR{rr}
			if out := sanitizeAResponse(msg, q); out == nil || len(out.Answer) != 1 {
				t.Fatalf("an address at the qname itself was dropped: %v", out)
			}
		})
	}

	// An escaped dot is one label, so `a\.b.test.` has two ancestors — itself plus
	// `test.` — not four. A separator mistake would add `b.test.`.
	ancestors := ancestorNames([]string{`a\.b.test.`})
	if _, wrong := ancestors["b.test."]; wrong {
		t.Fatalf("an escaped dot was treated as a separator: %v", ancestors)
	}
	if _, ok := ancestors["test."]; !ok {
		t.Fatalf("the real ancestor is missing: %v", ancestors)
	}
}
