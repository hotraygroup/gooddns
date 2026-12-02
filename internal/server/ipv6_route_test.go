package server

import (
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
	"gooddns/internal/upstream"
)

// scriptedUpstream answers by qtype and records what it was asked. AAAA
// routing needs one name to give different A and AAAA answers per group, which
// the simpler fakeGroup helpers cannot express.
type scriptedUpstream struct {
	t       *testing.T
	answers map[uint16][]string
	rcodes  map[uint16]int
	delay   time.Duration

	mu        sync.Mutex
	queries   []dns.Question
	ecsByType map[uint16]bool
}

func newScriptedUpstream(t *testing.T, answers map[uint16][]string) *scriptedUpstream {
	t.Helper()
	return &scriptedUpstream{t: t, answers: answers}
}

func (u *scriptedUpstream) handle(req *dns.Msg) *dns.Msg {
	q := req.Question[0]
	u.mu.Lock()
	u.queries = append(u.queries, q)
	if opt := req.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if option.Option() == dns.EDNS0SUBNET {
				if u.ecsByType == nil {
					u.ecsByType = make(map[uint16]bool)
				}
				u.ecsByType[q.Qtype] = true
			}
		}
	}
	answers := u.answers[q.Qtype]
	rcode := u.rcodes[q.Qtype]
	delay := u.delay
	u.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	msg := new(dns.Msg)
	msg.SetReply(req)
	msg.Rcode = rcode
	for _, text := range answers {
		rr, err := dns.NewRR(text)
		if err != nil {
			u.t.Errorf("parse fake answer %q: %v", text, err)
			continue
		}
		msg.Answer = append(msg.Answer, rr)
	}
	if rcode == dns.RcodeNameError {
		soa, err := dns.NewRR(q.Name + " 60 IN SOA ns.test. hostmaster.test. 1 2 3 4 60")
		if err == nil {
			msg.Ns = []dns.RR{soa}
		}
	}
	return msg
}

func (u *scriptedUpstream) group(t *testing.T) *upstream.Group {
	t.Helper()
	g, _ := fakeGroupHandler(t, u.handle)
	return g
}

func (u *scriptedUpstream) count(qtype uint16) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, q := range u.queries {
		if q.Qtype == qtype {
			n++
		}
	}
	return n
}

func (u *scriptedUpstream) ecsSeen(qtype uint16) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.ecsByType[qtype]
}

func aaaaAnswer(t *testing.T, resp *dns.Msg) string {
	t.Helper()
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR: %v", dns.RcodeToString[resp.Rcode], resp)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answer = %v, want exactly one AAAA", resp.Answer)
	}
	aaaa, ok := resp.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("answer = %T, want *dns.AAAA", resp.Answer[0])
	}
	return aaaa.AAAA.String()
}

// IPv6 follows the group the IPv4 policy chose. The first AAAA query has no A
// answer to consult, so the server probes the cn A record concurrently.
func TestAAAARoutesToTheGroupThatWinsTheIPv4Selection(t *testing.T) {
	tests := []struct {
		name        string
		cnA         string
		cnAAAA      string
		foreignA    string
		foreignAAAA string
		want        string
	}{
		{"cn route", "1.1.1.1", "2400:cb00::1", "8.8.8.8", "2606:4700::1", "2400:cb00::1"},
		{"foreign route", "8.8.8.8", "2400:cb00::1", "9.9.9.9", "2606:4700::1", "2606:4700::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cn := newScriptedUpstream(t, map[uint16][]string{
				dns.TypeA:    {"test.com. 60 IN A " + tt.cnA},
				dns.TypeAAAA: {"test.com. 60 IN AAAA " + tt.cnAAAA},
			})
			foreign := newScriptedUpstream(t, map[uint16][]string{
				dns.TypeA:    {"test.com. 60 IN A " + tt.foreignA},
				dns.TypeAAAA: {"test.com. 60 IN AAAA " + tt.foreignAAAA},
			})
			resp := testServer(t, cn.group(t), foreign.group(t)).Handle(request(dns.TypeAAAA))
			if got := aaaaAnswer(t, resp); got != tt.want {
				t.Fatalf("AAAA = %s, want %s", got, tt.want)
			}
			if cn.count(dns.TypeA) == 0 {
				t.Fatal("the route probe never asked the cn group for an A record")
			}
		})
	}
}

// An A query stores the route decision, so the following AAAA query does not
// probe again. This is the common client pattern: A and AAAA are looked up
// together.
func TestAAAASkipsTheRouteProbeAfterAnAQuery(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 1.1.1.1"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2400:cb00::1"},
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 8.8.8.8"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	s := testServer(t, cn.group(t), foreign.group(t))

	aResp := s.Handle(request(dns.TypeA))
	if aResp.Rcode != dns.RcodeSuccess || len(aResp.Answer) != 1 {
		t.Fatalf("A answer = %v, want one record", aResp)
	}
	if a, ok := aResp.Answer[0].(*dns.A); !ok || a.A.String() != "1.1.1.1" {
		t.Fatalf("A answer = %v, want the China address", aResp.Answer)
	}
	probes := cn.count(dns.TypeA)
	if got := aaaaAnswer(t, s.Handle(request(dns.TypeAAAA))); got != "2400:cb00::1" {
		t.Fatalf("AAAA = %s, want the cn answer", got)
	}
	if got := cn.count(dns.TypeA); got != probes {
		t.Fatalf("AAAA re-probed the A record (%d -> %d)", probes, got)
	}
}

func TestAAAAFollowsAForeignARoute(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 8.8.8.8"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2400:cb00::1"},
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 9.9.9.9"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	s := testServer(t, cn.group(t), foreign.group(t))

	if resp := s.Handle(request(dns.TypeA)); resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("A rcode = %s", dns.RcodeToString[resp.Rcode])
	}
	probes := cn.count(dns.TypeA)
	if got := aaaaAnswer(t, s.Handle(request(dns.TypeAAAA))); got != "2606:4700::1" {
		t.Fatalf("AAAA = %s, want the foreign answer", got)
	}
	if got := cn.count(dns.TypeA); got != probes {
		t.Fatalf("AAAA re-probed the A record (%d -> %d)", probes, got)
	}
}

// The route group has no AAAA of its own: the user asked for the foreign IPv6
// answer in that case rather than a synthesized NODATA.
// Concurrent AAAA queries for one unknown name share a single A probe; the
// flight also gives the race detector something to look at.
func TestConcurrentAAAAQueriesShareOneRouteProbe(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 1.1.1.1"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2400:cb00::1"},
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	s := testServer(t, cn.group(t), foreign.group(t))

	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := s.Handle(request(dns.TypeAAAA))
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Errorf("response = %v, want one AAAA", resp)
			}
		}()
	}
	wg.Wait()
	if got := cn.count(dns.TypeA); got != 1 {
		t.Fatalf("route probes = %d, want one shared flight", got)
	}
}

func TestAAAAFallsBackToForeignWhenTheRouteGroupHasNoAAAA(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
		// AAAA: empty NOERROR (NODATA).
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 8.8.8.8"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	resp := testServer(t, cn.group(t), foreign.group(t)).Handle(request(dns.TypeAAAA))
	if got := aaaaAnswer(t, resp); got != "2606:4700::1" {
		t.Fatalf("AAAA = %s, want the foreign fallback", got)
	}
}

// A marked cn group is the configuration saying "no IPv6 here". The A record
// still routes the name to cn, so the AAAA query must use the foreign group.
func TestAAAAFallsBackWhenTheRouteGroupRefusesIPv6(t *testing.T) {
	cnScript := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
	})
	cnBase, _ := fakeGroupHandler(t, cnScript.handle)
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	s := testServer(t, withDrop(t, cnBase), foreign.group(t))
	if got := aaaaAnswer(t, s.Handle(request(dns.TypeAAAA))); got != "2606:4700::1" {
		t.Fatalf("AAAA = %s, want the foreign fallback", got)
	}
	if got := cnScript.count(dns.TypeAAAA); got != 0 {
		t.Fatalf("the marked cn upstream was asked AAAA %d times", got)
	}
}

// A transient failure in the route group is not a statement that the name has
// no IPv6: the other group's answer is used.
func TestAAAAFallsBackWhenTheRouteGroupRefuses(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
	})
	cn.rcodes = map[uint16]int{dns.TypeAAAA: dns.RcodeRefused}
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	if got := aaaaAnswer(t, testServer(t, cn.group(t), foreign.group(t)).Handle(request(dns.TypeAAAA))); got != "2606:4700::1" {
		t.Fatalf("AAAA = %s, want the foreign fallback", got)
	}
}

// NXDOMAIN is a statement about the name, not a missing address family. A
// foreign AAAA answer must not resurrect a name the route group says does not
// exist.
func TestAAAANXDOMAINFromTheRouteGroupIsAuthoritative(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
	})
	cn.rcodes = map[uint16]int{dns.TypeAAAA: dns.RcodeNameError}
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	resp := testServer(t, cn.group(t), foreign.group(t)).Handle(request(dns.TypeAAAA))
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN: %v", dns.RcodeToString[resp.Rcode], resp)
	}
	if len(resp.Answer) != 0 {
		t.Fatalf("answer = %v, want none", resp.Answer)
	}
}

// The route group is authoritative when it does answer, even if the fallback
// replied first.
func TestAAAAPrefersTheRouteGroupOverAFasterFallback(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 1.1.1.1"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2400:cb00::1"},
	})
	cn.delay = 80 * time.Millisecond
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	resp := testServer(t, cn.group(t), foreign.group(t)).Handle(request(dns.TypeAAAA))
	if got := aaaaAnswer(t, resp); got != "2400:cb00::1" {
		t.Fatalf("AAAA = %s, want the cn answer despite the slower reply", got)
	}
}

// A hung route group must not starve the fallback of the one timeout budget:
// both queries start together, so the fallback answer is already waiting when
// the primary is cancelled.
func TestAAAAFallbackSurvivesAHungRouteGroup(t *testing.T) {
	cnScript := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
	})
	pc, listener := listenUDPAndTCP(t)
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Qtype == dns.TypeAAAA {
			return
		}
		_ = w.WriteMsg(cnScript.handle(req))
	})
	udpServer := &dns.Server{PacketConn: pc, Handler: mux, UDPSize: 4096}
	tcpServer := &dns.Server{Listener: listener, Handler: mux}
	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})
	cn := upstream.NewGroup([]string{listener.Addr().String()}, 200*time.Millisecond)

	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	s := New(Options{UpstreamTimeout: 200 * time.Millisecond, CacheMaxTTL: time.Minute},
		cn, foreign.group(t), func() *chnroute.Set { return chinaSet(t) },
		cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

	started := time.Now()
	resp := s.Handle(request(dns.TypeAAAA))
	if got := aaaaAnswer(t, resp); got != "2606:4700::1" {
		t.Fatalf("AAAA = %s, want the foreign fallback", got)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("fallback took %v; the cancelled primary starved it", elapsed)
	}
}

// HTTPS and SVCB carry the same IPv6 endpoints, so they follow the IPv4 route
// too.
func TestHTTPSRoutesLikeTheIPv4Answer(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		t.Run(dns.TypeToString[qtype], func(t *testing.T) {
			kind := dns.TypeToString[qtype]
			cn := newScriptedUpstream(t, map[uint16][]string{
				dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
				qtype:     {"test.com. 60 IN " + kind + " 1 . ipv4hint=1.1.1.1 ipv6hint=2400:cb00::1"},
			})
			foreign := newScriptedUpstream(t, map[uint16][]string{
				dns.TypeA: {"test.com. 60 IN A 8.8.8.8"},
				qtype:     {"test.com. 60 IN " + kind + " 1 . ipv4hint=8.8.8.8 ipv6hint=2606:4700::1"},
			})
			resp := testServer(t, cn.group(t), foreign.group(t)).Handle(request(qtype))
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("response = %v, want one %s record", resp, kind)
			}
			var values []dns.SVCBKeyValue
			switch record := resp.Answer[0].(type) {
			case *dns.HTTPS:
				values = record.Value
			case *dns.SVCB:
				values = record.Value
			default:
				t.Fatalf("answer = %T, want SVCB/HTTPS", resp.Answer[0])
			}
			var got string
			for _, value := range values {
				if hint, ok := value.(*dns.SVCBIPv6Hint); ok && len(hint.Hint) > 0 {
					got = hint.Hint[0].String()
				}
			}
			if got != "2400:cb00::1" {
				t.Fatalf("ipv6hint = %q, want the cn address", got)
			}
		})
	}
}

// HTTPS NODATA behaves like AAAA NODATA: the route group has no record of the
// requested type, so the fallback is used.
func TestHTTPSFallsBackWhenTheRouteGroupHasNoHTTPS(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 1.1.1.1"},
		// HTTPS: empty NOERROR.
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA: {"test.com. 60 IN A 8.8.8.8"},
		dns.TypeHTTPS: {
			"test.com. 60 IN HTTPS 1 . ipv4hint=8.8.8.8 ipv6hint=2606:4700::1",
		},
	})
	resp := testServer(t, cn.group(t), foreign.group(t)).Handle(request(dns.TypeHTTPS))
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("response = %v, want the foreign HTTPS record", resp)
	}
	https, ok := resp.Answer[0].(*dns.HTTPS)
	if !ok {
		t.Fatalf("answer = %T, want *dns.HTTPS", resp.Answer[0])
	}
	got := ""
	for _, value := range https.Value {
		if hint, ok := value.(*dns.SVCBIPv6Hint); ok && len(hint.Hint) > 0 {
			got = hint.Hint[0].String()
		}
	}
	if got != "2606:4700::1" {
		t.Fatalf("ipv6hint = %q, want the foreign fallback", got)
	}
}

// The route probe must carry the client's ECS when the cache is bypassed, and
// must not store a subnet-specific decision for later clients.
func TestAAAARouteProbeCarriesECSButIsNotCached(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:    {"test.com. 60 IN A 1.1.1.1"},
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2400:cb00::1"},
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeAAAA: {"test.com. 60 IN AAAA 2606:4700::1"},
	})
	s := testServer(t, cn.group(t), foreign.group(t))

	req := request(dns.TypeAAAA)
	req.SetEdns0(4096, false)
	opt := req.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24,
		Address: []byte{203, 0, 113, 0},
	})
	if got := aaaaAnswer(t, s.Handle(req)); got != "2400:cb00::1" {
		t.Fatalf("AAAA = %s, want the cn answer", got)
	}
	if !cn.ecsSeen(dns.TypeA) {
		t.Fatal("the route probe did not forward the client's ECS option")
	}
	s.routeMu.Lock()
	stored := len(s.routeSeen)
	s.routeMu.Unlock()
	if stored != 0 {
		t.Fatal("an ECS query stored a route decision for other clients to use")
	}
}

func TestRouteDecisionCacheIsKeyedAndExpires(t *testing.T) {
	s := &Server{cache: cache.New(8, time.Minute)}
	const gen = 7
	s.setRouteDecision("Example.COM.", gen, true, 30*time.Millisecond)
	if isCN, ok := s.getRouteDecision("example.com.", gen); !ok || !isCN {
		t.Fatalf("lookup = %v, %v; want the stored cn decision", isCN, ok)
	}
	if _, ok := s.getRouteDecision("example.com.", gen+1); ok {
		t.Fatal("a route decision survived a route-table generation change")
	}
	time.Sleep(40 * time.Millisecond)
	if _, ok := s.getRouteDecision("example.com.", gen); ok {
		t.Fatal("an expired route decision was still served")
	}
}
