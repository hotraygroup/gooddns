package server

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/config"
	"gooddns/internal/nftset"
	"gooddns/internal/upstream"
)

func zz8IPs(msg *dns.Msg) []string {
	var out []string
	for _, rr := range msg.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String()+"("+dns.ClassToString[a.Hdr.Class]+")")
		}
	}
	return out
}

// 1a. An A record at the CNAME owner must never reach the client, and must not
// make the cn answer look all-China.
func TestZZ8AAtCNAMEOwner(t *testing.T) {
	cn, _ := fakeGroup(t,
		"test.com. 60 IN CNAME target.test.com.",
		"test.com. 60 IN A 1.1.1.1",
		"target.test.com. 60 IN A 8.8.8.8",
	)
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 9.9.9.9")
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeA))
	t.Logf("client got: %v", zz8IPs(resp))
	if strings.Contains(fmt.Sprint(zz8IPs(resp)), "1.1.1.1") {
		t.Fatalf("client received the A record at a CNAME owner: %v", resp.Answer)
	}
	if strings.Contains(fmt.Sprint(zz8IPs(resp)), "8.8.8.8") {
		t.Fatalf("client received cn's mixed answer: %v", zz8IPs(resp))
	}
}

// 1b. A DNAME (and A records) at an ancestor must be dropped.
func TestZZ8AncestorDNAMEAndA(t *testing.T) {
	cn, _ := fakeGroup(t,
		"com. 300 IN DNAME evil.example.",
		"com. 300 IN A 8.8.8.8",
		"test.com. 60 IN A 1.1.1.2",
	)
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 9.9.9.9")
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeA))
	t.Logf("client got: %v", zz8IPs(resp))
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && (a.A.String() == "8.8.8.8" || a.A.String() == "9.9.9.9") {
			t.Fatalf("ancestor/unrelated A reached the client: %v", zz8IPs(resp))
		}
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "1.1.1.2" {
		t.Fatalf("want the qname's China A, got %v", zz8IPs(resp))
	}
}

// 1c. 300 A records where one is foreign: cn must lose to foreign.
func TestZZ8ManyARecordsOneForeign(t *testing.T) {
	var texts []string
	for i := 0; i < 299; i++ {
		texts = append(texts, fmt.Sprintf("test.com. 60 IN A 1.1.%d.%d", i/254+1, i%254+1))
	}
	texts = append(texts, "test.com. 60 IN A 8.8.8.8")
	cn, _ := fakeGroup(t, texts...)
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 9.9.9.9")
	s := testServer(t, cn, foreign, false)
	resp := s.handle(request(dns.TypeA), dns.MaxMsgSize)
	got := zz8IPs(resp)
	t.Logf("client answer records: %d, first=%v", len(got), got[:1])
	if len(got) != 1 || !strings.HasPrefix(got[0], "9.9.9.9") {
		t.Fatalf("mixed cn answer was served: %d records", len(got))
	}
}

// 1d. Duplicate owners and a CH-class A at the same owner.
func TestZZ8MixedClassesDuplicateOwners(t *testing.T) {
	cn, _ := fakeGroup(t,
		"test.com. 60 IN A 1.1.1.1",
		"test.com. 60 IN A 1.1.1.2",
		"test.com. 60 CH A 8.8.8.8",
	)
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 9.9.9.9")
	resp := testServer(t, cn, foreign, false).Handle(request(dns.TypeA))
	got := zz8IPs(resp)
	t.Logf("client got: %v", got)
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.Hdr.Class != dns.ClassINET {
			t.Fatalf("non-INET A record reached the client: %v", a)
		}
	}
	if len(got) != 2 {
		t.Fatalf("want the two all-China IN records, got %v", got)
	}
}

// 2. Poisoning: an A record for another owner, and an A behind a CNAME chain,
// must not be served from the cache under that other name.
func TestZZ8CachePoisonOtherOwner(t *testing.T) {
	var victimQueries int
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		switch strings.ToLower(req.Question[0].Name) {
		case "a.test.com.":
			for _, text := range []string{
				"a.test.com. 60 IN A 1.1.1.1",
				"victim.test.com. 60 IN A 6.6.6.6",
			} {
				rr, _ := dns.NewRR(text)
				msg.Answer = append(msg.Answer, rr)
			}
		case "victim.test.com.":
			victimQueries++
			rr, _ := dns.NewRR("victim.test.com. 60 IN A 1.1.9.9")
			msg.Answer = []dns.RR{rr}
		}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	first := s.Handle(request2("a.test.com."))
	if strings.Contains(fmt.Sprint(zz8IPs(first)), "6.6.6.6") {
		t.Fatalf("unrelated-owner A reached the client: %v", zz8IPs(first))
	}
	second := s.Handle(request2("victim.test.com."))
	if victimQueries == 0 {
		t.Fatal("victim.test.com was answered from the cache without an upstream query")
	}
	if got := zz8IPs(second); len(got) != 1 || !strings.HasPrefix(got[0], "1.1.9.9") {
		t.Fatalf("victim answer = %v, want the upstream's 1.1.9.9", got)
	}
}

func request2(name string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	return m
}

// 2b. The same, with the injection carried through a CNAME chain target that
// the sanitizer legitimately admits into the answer for the *first* name.
func TestZZ8CachePoisonViaChainTarget(t *testing.T) {
	var victimQueries int
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		switch strings.ToLower(req.Question[0].Name) {
		case "a.test.com.":
			for _, text := range []string{
				"a.test.com. 60 IN CNAME victim.test.com.",
				"victim.test.com. 60 IN A 6.6.6.6",
			} {
				rr, _ := dns.NewRR(text)
				msg.Answer = append(msg.Answer, rr)
			}
		case "victim.test.com.":
			victimQueries++
			rr, _ := dns.NewRR("victim.test.com. 60 IN A 1.1.9.9")
			msg.Answer = []dns.RR{rr}
		}
		return msg
	}
	cn, _ := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	s := testServer(t, cn, foreign, false)

	s.Handle(request2("a.test.com."))
	second := s.Handle(request2("victim.test.com."))
	if victimQueries == 0 {
		t.Fatal("chain target name answered from the cache without an upstream query")
	}
	if got := zz8IPs(second); len(got) != 1 || !strings.HasPrefix(got[0], "1.1.9.9") {
		t.Fatalf("victim answer = %v, want 1.1.9.9", got)
	}
}

// 3. A 0.0.0.0-only answer must cache (positive TTL) but must not reach a set.
func TestZZ8ZeroIPOnlyCachesAndWritesNothing(t *testing.T) {
	handler := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 300 IN A 0.0.0.0")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	cn, cnRequests := fakeGroupHandler(t, handler)
	foreign, _ := fakeGroupHandler(t, handler)
	writer := nftset.NewWriter(
		&config.NftSet{Family: "inet", Table: "gooddns_zz8_absent", Set: "s"},
		&config.NftSet{Family: "inet", Table: "gooddns_zz8_absent", Set: "s2"},
	)
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
		cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), writer)

	resp := s.Handle(request(dns.TypeA))
	t.Logf("first response: %v, answer=%v", resp.Rcode, zz8IPs(resp))
	if got := zz8IPs(resp); len(got) != 1 || !strings.HasPrefix(got[0], "0.0.0.0") {
		t.Fatalf("want the 0.0.0.0 blocking answer, got %v", got)
	}
	before := cnRequests.Load()
	s.Handle(request(dns.TypeA))
	if cnRequests.Load() != before {
		t.Fatal("0.0.0.0 answer was not cached")
	}
	if len(s.nftSeen) != 0 {
		t.Fatalf("0.0.0.0-only answer claimed an nftables write: %v", s.nftSeen)
	}
	cnSet, foreignSet := splitByChina(resp, chinaSet(t))
	if len(cnSet)+len(foreignSet) != 0 {
		t.Fatalf("0.0.0.0 classified into a set: cn=%v foreign=%v", cnSet, foreignSet)
	}
}

// 4. Latency table.
func TestZZ8Latency(t *testing.T) {
	answered := func(answers ...string) func(*dns.Msg) *dns.Msg {
		return func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			for _, text := range answers {
				rr, _ := dns.NewRR(text)
				msg.Answer = append(msg.Answer, rr)
			}
			return msg
		}
	}
	nx := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
		msg.Ns = []dns.RR{soa}
		return msg
	}
	slow := func(delay time.Duration, answers ...string) func(*dns.Msg) *dns.Msg {
		inner := answered(answers...)
		return func(req *dns.Msg) *dns.Msg {
			time.Sleep(delay)
			return inner(req)
		}
	}

	const timeout = 500 * time.Millisecond

	run := func(t *testing.T, cnAddrs, foreign []string, wantMax time.Duration) {
		t.Helper()
		cn := upstream.NewGroup(cnAddrs, timeout)
		fg := upstream.NewGroup(foreign, timeout)
		s := New(Options{UpstreamTimeout: timeout, CacheMaxTTL: time.Minute},
			cn, fg, func() *chnroute.Set { return chinaSet(t) }, cache.New(0, 0), nftset.NewWriter(nil, nil))
		start := time.Now()
		resp := s.Handle(request(dns.TypeA))
		elapsed := time.Since(start)
		t.Logf("%v -> rcode=%s answers=%v", elapsed, dns.RcodeToString[resp.Rcode], zz8IPs(resp))
		if elapsed > wantMax {
			t.Fatalf("%v exceeds the expected bound %v", elapsed, wantMax)
		}
	}

	normalA := answered("test.com. 60 IN A 1.1.1.1")
	foreignA := answered("test.com. 60 IN A 9.9.9.9")
	mixedA := answered("test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 8.8.8.8")

	t.Run("positive two fast groups", func(t *testing.T) {
		run(t, []string{listenFakeUpstream(t, normalA), listenFakeUpstream(t, normalA)},
			[]string{listenFakeUpstream(t, foreignA)}, 300*time.Millisecond)
	})
	t.Run("positive one dead group", func(t *testing.T) {
		run(t, []string{listenFakeUpstream(t, normalA)}, []string{"127.0.0.1:1"}, 2*timeout)
	})
	t.Run("nxdomain one upstream per group", func(t *testing.T) {
		run(t, []string{listenFakeUpstream(t, nx)}, []string{listenFakeUpstream(t, nx)}, 300*time.Millisecond)
	})
	t.Run("nxdomain two upstreams per group", func(t *testing.T) {
		run(t, []string{listenFakeUpstream(t, nx), listenFakeUpstream(t, nx)},
			[]string{listenFakeUpstream(t, nx), listenFakeUpstream(t, nx)}, timeout)
	})
	t.Run("mixed cn rejected, foreign fast", func(t *testing.T) {
		run(t, []string{listenFakeUpstream(t, mixedA), listenFakeUpstream(t, slow(2*timeout, "test.com. 60 IN A 8.8.8.8"))},
			[]string{listenFakeUpstream(t, foreignA)}, timeout)
	})
}

// 2d. qclass CH A query: the decisive predicate still runs (qtype A) and can
// add the grace window even though the A/China policy does not apply.
func TestZZ8CHClassAQueryWaitsGrace(t *testing.T) {
	fast := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 CH A 8.8.8.8")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	slow := listenFakeUpstream(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(300 * time.Millisecond)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("test.com. 60 CH A 8.8.8.8")
		msg.Answer = []dns.RR{rr}
		return msg
	})
	g := upstream.NewGroup([]string{fast, slow}, time.Second)
	New(Options{UpstreamTimeout: time.Second}, g, nil,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(0, 0), nil)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	req.Question[0].Qclass = dns.ClassCHAOS
	start := time.Now()
	_, err := g.Query(context.Background(), req)
	t.Logf("CH A query took %v (err=%v)", time.Since(start), err)
	if time.Since(start) < 250*time.Millisecond {
		t.Fatal("expected the predicate to delay a CH A answer; it settled at once")
	}
}

// 3b. Prove the nftables write receives exactly the classification of the
// selected message: prime the dedup map with the expected split, then let
// Handle run. If the actual claim key matches, the primed entry survives (a
// matching claim is skipped, not written and released).
func TestZZ8NFTClassificationMatchesSelection(t *testing.T) {
	var texts []string
	for i := 0; i < 5; i++ {
		texts = append(texts, fmt.Sprintf("test.com. 60 IN A 1.1.1.%d", i+1))
	}
	texts = append(texts, "test.com. 60 IN A 8.8.8.8")
	cn, _ := fakeGroup(t, texts...)
	foreign := upstream.NewGroup([]string{"127.0.0.1:1"}, 50*time.Millisecond)
	writer := nftset.NewWriter(
		&config.NftSet{Family: "inet", Table: "gooddns_zz8_absent", Set: "s"},
		&config.NftSet{Family: "inet", Table: "gooddns_zz8_absent", Set: "s2"},
	)
	s := New(Options{UpstreamTimeout: 200 * time.Millisecond, CacheMaxTTL: time.Minute},
		cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(0, 0), writer)

	var wantCN, wantForeign []net.IP
	for i := 0; i < 5; i++ {
		wantCN = append(wantCN, net.ParseIP(fmt.Sprintf("1.1.1.%d", i+1)))
	}
	wantForeign = append(wantForeign, net.ParseIP("8.8.8.8"))
	// Fill the map so a non-matching claim hits the size ceiling, clears the
	// whole map, and then releases its own failed entry. A matching claim is
	// skipped without touching the map.
	s.nftMu.Lock()
	s.nftSeen = make(map[[32]byte]time.Time, nftDedupMaxEntries+1)
	for i := 0; i < nftDedupMaxEntries; i++ {
		var filler [32]byte
		filler[0] = byte(i)
		filler[1] = byte(i >> 8)
		s.nftSeen[filler] = time.Now()
	}
	s.nftMu.Unlock()
	if _, ok := s.nftWriteClaim(wantCN, wantForeign); !ok {
		t.Fatal("prime the claim")
	}
	prime := len(s.nftSeen)
	resp := s.handle(request(dns.TypeA), dns.MaxMsgSize)
	t.Logf("client answer: %v", zz8IPs(resp))
	if len(s.nftSeen) != prime {
		t.Fatalf("the nftables claim did not match the selected answer's classification: map=%d prime=%d",
			len(s.nftSeen), prime)
	}
}
