package server

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/config"
	"gooddns/internal/domainlist"
	"gooddns/internal/nftset"
)

func compileDomainRules(t *testing.T, group config.Group, rules string) *domainlist.Matcher {
	t.Helper()
	rs, err := domainlist.Parse(strings.NewReader(rules), group)
	if err != nil {
		t.Fatalf("parse domain rules: %v", err)
	}
	return domainlist.Compile(rs)
}

func svcbHints(values []dns.SVCBKeyValue) (v4 []string, v6 []string) {
	for _, value := range values {
		switch hint := value.(type) {
		case *dns.SVCBIPv4Hint:
			for _, ip := range hint.Hint {
				v4 = append(v4, ip.String())
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range hint.Hint {
				v6 = append(v6, ip.String())
			}
		}
	}
	return v4, v6
}

func TestDomainListForcesForeignAWithoutQueryingCN(t *testing.T) {
	cn, cnReqs := fakeGroup(t, "blocked.test. 60 IN A 1.2.3.4")
	foreign, foreignReqs := fakeGroup(t, "blocked.test. 60 IN A 8.8.8.8")
	matcher := compileDomainRules(t, config.GroupForeign, "blocked.test\n")
	china := chinaSet(t)

	s := New(Options{
		UpstreamTimeout: time.Second,
		CacheMaxTTL:     time.Minute,
		DomainList:      func() *domainlist.Matcher { return matcher },
	}, cn, foreign, func() *chnroute.Set { return china }, cache.New(32, time.Minute), nftset.NewWriter(nil, nil))

	first := s.Handle(requestForName("blocked.test.", dns.TypeA))
	if first.Rcode != dns.RcodeSuccess || len(first.Answer) != 1 || first.Answer[0].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatalf("first response = %v, want 8.8.8.8", first.Answer)
	}
	if cnReqs.Load() != 0 || foreignReqs.Load() != 1 {
		t.Fatalf("after first query: cn=%d foreign=%d, want cn=0 foreign=1", cnReqs.Load(), foreignReqs.Load())
	}

	// Second query hits cache and sends nothing to either upstream.
	second := s.Handle(requestForName("blocked.test.", dns.TypeA))
	if second.Rcode != dns.RcodeSuccess || len(second.Answer) != 1 || second.Answer[0].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatalf("second response = %v, want 8.8.8.8", second.Answer)
	}
	if cnReqs.Load() != 0 || foreignReqs.Load() != 1 {
		t.Fatalf("after cached query: cn=%d foreign=%d, want cn=0 foreign=1", cnReqs.Load(), foreignReqs.Load())
	}
}

func TestDomainListForcesCNAWithoutQueryingForeign(t *testing.T) {
	// cn returns a non-China IP: forced cn rule must keep cn's reply and never query foreign.
	cn, cnReqs := fakeGroup(t, "internal.test. 60 IN A 8.8.8.8")
	foreign, foreignReqs := fakeGroup(t, "internal.test. 60 IN A 9.9.9.9")
	matcher := compileDomainRules(t, config.GroupCN, "internal.test\n")

	s := New(Options{
		UpstreamTimeout: time.Second,
		CacheMaxTTL:     time.Minute,
		DomainList:      func() *domainlist.Matcher { return matcher },
	}, cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(32, time.Minute), nftset.NewWriter(nil, nil))

	resp := s.Handle(requestForName("internal.test.", dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatalf("response = %v, want 8.8.8.8 from cn", resp.Answer)
	}
	if cnReqs.Load() != 1 || foreignReqs.Load() != 0 {
		t.Fatalf("upstream counts: cn=%d foreign=%d, want cn=1 foreign=0", cnReqs.Load(), foreignReqs.Load())
	}
}

func TestDomainListForcedGroupFailureDoesNotFallback(t *testing.T) {
	makeError := func(rcode int) func(*dns.Msg) *dns.Msg {
		return func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = rcode
			return msg
		}
	}

	t.Run("foreign fails", func(t *testing.T) {
		cn, cnReqs := fakeGroup(t, "blocked.test. 60 IN A 1.2.3.4")
		foreign, foreignReqs := fakeGroupHandler(t, makeError(dns.RcodeServerFailure))
		matcher := compileDomainRules(t, config.GroupForeign, "blocked.test\n")

		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

		resp := s.Handle(requestForName("blocked.test.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if cnReqs.Load() != 0 || foreignReqs.Load() == 0 {
			t.Fatalf("upstream counts: cn=%d foreign=%d, want cn=0 foreign>0", cnReqs.Load(), foreignReqs.Load())
		}
	})

	t.Run("cn fails", func(t *testing.T) {
		cn, cnReqs := fakeGroupHandler(t, makeError(dns.RcodeRefused))
		foreign, foreignReqs := fakeGroup(t, "direct.test. 60 IN A 8.8.8.8")
		matcher := compileDomainRules(t, config.GroupCN, "direct.test\n")

		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

		resp := s.Handle(requestForName("direct.test.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if foreignReqs.Load() != 0 || cnReqs.Load() == 0 {
			t.Fatalf("upstream counts: cn=%d foreign=%d, want cn>0 foreign=0", cnReqs.Load(), foreignReqs.Load())
		}
	})
}

func TestDomainListNFTSetStillUsesAPNICClassification(t *testing.T) {
	runSide := func(t *testing.T, group config.Group, name, answerIP string, watchCNSet bool) []string {
		t.Helper()
		cn, _ := fakeGroup(t, fmt.Sprintf("%s 60 IN A %s", name, answerIP))
		foreign, _ := fakeGroup(t, fmt.Sprintf("%s 60 IN A %s", name, answerIP))
		matcher := compileDomainRules(t, group, strings.TrimSuffix(name, ".")+"\n")

		var cnCfg, foreignCfg *config.NftSet
		if watchCNSet {
			cnCfg = &config.NftSet{Family: "inet", Table: "t", Set: "cn_v4"}
		} else {
			foreignCfg = &config.NftSet{Family: "inet", Table: "t", Set: "foreign_v4"}
		}
		writer := nftset.NewWriter(cnCfg, foreignCfg)
		var mu sync.Mutex
		var recorded []string
		writer.SetWriteFunc(func(ips []net.IP) error {
			mu.Lock()
			defer mu.Unlock()
			for _, ip := range ips {
				recorded = append(recorded, ip.String())
			}
			return nil
		})

		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), writer)

		resp := s.Handle(requestForName(name, dns.TypeA))
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("unexpected response: %v", resp)
		}
		mu.Lock()
		defer mu.Unlock()
		return recorded
	}

	// foreign-forced returning China IP 1.2.3.4 -> written to cn_v4, not foreign_v4.
	if got := runSide(t, config.GroupForeign, "cdn-in-cn.blocked.test.", "1.2.3.4", true); len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("cn_v4 writes for foreign-forced China IP = %v, want [1.2.3.4]", got)
	}
	if got := runSide(t, config.GroupForeign, "cdn-in-cn.blocked.test.", "1.2.3.4", false); len(got) != 0 {
		t.Fatalf("foreign_v4 writes for foreign-forced China IP = %v, want empty", got)
	}

	// foreign-forced returning non-China IP 8.8.8.8 -> written to foreign_v4.
	if got := runSide(t, config.GroupForeign, "ext.blocked.test.", "8.8.8.8", false); len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("foreign_v4 writes for foreign-forced external IP = %v, want [8.8.8.8]", got)
	}
	if got := runSide(t, config.GroupForeign, "ext.blocked.test.", "8.8.8.8", true); len(got) != 0 {
		t.Fatalf("cn_v4 writes for foreign-forced external IP = %v, want empty", got)
	}

	// cn-forced returning non-China IP 8.8.8.8 -> still written to foreign_v4 by APNIC table.
	if got := runSide(t, config.GroupCN, "ext.direct.test.", "8.8.8.8", false); len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("foreign_v4 writes for cn-forced external IP = %v, want [8.8.8.8]", got)
	}
	if got := runSide(t, config.GroupCN, "ext.direct.test.", "8.8.8.8", true); len(got) != 0 {
		t.Fatalf("cn_v4 writes for cn-forced external IP = %v, want empty", got)
	}
}

func TestDomainListMixedForcesPerLineGroups(t *testing.T) {
	cn := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:     {"acb.test. 60 IN A 1.2.3.4"},
		dns.TypeAAAA:  {"acb.test. 60 IN AAAA 2400::1"},
		dns.TypeHTTPS: {"acb.test. 60 IN HTTPS 1 . ipv4hint=1.2.3.4"},
		dns.TypeSVCB:  {"acb.test. 60 IN SVCB 1 svc.acb.test. ipv4hint=1.2.3.4"},
		dns.TypeTXT:   {`acb.test. 60 IN TXT "from-cn"`},
	})
	foreign := newScriptedUpstream(t, map[uint16][]string{
		dns.TypeA:     {"bcd.test. 60 IN A 8.8.8.8"},
		dns.TypeAAAA:  {"bcd.test. 60 IN AAAA 2606::1"},
		dns.TypeHTTPS: {"bcd.test. 60 IN HTTPS 1 . ipv4hint=8.8.8.8"},
		dns.TypeSVCB:  {"bcd.test. 60 IN SVCB 1 svc.bcd.test. ipv4hint=8.8.8.8"},
		dns.TypeTXT:   {`bcd.test. 60 IN TXT "from-foreign"`},
	})
	sets, err := domainlist.ParseMixed(strings.NewReader("acb.test cn\nbcd.test foreign\n"))
	if err != nil {
		t.Fatalf("ParseMixed: %v", err)
	}
	matcher := domainlist.Compile(sets...)
	s := New(Options{
		UpstreamTimeout: time.Second,
		CacheMaxTTL:     time.Minute,
		DomainList:      func() *domainlist.Matcher { return matcher },
	}, cn.group(t), foreign.group(t), func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTXT} {
		resp := s.Handle(requestForName("acb.test.", qtype))
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("acb %s response = %v, want one answer", dns.TypeToString[qtype], resp)
		}
	}
	if got := cn.count(dns.TypeA); got != 1 {
		t.Fatalf("cn A probes/count = %d, want exactly the forced A query (no IPv4 probe on IPv6 queries)", got)
	}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTXT} {
		if got := cn.count(qtype); got != 1 {
			t.Fatalf("cn %s count = %d, want 1 for acb-only rules", dns.TypeToString[qtype], got)
		}
		if got := foreign.count(qtype); got != 0 {
			t.Fatalf("foreign %s count = %d, want 0 for acb cn rule", dns.TypeToString[qtype], got)
		}
	}

	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTXT} {
		resp := s.Handle(requestForName("bcd.test.", qtype))
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("bcd %s response = %v, want one answer", dns.TypeToString[qtype], resp)
		}
		if got := foreign.count(qtype); got != 1 {
			t.Fatalf("foreign %s count = %d, want 1 for bcd-only rules", dns.TypeToString[qtype], got)
		}
		if got := cn.count(qtype); got != 1 {
			t.Fatalf("cn %s count = %d, want no extra query for bcd foreign rule", dns.TypeToString[qtype], got)
		}
	}
	if got := cn.count(dns.TypeA); got != 1 {
		t.Fatalf("cn received A probe for bcd foreign-forced rule: count=%d", got)
	}
}

func TestDomainListMixedNFTSetStillUsesAPNICClassification(t *testing.T) {
	sets, err := domainlist.ParseMixed(strings.NewReader("cn-side.test cn\nforeign-side.test foreign\n"))
	if err != nil {
		t.Fatalf("ParseMixed: %v", err)
	}
	matcher := domainlist.Compile(sets...)
	record := func(name, ip string, watchCN bool) []string {
		t.Helper()
		cn, _ := fakeGroup(t, fmt.Sprintf("%s 60 IN A %s", name, ip))
		foreign, _ := fakeGroup(t, fmt.Sprintf("%s 60 IN A %s", name, ip))
		var cnCfg, foreignCfg *config.NftSet
		if watchCN {
			cnCfg = &config.NftSet{Family: "inet", Table: "t", Set: "cn_v4"}
		} else {
			foreignCfg = &config.NftSet{Family: "inet", Table: "t", Set: "foreign_v4"}
		}
		writer := nftset.NewWriter(cnCfg, foreignCfg)
		var mu sync.Mutex
		var recorded []string
		writer.SetWriteFunc(func(ips []net.IP) error {
			mu.Lock()
			defer mu.Unlock()
			for _, ip := range ips {
				recorded = append(recorded, ip.String())
			}
			return nil
		})
		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), writer)
		resp := s.Handle(requestForName(name, dns.TypeA))
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("%s response = %v, want one A", name, resp)
		}
		mu.Lock()
		defer mu.Unlock()
		return recorded
	}

	// Forced cn but non-China IP: still classified into foreign_v4 by APNIC.
	if got := record("cn-side.test.", "8.8.8.8", false); len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("foreign_v4 writes for forced cn non-China IP = %v, want [8.8.8.8]", got)
	}
	if got := record("cn-side.test.", "8.8.8.8", true); len(got) != 0 {
		t.Fatalf("cn_v4 writes for forced cn non-China IP = %v, want none", got)
	}
	// Forced foreign but China IP: still classified into cn_v4 by APNIC.
	if got := record("foreign-side.test.", "1.2.3.4", true); len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("cn_v4 writes for forced foreign China IP = %v, want [1.2.3.4]", got)
	}
	if got := record("foreign-side.test.", "1.2.3.4", false); len(got) != 0 {
		t.Fatalf("foreign_v4 writes for forced foreign China IP = %v, want none", got)
	}
}

func TestDomainListForcesIPv6HTTPSAndPassthrough(t *testing.T) {
	t.Run("foreign forced skips cn and honors NODATA and SERVFAIL", func(t *testing.T) {
		cn := newScriptedUpstream(t, map[uint16][]string{
			dns.TypeA:    {"test.com. 60 IN A 1.2.3.4"},
			dns.TypeAAAA: {"test.com. 60 IN AAAA 2400::1"},
			dns.TypeTXT:  {`test.com. 60 IN TXT "from-cn"`},
		})
		foreign := newScriptedUpstream(t, map[uint16][]string{
			dns.TypeHTTPS: {"test.com. 60 IN HTTPS 1 . ipv4hint=8.8.8.8 ipv6hint=2606::1"},
			dns.TypeSVCB:  {"test.com. 60 IN SVCB 1 svc.test.com. ipv4hint=8.8.8.8 ipv6hint=2606::2"},
			dns.TypeTXT:   {`test.com. 60 IN TXT "from-foreign"`},
		})
		matcher := compileDomainRules(t, config.GroupForeign, "test.com\n")
		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn.group(t), foreign.group(t), func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

		// foreign has no AAAA -> keeps foreign's NODATA, never falls back to cn or probes cn A.
		aaaaResp := s.Handle(request(dns.TypeAAAA))
		if aaaaResp.Rcode != dns.RcodeSuccess || len(aaaaResp.Answer) != 0 {
			t.Fatalf("AAAA response = %v, want NODATA from foreign", aaaaResp)
		}

		// HTTPS, SVCB, and TXT all go strictly to foreign.
		httpsResp := s.Handle(request(dns.TypeHTTPS))
		if httpsResp.Rcode != dns.RcodeSuccess || len(httpsResp.Answer) != 1 {
			t.Fatalf("HTTPS response = %v, want 1 record", httpsResp)
		}
		svcbResp := s.Handle(request(dns.TypeSVCB))
		if svcbResp.Rcode != dns.RcodeSuccess || len(svcbResp.Answer) != 1 {
			t.Fatalf("SVCB response = %v, want 1 record", svcbResp)
		}
		txtResp := s.Handle(request(dns.TypeTXT))
		if txtResp.Rcode != dns.RcodeSuccess || len(txtResp.Answer) != 1 || txtResp.Answer[0].(*dns.TXT).Txt[0] != "from-foreign" {
			t.Fatalf("TXT response = %v, want from-foreign", txtResp.Answer)
		}

		if cn.count(dns.TypeA)+cn.count(dns.TypeAAAA)+cn.count(dns.TypeHTTPS)+cn.count(dns.TypeSVCB)+cn.count(dns.TypeTXT) != 0 {
			t.Fatalf("cn received unexpected queries: %+v", cn.queries)
		}

		// When foreign fails on TXT, return SERVFAIL with 0 cn hits.
		foreign.mu.Lock()
		foreign.rcodes = map[uint16]int{dns.TypeTXT: dns.RcodeServerFailure}
		foreign.answers[dns.TypeTXT] = nil
		foreign.mu.Unlock()

		failResp := s.Handle(request(dns.TypeTXT))
		if failResp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("failed TXT rcode = %s, want SERVFAIL", dns.RcodeToString[failResp.Rcode])
		}
		if cn.count(dns.TypeTXT) != 0 {
			t.Fatalf("cn received fallback TXT query")
		}
	})

	t.Run("foreign forced with drop-ipv6 returns synthetic NODATA and strips ipv6hint", func(t *testing.T) {
		cn := newScriptedUpstream(t, map[uint16][]string{
			dns.TypeAAAA:  {"test.com. 60 IN AAAA 2400::1"},
			dns.TypeHTTPS: {"test.com. 60 IN HTTPS 1 . ipv6hint=2400::1"},
		})
		foreign := newScriptedUpstream(t, map[uint16][]string{
			dns.TypeAAAA:  {"test.com. 60 IN AAAA 2606::1"},
			dns.TypeHTTPS: {"test.com. 60 IN HTTPS 1 . ipv4hint=8.8.8.8 ipv6hint=2606::1"},
			dns.TypeSVCB:  {"test.com. 60 IN SVCB 1 svc.test.com. ipv4hint=8.8.8.8 ipv6hint=2606::2"},
		})
		matcher := compileDomainRules(t, config.GroupForeign, "test.com\n")
		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn.group(t), withDrop(t, foreign.group(t)), func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

		// IN AAAA immediately returns synthetic NODATA with 0 upstream queries to either group.
		aaaaResp := s.Handle(request(dns.TypeAAAA))
		if aaaaResp.Rcode != dns.RcodeSuccess || len(aaaaResp.Answer) != 0 || len(aaaaResp.Ns) != 1 {
			t.Fatalf("AAAA response = %v, want synthesized NODATA", aaaaResp)
		}
		if foreign.count(dns.TypeAAAA) != 0 || cn.count(dns.TypeAAAA) != 0 || cn.count(dns.TypeA) != 0 {
			t.Fatalf("unexpected queries: foreign=%+v cn=%+v", foreign.queries, cn.queries)
		}

		// IN HTTPS and IN SVCB query only foreign and strip ipv6hint.
		httpsResp := s.Handle(request(dns.TypeHTTPS))
		v4, v6 := svcbHints(httpsResp.Answer[0].(*dns.HTTPS).Value)
		if len(v4) != 1 || len(v6) != 0 {
			t.Fatalf("HTTPS hints = v4:%v v6:%v, want v4 only", v4, v6)
		}
		svcbResp := s.Handle(request(dns.TypeSVCB))
		v4, v6 = svcbHints(svcbResp.Answer[0].(*dns.SVCB).Value)
		if len(v4) != 1 || len(v6) != 0 {
			t.Fatalf("SVCB hints = v4:%v v6:%v, want v4 only", v4, v6)
		}
		if len(cn.queries) != 0 {
			t.Fatalf("cn received unexpected queries: %+v", cn.queries)
		}
	})

	t.Run("cn forced queries only cn across types", func(t *testing.T) {
		cn := newScriptedUpstream(t, map[uint16][]string{
			dns.TypeAAAA: {"test.com. 60 IN AAAA 2400::2"},
			dns.TypeTXT:  {`test.com. 60 IN TXT "from-cn"`},
		})
		foreign := newScriptedUpstream(t, map[uint16][]string{
			dns.TypeAAAA: {"test.com. 60 IN AAAA 2606::2"},
			dns.TypeTXT:  {`test.com. 60 IN TXT "from-foreign"`},
		})
		matcher := compileDomainRules(t, config.GroupCN, "test.com\n")
		s := New(Options{
			UpstreamTimeout: time.Second,
			CacheMaxTTL:     time.Minute,
			DomainList:      func() *domainlist.Matcher { return matcher },
		}, cn.group(t), foreign.group(t), func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

		if got := aaaaAnswer(t, s.Handle(request(dns.TypeAAAA))); got != "2400::2" {
			t.Fatalf("AAAA = %s, want 2400::2 from cn", got)
		}
		txtResp := s.Handle(request(dns.TypeTXT))
		if txtResp.Rcode != dns.RcodeSuccess || len(txtResp.Answer) != 1 || txtResp.Answer[0].(*dns.TXT).Txt[0] != "from-cn" {
			t.Fatalf("TXT = %v, want from-cn", txtResp.Answer)
		}
		if len(foreign.queries) != 0 {
			t.Fatalf("foreign received unexpected queries: %+v", foreign.queries)
		}

		// cn failure returns SERVFAIL without falling back to foreign.
		cn.mu.Lock()
		cn.rcodes = map[uint16]int{dns.TypeAAAA: dns.RcodeServerFailure}
		cn.answers[dns.TypeAAAA] = nil
		cn.mu.Unlock()
		if resp := s.Handle(request(dns.TypeAAAA)); resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("failed AAAA rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if len(foreign.queries) != 0 {
			t.Fatalf("foreign received fallback query: %+v", foreign.queries)
		}
	})
}

func TestDomainListPrecedenceAndSubdomains(t *testing.T) {
	gfwSet, err := domainlist.Parse(strings.NewReader("google.com\n"), config.GroupForeign)
	if err != nil {
		t.Fatal(err)
	}
	overrideSet, err := domainlist.Parse(strings.NewReader("dl.google.com\nfull:exact.google.com\n"), config.GroupCN)
	if err != nil {
		t.Fatal(err)
	}
	matcher := domainlist.Compile(gfwSet, overrideSet)

	replyName := func(ip string) func(*dns.Msg) *dns.Msg {
		return func(req *dns.Msg) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetReply(req)
			rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", req.Question[0].Name, ip))
			if err != nil {
				t.Errorf("build RR: %v", err)
			} else {
				msg.Answer = []dns.RR{rr}
			}
			return msg
		}
	}
	cn, _ := fakeGroupHandler(t, replyName("1.2.3.4"))
	foreign, _ := fakeGroupHandler(t, replyName("9.9.9.9"))

	s := New(Options{
		UpstreamTimeout: time.Second,
		CacheMaxTTL:     time.Minute,
		DomainList:      func() *domainlist.Matcher { return matcher },
	}, cn, foreign, func() *chnroute.Set { return chinaSet(t) }, cache.New(32, time.Minute), nftset.NewWriter(nil, nil))

	for _, tc := range []struct {
		name string
		want string
	}{
		{"www.google.com.", "9.9.9.9"},
		{"dl.google.com.", "1.2.3.4"},
		{"sub.dl.google.com.", "1.2.3.4"},
		{"exact.google.com.", "1.2.3.4"},
		{"sub.exact.google.com.", "9.9.9.9"},
	} {
		resp := s.Handle(requestForName(tc.name, dns.TypeA))
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != tc.want {
			t.Fatalf("%s resolved to %v, want %s", tc.name, resp.Answer, tc.want)
		}
	}
}

func TestDomainListRefreshInvalidatesCache(t *testing.T) {
	cn, cnReqs := fakeGroup(t, "test.com. 60 IN A 1.2.3.4")
	foreign, foreignReqs := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	china := chinaSet(t)

	var matcherPtr atomic.Pointer[domainlist.Matcher]
	matcherPtr.Store(domainlist.Compile())

	s := New(Options{
		UpstreamTimeout: time.Second,
		CacheMaxTTL:     time.Minute,
		DomainList:      matcherPtr.Load,
	}, cn, foreign, func() *chnroute.Set { return china }, cache.New(16, time.Minute), nftset.NewWriter(nil, nil))

	first := s.Handle(request(dns.TypeA))
	if first.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Fatalf("first = %v, want 1.2.3.4", first.Answer)
	}
	// Warm cache hit before swap.
	second := s.Handle(request(dns.TypeA))
	if second.Answer[0].(*dns.A).A.String() != "1.2.3.4" || cnReqs.Load() != 1 {
		t.Fatalf("expected cached hit before swap: cn=%d", cnReqs.Load())
	}
	foreignBefore := foreignReqs.Load()

	// Swap in a foreign rule for test.com; old A cache entry must be invalidated immediately.
	matcherPtr.Store(compileDomainRules(t, config.GroupForeign, "test.com\n"))
	third := s.Handle(request(dns.TypeA))
	if third.Answer[0].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatalf("third = %v, want 8.8.8.8 after domain list refresh", third.Answer)
	}
	if foreignReqs.Load()-foreignBefore != 1 || cnReqs.Load() != 1 {
		t.Fatalf("upstream counts after swap: cn=%d foreignDelta=%d, want cn=1 foreignDelta=1", cnReqs.Load(), foreignReqs.Load()-foreignBefore)
	}
}
