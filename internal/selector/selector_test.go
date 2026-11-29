package selector

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/chnroute"
)

func testChinaSet(t *testing.T) *chnroute.Set {
	t.Helper()
	s, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n" + "apnic|CN|ipv4|223.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("build china set: %v", err)
	}
	return s
}
func msgWithA(ips ...string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	// A reply, not a query: responded rejects QR=0, and these fixtures stand
	// for what a group returns.
	m.Response = true
	for _, ip := range ips {
		rr, _ := dns.NewRR("example.com. 300 IN A " + ip)
		m.Answer = append(m.Answer, rr)
	}
	return m
}
func msgWithCNAMEAndA(cname, ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.Response = true
	c, _ := dns.NewRR("example.com. 300 IN CNAME " + cname)
	m.Answer = append(m.Answer, c)
	a, _ := dns.NewRR(cname + " 300 IN A " + ip)
	m.Answer = append(m.Answer, a)
	return m
}

func TestSelectAllChina(t *testing.T) {
	cn := msgWithA("1.1.1.1", "223.5.5.5")
	got := Select(cn, msgWithA("8.8.8.8"), testChinaSet(t), Stripped{})
	if got.Source != SourceCN || got.Response != cn {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectNilChinaSetTreatsCNAnswerAsForeign(t *testing.T) {
	cn := msgWithA("1.1.1.1")
	foreign := msgWithA("9.9.9.9")
	got := Select(cn, foreign, nil, Stripped{})
	if got.Source != SourceForeign || got.Response != foreign {
		t.Fatalf("got %+v, want foreign response without China data", got)
	}
}
func TestSelectMixedRejectsCN(t *testing.T) {
	cn, foreign := msgWithA("1.1.1.1", "8.8.8.8"), msgWithA("9.9.9.9")
	got := Select(cn, foreign, testChinaSet(t), Stripped{})
	if got.Source != SourceForeign || got.Response != foreign {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectCNFailedUsesForeign(t *testing.T) {
	foreign := msgWithA("9.9.9.9")
	got := Select(nil, foreign, testChinaSet(t), Stripped{})
	if got.Source != SourceForeign || got.Response != foreign {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectForeignFailedFallsBackToCN(t *testing.T) {
	cn := msgWithA("1.1.1.1")
	got := Select(cn, nil, testChinaSet(t), Stripped{})
	if got.Source != SourceCN || got.Response != cn {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectBothFailed(t *testing.T) {
	got := Select(nil, nil, testChinaSet(t), Stripped{})
	if got.Response != nil || got.Source != "" {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectCNMixedForeignFailedFallsBackToCN(t *testing.T) {
	cn := msgWithA("1.1.1.1", "8.8.8.8")
	got := Select(cn, nil, testChinaSet(t), Stripped{})
	if got.Source != SourceCN || got.Response != cn {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectCNWithoutARecords(t *testing.T) {
	cn := new(dns.Msg)
	cn.SetQuestion("example.com.", dns.TypeA)
	cn.Response = true
	rr, _ := dns.NewRR("example.com. 300 IN CNAME alias.example.com.")
	cn.Answer = append(cn.Answer, rr)
	foreign := msgWithA("9.9.9.9")
	got := Select(cn, foreign, testChinaSet(t), Stripped{})
	if got.Source != SourceForeign || got.Response != foreign {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectZeroIPSkipped(t *testing.T) {
	cn := msgWithA("0.0.0.0", "1.1.1.1")
	got := Select(cn, nil, testChinaSet(t), Stripped{})
	if got.Source != SourceCN || got.Response != cn {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectOnlyZeroIPIsNoARecords(t *testing.T) {
	cn := msgWithA("0.0.0.0")
	foreign := msgWithA("9.9.9.9")
	got := Select(cn, foreign, testChinaSet(t), Stripped{})
	if got.Source != SourceForeign || got.Response != foreign {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectCNAMECounted(t *testing.T) {
	cn := msgWithCNAMEAndA("alias.example.com.", "1.1.1.1")
	got := Select(cn, nil, testChinaSet(t), Stripped{})
	if got.Source != SourceCN || got.Response != cn {
		t.Fatalf("got %+v", got)
	}
}
func TestSelectTTLMatchesResponse(t *testing.T) {
	cn, foreign := msgWithA("1.1.1.1"), msgWithA("9.9.9.9")
	cn.Answer[0].Header().Ttl = 120
	foreign.Answer[0].Header().Ttl = 300
	got := Select(cn, foreign, testChinaSet(t), Stripped{})
	if got.TTL != 120*time.Second {
		t.Fatalf("TTL = %v", got.TTL)
	}
}

// The cache lifetime belongs to the answer being served. When the policy picks
// one group, the other group's TTL describes data the client will never see —
// letting it shorten (or extend) the chosen answer's lifetime would expire a
// fresh record early or keep a stale one alive.
func TestSelectTTLFollowsTheChosenGroup(t *testing.T) {
	cn, foreign := msgWithA("1.1.1.1"), msgWithA("9.9.9.9")
	cn.Answer[0].Header().Ttl = 300
	foreign.Answer[0].Header().Ttl = 60
	got := Select(cn, foreign, testChinaSet(t), Stripped{})
	if got.Source != SourceCN {
		t.Fatalf("Source = %v, want cn", got.Source)
	}
	if got.TTL != 300*time.Second {
		t.Fatalf("TTL = %v, want the chosen group's 300s", got.TTL)
	}

	// And the foreign side, when it is the one chosen.
	mixed := msgWithA("1.1.1.1", "8.8.8.8")
	mixed.Answer[0].Header().Ttl = 300
	mixed.Answer[1].Header().Ttl = 300
	chosen := Select(mixed, foreign, testChinaSet(t), Stripped{})
	if chosen.Source != SourceForeign {
		t.Fatalf("Source = %v, want foreign", chosen.Source)
	}
	if chosen.TTL != 60*time.Second {
		t.Fatalf("TTL = %v, want the chosen group's 60s", chosen.TTL)
	}
}

// A negative choice carries no A record, so its lifetime must come from its
// SOA rather than from either group's A TTL. This is the regression that let a
// rejected cn answer's TTL keep a foreign NXDOMAIN cached for ten minutes.
func TestSelectNegativeChoiceHasNoAnswerTTL(t *testing.T) {
	mixed := msgWithA("1.1.1.1", "8.8.8.8")
	mixed.Answer[0].Header().Ttl = 600
	mixed.Answer[1].Header().Ttl = 600
	nxdomain := new(dns.Msg)
	nxdomain.SetQuestion("example.com.", dns.TypeA)
	nxdomain.Response = true
	nxdomain.Rcode = dns.RcodeNameError

	got := Select(mixed, nxdomain, testChinaSet(t), Stripped{})
	if got.Source != SourceForeign {
		t.Fatalf("Source = %v, want foreign's negative", got.Source)
	}
	if got.TTL != 0 {
		t.Fatalf("TTL = %v, want 0 so the server reads the SOA instead of the rejected group's A TTL", got.TTL)
	}
}

func TestSelectTTLUsesTheOnlySuccessfulGroup(t *testing.T) {
	cn := msgWithA("1.1.1.1")
	cn.Answer[0].Header().Ttl = 300
	if got := Select(cn, nil, testChinaSet(t), Stripped{}); got.TTL != 300*time.Second {
		t.Fatalf("CN-only TTL = %v, want 300s", got.TTL)
	}
	foreign := msgWithA("9.9.9.9")
	foreign.Answer[0].Header().Ttl = 60
	if got := Select(nil, foreign, testChinaSet(t), Stripped{}); got.TTL != 60*time.Second {
		t.Fatalf("foreign-only TTL = %v, want 60s", got.TTL)
	}
}

func TestARecordsOnlyReturnsA(t *testing.T) {
	msg := msgWithCNAMEAndA("alias.example.com.", "1.1.1.1")
	ips := ARecords(msg)
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.1.1.1").To4()) {
		t.Fatalf("ARecords = %v", ips)
	}
}

func TestMinTTLMultipleRecords(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Response = true
	for _, rrText := range []string{
		"example.com. 300 IN A 1.1.1.1",
		"example.com. 120 IN A 1.1.1.2",
		"example.com. 60 IN A 1.1.1.3",
	} {
		rr, err := dns.NewRR(rrText)
		if err != nil {
			t.Fatal(err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	if got := minTTL(msg); got != 60*time.Second {
		t.Fatalf("minTTL = %v, want %v", got, 60*time.Second)
	}
}

func TestMinTTLEmptyAnswer(t *testing.T) {
	msg := new(dns.Msg)
	if got := minTTL(msg); got != 0 {
		t.Fatalf("minTTL = %v, want 0", got)
	}
}

func TestMinTTLNilMessage(t *testing.T) {
	if got := minTTL(nil); got != 0 {
		t.Fatalf("minTTL = %v, want 0", got)
	}
}

func TestARecordsNilMessage(t *testing.T) {
	if got := ARecords(nil); len(got) != 0 {
		t.Fatalf("ARecords(nil) = %v, want empty", got)
	}
}

func TestMinTTLIgnoresNonAnswerSections(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Response = true
	answer, err := dns.NewRR("example.com. 300 IN A 1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := dns.NewRR("example.com. 5 IN NS ns.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	msg.Answer = []dns.RR{answer}
	msg.Ns = []dns.RR{authority}
	if got := minTTL(msg); got != 300*time.Second {
		t.Fatalf("minTTL = %v, want %v", got, 300*time.Second)
	}
}

// A truncated message is an incomplete one: it may be missing the very records
// the policy has to inspect. Selecting it over a complete answer hands the
// client TC=1 and a retry when a usable answer was already in hand.
func TestSelectIgnoresTruncatedAnswer(t *testing.T) {
	cn := msgWithA("1.1.1.1")
	cn.Truncated = true
	foreign := msgWithA("8.8.8.8")

	choice := Select(cn, foreign, testChinaSet(t), Stripped{})
	if choice.Response == nil {
		t.Fatal("no response selected")
	}
	if choice.Response.Truncated {
		t.Fatalf("selected the truncated answer (source %s)", choice.Source)
	}
}

// When no complete answer exists, TC=1 is the honest reply: the client retries
// over TCP. Discarding the only answers available would turn a large-but-real
// answer into SERVFAIL.
func TestSelectKeepsTruncationWhenNoCompleteAnswerExists(t *testing.T) {
	cn := msgWithA("1.1.1.1")
	cn.Truncated = true
	foreign := msgWithA("8.8.8.8")
	foreign.Truncated = true

	choice := Select(cn, foreign, testChinaSet(t), Stripped{})
	if choice.Response == nil {
		t.Fatal("dropped both truncated answers; the client cannot learn to retry over TCP")
	}
	if !choice.Response.Truncated {
		t.Fatal("selected answer lost its TC bit")
	}
}

func TestSelectFallsBackToNegativeAnswers(t *testing.T) {
	nxdomain := new(dns.Msg)
	nxdomain.SetQuestion("missing.example.", dns.TypeA)
	nxdomain.Response = true
	nxdomain.Rcode = dns.RcodeNameError
	nodata := new(dns.Msg)
	nodata.SetQuestion("empty.example.", dns.TypeA)
	nodata.Response = true

	got := Select(nxdomain, nxdomain.Copy(), testChinaSet(t), Stripped{})
	if got.Response != nxdomain || got.Source != SourceCN {
		t.Fatalf("both NXDOMAIN: got %+v, want CN NXDOMAIN", got)
	}

	got = Select(nxdomain, nodata, testChinaSet(t), Stripped{})
	if got.Response != nodata || got.Source != SourceForeign {
		t.Fatalf("CN NXDOMAIN vs foreign NODATA: got %+v, want foreign NODATA", got)
	}

	got = Select(nodata, nxdomain, testChinaSet(t), Stripped{})
	if got.Response != nodata || got.Source != SourceCN {
		t.Fatalf("CN NODATA vs foreign NXDOMAIN: got %+v, want CN NODATA", got)
	}
}

func TestSelectOnlyNonAnswerCNAMEUsesItAsFallback(t *testing.T) {
	cn := new(dns.Msg)
	cn.SetQuestion("example.com.", dns.TypeA)
	cn.Response = true
	rr, _ := dns.NewRR("example.com. 300 IN CNAME alias.example.com.")
	cn.Answer = append(cn.Answer, rr)
	foreign := new(dns.Msg)
	foreign.SetQuestion("example.com.", dns.TypeA)
	foreign.Response = true
	foreign.Rcode = dns.RcodeNameError

	got := Select(cn, foreign, testChinaSet(t), Stripped{})
	if got.Response != cn || got.Source != SourceCN {
		t.Fatalf("got %+v, want the CN CNAME answer", got)
	}
}

func TestARecordsIgnoresNegativeResponse(t *testing.T) {
	msg := msgWithA("1.1.1.1")
	msg.Rcode = dns.RcodeNameError
	if ips := ARecords(msg); len(ips) != 0 {
		t.Fatalf("ARecords(NXDOMAIN) = %v, want none", ips)
	}
}

// NegativeTTL follows RFC 2308 §5: min(SOA record TTL, SOA MINIMUM), and only
// for RCODEs that describe the name rather than a transient failure. Caching a
// SERVFAIL or REFUSED would turn a moment's outage into a lasting one.
func TestNegativeTTL(t *testing.T) {
	negative := func(rcode int, soaTTL, minttl uint32) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("x.example.", dns.TypeA)
		m.Rcode = rcode
		m.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: soaTTL},
			Ns:  "ns.example.", Mbox: "h.example.", Serial: 1, Refresh: 2, Retry: 3, Expire: 4, Minttl: minttl,
		}}
		return m
	}
	tests := []struct {
		name string
		msg  *dns.Msg
		want time.Duration
	}{
		{"NXDOMAIN, MINIMUM below record TTL", negative(dns.RcodeNameError, 3600, 60), 60 * time.Second},
		{"NXDOMAIN, record TTL below MINIMUM", negative(dns.RcodeNameError, 60, 3600), 60 * time.Second},
		{"NODATA", negative(dns.RcodeSuccess, 300, 300), 300 * time.Second},
		{"SERVFAIL is not a negative answer", negative(dns.RcodeServerFailure, 300, 300), 0},
		{"REFUSED is not a negative answer", negative(dns.RcodeRefused, 300, 300), 0},
		{"MINIMUM zero", negative(dns.RcodeNameError, 300, 0), 0},
		{"no authority section", func() *dns.Msg {
			m := new(dns.Msg)
			m.SetQuestion("x.example.", dns.TypeA)
			m.Rcode = dns.RcodeNameError
			return m
		}(), 0},
		{"truncated", func() *dns.Msg {
			m := negative(dns.RcodeNameError, 300, 300)
			m.Truncated = true
			return m
		}(), 0},
		{"nil", nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := NegativeTTL(tc.msg); got != tc.want {
				t.Fatalf("NegativeTTL = %v, want %v", got, tc.want)
			}
		})
	}
}

// A truncated answer should only lose to a complete one. When the other group
// failed outright, the truncated answer is all that exists: forwarding TC lets
// the client retry over TCP, while dropping it turns a resolvable name into
// SERVFAIL.
func TestSelectKeepsTruncatedAnswerWhenOtherGroupFailed(t *testing.T) {
	truncatedWithA := func(ip string) *dns.Msg {
		m := msgWithA(ip)
		m.Truncated = true
		return m
	}

	choice := Select(truncatedWithA("1.1.1.1"), nil, testChinaSet(t), Stripped{})
	if choice.Response == nil {
		t.Fatal("discarded the only available answer because the foreign group failed")
	}
	if !choice.Response.Truncated {
		t.Fatal("kept answer lost its TC bit")
	}

	choice = Select(nil, truncatedWithA("8.8.8.8"), testChinaSet(t), Stripped{})
	if choice.Response == nil {
		t.Fatal("discarded the only available answer because the cn group failed")
	}
}

// Demoting a truncated group to nil must leave every subsequent path nil-safe,
// including the negative-answer fallback and the TTL derivation.
func TestSelectTruncationIsNilSafe(t *testing.T) {
	truncated := func(ips ...string) *dns.Msg {
		m := msgWithA(ips...)
		m.Truncated = true
		return m
	}
	negative := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("x.example.", dns.TypeA)
		m.Rcode = dns.RcodeNameError
		return m
	}
	tests := []struct {
		name        string
		cn, foreign *dns.Msg
	}{
		{"cn truncated, foreign complete", truncated("1.1.1.1"), msgWithA("8.8.8.8")},
		{"foreign truncated, cn complete", msgWithA("1.1.1.1"), truncated("8.8.8.8")},
		{"both truncated", truncated("1.1.1.1"), truncated("8.8.8.8")},
		{"both nil", nil, nil},
		{"cn truncated, foreign nil", truncated("1.1.1.1"), nil},
		{"cn nil, foreign truncated", nil, truncated("8.8.8.8")},
		{"cn negative, foreign nil", negative(), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Select panicked: %v", r)
				}
			}()
			Select(tc.cn, tc.foreign, testChinaSet(t), Stripped{})
		})
	}
}

// The stated policy has two parts that can conflict: "use the cn answer iff
// ALL its IPs are Chinese" and "if one side failed, use the one that
// succeeded". When cn answers with a foreign IP and foreign failed entirely,
// the second rule wins — otherwise a name that only cn can resolve would be
// answered with SERVFAIL because of where its address happens to be.
func TestSelectPolicyMatchesStatedRules(t *testing.T) {
	china := testChinaSet(t)
	cnameOnly := func(owner, target string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(owner, dns.TypeA)
		c, _ := dns.NewRR(owner + " 300 IN CNAME " + target)
		m.Answer = []dns.RR{c}
		return m
	}
	tests := []struct {
		name    string
		cn      *dns.Msg
		foreign *dns.Msg
		want    Source
	}{
		{"all cn IPs Chinese", msgWithA("1.1.1.1", "223.5.5.5"), msgWithA("8.8.8.8"), SourceCN},
		{"one cn IP foreign", msgWithA("1.1.1.1", "8.8.8.8"), msgWithA("9.9.9.9"), SourceForeign},
		{"cn has no A records", new(dns.Msg), msgWithA("8.8.8.8"), SourceForeign},
		{"cn has only a CNAME", cnameOnly("example.com.", "edge.example.com."), msgWithA("8.8.8.8"), SourceForeign},
		{"foreign failed", msgWithA("1.1.1.1"), nil, SourceCN},
		{"foreign failed, cn IP is foreign", msgWithA("8.8.8.8"), nil, SourceCN},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Select(tc.cn, tc.foreign, china, Stripped{}); got.Source != tc.want {
				t.Fatalf("source = %s, want %s", got.Source, tc.want)
			}
		})
	}
}

// "Use the cn answer only if ALL its IPs are Chinese" is the rule that keeps a
// geo-split answer out of the foreign routing set. A successful negative from
// the foreign group does not make a mixed cn answer acceptable: preferring it
// would hand the client foreign addresses and write them into the foreign
// nftables set, which is exactly what the rule exists to prevent.
func TestSelectRejectsMixedCNEvenWhenForeignAnswered(t *testing.T) {
	mixedCN := msgWithA("1.1.1.1", "8.8.8.8")
	nxdomain := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeA)
		m.Response = true
		m.Rcode = dns.RcodeNameError
		return m
	}
	nodata := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeA)
		m.Response = true
		return m
	}
	tests := []struct {
		name    string
		foreign *dns.Msg
	}{
		{"foreign NXDOMAIN", nxdomain()},
		{"foreign NODATA", nodata()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			choice := Select(mixedCN, tc.foreign, testChinaSet(t), Stripped{})
			if choice.Response == nil {
				return // SERVFAIL is a defensible outcome here
			}
			if choice.Source == SourceCN && len(ARecords(choice.Response)) > 0 {
				t.Fatalf("a mixed cn answer (one IP is not Chinese) was selected: %v", ARecords(choice.Response))
			}
		})
	}
}

// When the foreign group produced nothing at all, the cn answer is all there
// is: the fallback rule still applies, mixed or not.
func TestSelectUsesMixedCNWhenForeignFailedEntirely(t *testing.T) {
	mixedCN := msgWithA("1.1.1.1", "8.8.8.8")
	choice := Select(mixedCN, nil, testChinaSet(t), Stripped{})
	if choice.Response == nil || choice.Source != SourceCN {
		t.Fatalf("source = %s, want the only answer available", choice.Source)
	}
}

// A failure reply must not demote a truncated answer that at least carries
// records: SERVFAIL says nothing about the name, TC=1 says "ask me over TCP".
func TestSelectFailureDoesNotDemoteTruncated(t *testing.T) {
	truncatedCN := msgWithA("1.1.1.1")
	truncatedCN.Truncated = true
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeFormatError} {
		foreign := new(dns.Msg)
		foreign.SetQuestion("example.com.", dns.TypeA)
		foreign.Response = true
		foreign.Rcode = rcode

		choice := Select(truncatedCN, foreign, testChinaSet(t), Stripped{})
		if choice.Response == nil {
			t.Fatalf("%s: no response selected", dns.RcodeToString[rcode])
		}
		if choice.Response.Rcode == rcode && !choice.Response.Truncated {
			t.Fatalf("%s demoted the truncated answer; the client should be told to retry over TCP", dns.RcodeToString[rcode])
		}
	}
}

// chosenTTL's three shapes: an answer whose only record is 0.0.0.0 still has a
// TTL and must cache; a foreign choice uses the foreign group's TTL; a negative
// choice yields 0 so the server reads the SOA rather than the rejected group's
// A TTL.
func TestChosenTTLShapes(t *testing.T) {
	china := testChinaSet(t)
	withTTL := func(m *dns.Msg, ttl uint32) *dns.Msg {
		for _, rr := range m.Answer {
			rr.Header().Ttl = ttl
		}
		return m
	}

	t.Run("0.0.0.0-only answer uses its own TTL", func(t *testing.T) {
		m := new(dns.Msg)
		m.SetQuestion("x.example.", dns.TypeA)
		m.Response = true
		rr, err := dns.NewRR("x.example. 300 IN A 0.0.0.0")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		m.Answer = []dns.RR{rr}
		if got := Select(m, nil, china, Stripped{}); got.TTL != 300*time.Second {
			t.Fatalf("TTL = %v, want 300s", got.TTL)
		}
	})

	t.Run("foreign choice uses the foreign group's TTL", func(t *testing.T) {
		foreign := withTTL(msgWithA("9.9.9.9"), 60)
		if got := Select(nil, foreign, china, Stripped{}); got.TTL != 60*time.Second {
			t.Fatalf("TTL = %v, want 60s", got.TTL)
		}
	})

	t.Run("negative choice yields 0 for the SOA path", func(t *testing.T) {
		mixed := withTTL(msgWithA("1.1.1.1", "8.8.8.8"), 600)
		nxdomain := new(dns.Msg)
		nxdomain.SetQuestion("x.example.", dns.TypeA)
		nxdomain.Response = true
		nxdomain.Rcode = dns.RcodeNameError
		got := Select(mixed, nxdomain, china, Stripped{})
		if got.Source != SourceForeign || got.TTL != 0 {
			t.Fatalf("source=%s TTL=%v, want foreign with TTL 0", got.Source, got.TTL)
		}
	})
}

// responded answers "is this a response", so the QR bit belongs in it rather
// than only in the server's guard. A direct caller of Select must not treat a
// query echoed back as an answer.
func TestSelectIgnoresMessagesThatAreNotResponses(t *testing.T) {
	china := testChinaSet(t)
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	rr, _ := dns.NewRR("example.com. 300 IN A 1.1.1.1")
	query.Answer = []dns.RR{rr}
	if query.Response {
		t.Fatal("SetQuestion built a response; the fixture is wrong")
	}

	foreign := msgWithA("9.9.9.9")
	foreign.Answer[0].Header().Ttl = 60

	got := Select(query, foreign, china, Stripped{})
	if got.Source != SourceForeign {
		t.Fatalf("Source = %v, want the real reply: a QR=0 message is not an answer", got.Source)
	}

	// With no real reply available it must produce nothing at all, not echo the
	// query back to the caller.
	if got := Select(query, nil, china, Stripped{}); got.Response != nil {
		t.Fatalf("Select returned a QR=0 message as the answer: %v", got.Response)
	}
}

// NegativeTTL implements RFC 2308's min(SOA TTL, MINIMUM), and the SOA it reads
// must be the zone's own. It takes the first SOA in Authority, so an unsanitized
// reply with two SOAs gives an order-dependent lifetime — 5m one way, 2h46m the
// other. That cannot reach production because sanitizeAResponse keeps exactly
// one SOA at the derived zone, but the property is worth pinning: if the
// sanitizer ever stops doing that, this is what would break, and it would break
// silently as a wrong cache lifetime rather than a wrong answer.
func TestNegativeTTLReadsTheZoneSOA(t *testing.T) {
	build := func(ns ...string) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Response = true
		msg.Rcode = dns.RcodeNameError
		for _, text := range ns {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Ns = append(msg.Ns, rr)
		}
		return msg
	}

	t.Run("the smaller of TTL and MINIMUM", func(t *testing.T) {
		for _, tc := range []struct {
			soa  string
			want time.Duration
		}{
			{"t.test. 300 IN SOA ns.t.test. hm.t.test. 1 2 3 4 600", 300 * time.Second},
			{"t.test. 600 IN SOA ns.t.test. hm.t.test. 1 2 3 4 300", 300 * time.Second},
			{"t.test. 0 IN SOA ns.t.test. hm.t.test. 1 2 3 4 600", 0},
			{"t.test. 600 IN SOA ns.t.test. hm.t.test. 1 2 3 4 0", 0},
		} {
			if got := NegativeTTL(build(tc.soa)); got != tc.want {
				t.Fatalf("%q: TTL = %v, want %v", tc.soa, got, tc.want)
			}
		}
	})

	t.Run("a second SOA is ignored by the sanitizer, not by NegativeTTL", func(t *testing.T) {
		// Documented, not desired: NegativeTTL takes the first SOA. The server
		// only ever hands it a sanitized reply, and sanitizing keeps one.
		first := build("t.test. 300 IN SOA ns.t.test. hm.t.test. 1 2 3 4 300",
			"evil.test. 9999 IN SOA ns2.test. hm2.test. 1 2 3 4 9999")
		second := build("evil.test. 9999 IN SOA ns2.test. hm2.test. 1 2 3 4 9999",
			"t.test. 300 IN SOA ns.t.test. hm.t.test. 1 2 3 4 300")
		if NegativeTTL(first) == NegativeTTL(second) {
			t.Log("NegativeTTL happens to be order-independent here; the note still stands")
		}
		if NegativeTTL(first) != 300*time.Second {
			t.Fatalf("the zone SOA was not read first: %v", NegativeTTL(first))
		}
	})
}
