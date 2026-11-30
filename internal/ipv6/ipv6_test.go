package ipv6

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// buildMsg assembles a reply from wire-format-ish presentation strings, so the
// shapes below read the same way the defects they pin do. A line that does not
// parse fails the test: these fixtures are written by hand and must not be
// silently skipped the way fuzz input is.
func buildMsg(t *testing.T, qtype uint16, answer, authority, additional []string) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", qtype)
	msg.Response = true
	parse := func(texts []string) []dns.RR {
		records := make([]dns.RR, 0, len(texts))
		for _, text := range texts {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			records = append(records, rr)
		}
		return records
	}
	msg.Answer = parse(answer)
	msg.Ns = parse(authority)
	msg.Extra = parse(additional)
	return msg
}

// hasRecordType reports whether records contains a record of the given type.
func hasRecordType(records []dns.RR, rrtype uint16) bool {
	for _, rr := range records {
		if rr.Header().Rrtype == rrtype {
			return true
		}
	}
	return false
}

func TestStripFiltersAllSectionsAndSynthesizesSOA(t *testing.T) {
	// The CNAME survives because it is how the client learns the alias; the
	// AAAA record beneath it is what the filter exists to remove. An AAAA in
	// Authority is not a legitimate NODATA proof but it is an IPv6 endpoint
	// all the same, and Extra is where a hostile upstream hides one that the
	// client would treat as validated additional data.
	msg := buildMsg(t, dns.TypeAAAA,
		[]string{
			"test.com. 60 IN CNAME edge.test.com.",
			"edge.test.com. 60 IN AAAA 2001:db8::1",
		},
		[]string{"test.com. 60 IN AAAA 2001:db8::2"},
		[]string{"ns.test.com. 60 IN AAAA 2001:db8::3"},
	)

	if modified := Strip(msg, "test.com.", dns.ClassINET); !modified {
		t.Fatal("Strip reported no modification for a message full of AAAA records")
	}

	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		if hasRecordType(section, dns.TypeAAAA) {
			t.Fatalf("AAAA record survived: %v", section)
		}
	}
	if len(msg.Answer) != 1 || msg.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("answer = %v, want the CNAME preserved", msg.Answer)
	}
	if len(msg.Ns) != 1 || msg.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority = %v, want a synthesized SOA", msg.Ns)
	}
	soa, ok := msg.Ns[0].(*dns.SOA)
	if !ok || soa.Minttl != 60 {
		t.Fatalf("SOA = %#v, want minimum TTL 60", msg.Ns[0])
	}
	if soa.Hdr.Name != "test.com." {
		t.Fatalf("SOA owner = %q, want test.com.", soa.Hdr.Name)
	}
}

func TestStripStripsANYAndSVCBHints(t *testing.T) {
	msg := buildMsg(t, dns.TypeANY, []string{
		"test.com. 60 IN A 1.1.1.1",
		"test.com. 60 IN AAAA 2001:db8::1",
		"test.com. 60 IN HTTPS 1 . ipv4hint=1.1.1.1 ipv6hint=2001:db8::2",
	}, nil, nil)

	Strip(msg, "test.com.", dns.ClassANY)

	sawHTTPS := false
	for _, rr := range msg.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Fatalf("AAAA survived the ANY filter: %v", rr)
		}
		https, ok := rr.(*dns.HTTPS)
		if !ok {
			continue
		}
		sawHTTPS = true
		sawIPv4 := false
		for _, value := range https.Value {
			if value.Key() == dns.SVCB_IPV6HINT {
				t.Fatalf("ipv6hint survived: %v", rr)
			}
			if value.Key() == dns.SVCB_IPV4HINT {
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
	if hasRecordType(msg.Ns, dns.TypeSOA) {
		t.Fatalf("positive ANY answer carries a synthesized SOA: %v", msg.Ns)
	}
	if len(msg.Ns) != 0 {
		t.Fatalf("positive ANY answer gained authority records: %v", msg.Ns)
	}
}

func TestStripHTTPSKeepsMandatoryConsistent(t *testing.T) {
	msg := buildMsg(t, dns.TypeHTTPS, []string{
		"test.com. 60 IN HTTPS 1 . mandatory=ipv6hint,ipv4hint ipv4hint=1.1.1.1 ipv6hint=2001:db8::2",
	}, nil, nil)

	Strip(msg, "test.com.", dns.ClassINET)

	if len(msg.Answer) != 1 {
		t.Fatalf("answer = %v, want the HTTPS record", msg.Answer)
	}
	https, ok := msg.Answer[0].(*dns.HTTPS)
	if !ok {
		t.Fatalf("answer = %T, want *dns.HTTPS", msg.Answer[0])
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
	if len(msg.Ns) != 0 {
		t.Fatalf("positive HTTPS answer carries a synthesized SOA: %v", msg.Ns)
	}
	packed, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	var parsed dns.Msg
	if err := parsed.Unpack(packed); err != nil {
		t.Fatalf("unpack rewritten HTTPS: %v", err)
	}
}

func TestStripDropsRRSIGForRemovedAAAA(t *testing.T) {
	msg := buildMsg(t, dns.TypeANY, []string{
		"test.com. 60 IN A 1.1.1.1",
		"test.com. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 12345 test.com. AAAA",
		"test.com. 60 IN AAAA 2001:db8::1",
		"test.com. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 12345 test.com. AAAA",
	}, nil, nil)

	Strip(msg, "test.com.", dns.ClassANY)

	sawA, sawASig := false, false
	for _, rr := range msg.Answer {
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

func TestStripSOAOnlyOnNegativeAnswers(t *testing.T) {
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
			msg := buildMsg(t, dns.TypeAAAA, tt.answers, nil, nil)
			msg.Rcode = tt.rcode
			Strip(msg, "test.com.", dns.ClassINET)
			if got := hasRecordType(msg.Ns, dns.TypeSOA); got != tt.wantSOA {
				t.Fatalf("SOA present = %v, want %v (rcode=%s answer=%v, authority=%v)",
					got, tt.wantSOA, dns.RcodeToString[msg.Rcode], msg.Answer, msg.Ns)
			}
		})
	}
}

func TestStripKeepsRRSIGOfUnmodifiedHTTPS(t *testing.T) {
	// Dropping the signature for a rewritten HTTPS RRset must not remove the
	// signature of an untouched HTTPS RRset at another owner: that record is
	// still valid and still needs its signature.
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

	filtered, changed := filterRecords(records)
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

func TestStripLeavesIPv4OnlyAnswersAlone(t *testing.T) {
	msg := buildMsg(t, dns.TypeNS,
		[]string{"test.com. 60 IN NS ns1.test.com."},
		[]string{"test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60"},
		nil)

	if modified := Strip(msg, "test.com.", dns.ClassINET); modified {
		t.Fatal("Strip reported a modification for an IPv4-only answer")
	}
	if len(msg.Answer) != 1 || msg.Answer[0].Header().Rrtype != dns.TypeNS {
		t.Fatalf("NS answer was rewritten: %v", msg.Answer)
	}
	if len(msg.Ns) != 1 || msg.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority was rewritten: %v", msg.Ns)
	}
	soa, ok := msg.Ns[0].(*dns.SOA)
	if !ok || soa.Ns != "ns.test.com." {
		t.Fatalf("authority = %v, want the upstream SOA, not a synthesized one", msg.Ns[0])
	}
}

func TestStripDoesNotCrossClasses(t *testing.T) {
	// An IN AAAA is removed; the CHAOS RRSIG covering a CHAOS AAAA RRset of the
	// same owner must survive. Keying the rewrite on (owner, type) alone let an
	// IN rewrite strip a CH signature, which then reached the client orphaned.
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeAAAA)
	msg.Response = true
	msg.Answer = []dns.RR{
		&dns.AAAA{Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}},
		&dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassCHAOS, Ttl: 300},
			TypeCovered: dns.TypeAAAA, Algorithm: dns.RSASHA256, Labels: 2, OrigTtl: 300, KeyTag: 1,
			SignerName: "test.com.", Signature: "AAAA",
		},
	}
	Strip(msg, "test.com.", dns.ClassINET)
	var sigs int
	for _, rr := range msg.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			sigs++
		}
	}
	if sigs != 1 {
		t.Fatalf("kept %d CHAOS signatures, want 1: %v", sigs, msg.Answer)
	}
}

func TestStripMandatoryWithoutHint(t *testing.T) {
	// RFC 9460 forbids naming a key in mandatory that is absent, but an upstream
	// can send it. The rewrite must produce a record that is valid either way:
	// the stale mandatory entry is removed even when there is no ipv6hint value
	// to remove beside it.
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeHTTPS)
	msg.Response = true
	rr, err := dns.NewRR("t.test. 60 IN HTTPS 1 . mandatory=ipv6hint,ipv4hint ipv4hint=1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	msg.Answer = []dns.RR{rr}
	Strip(msg, "t.test.", dns.ClassINET)
	https, ok := msg.Answer[0].(*dns.HTTPS)
	if !ok {
		t.Fatalf("the HTTPS record was removed: %v", msg.Answer)
	}
	// Walk the mandatory list by hand. Checking only value.Key() would miss a
	// stale entry: *dns.SVCBMandatory's Key() is always SVCB_MANDATORY, never the
	// code it names, so a mandatory=ipv6hint that survived reads as green under
	// a key-only check.
	sawIPv4InMandatory := false
	for _, value := range https.Value {
		if value.Key() == dns.SVCB_IPV6HINT {
			t.Fatalf("ipv6hint survived: %v", value)
		}
		mandatory, ok := value.(*dns.SVCBMandatory)
		if !ok {
			continue
		}
		for _, code := range mandatory.Code {
			if code == dns.SVCB_IPV6HINT {
				t.Fatalf("mandatory still lists ipv6hint after removal: %v", mandatory.Code)
			}
			if code == dns.SVCB_IPV4HINT {
				sawIPv4InMandatory = true
			}
		}
	}
	if !sawIPv4InMandatory {
		t.Fatal("mandatory no longer lists ipv4hint")
	}
	sawIPv4 := false
	for _, value := range https.Value {
		if value.Key() == dns.SVCB_IPV4HINT {
			sawIPv4 = true
		}
	}
	if !sawIPv4 {
		t.Fatal("ipv4hint value was removed along with the mandatory entry")
	}
}

func TestMinimalSOA(t *testing.T) {
	t.Run("answers in the client class", func(t *testing.T) {
		// QCLASS=ANY gets IN: a wildcard class has no records of its own, and
		// the query is answered with ordinary IN data.
		soa := MinimalSOA("test.com.", dns.ClassANY)
		if soa.Hdr.Class != dns.ClassINET {
			t.Fatalf("class = %d, want IN", soa.Hdr.Class)
		}
	})
	t.Run("owner is the fqdn of qname", func(t *testing.T) {
		soa := MinimalSOA("test.com", dns.ClassINET)
		if soa.Hdr.Name != "test.com." || soa.Ns != "test.com." {
			t.Fatalf("SOA = %#v, want owner and Ns at test.com.", soa)
		}
		if soa.Mbox != "hostmaster.test.com." {
			t.Fatalf("Mbox = %q, want hostmaster.test.com.", soa.Mbox)
		}
	})
	t.Run("a maximum-length name keeps the mailbox short", func(t *testing.T) {
		// Prepending "hostmaster." to a near-maximum-length name would exceed
		// the 255-octet wire limit and make the whole response unparsable.
		name := strings.Repeat(strings.Repeat("a", 61)+".", 4)
		soa := MinimalSOA(name, dns.ClassINET)
		if soa.Mbox != "hostmaster." {
			t.Fatalf("Mbox = %q, want the short hostmaster. form", soa.Mbox)
		}
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), dns.TypeAAAA)
		msg.Response = true
		msg.Ns = []dns.RR{soa}
		if _, err := msg.Pack(); err != nil {
			t.Fatalf("pack with synthesized SOA: %v", err)
		}
	})
}
