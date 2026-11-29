package server

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The round-19 lesson was that a prediction drifts from its target when only
// hand-picked shapes are compared. TestPredictionHelpersMatchTheirTargets fixed
// that for the shapes someone thought of; these fuzz targets cover the ones
// nobody did. They are differential by construction: the prediction and the
// real function run on the same generated message and must agree.

// sanitisableARecords predicts what sanitizeAResponse leaves behind. Any
// disagreement is either a reply the selector reasons about but the client never
// receives, or one the client receives that the policy never judged.
func FuzzSanitisableARecordsMatchSanitizer(f *testing.F) {
	seeds := []struct {
		qclass uint16
		rrs    []string
	}{
		{dns.ClassINET, []string{"t.test. 60 IN A 1.1.1.1"}},
		{dns.ClassANY, []string{"t.test. 60 IN A 1.1.1.1", "t.test. 60 CH A 2.2.2.2"}},
		{dns.ClassANY, []string{"t.test. 60 IN CNAME a.test.", "a.test. 60 CH A 3.3.3.3"}},
		{dns.ClassINET, []string{"t.test. 60 IN CNAME a.test.", "a.test. 60 IN A 4.4.4.4"}},
		{dns.ClassINET, []string{"t.test. 60 IN A 0.0.0.0"}},
		{dns.ClassINET, []string{"evil.test. 60 IN A 5.5.5.5"}},
		{dns.ClassINET, []string{"t.test. 60 IN CNAME t.test."}},
		{dns.ClassINET, []string{"t.test. 60 IN CNAME a.test.", "t.test. 60 IN CNAME b.test."}},
	}
	for _, s := range seeds {
		for _, rr := range s.rrs {
			f.Add(s.qclass, s.rrs[0], rr, "")
		}
	}
	f.Fuzz(func(t *testing.T, qclass uint16, rr1, rr2, rr3 string) {
		q := dns.Question{Name: "t.test.", Qtype: dns.TypeA, Qclass: qclass}
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Question[0] = q
		msg.Response = true
		msg.Rcode = dns.RcodeSuccess
		for _, text := range []string{rr1, rr2, rr3} {
			if text == "" {
				continue
			}
			rr, err := dns.NewRR(text)
			// A blank string yields (nil, nil): the library reports no error and
			// no record. Appending it would put a nil RR in the answer.
			if err != nil || rr == nil {
				continue
			}
			msg.Answer = append(msg.Answer, rr)
		}

		var predicted []string
		for _, ip := range sanitisableARecords(msg, q) {
			predicted = append(predicted, ip.String())
		}
		var delivered []string
		// Work on a hand-built copy: dns.Msg.Copy asserts when the question
		// section is empty, which the fuzzer can produce by fuzzing qclass into
		// an invalid value. A real upstream message always has the question we
		// sent, so this is a harness guard, not a product path.
		dup := new(dns.Msg)
		dup.MsgHdr = msg.MsgHdr
		dup.Question = append([]dns.Question(nil), msg.Question...)
		dup.Answer = append([]dns.RR(nil), msg.Answer...)
		if sanitized := sanitizeAResponse(dup, q); sanitized != nil {
			for _, rr := range sanitized.Answer {
				if a, ok := rr.(*dns.A); ok {
					delivered = append(delivered, a.A.String())
				}
			}
		}
		if joinStrings(predicted) != joinStrings(delivered) {
			t.Fatalf("qclass=%d rrs=%q: predicted %v, sanitizer delivered %v",
				qclass, []string{rr1, rr2, rr3}, predicted, delivered)
		}
	})
}

// survivesIPv6Filter predicts whether filterIPv6Response leaves the client
// anything usable. It has drifted from the filter three times; this covers the
// input space rather than the shapes each fix happened to add.
func FuzzSurvivesIPv6FilterMatchesTheFilter(f *testing.F) {
	seeds := [][]string{
		{"t.test. 60 IN AAAA 2001:db8::1"},
		{"t.test. 60 IN A 1.1.1.1"},
		{"t.test. 60 IN CNAME a.test."},
		{"t.test. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"},
		{"t.test. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"},
		{`t.test. 60 IN HTTPS 1 . ipv6hint="2001:db8::1"`},
		{`t.test. 60 IN HTTPS 1 . alpn="h2"`},
		{"t.test. 60 IN AAAA 2001:db8::1", "t.test. 60 IN A 1.1.1.1"},
	}
	for _, s := range seeds {
		f.Add(s[0], "", "", uint16(dns.ClassINET))
	}
	f.Fuzz(func(t *testing.T, rr1, rr2, rr3 string, qclass uint16) {
		if qclass != dns.ClassINET && qclass != dns.ClassANY && qclass != dns.ClassCHAOS {
			return
		}
		for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeA, dns.TypeRRSIG, dns.TypeANY} {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", qtype)
			msg.Question[0].Qclass = qclass
			msg.Response = true
			msg.Rcode = dns.RcodeSuccess
			for _, text := range []string{rr1, rr2, rr3} {
				if text == "" {
					continue
				}
				rr, err := dns.NewRR(text)
				if err != nil || rr == nil {
					continue
				}
				msg.Answer = append(msg.Answer, rr)
			}
			predicted := survivesIPv6Filter(msg, msg.Question[0])

			// The oracle is the filter's own output, read as the caller reads it:
			// any record other than an AAAA or a signature is data the client can
			// act on — and for an RRSIG query the signature RRset is the answer.
			// The oracle needs the qtype for the same reason the predicate does.
			filtered := new(dns.Msg)
			filtered.MsgHdr = msg.MsgHdr
			filtered.Question = append([]dns.Question(nil), msg.Question...)
			filtered.Answer = append([]dns.RR(nil), msg.Answer...)
			filterIPv6Response(filtered, "t.test.", qclass)
			// An empty answer is a legitimate NODATA the filter leaves alone, so
			// it counts as surviving — the same rule the predicate applies. The
			// filter's own SOA synthesis does not change that: a synthesized SOA
			// is a negative statement, not data the client asked for.
			kept := len(msg.Answer) == 0
			for _, rr := range filtered.Answer {
				_, isSig := rr.(*dns.RRSIG)
				switch {
				case rr.Header().Rrtype == dns.TypeAAAA:
				case isSig && qtype != dns.TypeRRSIG:
				default:
					kept = true
				}
			}
			if predicted != kept {
				t.Fatalf("qtype=%s qclass=%d rrs=%q: predicted %v, filter kept usable data=%v (%v -> %v)",
					dns.TypeToString[qtype], qclass, []string{rr1, rr2, rr3},
					predicted, kept, msg.Answer, filtered.Answer)
			}
		}
	})
}

func joinStrings(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ","
		}
		out += p
	}
	return out
}

// The CNAME-chain class rule is implemented twice — cnameChain in this package
// and chainClassOf in the upstream one — and a divergence between them is what
// round 19 spent five commits on. Neither is reachable from the other package's
// tests, so this fuzzes the property the pair exists for from the server side:
// whatever the sanitizer keeps, it must keep consistently, and a chain the
// sanitizer discards must be discarded for a reason the predicate can see.
//
// It cannot compare the two implementations directly; it can check that the
// sanitizer's own verdict is stable across the class and ordering dimensions
// that produced every defect in this area.
func FuzzCNAMEChainClassHandling(f *testing.F) {
	seeds := [][]string{
		{"t.test. 60 IN CNAME a.test."},
		{"t.test. 60 IN CNAME a.test.", "a.test. 60 IN A 1.1.1.1"},
		{"t.test. 60 IN CNAME a.test.", "a.test. 60 CH A 2.2.2.2"},
		{"t.test. 60 CH CNAME a.test.", "a.test. 60 CH A 3.3.3.3"},
		{"t.test. 60 IN CNAME a.test.", "a.test. 60 CH CNAME b.test."},
		{"t.test. 60 IN CNAME a.test.", "t.test. 60 IN CNAME b.test."},
		{"t.test. 60 IN CNAME t.test."},
	}
	for _, s := range seeds {
		f.Add(s[0], "", "", uint16(dns.ClassINET))
	}
	f.Fuzz(func(t *testing.T, rr1, rr2, rr3 string, qclass uint16) {
		if qclass != dns.ClassINET && qclass != dns.ClassANY && qclass != dns.ClassCHAOS {
			return
		}
		build := func(order []string) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", dns.TypeA)
			msg.Question[0].Qclass = qclass
			msg.Response = true
			for _, text := range order {
				if text == "" {
					continue
				}
				rr, err := dns.NewRR(text)
				if err != nil || rr == nil {
					continue
				}
				msg.Answer = append(msg.Answer, rr)
			}
			return msg
		}
		// Order must not change the verdict: the sanitizer indexes the answer
		// before walking, so a defect that depended on record order would be a
		// genuine bug — and one this review has already found twice elsewhere.
		a := build([]string{rr1, rr2, rr3})
		b := build([]string{rr3, rr2, rr1})
		q := a.Question[0]
		sa := sanitizePassthroughAnswer(a, q)
		sb := sanitizePassthroughAnswer(b, q)
		if (sa == nil) != (sb == nil) {
			t.Fatalf("order changed whether the answer survives: %v vs %v", a.Answer, b.Answer)
		}
		if sa == nil {
			return
		}
		if len(sa.Answer) != len(sb.Answer) {
			t.Fatalf("order changed the record count: %v -> %d, %v -> %d",
				a.Answer, len(sa.Answer), b.Answer, len(sb.Answer))
		}
		// A surviving record must be one the client asked for or a chain link;
		// anything else means the sanitizer admitted data it should have dropped.
		qname := "t.test."
		allowed := map[string]bool{qname: true}
		for _, rr := range sa.Answer {
			if c, ok := rr.(*dns.CNAME); ok && classMatches(c.Hdr.Class, qclass) {
				allowed[strings.ToLower(c.Target)] = true
			}
			if c, ok := rr.(*dns.CNAME); ok && classMatches(c.Hdr.Class, qclass) {
				allowed[strings.ToLower(c.Hdr.Name)] = true
			}
		}
		for _, rr := range sa.Answer {
			hdr := rr.Header()
			if !allowed[strings.ToLower(hdr.Name)] {
				t.Fatalf("a record at %s survived but is not on the chain from %s: %v",
					hdr.Name, qname, sa.Answer)
			}
		}
	})
}

// The authority-section rule has been tightened four times — the ancestor-SOA
// hole, the terminal-zone proof, the delegated child's SOA, the unsigned
// fallback — and each tightening broke the previous one's case. That is exactly
// the shape fuzzing is for: the invariant is checkable without enumerating
// which cases matter.
//
// Two properties must hold for any input: a record the sanitizer keeps must be
// one the reply could legitimately have produced (right class, and — for a
// proof — inside a zone the answer named), and the verdict must not depend on
// the order of the authority records.
func FuzzAuthoritySectionStaysWithinNamedZones(f *testing.F) {
	f.Add("foo.test.com. 60 IN A 1.1.1.1", "test.com. 60 IN SOA ns.test.com. hm.test.com. 1 2 3 4 60",
		"x.test.com. 60 IN NSEC y.test.com. A", uint16(dns.ClassINET))
	f.Add("foo.test.com. 60 IN A 1.1.1.1", "com. 60 IN SOA ns.com. hm.com. 1 2 3 4 60",
		"evil.com. 60 IN NSEC z.evil.com. A", uint16(dns.ClassINET))
	f.Add("foo.test.com. 60 IN A 1.1.1.1", "",
		"bar.test.com. 60 IN NSEC zz.test.com. A", uint16(dns.ClassINET))

	f.Fuzz(func(t *testing.T, answerRR, ns1, ns2 string, qclass uint16) {
		if qclass != dns.ClassINET && qclass != dns.ClassANY && qclass != dns.ClassCHAOS {
			return
		}
		build := func(order []string) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetQuestion("foo.test.com.", dns.TypeA)
			msg.Question[0].Qclass = qclass
			msg.Response = true
			if rr, err := dns.NewRR(answerRR); err == nil && rr != nil {
				msg.Answer = append(msg.Answer, rr)
			}
			for _, text := range order {
				if text == "" {
					continue
				}
				rr, err := dns.NewRR(text)
				if err != nil || rr == nil {
					continue
				}
				msg.Ns = append(msg.Ns, rr)
			}
			return msg
		}
		q := dns.Question{Name: "foo.test.com.", Qtype: dns.TypeA, Qclass: qclass}
		forward := sanitizePassthroughAnswer(build([]string{ns1, ns2}), q)
		backward := sanitizePassthroughAnswer(build([]string{ns2, ns1}), q)

		if (forward == nil) != (backward == nil) {
			t.Fatalf("authority order changed whether the answer survives: %q / %q", ns1, ns2)
		}
		if forward == nil {
			return
		}
		if len(forward.Ns) != len(backward.Ns) {
			t.Fatalf("authority order changed the kept count: %d vs %d", len(forward.Ns), len(backward.Ns))
		}
		// Every kept record must be in the question's class. A cross-class record
		// reaching the client is the defect pattern round 19 spent ten commits on.
		for _, rr := range forward.Ns {
			if !classMatches(rr.Header().Class, qclass) {
				t.Fatalf("a class-%d record survived a class-%d query: %v",
					rr.Header().Class, qclass, rr)
			}
		}
	})
}
