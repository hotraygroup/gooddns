package server

import (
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
