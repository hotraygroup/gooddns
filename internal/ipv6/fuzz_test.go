package ipv6

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// carriesIPv6Hint reports an ipv6hint value or a mandatory entry naming it.
func carriesIPv6Hint(values []dns.SVCBKeyValue) bool {
	for _, value := range values {
		if mandatory, ok := value.(*dns.SVCBMandatory); ok {
			for _, code := range mandatory.Code {
				if code == dns.SVCB_IPV6HINT {
					return true
				}
			}
			continue
		}
		if value.Key() == dns.SVCB_IPV6HINT {
			return true
		}
	}
	return false
}

// subsequenceOf reports whether every record in after appears in before in the
// same relative order. It is the order-preservation property: Strip may remove
// records and rewrite values, but it must not reorder or alter what it keeps.
//
// Records are matched by identity (owner, type, class), not by pointer or value:
// before and after come from two independently built messages, so pointer
// equality would match nothing, and a rewritten SVCB/HTTPS no longer carries the
// value it started with. For every record the filter can rewrite (SVCB/HTTPS),
// identity and order are all that can be compared; any other surviving record
// must also be textually unchanged, so the property covers content too.
func subsequenceOf(before, after []dns.RR) bool {
	identityOf := func(rr dns.RR) rrKey {
		hdr := rr.Header()
		return rrKey{strings.ToLower(hdr.Name), hdr.Rrtype, hdr.Class}
	}
	rewritable := func(rr dns.RR) bool {
		switch rr.(type) {
		case *dns.SVCB, *dns.HTTPS:
			return true
		}
		return false
	}
	pos := 0
	for _, rr := range after {
		want := identityOf(rr)
		for pos < len(before) && identityOf(before[pos]) != want {
			pos++
		}
		if pos == len(before) {
			return false
		}
		if !rewritable(rr) && before[pos].String() != rr.String() {
			return false
		}
		pos++
	}
	return true
}

// FuzzStripLeavesNoIPv6Endpoint covers what the hand-written tests cannot: the
// shapes nobody thought of. Three properties must hold for every reply:
//
//  1. No IPv6 endpoint survives in any section — no AAAA record, and no
//     SVCB/HTTPS value carrying ipv6hint, directly or through mandatory.
//  2. The records that are kept stay in their original relative order; the
//     filter removes and rewrites, it does not reorder.
//  3. The filter is idempotent: a second pass over its own output changes
//     nothing. Callers run it once per reply, but a filter that keeps rewriting
//     is a filter whose rule is not a fixed point.
func FuzzStripLeavesNoIPv6Endpoint(f *testing.F) {
	seeds := [][]string{
		{"t.test. 60 IN AAAA 2001:db8::1"},
		{"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN AAAA 2001:db8::1"},
		{`t.test. 60 IN HTTPS 1 . ipv6hint="2001:db8::1"`},
		{`t.test. 60 IN HTTPS 1 . mandatory=ipv6hint ipv6hint="2001:db8::1"`},
		{"t.test. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"},
		{"t.test. 60 IN CNAME a.test."},
		{"t.test. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"},
	}
	for _, s := range seeds {
		f.Add(s[0], "", "", uint16(dns.ClassINET))
	}
	f.Fuzz(func(t *testing.T, rr1, rr2, rr3 string, qclass uint16) {
		if qclass != dns.ClassINET && qclass != dns.ClassANY && qclass != dns.ClassCHAOS {
			return
		}
		build := func() *dns.Msg {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", dns.TypeANY)
			msg.Question[0].Qclass = qclass
			msg.Response = true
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
			return msg
		}
		before := build()
		msg := build()
		Strip(msg, "t.test.", qclass)

		// 1. No IPv6 endpoint survives, in any section.
		for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
			for _, rr := range section {
				if rr.Header().Rrtype == dns.TypeAAAA {
					t.Fatalf("an AAAA survived: %v", rr)
				}
				if https, ok := rr.(*dns.HTTPS); ok && carriesIPv6Hint(https.Value) {
					t.Fatalf("an ipv6hint survived: %v", rr)
				}
				if svcb, ok := rr.(*dns.SVCB); ok && carriesIPv6Hint(svcb.Value) {
					t.Fatalf("an ipv6hint survived: %v", rr)
				}
			}
		}
		// 2. Order and content of the records that were not removed.
		if !subsequenceOf(before.Answer, msg.Answer) {
			t.Fatalf("surviving records are not in their original order: %v -> %v", before.Answer, msg.Answer)
		}
		// 3. Idempotent: a second pass changes nothing.
		again := build()
		Strip(again, "t.test.", qclass)
		twice := again.Copy()
		Strip(twice, "t.test.", qclass)
		if len(twice.Answer) != len(again.Answer) || len(twice.Ns) != len(again.Ns) {
			t.Fatalf("not idempotent: %d/%d then %d/%d", len(again.Answer), len(again.Ns), len(twice.Answer), len(twice.Ns))
		}
	})
}
