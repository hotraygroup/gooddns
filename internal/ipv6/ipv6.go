// Package ipv6 removes IPv6 endpoints from DNS replies. It is a leaf package
// importing only github.com/miekg/dns: both the server and the upstream group
// need this filter, and the two cannot import each other.
package ipv6

import (
	"strings"

	"github.com/miekg/dns"
)

// rrKey identifies an RRset by owner, type and class. The filter uses it to
// decide whether an RRSIG has an RRset left to cover.
//
// The class is part of the identity, not an afterthought. An RRSIG covers an
// RRset of its own class (RFC 4034 §3), and classMatches admits records of
// several classes under QCLASS=ANY. Keying on (owner, type) alone let an IN A
// RRset vouch for a CH signature, which then reached the client as an orphan.
type rrKey struct {
	owner   string
	rrtype  uint16
	rrclass uint16
}

// Remove removes IPv6 endpoints from msg in place: AAAA records and SVCB/HTTPS
// ipv6hint values, plus the signatures covering the RRsets it rewrote, in
// Answer, Ns and Extra. It does nothing else.
//
// It deliberately does not synthesize a NODATA SOA. Whether a reply the removal
// emptied is worth stating as NODATA depends on the question, which this
// function does not have: an AAAA at an owner the qname's chain never reaches,
// or of a type the question did not ask for, is junk the server sanitizer drops,
// and calling that NODATA would let it open the negative-grace window and cancel
// a peer holding a real answer. The caller knows the question and makes that
// decision (see filterMarkedReply in internal/upstream); deriving the rule a
// second time here is how the two would drift apart.
//
// removed reports whether an answer payload changed. Callers use it to tell a
// reply the filter emptied from one that was already negative.
func Remove(msg *dns.Msg) (removed bool) {
	msg.Answer, removed = filterRecords(msg.Answer)
	msg.Ns, _ = filterRecords(msg.Ns)
	msg.Extra, _ = filterRecords(msg.Extra)
	return removed
}

// filterRecords removes IPv6 endpoints: AAAA records and SVCB/HTTPS
// ipv6hint values. Signatures covering a modified RRset are removed too, since
// they no longer validate against the rewritten records. The boolean reports
// whether any answer payload was modified, not whether a signature was dropped.
func filterRecords(records []dns.RR) ([]dns.RR, bool) {
	modified := ipv6Rewrites(records)
	if len(modified) == 0 {
		return records, false
	}
	changed := true
	filtered := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		switch record := rr.(type) {
		case *dns.AAAA:
			continue
		case *dns.SVCB:
			record.Value = withoutIPv6Hints(record.Value)
		case *dns.HTTPS:
			record.Value = withoutIPv6Hints(record.Value)
		case *dns.RRSIG:
			key := rrKey{strings.ToLower(record.Hdr.Name), record.TypeCovered, record.Hdr.Class}
			if _, gone := modified[key]; gone {
				continue
			}
		}
		filtered = append(filtered, rr)
	}
	return filtered, changed
}

// ipv6Rewrites returns the RRsets filterRecords will rewrite, keyed by
// (owner, type, class). It is the one place that rule lives: the filter uses it
// to decide which signatures to drop.
//
// Keyed by the full RRset identity: only the RRset actually rewritten loses its
// signature. Keying by type alone would drop the signature of every untouched
// RRset of that type in the section, leaving records still valid but with no
// way to validate them.
func ipv6Rewrites(records []dns.RR) map[rrKey]struct{} {
	rewritten := make(map[rrKey]struct{}, 2)
	for _, rr := range records {
		hdr := rr.Header()
		key := rrKey{strings.ToLower(hdr.Name), hdr.Rrtype, hdr.Class}
		switch record := rr.(type) {
		case *dns.AAAA:
			rewritten[key] = struct{}{}
		case *dns.SVCB:
			if usesIPv6Hint(record.Value) {
				rewritten[key] = struct{}{}
			}
		case *dns.HTTPS:
			if usesIPv6Hint(record.Value) {
				rewritten[key] = struct{}{}
			}
		}
	}
	return rewritten
}

// usesIPv6Hint reports whether a SVCB/HTTPS value list carries an ipv6hint,
// either directly or through mandatory. Both are rewritten together so the
// record stays self-consistent.
func usesIPv6Hint(values []dns.SVCBKeyValue) bool {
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

// withoutIPv6Hints removes SVCB ipv6hint values, which are IPv6 endpoints
// embedded in an HTTPS/SVCB record. RFC 9460 requires every key named by
// mandatory to be present, so ipv6hint is removed from that list as well; a
// mandatory value left empty is dropped.
func withoutIPv6Hints(values []dns.SVCBKeyValue) []dns.SVCBKeyValue {
	if !usesIPv6Hint(values) {
		return values
	}
	out := values[:0]
	for _, value := range values {
		if mandatory, ok := value.(*dns.SVCBMandatory); ok {
			codes := mandatory.Code[:0]
			for _, code := range mandatory.Code {
				if code != dns.SVCB_IPV6HINT {
					codes = append(codes, code)
				}
			}
			if len(codes) == 0 {
				continue
			}
			mandatory.Code = codes
		} else if value.Key() == dns.SVCB_IPV6HINT {
			continue
		}
		out = append(out, value)
	}
	return out
}

// MinimalSOA returns the SOA a caller synthesizes for a NODATA reply. Remove
// does not call it: only the caller, which knows the question, can decide
// whether a filtered reply is a NODATA the client should be told about.
func MinimalSOA(qname string, qclass uint16) *dns.SOA {
	name := dns.Fqdn(qname)
	// The synthesized SOA answers in the client's class. QCLASS=ANY gets IN:
	// a wildcard class has no records of its own, and the query is answered
	// with ordinary IN data.
	soaClass := qclass
	if soaClass == dns.ClassANY {
		soaClass = dns.ClassINET
	}
	mailbox := "hostmaster."
	if name != "." {
		// Prepending "hostmaster." to a near-maximum-length name would exceed
		// the 255-octet wire limit and make the whole response unparsable.
		if _, ok := dns.IsDomainName("hostmaster." + name); ok {
			mailbox = "hostmaster." + name
		}
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: soaClass, Ttl: 60},
		Ns:      name,
		Mbox:    mailbox,
		Minttl:  60,
		Refresh: 0,
		Retry:   0,
		Expire:  0,
	}
}
