package selector

import (
	"net"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/chnroute"
)

type Source string

const (
	SourceCN      Source = "cn"
	SourceForeign Source = "foreign"
)

type Choice struct {
	Response *dns.Msg
	Source   Source
	TTL      time.Duration
}

func ARecords(msg *dns.Msg) []net.IP {
	if msg == nil || msg.Rcode != dns.RcodeSuccess {
		return nil
	}
	var ips []net.IP
	for _, rr := range msg.Answer {
		if a, ok := rr.(*dns.A); ok && !a.A.IsUnspecified() {
			ips = append(ips, a.A)
		}
	}
	return ips
}

// truncated reports whether msg cannot be trusted for selection. A truncated
// answer is incomplete: it may be missing records the policy has to inspect, so
// it is treated like a failed group rather than a candidate.
func truncated(msg *dns.Msg) bool { return msg != nil && msg.Truncated }

// responded reports whether the group delivered an answer about the name:
// NOERROR (with or without records) or NXDOMAIN. A protocol failure — SERVFAIL,
// REFUSED, FORMERR — describes this moment's trouble, not the name, so it is
// not a response the policy can rely on.
//
// The QR bit must be set. The server rejects a QR=0 message before Select sees
// it, so this only bites a direct caller, but "is this a response" belongs in
// the predicate that claims to answer it rather than in one caller's guard.
func responded(msg *dns.Msg) bool {
	if msg == nil || !msg.Response {
		return false
	}
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return true
	default:
		return false
	}
}

func Select(cn, foreign *dns.Msg, china *chnroute.Set, stripped Stripped) Choice {
	// A message that is not a response is not a candidate at all. Every branch
	// below reasons about the records it carries, and a query echoed back with
	// an answer section would otherwise pass for an answer — the A-records
	// branches never consult `responded`. The server rejects QR=0 before this
	// point, so only a direct caller sees the difference.
	if cn != nil && !cn.Response {
		cn = nil
	}
	if foreign != nil && !foreign.Response {
		foreign = nil
	}
	// A truncated answer must lose to a complete one. "Complete" means the
	// group actually answered the question — a SERVFAIL or REFUSED is this
	// moment's failure, not a better answer, and must not demote a truncated
	// reply that at least carries records. When nothing complete exists,
	// forwarding TC=1 is the honest reply: the client retries over TCP.
	complete := func(m *dns.Msg, stripped bool) bool {
		return m != nil && !m.Truncated && responded(m) && !stripped
	}
	switch {
	case truncated(cn) && complete(foreign, stripped.Foreign):
		cn = nil
	case truncated(foreign) && complete(cn, stripped.CN):
		foreign = nil
	}
	cnIPs, foreignIPs := ARecords(cn), ARecords(foreign)
	allChina := len(cnIPs) > 0
	for _, ip := range cnIPs {
		if china == nil || !china.IsChina(ip) {
			allChina = false
			break
		}
	}
	choice := Choice{}
	switch {
	case allChina:
		choice.Response = cn
		choice.Source = SourceCN
	case len(foreignIPs) > 0:
		choice.Response = foreign
		choice.Source = SourceForeign
	case len(cnIPs) > 0 && responded(foreign) && !stripped.Foreign:
		// The cn group answered, but not with Chinese-only addresses, and the
		// foreign group answered too (positively, NXDOMAIN or NODATA). Between
		// a mixed answer — part of which the policy exists to keep out of the
		// foreign routing path — and the foreign group's own statement about
		// this name, take the latter.
		//
		// A stripped reply is not such a statement: it is junk the sanitizer
		// removed. Counting it let a foreign junk NOERROR displace the cn
		// group's truncated reply, which at least carried an address and told
		// the client to retry over TCP.
		choice.Response = foreign
		choice.Source = SourceForeign
	case len(cnIPs) > 0:
		// Foreign produced nothing usable: no answer at all, or a protocol
		// failure. A mixed answer beats none here even though it carries a
		// non-China address, and that address is then classified on its own
		// merits by splitByChina rather than being assumed Chinese.
		choice.Response = cn
		choice.Source = SourceCN
	default:
		// No group returned an A record. Preserve a negative or CNAME-only
		// answer instead of turning every NXDOMAIN/NODATA into SERVFAIL.
		cnScore, foreignScore := negativeScore(cn, stripped.CN), negativeScore(foreign, stripped.Foreign)
		switch {
		case cnScore >= 0 && cnScore >= foreignScore:
			choice.Response = cn
			choice.Source = SourceCN
		case foreignScore >= 0:
			choice.Response = foreign
			choice.Source = SourceForeign
		}
	}
	// The cache lifetime follows the answer that was chosen, not the pool of
	// answers that were considered. When the policy rejects cn's mixed reply
	// and selects foreign's negative, the lifetime must come from that
	// negative's SOA — anchoring it to the rejected group's A TTL would keep a
	// name denied for the length of an answer nobody is serving.
	choice.TTL = chosenTTL(choice, cnIPs, foreignIPs, cn, foreign)
	return choice
}

// chosenTTL derives the cache lifetime from the selected response.
//
// The lifetime belongs to the answer being served: a group the policy rejected
// must not shorten or extend it. Three shapes are distinguished:
//
//   - the chosen response carries A records → its own records' min TTL. This
//     includes an answer whose only records are 0.0.0.0: that is a blocking
//     answer the client needs, not a negative one, and its TTL governs.
//   - the chosen response carries no A record → 0, so the server reads the
//     authority SOA through NegativeTTL (RFC 2308).
//   - no response at all → 0.
func chosenTTL(choice Choice, cnIPs, foreignIPs []net.IP, cn, foreign *dns.Msg) time.Duration {
	if choice.Response == nil {
		return 0
	}
	if !hasARecord(choice.Response) {
		return 0
	}
	switch choice.Source {
	case SourceCN:
		return minTTL(cn)
	case SourceForeign:
		return minTTL(foreign)
	}
	return min(minTTL(cn), minTTL(foreign))
}

// hasARecord reports whether msg carries any A record, including the
// unspecified address. ARecords filters 0.0.0.0 out because it is useless for
// routing, but for cacheability the record still exists and still has a TTL.
func hasARecord(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, rr := range msg.Answer {
		if _, ok := rr.(*dns.A); ok {
			return true
		}
	}
	return false
}

// negativeScore ranks answers about the name that carry no A records. NOERROR
// (NODATA or a CNAME-only answer) beats NXDOMAIN. A protocol failure scores
// below both, and -1 means "not selectable": when every group failed the caller
// must answer SERVFAIL rather than relay an upstream's refusal as if it were a
// statement about the domain. A refusal describes the configured server, not
// the name, and telling the client otherwise is misleading.
func negativeScore(msg *dns.Msg, stripped bool) int {
	if msg == nil {
		return -1
	}
	switch msg.Rcode {
	case dns.RcodeSuccess:
		if stripped {
			// The sanitizer removed every record. The upstream sent data it had
			// no business sending, and the client would get an empty answer with
			// no SOA — not a statement about the name. Below even an NXDOMAIN,
			// which at least tells the client something true and can be cached.
			return 0
		}
		return 2
	case dns.RcodeNameError:
		return 1
	default:
		return -1
	}
}

// Stripped marks a group whose reply the sanitizer emptied of records it never
// asked for. Select needs this to tell junk from a genuine NODATA: both arrive
// as a NOERROR with an empty Answer, and only the caller saw the raw reply.
//
// Without it a broken or compromised upstream could mask the peer's NXDOMAIN
// and install a false cached NODATA for the SOA's lifetime.
type Stripped struct {
	CN      bool
	Foreign bool
}

// NegativeTTL returns how long a negative answer may be cached, following RFC
// 2308 §5: the TTL of the authority SOA, capped by its MINIMUM field. A message
// without an SOA yields 0, which the caller reads as "do not cache".
//
// Negative caching is not optional for a resolver that caches at all (RFC 2308
// §8). Without it every NXDOMAIN or NODATA is re-queried against both upstream
// groups, so a client repeating one missing name multiplies upstream load
// without bound.
func NegativeTTL(msg *dns.Msg) time.Duration {
	if msg == nil || msg.Truncated || msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return 0
	}
	// Only NOERROR (NODATA) and NXDOMAIN are cacheable negatives. SERVFAIL and
	// REFUSED describe this moment's failure, not the name's existence, and
	// caching them would turn a transient outage into a lasting one.
	for _, rr := range msg.Ns {
		soa, isSOA := rr.(*dns.SOA)
		if !isSOA {
			continue
		}
		ttl := min(soa.Hdr.Ttl, soa.Minttl)
		return time.Duration(ttl) * time.Second
	}
	return 0
}

func minTTL(msg *dns.Msg) time.Duration {
	if msg == nil || len(msg.Answer) == 0 {
		return 0
	}
	min := msg.Answer[0].Header().Ttl
	for _, rr := range msg.Answer[1:] {
		if rr.Header().Ttl < min {
			min = rr.Header().Ttl
		}
	}
	return time.Duration(min) * time.Second
}
