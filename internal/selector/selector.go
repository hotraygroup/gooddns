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
func responded(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return true
	default:
		return false
	}
}

func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice {
	// A truncated answer must lose to a complete one. "Complete" means the
	// group actually answered the question — a SERVFAIL or REFUSED is this
	// moment's failure, not a better answer, and must not demote a truncated
	// reply that at least carries records. When nothing complete exists,
	// forwarding TC=1 is the honest reply: the client retries over TCP.
	complete := func(m *dns.Msg) bool { return m != nil && !m.Truncated && responded(m) }
	switch {
	case truncated(cn) && complete(foreign):
		cn = nil
	case truncated(foreign) && complete(cn):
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
	choice := Choice{TTL: responseTTL(cnIPs, foreignIPs, cn, foreign)}
	switch {
	case allChina:
		choice.Response = cn
		choice.Source = SourceCN
	case len(foreignIPs) > 0:
		choice.Response = foreign
		choice.Source = SourceForeign
	case len(cnIPs) > 0 && responded(foreign):
		// The cn group answered, but not with Chinese-only addresses, and the
		// foreign group answered too (positively, NXDOMAIN or NODATA). Its
		// reply is the more specific statement about this name; adopting cn's
		// mixed answer would hand the client foreign addresses and write them
		// into the foreign nftables set, which the all-China rule exists to
		// prevent. Prefer the foreign reply.
		choice.Response = foreign
		choice.Source = SourceForeign
	case len(cnIPs) > 0:
		// Foreign produced nothing usable. Some answer beats none.
		choice.Response = cn
		choice.Source = SourceCN
	default:
		// No group returned an A record. Preserve a negative or CNAME-only
		// answer instead of turning every NXDOMAIN/NODATA into SERVFAIL.
		cnScore, foreignScore := negativeScore(cn), negativeScore(foreign)
		switch {
		case cnScore >= 0 && cnScore >= foreignScore:
			choice.Response = cn
			choice.Source = SourceCN
		case foreignScore >= 0:
			choice.Response = foreign
			choice.Source = SourceForeign
		}
	}
	return choice
}

// negativeScore ranks responses that carry no A records. NOERROR (NODATA or a
// CNAME-only answer) beats NXDOMAIN, and NXDOMAIN beats a protocol failure.
func negativeScore(msg *dns.Msg) int {
	if msg == nil {
		return -1
	}
	switch msg.Rcode {
	case dns.RcodeSuccess:
		return 2
	case dns.RcodeNameError:
		return 1
	default:
		return 0
	}
}

// responseTTL implements the spec's TTL rule: when both groups return usable A
// records, use the smaller TTL; when only one does, use that group's TTL.
func responseTTL(cnIPs, foreignIPs []net.IP, cn, foreign *dns.Msg) time.Duration {
	switch {
	case len(cnIPs) > 0 && len(foreignIPs) > 0:
		return min(minTTL(cn), minTTL(foreign))
	case len(cnIPs) > 0:
		return minTTL(cn)
	case len(foreignIPs) > 0:
		return minTTL(foreign)
	default:
		return 0
	}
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
