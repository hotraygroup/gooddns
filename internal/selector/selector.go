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

func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice {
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
	case len(cnIPs) > 0:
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
