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
	if msg == nil {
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
	}
	return choice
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
