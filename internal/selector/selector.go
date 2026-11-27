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
	switch {
	case allChina:
		return Choice{cn, SourceCN, minTTL(cn)}
	case len(foreignIPs) > 0:
		return Choice{foreign, SourceForeign, minTTL(foreign)}
	case len(cnIPs) > 0:
		return Choice{cn, SourceCN, minTTL(cn)}
	default:
		return Choice{}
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
