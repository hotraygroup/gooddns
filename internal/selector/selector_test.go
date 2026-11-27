package selector

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/chnroute"
)

func testChinaSet(t *testing.T) *chnroute.Set {
	t.Helper()
	s, err := chnroute.ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n" + "apnic|CN|ipv4|223.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("build china set: %v", err)
	}
	return s
}
func msgWithA(ips ...string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	for _, ip := range ips {
		rr, _ := dns.NewRR("example.com. 300 IN A " + ip)
		m.Answer = append(m.Answer, rr)
	}
	return m
}
func msgWithCNAMEAndA(cname, ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	c, _ := dns.NewRR("example.com. 300 IN CNAME " + cname)
	m.Answer = append(m.Answer, c)
	a, _ := dns.NewRR(cname + " 300 IN A " + ip)
	m.Answer = append(m.Answer, a)
	return m
}
