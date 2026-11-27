package chnroute

import (
	"net/netip"
	"strings"
	"testing"
)

const apnicSample = `# comment header
apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
apnic|CN|ipv4|1.0.2.0|512|20110414|allocated
apnic|CN|ipv4|1.0.8.0|2048|20110412|allocated
apnic|CN|ipv4|223.5.5.0|256|20110414|assigned
apnic|CN|ipv6|2001:250::|35|20000426|allocated
apnic|HK|ipv4|43.109.0.0|256|20110414|allocated
apnic|JP|ipv4|1.0.0.0|256|20110414|allocated
apnic|*|ipv4|*|58464|summary
apnic|CN|asn|3460|1|20020801|allocated
`

func TestParseAPNIC(t *testing.T) {
	s, err := ParseAPNIC(strings.NewReader(apnicSample))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{{"1.0.1.1", true}, {"223.5.5.255", true}, {"223.5.6.0", false}, {"43.109.0.1", false}, {"1.0.0.1", false}, {"8.8.8.8", false}} {
		a := netip.MustParseAddr(tc.ip)
		if got := s.IsChinaAddr(a); got != tc.want {
			t.Errorf("%s got %v want %v", tc.ip, got, tc.want)
		}
	}
}
func TestParseAPNICNonPowerOfTwoCount(t *testing.T) {
	s, e := ParseAPNIC(strings.NewReader("apnic|CN|ipv4|10.0.0.0|3|20110414|allocated\n"))
	if e != nil {
		t.Fatal(e)
	}
	if !s.IsChinaAddr(netip.MustParseAddr("10.0.0.2")) || s.IsChinaAddr(netip.MustParseAddr("10.0.0.3")) {
		t.Fatal("range mismatch")
	}
}
func TestParseAPNICRejectsGarbage(t *testing.T) {
	if _, e := ParseAPNIC(strings.NewReader("apnic|CN|ipv4|notanip|256|20110414|allocated\n")); e == nil {
		t.Fatal("expected error")
	}
}
