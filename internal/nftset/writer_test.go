package nftset

import (
	"errors"
	"gooddns/internal/config"
	"net"
	"strings"
	"testing"
)

func cfg(side string) *config.NftSet {
	return &config.NftSet{Family: "inet", Table: side + "table", Set: side + "set"}
}
func TestAddIPsSideCalls(t *testing.T) {
	ip1, ip2 := net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")
	tests := []struct {
		name        string
		cn, foreign *config.NftSet
		want        int
	}{
		{"neither", nil, nil, 0}, {"cn", cfg("cn"), nil, 1}, {"foreign", nil, cfg("foreign"), 1}, {"both", cfg("cn"), cfg("foreign"), 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewWriter(tt.cn, tt.foreign)
			var got []*target
			w.writeFn = func(target *target, _ []net.IP) error { got = append(got, target); return nil }
			if err := w.AddIPs([]net.IP{ip1}, []net.IP{ip2}); err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.want {
				t.Fatalf("calls=%d want %d", len(got), tt.want)
			}
		})
	}
}
func TestAddIPsBothFailures(t *testing.T) {
	w := NewWriter(cfg("cn"), cfg("foreign"))
	calls := 0
	w.writeFn = func(*target, []net.IP) error {
		calls++
		if calls == 1 {
			return errors.New("cn broken")
		}
		return errors.New("foreign broken")
	}
	err := w.AddIPs([]net.IP{net.ParseIP("1.1.1.1")}, []net.IP{net.ParseIP("8.8.8.8")})
	if calls != 2 || err == nil || !strings.Contains(err.Error(), "cn broken") || !strings.Contains(err.Error(), "foreign broken") {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}
func TestIP6Skip(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "ip6", Table: "t", Set: "s"}, nil)
	calls := 0
	w.writeFn = func(*target, []net.IP) error { calls++; return nil }
	_ = w.AddIPs([]net.IP{net.ParseIP("1.1.1.1")}, nil)
	if calls != 0 {
		t.Fatal(calls)
	}
}
