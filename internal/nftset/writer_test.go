package nftset

import (
	"errors"
	"gooddns/internal/config"
	"net"
	"strings"
	"testing"

	"github.com/google/nftables"
)

func cfg(side string) *config.NftSet {
	return &config.NftSet{Family: "inet", Table: side + "table", Set: side + "set"}
}

func ips(values ...string) []net.IP {
	out := make([]net.IP, len(values))
	for i, value := range values {
		out[i] = net.ParseIP(value)
	}
	return out
}

func assertCall(t *testing.T, got call, want *config.NftSet, wantIPs []net.IP) {
	t.Helper()
	if got.target == nil || got.target.table != want.Table || got.target.set != want.Set {
		t.Fatalf("target=(%v) want table=%q set=%q", got.target, want.Table, want.Set)
	}
	if len(got.ips) != len(wantIPs) {
		t.Fatalf("ips=%v want %v", got.ips, wantIPs)
	}
	for i := range wantIPs {
		if !got.ips[i].Equal(wantIPs[i]) {
			t.Fatalf("ips=%v want %v", got.ips, wantIPs)
		}
	}
}

type call struct {
	target *target
	ips    []net.IP
}

func TestAddIPsSideCalls(t *testing.T) {
	cnIPs, foreignIPs := ips("203.0.113.1", "203.0.113.2"), ips("198.51.100.1", "198.51.100.2")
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
			var got []call
			w.writeFn = func(target *target, values []net.IP) error {
				got = append(got, call{target, append([]net.IP(nil), values...)})
				return nil
			}
			if err := w.AddIPs(cnIPs, foreignIPs); err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.want {
				t.Fatalf("calls=%d want %d", len(got), tt.want)
			}
			switch tt.name {
			case "cn":
				assertCall(t, got[0], tt.cn, cnIPs)
			case "foreign":
				assertCall(t, got[0], tt.foreign, foreignIPs)
			case "both":
				assertCall(t, got[0], tt.cn, cnIPs)
				assertCall(t, got[1], tt.foreign, foreignIPs)
			}
		})
	}
}

func TestAddIPsBothFailures(t *testing.T) {
	cn, foreign := cfg("cn"), cfg("foreign")
	w := NewWriter(cn, foreign)
	calls := 0
	w.writeFn = func(*target, []net.IP) error { calls++; return errors.New("broken") }
	err := w.AddIPs(ips("203.0.113.1"), ips("198.51.100.1"))
	if calls != 2 || err == nil {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	for _, part := range []string{cn.Table, cn.Set, foreign.Table, foreign.Set} {
		if !strings.Contains(err.Error(), part) {
			t.Fatalf("error %q missing %q", err, part)
		}
	}
}

func TestIP6Skip(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "ip6", Table: "t", Set: "s"}, nil)
	calls := 0
	w.writeFn = func(*target, []net.IP) error { calls++; return nil }
	_ = w.AddIPs(ips("1.1.1.1"), nil)
	if calls != 0 {
		t.Fatalf("ip6 target received %d write call(s)", calls)
	}
	if w.Enabled() {
		t.Fatal("Enabled() must be false when the only target is an ignored ip6 set")
	}
}

func TestConfiguredTracksIgnoredTargets(t *testing.T) {
	w := NewWriter(cfg("cn"), nil)
	if !w.Configured(true) || w.Configured(false) {
		t.Fatalf("cn-only writer: cn=%v foreign=%v", w.Configured(true), w.Configured(false))
	}
	v6 := NewWriter(&config.NftSet{Family: "ip6", Table: "t", Set: "s"}, nil)
	if v6.Configured(true) {
		t.Fatal("an ignored ip6 target must not be reported as configured")
	}
}

func TestSetIDCachesLookup(t *testing.T) {
	tg := &target{table: "t", set: "s"}
	sentinel := &nftables.Set{}
	calls := 0
	tg.lookup = func(*target) (*nftables.Set, error) {
		calls++
		return sentinel, nil
	}
	first, err := tg.setID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := tg.setID()
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || first != sentinel || second != sentinel {
		t.Fatalf("lookups=%d first=%p second=%p, want one cached lookup", calls, first, second)
	}
}

func TestSetIDBacksOffAfterError(t *testing.T) {
	tg := &target{table: "t", set: "s"}
	calls := 0
	boom := errors.New("boom")
	tg.lookup = func(*target) (*nftables.Set, error) {
		calls++
		return nil, boom
	}
	if _, err := tg.setID(); !errors.Is(err, boom) {
		t.Fatalf("first error = %v, want %v", err, boom)
	}
	if _, err := tg.setID(); !errors.Is(err, boom) {
		t.Fatalf("second error = %v, want the cached %v", err, boom)
	}
	if calls != 1 {
		t.Fatalf("lookups=%d, want 1 while the backoff is active", calls)
	}
}

func TestV6MarkerSkipsIPv4FamilySet(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s", V6: true}, nil)
	calls := 0
	w.writeFn = func(*target, []net.IP) error { calls++; return nil }
	_ = w.AddIPs(ips("1.1.1.1"), nil)
	if calls != 0 {
		t.Fatalf("IPv6-marked set received %d write call(s)", calls)
	}
}

// forgetSet is called when the set may have been recreated underneath us. It
// must clear the failure backoff too, otherwise a lookup error recorded before
// the recreation keeps every write failing for the full retry interval even
// though the set is now resolvable.
func TestForgetSetClearsFailureBackoff(t *testing.T) {
	tg := &target{table: "t", set: "s"}
	calls := 0
	tg.lookup = func(*target) (*nftables.Set, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("table briefly missing")
		}
		return &nftables.Set{Name: "s"}, nil
	}
	if _, err := tg.setID(); err == nil {
		t.Fatal("first lookup should fail")
	}
	// The set is recreated; the next write notices and calls forgetSet.
	tg.forgetSet()
	if _, err := tg.setID(); err != nil {
		t.Fatalf("set is resolvable again but setID kept the backoff: %v", err)
	}
	if calls != 2 {
		t.Fatalf("lookups = %d, want 2 (one failure, one after forgetSet)", calls)
	}
}

// setElements is the boundary between what the split produced and what netlink
// receives. Two properties matter there: only IPv4 addresses can be elements
// (the sets are v4-only), and the same address must appear once. An upstream may
// legally repeat an A record, and a hostile one can fill an answer with copies
// of a single address.
func TestSetElementsDropsNonIPv4AndDuplicates(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("1.1.1.1"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("8.8.8.8"),
		net.ParseIP("::ffff:1.1.1.1"), // the same IPv4 in mapped form
		net.ParseIP("2001:db8::1"),    // IPv6: not an element of a v4 set
		nil,
		net.IP{1, 2, 3}, // three bytes: To4 returns nil
	}
	got := setElements(ips)
	if len(got) != 2 {
		t.Fatalf("setElements returned %d elements, want 2 (1.1.1.1 and 8.8.8.8): %v", len(got), got)
	}
	seen := make(map[string]bool, len(got))
	for _, e := range got {
		ip := net.IP(e.Key)
		if ip.To4() == nil {
			t.Fatalf("a non-IPv4 key reached the element list: %v", e.Key)
		}
		if seen[ip.String()] {
			t.Fatalf("%s appears twice", ip)
		}
		seen[ip.String()] = true
	}
	if !seen["1.1.1.1"] || !seen["8.8.8.8"] {
		t.Fatalf("expected addresses missing: %v", seen)
	}

	if elems := setElements(nil); len(elems) != 0 {
		t.Fatalf("setElements(nil) = %v, want empty", elems)
	}
}
