package nftset

import (
	"bytes"
	"errors"
	"fmt"
	"gooddns/internal/config"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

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

func TestNextIPv4AndIntervalPair(t *testing.T) {
	tests := []struct {
		in     [4]byte
		want   [4]byte
		wantOK bool
	}{
		{[4]byte{23, 200, 229, 191}, [4]byte{23, 200, 229, 192}, true},
		{[4]byte{10, 0, 0, 255}, [4]byte{10, 0, 1, 0}, true},
		{[4]byte{10, 255, 255, 255}, [4]byte{11, 0, 0, 0}, true},
		{[4]byte{0, 0, 0, 0}, [4]byte{0, 0, 0, 1}, true},
		{[4]byte{255, 255, 255, 255}, [4]byte{}, false},
	}
	for _, tt := range tests {
		got, ok := nextIPv4(tt.in)
		if ok != tt.wantOK || got != tt.want {
			t.Fatalf("nextIPv4(%v) = (%v, %v), want (%v, %v)", tt.in, got, ok, tt.want, tt.wantOK)
		}
		pair, pairOK := intervalPair(tt.in)
		if pairOK != tt.wantOK {
			t.Fatalf("intervalPair(%v) ok = %v, want %v", tt.in, pairOK, tt.wantOK)
		}
		if !pairOK {
			continue
		}
		if pair[0].IntervalEnd || !pair[1].IntervalEnd {
			t.Fatalf("intervalPair(%v) flags = (%v, %v), want (false, true)", tt.in, pair[0].IntervalEnd, pair[1].IntervalEnd)
		}
		if !bytes.Equal(pair[0].Key, tt.in[:]) || !bytes.Equal(pair[1].Key, tt.want[:]) {
			t.Fatalf("intervalPair(%v) keys = (%v, %v), want (%v, %v)", tt.in, pair[0].Key, pair[1].Key, tt.in, tt.want)
		}
		pair[0].Key[0] ^= 0xff
		if pair[1].Key[0] == pair[0].Key[0] && tt.in[0] == tt.want[0] {
			t.Fatalf("intervalPair(%v) start and end share backing slice", tt.in)
		}
	}
}

func TestWriteSetIntervalEncodesClosedPairs(t *testing.T) {
	var captured []nftables.SetElement
	tg := &target{
		table: "bypass",
		set:   "netbird",
		lookup: func(*target) (*nftables.Set, error) {
			return &nftables.Set{Name: "netbird", Interval: true}, nil
		},
		add: func(_ *nftables.Set, elems []nftables.SetElement) error {
			captured = append(captured, elems...)
			return nil
		},
	}

	err := writeSet(tg, ips("23.200.229.191", "23.200.229.172", "255.255.255.255"))
	if err != nil {
		t.Fatalf("writeSet: %v", err)
	}
	want := []nftables.SetElement{
		{Key: net.IPv4(23, 200, 229, 191).To4(), IntervalEnd: false},
		{Key: net.IPv4(23, 200, 229, 192).To4(), IntervalEnd: true},
		{Key: net.IPv4(23, 200, 229, 172).To4(), IntervalEnd: false},
		{Key: net.IPv4(23, 200, 229, 173).To4(), IntervalEnd: true},
	}
	if len(captured) != len(want) {
		t.Fatalf("captured %d elements, want %d: %+v", len(captured), len(want), captured)
	}
	for i := range want {
		if !bytes.Equal(captured[i].Key, want[i].Key) || captured[i].IntervalEnd != want[i].IntervalEnd {
			t.Fatalf("elem[%d] = (%v, end=%v), want (%v, end=%v)",
				i, net.IP(captured[i].Key), captured[i].IntervalEnd, net.IP(want[i].Key), want[i].IntervalEnd)
		}
	}
}

func TestWriteSetIntervalHandlesWiderRangeEEXIST(t *testing.T) {
	t.Run("single IP EEXIST does not forgetSet", func(t *testing.T) {
		lookups := 0
		adds := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true}, nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				adds++
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
		}
		if err := writeSet(tg, ips("100.64.1.5")); err != nil {
			t.Fatalf("first writeSet: %v", err)
		}
		if err := writeSet(tg, ips("100.64.1.5")); err != nil {
			t.Fatalf("second writeSet: %v", err)
		}
		if lookups != 1 {
			t.Fatalf("lookups = %d, want 1 (EEXIST must not forget cached set)", lookups)
		}
		if adds != 2 {
			t.Fatalf("adds = %d, want 2 (1 per writeSet call)", adds)
		}
	})

	t.Run("multi IP batch EEXIST falls back per pair", func(t *testing.T) {
		lookups := 0
		var addedIndividual [][]byte
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true}, nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				if len(elems) > 2 {
					return fmt.Errorf("flush: %w", syscall.EEXIST)
				}
				if bytes.Equal(elems[0].Key, net.IPv4(100, 64, 1, 5).To4()) {
					return fmt.Errorf("flush: %w", syscall.EEXIST)
				}
				addedIndividual = append(addedIndividual, append([]byte(nil), elems[0].Key...))
				return nil
			},
		}
		if err := writeSet(tg, ips("100.64.1.5", "23.200.229.191")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 {
			t.Fatalf("lookups = %d, want 1", lookups)
		}
		if len(addedIndividual) != 1 || !bytes.Equal(addedIndividual[0], net.IPv4(23, 200, 229, 191).To4()) {
			t.Fatalf("addedIndividual = %v, want [23.200.229.191]", addedIndividual)
		}
	})
}

func TestValidateSet(t *testing.T) {
	valid := []*nftables.Set{
		{Name: "plain", KeyType: nftables.TypeIPAddr},
		{Name: "interval", KeyType: nftables.TypeIPAddr, Interval: true},
		{Name: "timed", KeyType: nftables.TypeIPAddr, Interval: true, HasTimeout: true},
	}
	for _, set := range valid {
		if err := validateSet("t", set.Name, set); err != nil {
			t.Fatalf("validateSet(%s) unexpectedly failed: %v", set.Name, err)
		}
	}

	invalid := []struct {
		name string
		set  *nftables.Set
	}{
		{"nil", nil},
		{"map", &nftables.Set{Name: "m", IsMap: true, KeyType: nftables.TypeIPAddr}},
		{"constant", &nftables.Set{Name: "c", Constant: true, KeyType: nftables.TypeIPAddr}},
		{"concat", &nftables.Set{Name: "k", Concatenation: true, KeyType: nftables.TypeIPAddr}},
		{"ipv6", &nftables.Set{Name: "v6", KeyType: nftables.TypeIP6Addr}},
		{"mark", &nftables.Set{Name: "mk", KeyType: nftables.TypeMark}},
		{"zero", &nftables.Set{Name: "z"}},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateSet("t", tt.name, tt.set); err == nil {
				t.Fatalf("validateSet(%s) = nil, want error", tt.name)
			}
		})
	}
}

func TestWriteSetChunksLargeBatches(t *testing.T) {
	genIPs := func(n int) []net.IP {
		out := make([]net.IP, 0, n)
		for i := 0; i < n; i++ {
			u := uint32(0x172b338d) + uint32(i)*2
			out = append(out, net.IPv4(byte(u>>24), byte(u>>16), byte(u>>8), byte(u)))
		}
		return out
	}

	t.Run("plain set chunks at maxBatchIPs", func(t *testing.T) {
		var batchSizes []int
		tg := &target{
			table: "t",
			set:   "plain",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "plain", KeyType: nftables.TypeIPAddr}, nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				batchSizes = append(batchSizes, len(elems))
				return nil
			},
		}
		if err := writeSet(tg, genIPs(500)); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if len(batchSizes) != 2 || batchSizes[0] != 256 || batchSizes[1] != 244 {
			t.Fatalf("batchSizes = %v, want [256 244]", batchSizes)
		}
	})

	t.Run("interval set chunks 1639 IPs below uint16 wraparound", func(t *testing.T) {
		var batchSizes []int
		totalElems := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", KeyType: nftables.TypeIPAddr, Interval: true}, nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				batchSizes = append(batchSizes, len(elems))
				totalElems += len(elems)
				if len(elems) > maxBatchIPs*2 {
					t.Fatalf("chunk size %d exceeds %d elements", len(elems), maxBatchIPs*2)
				}
				return nil
			},
		}
		if err := writeSet(tg, genIPs(1639)); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if len(batchSizes) != 7 || totalElems != 1639*2 {
			t.Fatalf("batchSizes = %v (total=%d), want 7 batches totaling %d elements", batchSizes, totalElems, 1639*2)
		}
	})
}

func TestWriteSetIntervalBinarySplitAndBudget(t *testing.T) {
	t.Run("64 IPs with 1 conflict binary-splits efficiently", func(t *testing.T) {
		lookups := 0
		addCalls := 0
		added := make(map[string]bool)
		conflict := net.IPv4(10, 0, 0, 37).To4()

		input := make([]net.IP, 64)
		for i := range input {
			input[i] = net.IPv4(10, 0, 0, byte(i))
		}

		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true}, nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				addCalls++
				for i := 0; i < len(elems); i += 2 {
					if bytes.Equal(elems[i].Key, conflict) {
						return fmt.Errorf("flush: %w", syscall.EEXIST)
					}
				}
				for i := 0; i < len(elems); i += 2 {
					added[net.IP(elems[i].Key).String()] = true
				}
				return nil
			},
		}
		if err := writeSet(tg, input); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 {
			t.Fatalf("lookups = %d, want 1", lookups)
		}
		if len(added) != 63 {
			t.Fatalf("added %d IPs, want 63", len(added))
		}
		if addCalls >= 25 {
			t.Fatalf("addCalls = %d, want < 25 with binary splitting", addCalls)
		}
	})

	t.Run("200 all-conflicting IPs capped by fallback budget", func(t *testing.T) {
		lookups := 0
		addCalls := 0
		input := make([]net.IP, 200)
		for i := range input {
			input[i] = net.IPv4(100, 64, 0, byte(i))
		}

		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true}, nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				addCalls++
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
		}
		if err := writeSet(tg, input); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 {
			t.Fatalf("lookups = %d, want 1", lookups)
		}
		if addCalls > 1+maxIntervalFallbackOps {
			t.Fatalf("addCalls = %d exceeds cap %d", addCalls, 1+maxIntervalFallbackOps)
		}
	})
}

func TestWriteSetIntervalTimeoutUsesAtomicReplace(t *testing.T) {
	t.Run("timed element succeeds via atomic replace", func(t *testing.T) {
		var ops []string
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true}, nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%d", len(elems)))
				return nil
			},
		}
		if err := writeSet(tg, ips("23.200.229.191")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 {
			t.Fatalf("lookups = %d, want 1", lookups)
		}
		wantOps := []string{"add:2", "replace:2"}
		if strings.Join(ops, ",") != strings.Join(wantOps, ",") {
			t.Fatalf("ops = %v, want %v", ops, wantOps)
		}
	})

	t.Run("wider CIDR returns joined ENOENT and EEXIST cleanly", func(t *testing.T) {
		var ops []string
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true}, nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%d", len(elems)))
				return fmt.Errorf("flush: %w", errors.Join(syscall.ENOENT, syscall.EEXIST))
			},
		}
		if err := writeSet(tg, ips("100.64.1.5")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 {
			t.Fatalf("lookups = %d, want 1", lookups)
		}
		wantOps := []string{"add:2", "replace:2"}
		if strings.Join(ops, ",") != strings.Join(wantOps, ",") {
			t.Fatalf("ops = %v, want %v", ops, wantOps)
		}
	})

	t.Run("vanished set returns ENOENT only and forgets cached set", func(t *testing.T) {
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true}, nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				return fmt.Errorf("flush: %w", syscall.ENOENT)
			},
		}
		if err := writeSet(tg, ips("23.200.229.191")); !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("first writeSet err = %v, want ENOENT", err)
		}
		if err := writeSet(tg, ips("23.200.229.191")); !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("second writeSet err = %v, want ENOENT", err)
		}
		if lookups != 2 {
			t.Fatalf("lookups = %d, want 2 after ENOENT-only replace failure", lookups)
		}
	})
}

func TestWriteSetDoesNotForgetSetOnENOSPC(t *testing.T) {
	for _, interval := range []bool{false, true} {
		name := "plain"
		if interval {
			name = "interval"
		}
		t.Run(name, func(t *testing.T) {
			lookups := 0
			tg := &target{
				table: "t",
				set:   name,
				lookup: func(*target) (*nftables.Set, error) {
					lookups++
					return &nftables.Set{Name: name, KeyType: nftables.TypeIPAddr, Interval: interval}, nil
				},
				add: func(_ *nftables.Set, _ []nftables.SetElement) error {
					return fmt.Errorf("flush: %w", syscall.ENOSPC)
				},
			}
			if err := writeSet(tg, ips("1.1.1.1")); !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("first err = %v, want ENOSPC", err)
			}
			if err := writeSet(tg, ips("1.1.1.1")); !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("second err = %v, want ENOSPC", err)
			}
			if lookups != 1 {
				t.Fatalf("lookups = %d, want 1 (ENOSPC must keep cached set)", lookups)
			}
		})
	}
}

func TestWriteSetIntervalForgetsSetOnNonEEXISTError(t *testing.T) {
	lookups := 0
	tg := &target{
		table: "bypass",
		set:   "netbird",
		lookup: func(*target) (*nftables.Set, error) {
			lookups++
			return &nftables.Set{Name: "netbird", Interval: true}, nil
		},
		add: func(_ *nftables.Set, _ []nftables.SetElement) error {
			return fmt.Errorf("flush: %w", syscall.EPERM)
		},
	}
	if err := writeSet(tg, ips("23.200.229.191")); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("first err = %v, want EPERM", err)
	}
	if err := writeSet(tg, ips("23.200.229.191")); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("second err = %v, want EPERM", err)
	}
	if lookups != 2 {
		t.Fatalf("lookups = %d, want 2 (non-EEXIST error must forgetSet)", lookups)
	}
}

func skipIfUnsupportedNetlink(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, targetErr := range []error{syscall.EPERM, syscall.EACCES, syscall.ENOSYS, syscall.ENOPROTOOPT, syscall.EPROTONOSUPPORT} {
		if errors.Is(err, targetErr) {
			t.Skipf("nftables netlink unavailable in test environment: %v", err)
		}
	}
}

func TestKernelIntervalSetDoesNotLeakOpenRange(t *testing.T) {
	if os.Getenv("GOODDNS_NFT_NETNS_CHILD") == "1" {
		runKernelIntervalSetCheck(t)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestKernelIntervalSetDoesNotLeakOpenRange$", "-test.v")
	cmd.Env = append(os.Environ(), "GOODDNS_NFT_NETNS_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("unprivileged user/net namespace unavailable: %v", err)
		}
		if bytes.Contains(out, []byte("--- SKIP:")) {
			t.Skipf("skipped in netns child:\n%s", out)
		}
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	if bytes.Contains(out, []byte("--- SKIP:")) {
		t.Skipf("skipped in netns child:\n%s", out)
	}
}

func assertPairedIntervalElements(t *testing.T, table, setName string) {
	t.Helper()
	readConn := &nftables.Conn{}
	resolvedTbl, err := readConn.ListTableOfFamily(table, nftables.TableFamilyIPv4)
	if err != nil {
		t.Fatalf("ListTableOfFamily(%s): %v", table, err)
	}
	resolvedSet, err := readConn.GetSetByName(resolvedTbl, setName)
	if err != nil {
		t.Fatalf("GetSetByName(%s/%s): %v", table, setName, err)
	}
	elems, err := readConn.GetSetElements(resolvedSet)
	if err != nil {
		t.Fatalf("GetSetElements(%s/%s): %v", table, setName, err)
	}
	sort.Slice(elems, func(i, j int) bool {
		cmp := bytes.Compare(elems[i].Key, elems[j].Key)
		if cmp != 0 {
			return cmp < 0
		}
		// At an adjacent boundary [a, b) followed by [b, c), the closing
		// IntervalEnd for b belongs before the opening start at b.
		return elems[i].IntervalEnd && !elems[j].IntervalEnd
	})
	var nonRoot []nftables.SetElement
	for _, el := range elems {
		if el.IntervalEnd && bytes.Equal(el.Key, []byte{0, 0, 0, 0}) {
			continue
		}
		nonRoot = append(nonRoot, el)
	}
	if len(nonRoot) == 0 || len(nonRoot)%2 != 0 {
		t.Fatalf("%s/%s: expected paired start/end elements, got %d: %+v", table, setName, len(nonRoot), nonRoot)
	}
	for i := 0; i < len(nonRoot); i += 2 {
		if nonRoot[i].IntervalEnd {
			t.Fatalf("%s/%s: element[%d] (%v) unexpectedly marked IntervalEnd", table, setName, i, net.IP(nonRoot[i].Key))
		}
		if !nonRoot[i+1].IntervalEnd {
			t.Fatalf("%s/%s: element[%d] (%v) missing closing IntervalEnd after %v",
				table, setName, i+1, net.IP(nonRoot[i+1].Key), net.IP(nonRoot[i].Key))
		}
	}
}

func assertNftMatches(t *testing.T, table, setName string, present, absent []string) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	for _, addr := range present {
		if out, err := exec.Command("nft", "get", "element", "ip", table, setName, "{ "+addr+" }").CombinedOutput(); err != nil {
			t.Fatalf("%s/%s: expected %s to match set, err=%v: %s", table, setName, addr, err, out)
		}
	}
	for _, addr := range absent {
		if out, err := exec.Command("nft", "get", "element", "ip", table, setName, "{ "+addr+" }").CombinedOutput(); err == nil {
			t.Fatalf("%s/%s: element %s unexpectedly matched interval set (open-range leak):\n%s", table, setName, addr, out)
		}
	}
}

func runKernelIntervalSetCheck(t *testing.T) {
	t.Helper()
	conn := &nftables.Conn{}

	// 1. Empty interval set: inserting 23.200.229.191 must close cleanly.
	emptyTbl := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "emptytest"})
	emptySet := &nftables.Set{Table: emptyTbl, Name: "s", KeyType: nftables.TypeIPAddr, Interval: true}
	if err := conn.AddSet(emptySet, nil); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(emptytest/s): %v", err)
	}

	// 2. Pre-seeded bypass/netbird set + 1639-IP wraparound regression.
	tbl := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "bypass"})
	netbird := &nftables.Set{Table: tbl, Name: "netbird", KeyType: nftables.TypeIPAddr, Interval: true}
	netbirdSeeds := []nftables.SetElement{
		{Key: net.IPv4(100, 64, 0, 0).To4()},
		{Key: net.IPv4(100, 128, 0, 0).To4(), IntervalEnd: true},
		{Key: net.IPv4(23, 61, 214, 42).To4()},
		{Key: net.IPv4(23, 61, 214, 43).To4(), IntervalEnd: true},
	}
	if err := conn.AddSet(netbird, netbirdSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/netbird): %v", err)
	}

	// 3. auto-merge set with partial overlap.
	merged := &nftables.Set{Table: tbl, Name: "merged", KeyType: nftables.TypeIPAddr, Interval: true, AutoMerge: true}
	mergedSeeds := []nftables.SetElement{
		{Key: net.IPv4(23, 61, 214, 42).To4()},
		{Key: net.IPv4(23, 61, 214, 44).To4(), IntervalEnd: true},
	}
	if err := conn.AddSet(merged, mergedSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/merged): %v", err)
	}

	// 4. interval + timeout set + incompatible mark/constant sets.
	timed := &nftables.Set{
		Table:      tbl,
		Name:       "timed",
		KeyType:    nftables.TypeIPAddr,
		Interval:   true,
		HasTimeout: true,
		Timeout:    time.Hour,
	}
	timedSeeds := []nftables.SetElement{
		{Key: net.IPv4(100, 64, 0, 0).To4()},
		{Key: net.IPv4(100, 128, 0, 0).To4(), IntervalEnd: true},
		{Key: net.IPv4(23, 200, 229, 191).To4()},
		{Key: net.IPv4(23, 200, 229, 192).To4(), IntervalEnd: true},
	}
	if err := conn.AddSet(timed, timedSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/timed): %v", err)
	}

	markSet := &nftables.Set{Table: tbl, Name: "markset", KeyType: nftables.TypeMark}
	if err := conn.AddSet(markSet, nil); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/markset): %v", err)
	}
	constSet := &nftables.Set{Table: tbl, Name: "constset", KeyType: nftables.TypeIPAddr, Constant: true}
	constSeeds := []nftables.SetElement{{Key: net.IPv4(1, 1, 1, 1).To4()}}
	if err := conn.AddSet(constSet, constSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/constset): %v", err)
	}

	if err := conn.Flush(); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("Flush initial tables/sets: %v", err)
	}

	// Verify case 1: empty interval set.
	wEmpty := NewWriter(nil, &config.NftSet{Family: "ip", Table: "emptytest", Set: "s"})
	if err := wEmpty.AddIPs(nil, ips("23.200.229.191")); err != nil {
		t.Fatalf("emptytest AddIPs: %v", err)
	}
	assertPairedIntervalElements(t, "emptytest", "s")
	assertNftMatches(t, "emptytest", "s", []string{"23.200.229.191"}, []string{"10.0.0.1", "127.0.0.1", "192.168.1.1", "23.200.229.192"})

	// Verify case 2: 1639 IPs + seeded overlap & octet carry.
	batch1639 := make([]net.IP, 0, 1643)
	for i := 0; i < 1639; i++ {
		u := uint32(0x172b338d) + uint32(i)*2
		batch1639 = append(batch1639, net.IPv4(byte(u>>24), byte(u>>16), byte(u>>8), byte(u)))
	}
	last1639 := batch1639[len(batch1639)-1].String()
	batch1639 = append(batch1639, ips("100.64.1.5", "23.61.214.42", "23.61.214.43", "10.0.0.255")...)

	wNetbird := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "netbird"})
	if err := wNetbird.AddIPs(nil, batch1639); err != nil {
		t.Fatalf("netbird 1639-IP AddIPs failed: %v", err)
	}
	if err := wNetbird.AddIPs(nil, ips("100.64.2.1")); err != nil {
		t.Fatalf("single wider-CIDR AddIPs failed: %v", err)
	}
	assertPairedIntervalElements(t, "bypass", "netbird")
	assertNftMatches(t, "bypass", "netbird",
		[]string{"23.43.51.141", last1639, "100.64.1.5", "10.0.0.255"},
		[]string{"192.168.1.1", "127.0.0.1", "10.0.1.0"})

	// Verify case 3: auto-merge partial overlap.
	wMerged := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "merged"})
	if err := wMerged.AddIPs(nil, ips("23.61.214.43", "23.61.214.44")); err != nil {
		t.Fatalf("merged AddIPs failed: %v", err)
	}
	assertPairedIntervalElements(t, "bypass", "merged")
	assertNftMatches(t, "bypass", "merged", []string{"23.61.214.44"}, []string{"23.61.214.45"})

	// Verify case 4: interval + timeout atomic replace, and mark/constant rejection.
	wTimed := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "timed"})
	if err := wTimed.AddIPs(nil, ips("100.64.1.5", "23.200.229.191")); err != nil {
		t.Fatalf("timed AddIPs failed: %v", err)
	}
	assertPairedIntervalElements(t, "bypass", "timed")
	assertNftMatches(t, "bypass", "timed", []string{"100.64.1.5", "23.200.229.191"}, []string{"192.168.1.1"})

	wMark := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "markset"})
	if err := wMark.AddIPs(nil, ips("1.2.3.4")); err == nil {
		t.Fatal("expected mark set to be rejected by netlinkLookup")
	}
	wConst := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "constset"})
	if err := wConst.AddIPs(nil, ips("1.2.3.4")); err == nil {
		t.Fatal("expected constant set to be rejected by netlinkLookup")
	}
}
