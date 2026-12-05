package nftset

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"gooddns/internal/config"
	"math"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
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

func TestWriterMinTimeout(t *testing.T) {
	if got := (*Writer)(nil).MinTimeout(true, true); got != 0 {
		t.Fatalf("nil MinTimeout = %v, want 0", got)
	}
	w := &Writer{
		cn: &target{
			resolved: &nftables.Set{Name: "cn", Timeout: 20 * time.Second},
		},
		foreign: &target{
			resolved: &nftables.Set{Name: "foreign", Timeout: 4 * time.Hour},
		},
	}
	if got := w.MinTimeout(true, false); got != 20*time.Second {
		t.Fatalf("MinTimeout(cn) = %v, want 20s", got)
	}
	if got := w.MinTimeout(false, true); got != 4*time.Hour {
		t.Fatalf("MinTimeout(foreign) = %v, want 4h", got)
	}
	if got := w.MinTimeout(true, true); got != 20*time.Second {
		t.Fatalf("MinTimeout(both) = %v, want 20s", got)
	}
	if got := w.MinTimeout(false, false); got != 0 {
		t.Fatalf("MinTimeout(neither) = %v, want 0", got)
	}
	untimed := &Writer{cn: &target{resolved: &nftables.Set{Name: "plain"}}}
	if got := untimed.MinTimeout(true, true); got != 0 {
		t.Fatalf("untimed MinTimeout = %v, want 0", got)
	}
}

func TestWriteSetPlainTimeoutRefreshAndPreserve(t *testing.T) {
	addrKey := func(s string) [4]byte {
		var k [4]byte
		copy(k[:], net.ParseIP(s).To4())
		return k
	}

	t.Run("normal existing timed element refreshes via atomic replace", func(t *testing.T) {
		var ops []string
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, addrs [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("1.2.3.4"): {key: addrs[0][:], expires: 3 * time.Hour, hasExpiration: true},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%s", net.IP(elems[0].Key)))
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return nil
			},
		}
		if err := writeSet(tg, ips("1.2.3.4")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 || strings.Join(ops, ",") != "replace:1.2.3.4" {
			t.Fatalf("lookups=%d ops=%v, want 1 and [replace:1.2.3.4]", lookups, ops)
		}
	})

	t.Run("custom 3650d, shorter 10m, permanent, and full elements are preserved", func(t *testing.T) {
		var ops []string
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("8.8.8.8"): {
						key:           net.IPv4(8, 8, 8, 8).To4(),
						timeout:       3650 * 24 * time.Hour,
						expires:       3649 * 24 * time.Hour,
						hasTimeout:    true,
						hasExpiration: true,
					},
					addrKey("1.1.1.1"): {
						key:           net.IPv4(1, 1, 1, 1).To4(),
						timeout:       3650 * 24 * time.Hour,
						expires:       2 * time.Hour, // even below set timeout, custom Timeout wins
						hasTimeout:    true,
						hasExpiration: true,
					},
					addrKey("1.2.3.5"): {
						key:           net.IPv4(1, 2, 3, 5).To4(),
						timeout:       10 * time.Minute,
						expires:       5 * time.Minute, // shorter custom per-element timeout
						hasTimeout:    true,
						hasExpiration: true,
					},
					addrKey("9.9.9.9"): {
						key: net.IPv4(9, 9, 9, 9).To4(), // !hasExpiration && !hasTimeout -> permanent
					},
					addrKey("4.4.4.4"): {
						key:           net.IPv4(4, 4, 4, 4).To4(),
						expires:       4 * time.Hour, // >= full set timeout already
						hasExpiration: true,
					},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%d", len(elems)))
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return nil
			},
		}
		if err := writeSet(tg, ips("8.8.8.8", "1.1.1.1", "1.2.3.5", "9.9.9.9", "4.4.4.4")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if len(ops) != 0 {
			t.Fatalf("ops = %v, want zero writes for preserved elements", ops)
		}
	})

	t.Run("default-timeout element at 0ms remaining is refreshed rather than treated as permanent", func(t *testing.T) {
		var ops []string
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("1.2.3.4"): {
						key:           net.IPv4(1, 2, 3, 4).To4(),
						expires:       0,
						hasExpiration: true,
					},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%s", net.IP(elems[0].Key)))
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return nil
			},
		}
		if err := writeSet(tg, ips("1.2.3.4")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if strings.Join(ops, ",") != "replace:1.2.3.4" {
			t.Fatalf("ops = %v, want [replace:1.2.3.4]", ops)
		}
	})

	t.Run("decodeElemAttrs saturates huge custom timeouts past 292y", func(t *testing.T) {
		overMaxMS := maxDurationMillis + 1
		var msBuf [8]byte
		binary.BigEndian.PutUint64(msBuf[:], overMaxMS)
		keyVal, err := netlink.MarshalAttributes([]netlink.Attribute{
			{Type: unix.NFTA_DATA_VALUE, Data: net.IPv4(4, 4, 4, 4).To4()},
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := netlink.MarshalAttributes([]netlink.Attribute{
			{Type: unix.NFTA_SET_ELEM_KEY | unix.NLA_F_NESTED, Data: keyVal},
			{Type: unix.NFTA_SET_ELEM_TIMEOUT, Data: msBuf[:]},
			{Type: unix.NFTA_SET_ELEM_EXPIRATION, Data: msBuf[:]},
		})
		if err != nil {
			t.Fatal(err)
		}
		elem, err := decodeElemAttrs(raw)
		if err != nil {
			t.Fatalf("decodeElemAttrs: %v", err)
		}
		if !elem.hasTimeout || elem.timeout != time.Duration(math.MaxInt64) {
			t.Fatalf("timeout = (%v, has=%v), want (MaxInt64, true)", elem.timeout, elem.hasTimeout)
		}
		if !elem.hasExpiration || elem.expires != time.Duration(math.MaxInt64) {
			t.Fatalf("expires = (%v, has=%v), want (MaxInt64, true)", elem.expires, elem.hasExpiration)
		}
		set := &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}
		if !shouldPreserveTimedElem(set, elem, addrKey("4.4.4.4")) {
			t.Fatal("saturated custom timeout was not preserved")
		}
	})

	t.Run("mixed custom-timeout, normal timed, and brand-new IPs", func(t *testing.T) {
		var replaced, added []string
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("8.8.8.8"): {
						key:           net.IPv4(8, 8, 8, 8).To4(),
						timeout:       3650 * 24 * time.Hour,
						expires:       3649 * 24 * time.Hour,
						hasTimeout:    true,
						hasExpiration: true,
					},
					addrKey("1.2.3.4"): {
						key:           net.IPv4(1, 2, 3, 4).To4(),
						expires:       3 * time.Hour,
						hasExpiration: true,
					},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				for _, e := range elems {
					replaced = append(replaced, net.IP(e.Key).String())
				}
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				for _, e := range elems {
					added = append(added, net.IP(e.Key).String())
				}
				return nil
			},
		}
		if err := writeSet(tg, ips("8.8.8.8", "1.2.3.4", "9.9.9.9")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if strings.Join(replaced, ",") != "1.2.3.4" {
			t.Fatalf("replaced = %v, want [1.2.3.4]", replaced)
		}
		if strings.Join(added, ",") != "9.9.9.9" {
			t.Fatalf("added = %v, want [9.9.9.9]", added)
		}
	})

	t.Run("expired between get and replace falls back to add without duplicate replace", func(t *testing.T) {
		var ops []string
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("1.2.3.4"): {key: net.IPv4(1, 2, 3, 4).To4(), expires: time.Millisecond, hasExpiration: true},
				}, nil
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				ops = append(ops, "replace:ENOENT")
				return fmt.Errorf("delete: %w", syscall.ENOENT)
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%s", net.IP(elems[0].Key)))
				return nil
			},
		}
		if err := writeSet(tg, ips("1.2.3.4")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 || strings.Join(ops, ",") != "replace:ENOENT,add:1.2.3.4" {
			t.Fatalf("lookups=%d ops=%v, want 1 and [replace:ENOENT add:1.2.3.4]", lookups, ops)
		}
	})

	t.Run("multi-element refresh failure binary splits and honors fallback budget", func(t *testing.T) {
		var input []net.IP
		existing := make(map[[4]byte]elemInfo, 16)
		for i := 0; i < 16; i++ {
			ip := net.IPv4(10, 0, 0, byte(i+1))
			input = append(input, ip)
			existing[addrKey(ip.String())] = elemInfo{
				key:           ip.To4(),
				expires:       time.Hour,
				hasExpiration: true,
			}
		}
		expiredIP := net.IPv4(10, 0, 0, 9).To4()
		refreshed := make(map[string]bool)
		var added []string
		opsCount := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return existing, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				opsCount++
				for _, e := range elems {
					if bytes.Equal(e.Key, expiredIP) {
						return fmt.Errorf("delete: %w", syscall.ENOENT)
					}
				}
				for _, e := range elems {
					refreshed[net.IP(e.Key).String()] = true
				}
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				opsCount++
				for _, e := range elems {
					added = append(added, net.IP(e.Key).String())
				}
				return nil
			},
		}
		if err := writeSet(tg, input); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if len(refreshed) != 15 {
			t.Fatalf("refreshed %d IPs, want 15", len(refreshed))
		}
		if strings.Join(added, ",") != "10.0.0.9" {
			t.Fatalf("added = %v, want [10.0.0.9]", added)
		}
		if opsCount >= 16 {
			t.Fatalf("opsCount = %d, want < 16 with binary splitting", opsCount)
		}

		// 64 all-expired IPs must stay bounded by maxIntervalFallbackOps.
		all64 := make([]net.IP, 64)
		allExisting := make(map[[4]byte]elemInfo, 64)
		for i := range all64 {
			ip := net.IPv4(10, 1, 0, byte(i+1))
			all64[i] = ip
			allExisting[addrKey(ip.String())] = elemInfo{key: ip.To4(), expires: time.Minute, hasExpiration: true}
		}
		totalOps := 0
		tgBudget := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return allExisting, nil
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				totalOps++
				return fmt.Errorf("delete: %w", syscall.ENOENT)
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				totalOps++
				return nil
			},
		}
		if err := writeSet(tgBudget, all64); err != nil {
			t.Fatalf("writeSet 64 all-expired: %v", err)
		}
		if totalOps > 1+maxIntervalFallbackOps {
			t.Fatalf("totalOps = %d exceeds cap %d", totalOps, 1+maxIntervalFallbackOps)
		}
	})

	t.Run("set metadata refreshes after setMetadataRefreshTTL", func(t *testing.T) {
		now := time.Unix(1_700_000_000, 0)
		lookups := 0
		timeouts := []time.Duration{0, 4 * time.Hour, 10 * time.Second}
		tg := &target{
			table: "bypass",
			set:   "netbird",
			now:   func() time.Time { return now },
			lookup: func(*target) (*nftables.Set, error) {
				idx := min(lookups, len(timeouts)-1)
				lookups++
				return &nftables.Set{
					Name:       "netbird",
					HasTimeout: timeouts[idx] > 0,
					Timeout:    timeouts[idx],
				}, nil
			},
		}
		set1, err := tg.setID()
		if err != nil || set1.Timeout != 0 {
			t.Fatalf("initial setID = (%+v, %v), want Timeout=0", set1, err)
		}
		now = now.Add(4 * time.Minute)
		setCached, err := tg.setID()
		if err != nil || lookups != 1 || setCached.Timeout != 0 {
			t.Fatalf("before TTL: lookups=%d timeout=%v err=%v", lookups, setCached.Timeout, err)
		}
		now = now.Add(setMetadataRefreshTTL)
		set2, err := tg.setID()
		if err != nil || lookups != 2 || set2.Timeout != 4*time.Hour {
			t.Fatalf("after 1st TTL: lookups=%d timeout=%v err=%v", lookups, set2.Timeout, err)
		}
		now = now.Add(setMetadataRefreshTTL)
		set3, err := tg.setID()
		if err != nil || lookups != 3 || set3.Timeout != 10*time.Second {
			t.Fatalf("after 2nd TTL: lookups=%d timeout=%v err=%v", lookups, set3.Timeout, err)
		}
	})

	t.Run("> 64 IPs on plain timed set with EEXIST tail preserves custom entry and adds new IPs", func(t *testing.T) {
		var replaceCalls int
		added := make(map[string]bool)
		input := make([]net.IP, 0, 66)
		for i := 1; i <= 65; i++ {
			input = append(input, net.IPv4(198, 51, 101, byte(i)))
		}
		input = append(input, net.IPv4(8, 8, 8, 8))
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return nil, nil
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				replaceCalls++
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				for _, e := range elems {
					if bytes.Equal(e.Key, net.IPv4(8, 8, 8, 8).To4()) {
						return fmt.Errorf("add elements excl receive: %w", syscall.EEXIST)
					}
				}
				for _, e := range elems {
					added[net.IP(e.Key).String()] = true
				}
				return nil
			},
		}
		if err := writeSet(tg, input); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if replaceCalls != 0 {
			t.Fatalf("replaceCalls = %d, want 0 for uninspected tail > 64", replaceCalls)
		}
		if len(added) != 65 {
			t.Fatalf("added %d fresh IPs, want 65", len(added))
		}
	})

	t.Run("vanished set fails add with ENOENT and forgets cached set", func(t *testing.T) {
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return nil, nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				return fmt.Errorf("flush: %w", syscall.ENOENT)
			},
		}
		if err := writeSet(tg, ips("1.2.3.4")); !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("first err = %v, want ENOENT", err)
		}
		if err := writeSet(tg, ips("1.2.3.4")); !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("second err = %v, want ENOENT", err)
		}
		if lookups != 2 {
			t.Fatalf("lookups = %d, want 2", lookups)
		}
	})

	t.Run("EOPNOTSUPP from get degrades to untimed add", func(t *testing.T) {
		var ops []string
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return nil, syscall.EOPNOTSUPP
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%s", net.IP(elems[0].Key)))
				return nil
			},
		}
		if err := writeSet(tg, ips("1.2.3.4")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if strings.Join(ops, ",") != "add:1.2.3.4" {
			t.Fatalf("ops = %v, want [add:1.2.3.4]", ops)
		}
	})
}

func TestWriteSetIntervalTimeoutUsesAtomicReplace(t *testing.T) {
	addrKey := func(s string) [4]byte {
		var k [4]byte
		copy(k[:], net.ParseIP(s).To4())
		return k
	}

	t.Run("exact /32 timed element refreshes via atomic replace without KeyEnd", func(t *testing.T) {
		var ops []string
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true, Timeout: time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("23.200.229.191"): {
						key:           net.IPv4(23, 200, 229, 191).To4(),
						expires:       30 * time.Minute,
						hasExpiration: true,
					},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%d", len(elems)))
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return nil
			},
		}
		if err := writeSet(tg, ips("23.200.229.191")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if lookups != 1 || strings.Join(ops, ",") != "replace:2" {
			t.Fatalf("lookups=%d ops=%v, want 1 and [replace:2]", lookups, ops)
		}
	})

	t.Run("custom timeout, wider CIDR start+interior IPs, and auto-merge range are preserved", func(t *testing.T) {
		var ops []string
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true, Timeout: time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("8.8.8.8"): {
						key:           net.IPv4(8, 8, 8, 8).To4(),
						timeout:       3650 * 24 * time.Hour,
						expires:       3649 * 24 * time.Hour,
						hasTimeout:    true,
						hasExpiration: true,
					},
					addrKey("100.64.0.0"): {
						key:           net.IPv4(100, 64, 0, 0).To4(),
						expires:       30 * time.Minute,
						hasExpiration: true,
						widerInterval: true, // start IP of 100.64.0.0/10 detected via addr+1
					},
					addrKey("100.64.1.5"): {
						key:           net.IPv4(100, 64, 0, 0).To4(),
						expires:       30 * time.Minute,
						hasExpiration: true,
					},
					addrKey("23.61.214.42"): {
						key:           net.IPv4(23, 61, 214, 42).To4(),
						expires:       30 * time.Minute,
						hasExpiration: true,
						widerInterval: true, // start IP of merged /31
					},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("replace:%d", len(elems)))
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				ops = append(ops, fmt.Sprintf("add:%d", len(elems)))
				return nil
			},
		}
		if err := writeSet(tg, ips("8.8.8.8", "100.64.0.0", "100.64.1.5", "23.61.214.42")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if len(ops) != 0 {
			t.Fatalf("ops = %v, want zero writes for preserved interval elements", ops)
		}
	})

	t.Run("shouldPreserveTimedElem treats KeyEnd as inclusive upper bound", func(t *testing.T) {
		set := &nftables.Set{Name: "iv", Interval: true, HasTimeout: true, Timeout: time.Hour}
		exact := elemInfo{
			key:           net.IPv4(23, 61, 214, 42).To4(),
			keyEnd:        net.IPv4(23, 61, 214, 42).To4(),
			expires:       30 * time.Minute,
			hasExpiration: true,
		}
		if shouldPreserveTimedElem(set, exact, addrKey("23.61.214.42")) {
			t.Fatal("exact /32 with inclusive keyEnd == addr should refresh")
		}
		slash31 := elemInfo{
			key:           net.IPv4(23, 61, 214, 42).To4(),
			keyEnd:        net.IPv4(23, 61, 214, 43).To4(),
			expires:       30 * time.Minute,
			hasExpiration: true,
		}
		if !shouldPreserveTimedElem(set, slash31, addrKey("23.61.214.42")) {
			t.Fatal("/31 with inclusive keyEnd == nextIPv4(addr) must be preserved")
		}
		bcast := elemInfo{
			key:           net.IPv4(255, 255, 255, 255).To4(),
			expires:       30 * time.Minute,
			hasExpiration: true,
		}
		if !shouldPreserveTimedElem(set, bcast, addrKey("255.255.255.255")) {
			t.Fatal("255.255.255.255 cannot be closed as intervalPair and must be preserved")
		}
	})

	t.Run("mixed wider CIDR, timed /32, and new IP", func(t *testing.T) {
		var replaced, added []string
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true, Timeout: time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return map[[4]byte]elemInfo{
					addrKey("100.64.1.5"): {
						key:           net.IPv4(100, 64, 0, 0).To4(),
						expires:       30 * time.Minute,
						hasExpiration: true,
					},
					addrKey("23.200.229.191"): {
						key:           net.IPv4(23, 200, 229, 191).To4(),
						expires:       30 * time.Minute,
						hasExpiration: true,
					},
				}, nil
			},
			replace: func(_ *nftables.Set, elems []nftables.SetElement) error {
				for _, e := range elems {
					if !e.IntervalEnd {
						replaced = append(replaced, net.IP(e.Key).String())
					}
				}
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				for _, e := range elems {
					if !e.IntervalEnd {
						added = append(added, net.IP(e.Key).String())
					}
				}
				return nil
			},
		}
		if err := writeSet(tg, ips("100.64.1.5", "23.200.229.191", "9.9.9.9")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if strings.Join(replaced, ",") != "23.200.229.191" {
			t.Fatalf("replaced = %v, want [23.200.229.191]", replaced)
		}
		if strings.Join(added, ",") != "9.9.9.9" {
			t.Fatalf("added = %v, want [9.9.9.9]", added)
		}
	})

	t.Run("more than 64 IPs with 3650d entry past index 64 never calls replace", func(t *testing.T) {
		var replaceCalls int
		input := make([]net.IP, 0, 70)
		for i := 1; i <= 65; i++ {
			input = append(input, net.IPv4(198, 51, 100, byte(i)))
		}
		input = append(input, net.IPv4(8, 8, 8, 8))
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true, Timeout: 4 * time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return nil, nil
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				replaceCalls++
				return nil
			},
			add: func(_ *nftables.Set, elems []nftables.SetElement) error {
				for i := 0; i < len(elems); i += 2 {
					if bytes.Equal(elems[i].Key, net.IPv4(8, 8, 8, 8).To4()) {
						return fmt.Errorf("flush: %w", syscall.EEXIST)
					}
				}
				return nil
			},
		}
		if err := writeSet(tg, input); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if replaceCalls != 0 {
			t.Fatalf("replaceCalls = %d, want 0 for uninspected tail > 64", replaceCalls)
		}
	})

	t.Run("interval timeout set without default timeout never calls replace on EEXIST", func(t *testing.T) {
		var replaceCalls int
		tg := &target{
			table: "bypass",
			set:   "iv_nodef",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "iv_nodef", Interval: true, HasTimeout: true, Timeout: 0}, nil
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				replaceCalls++
				return nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
		}
		if err := writeSet(tg, ips("6.6.6.7", "6.6.6.9")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if replaceCalls != 0 {
			t.Fatalf("replaceCalls = %d, want 0 when Timeout == 0", replaceCalls)
		}
	})

	t.Run("EOPNOTSUPP on timed interval set degrades to add-only without replace", func(t *testing.T) {
		var replaceCalls int
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true, Timeout: time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return nil, syscall.EOPNOTSUPP
			},
			replace: func(_ *nftables.Set, _ []nftables.SetElement) error {
				replaceCalls++
				return nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
				return fmt.Errorf("flush: %w", syscall.EEXIST)
			},
		}
		if err := writeSet(tg, ips("8.8.8.8", "9.9.9.9")); err != nil {
			t.Fatalf("writeSet: %v", err)
		}
		if replaceCalls != 0 {
			t.Fatalf("replaceCalls = %d, want 0 on EOPNOTSUPP fallback", replaceCalls)
		}
	})

	t.Run("vanished set returns ENOENT and forgets cached set", func(t *testing.T) {
		lookups := 0
		tg := &target{
			table: "bypass",
			set:   "netbird",
			lookup: func(*target) (*nftables.Set, error) {
				lookups++
				return &nftables.Set{Name: "netbird", Interval: true, HasTimeout: true, Timeout: time.Hour}, nil
			},
			get: func(_ *nftables.Set, _ [][4]byte) (map[[4]byte]elemInfo, error) {
				return nil, nil
			},
			add: func(_ *nftables.Set, _ []nftables.SetElement) error {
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
			t.Fatalf("lookups = %d, want 2", lookups)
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

func findElem(t *testing.T, table, setName, addr string) nftables.SetElement {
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
	targetIP := net.ParseIP(addr).To4()
	for _, el := range elems {
		if !el.IntervalEnd && bytes.Equal(el.Key, targetIP) {
			return el
		}
	}
	t.Fatalf("%s/%s: element %s not found in %+v", table, setName, addr, elems)
	return nftables.SetElement{}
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

	// 4. plain + timeout set (192.168.15.1 bypass/netbird shape: 4h + 3650d + 10m seeds),
	//    interval + timeout sets (default timeout, auto-merge, no-default-timeout),
	//    and incompatible mark/constant sets.
	plainTimed := &nftables.Set{
		Table:      tbl,
		Name:       "plain_timed",
		KeyType:    nftables.TypeIPAddr,
		HasTimeout: true,
		Timeout:    4 * time.Hour,
	}
	plainTimedSeeds := []nftables.SetElement{
		{Key: net.IPv4(8, 8, 8, 8).To4(), Timeout: 3650 * 24 * time.Hour},
		{Key: net.IPv4(1, 1, 1, 1).To4(), Timeout: 10 * time.Minute},
		{Key: net.IPv4(23, 200, 229, 191).To4()},
	}
	if err := conn.AddSet(plainTimed, plainTimedSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/plain_timed): %v", err)
	}

	timed := &nftables.Set{
		Table:      tbl,
		Name:       "timed",
		KeyType:    nftables.TypeIPAddr,
		Interval:   true,
		HasTimeout: true,
		Timeout:    4 * time.Hour,
	}
	timedSeeds := []nftables.SetElement{
		{Key: net.IPv4(100, 64, 0, 0).To4()},
		{Key: net.IPv4(100, 128, 0, 0).To4(), IntervalEnd: true},
		{Key: net.IPv4(8, 8, 8, 8).To4()},
		{Key: net.IPv4(8, 8, 8, 9).To4(), IntervalEnd: true},
		{Key: net.IPv4(23, 200, 229, 191).To4()},
		{Key: net.IPv4(23, 200, 229, 192).To4(), IntervalEnd: true},
	}
	// Preserve custom 3650d Timeout on 8.8.8.8 in timed interval set.
	timedSeeds[2].Timeout = 3650 * 24 * time.Hour
	if err := conn.AddSet(timed, timedSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/timed): %v", err)
	}

	timedMerged := &nftables.Set{
		Table:      tbl,
		Name:       "timed_merged",
		KeyType:    nftables.TypeIPAddr,
		Interval:   true,
		AutoMerge:  true,
		HasTimeout: true,
		Timeout:    4 * time.Hour,
	}
	timedMergedSeeds := []nftables.SetElement{
		{Key: net.IPv4(23, 61, 214, 42).To4()},
		{Key: net.IPv4(23, 61, 214, 43).To4(), IntervalEnd: true},
		{Key: net.IPv4(23, 61, 214, 43).To4()},
		{Key: net.IPv4(23, 61, 214, 44).To4(), IntervalEnd: true},
		{Key: net.IPv4(23, 61, 214, 50).To4()},
		{Key: net.IPv4(23, 61, 214, 51).To4(), IntervalEnd: true},
	}
	if err := conn.AddSet(timedMerged, timedMergedSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/timed_merged): %v", err)
	}

	ivNoDef := &nftables.Set{
		Table:      tbl,
		Name:       "iv_nodef",
		KeyType:    nftables.TypeIPAddr,
		Interval:   true,
		HasTimeout: true,
		Timeout:    0,
	}
	ivNoDefSeeds := []nftables.SetElement{
		{Key: net.IPv4(6, 6, 6, 7).To4(), Timeout: 10 * time.Minute},
		{Key: net.IPv4(6, 6, 6, 8).To4(), IntervalEnd: true},
	}
	if err := conn.AddSet(ivNoDef, ivNoDefSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/iv_nodef): %v", err)
	}

	plainNoDef := &nftables.Set{
		Table:      tbl,
		Name:       "plain_nodef",
		KeyType:    nftables.TypeIPAddr,
		HasTimeout: true,
		Timeout:    0,
	}
	plainNoDefSeeds := []nftables.SetElement{
		{Key: net.IPv4(7, 7, 7, 7).To4(), Timeout: 10 * time.Minute},
	}
	if err := conn.AddSet(plainNoDef, plainNoDefSeeds); err != nil {
		skipIfUnsupportedNetlink(t, err)
		t.Fatalf("AddSet(bypass/plain_nodef): %v", err)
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

	// Seed > 292y custom timeout and explicit permanent element using nft CLI when
	// available (google/nftables SetElement.Timeout is int64 time.Duration).
	_, hasNftCLI := exec.LookPath("nft")
	if hasNftCLI == nil {
		if out, err := exec.Command("nft", "add", "element", "ip", "bypass", "plain_timed",
			"{ 4.4.4.4 timeout 120000d }").CombinedOutput(); err != nil {
			t.Fatalf("seed 120000d element: %v: %s", err, out)
		}
		if out, err := exec.Command("nft", "add", "element", "ip", "bypass", "plain_timed",
			"{ 5.5.5.5 timeout 0s }").CombinedOutput(); err != nil {
			// Ignore if older nftables refuses explicit 0s in timed set.
			_ = out
		}
	}

	// Wait past 1s so aged elements have strictly smaller Expires than a freshly reset 4h timeout.
	time.Sleep(1500 * time.Millisecond)

	// Verify case 4a: plain + timeout real-kernel refresh, 3650d, 10m, and 120000d preservation.
	beforePlain := findElem(t, "bypass", "plain_timed", "23.200.229.191")
	wPlainTimed := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "plain_timed"})
	plainInputs := ips("8.8.8.8", "1.1.1.1", "23.200.229.191", "9.9.9.9")
	if hasNftCLI == nil {
		plainInputs = append(plainInputs, net.ParseIP("4.4.4.4"))
	}
	if err := wPlainTimed.AddIPs(nil, plainInputs); err != nil {
		t.Fatalf("plain_timed AddIPs failed: %v", err)
	}
	if got := wPlainTimed.MinTimeout(false, true); got != 4*time.Hour {
		t.Fatalf("plain_timed MinTimeout = %v, want 4h", got)
	}
	afterPlain := findElem(t, "bypass", "plain_timed", "23.200.229.191")
	if afterPlain.Expires <= beforePlain.Expires {
		t.Fatalf("plain_timed 23.200.229.191 Expires did not refresh: before=%v after=%v", beforePlain.Expires, afterPlain.Expires)
	}
	customPlain := findElem(t, "bypass", "plain_timed", "8.8.8.8")
	if customPlain.Timeout != 3650*24*time.Hour || customPlain.Expires < 3649*24*time.Hour {
		t.Fatalf("plain_timed 8.8.8.8 custom timeout overwritten: Timeout=%v Expires=%v", customPlain.Timeout, customPlain.Expires)
	}
	shortPlain := findElem(t, "bypass", "plain_timed", "1.1.1.1")
	if shortPlain.Timeout != 10*time.Minute {
		t.Fatalf("plain_timed 1.1.1.1 shorter custom timeout overwritten: Timeout=%v", shortPlain.Timeout)
	}
	if hasNftCLI == nil {
		out, err := exec.Command("nft", "list", "set", "ip", "bypass", "plain_timed").CombinedOutput()
		if err != nil {
			t.Fatalf("nft list plain_timed: %v: %s", err, out)
		}
		if !strings.Contains(string(out), "4.4.4.4 timeout 120000d") {
			t.Fatalf("plain_timed lost 120000d custom timeout:\n%s", out)
		}
	}
	// Pass > 64 IPs on plain_timed with 8.8.8.8 (3650d) and 1.1.1.1 (10m) at the uninspected tail.
	plainOver64 := make([]net.IP, 0, 67)
	for i := 1; i <= 65; i++ {
		plainOver64 = append(plainOver64, net.IPv4(198, 51, 101, byte(i)))
	}
	plainOver64 = append(plainOver64, net.IPv4(8, 8, 8, 8), net.IPv4(1, 1, 1, 1))
	if err := wPlainTimed.AddIPs(nil, plainOver64); err != nil {
		t.Fatalf("plain_timed >64 AddIPs failed: %v", err)
	}
	if got := findElem(t, "bypass", "plain_timed", "8.8.8.8"); got.Timeout != 3650*24*time.Hour {
		t.Fatalf("plain_timed >64 tail overwrote 8.8.8.8 timeout: %v", got.Timeout)
	}
	if got := findElem(t, "bypass", "plain_timed", "1.1.1.1"); got.Timeout != 10*time.Minute {
		t.Fatalf("plain_timed >64 tail overwrote 1.1.1.1 timeout: %v", got.Timeout)
	}
	assertNftMatches(t, "bypass", "plain_timed", []string{"8.8.8.8", "1.1.1.1", "23.200.229.191", "9.9.9.9", "198.51.101.1", "198.51.101.65"}, []string{"192.168.1.1"})

	// Verify case 4b: direct netlinkGetElems detection on rbtree timed interval set,
	// atomic replace refresh, CIDR start+interior preservation, > 64 tail safety,
	// auto-merge range start preservation, and no-default-timeout interval set safety.
	readTbl, err := conn.ListTableOfFamily("bypass", nftables.TableFamilyIPv4)
	if err != nil {
		t.Fatalf("ListTableOfFamily(bypass): %v", err)
	}
	resolvedTimedSet, err := conn.GetSetByName(readTbl, "timed")
	if err != nil {
		t.Fatalf("GetSetByName(bypass/timed): %v", err)
	}
	gotElems, err := netlinkGetElems(resolvedTimedSet, dedupIPv4(ips("100.64.0.0", "100.64.1.5", "23.200.229.191", "8.8.8.8")))
	if err != nil {
		t.Fatalf("netlinkGetElems(timed): %v", err)
	}
	if e := gotElems[[4]byte{100, 64, 0, 0}]; !e.widerInterval || !bytes.Equal(e.key, []byte{100, 64, 0, 0}) {
		t.Fatalf("netlinkGetElems(100.64.0.0) = %+v, want widerInterval=true key=100.64.0.0", e)
	}
	if e := gotElems[[4]byte{100, 64, 1, 5}]; !bytes.Equal(e.key, []byte{100, 64, 0, 0}) {
		t.Fatalf("netlinkGetElems(100.64.1.5) = %+v, want key=100.64.0.0", e)
	}
	if e := gotElems[[4]byte{23, 200, 229, 191}]; e.widerInterval || !e.hasExpiration || e.hasTimeout {
		t.Fatalf("netlinkGetElems(23.200.229.191) = %+v, want widerInterval=false hasExpiration=true hasTimeout=false", e)
	}
	if e := gotElems[[4]byte{8, 8, 8, 8}]; !e.hasTimeout || e.timeout != 3650*24*time.Hour {
		t.Fatalf("netlinkGetElems(8.8.8.8) = %+v, want hasTimeout=true timeout=3650d", e)
	}

	beforeTimed := findElem(t, "bypass", "timed", "23.200.229.191")
	wTimed := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "timed"})
	// Pass both the CIDR start IP (100.64.0.0) and interior IP (100.64.1.5).
	if err := wTimed.AddIPs(nil, ips("100.64.0.0", "100.64.1.5", "8.8.8.8", "23.200.229.191", "9.9.9.9")); err != nil {
		t.Fatalf("timed AddIPs failed: %v", err)
	}
	afterTimed := findElem(t, "bypass", "timed", "23.200.229.191")
	if afterTimed.Expires <= beforeTimed.Expires {
		t.Fatalf("timed 23.200.229.191 Expires did not refresh: before=%v after=%v", beforeTimed.Expires, afterTimed.Expires)
	}
	// Pass > 64 IPs with 8.8.8.8 (3650d) and 100.64.0.0 at the uninspected tail.
	over64 := make([]net.IP, 0, 67)
	for i := 1; i <= 65; i++ {
		over64 = append(over64, net.IPv4(198, 51, 100, byte(i)))
	}
	over64 = append(over64, net.IPv4(8, 8, 8, 8), net.IPv4(100, 64, 0, 0))
	if err := wTimed.AddIPs(nil, over64); err != nil {
		t.Fatalf("timed >64 AddIPs failed: %v", err)
	}
	customTimed := findElem(t, "bypass", "timed", "8.8.8.8")
	if customTimed.Timeout != 3650*24*time.Hour || customTimed.Expires < 3649*24*time.Hour {
		t.Fatalf("timed 8.8.8.8 custom timeout overwritten: Timeout=%v Expires=%v", customTimed.Timeout, customTimed.Expires)
	}
	_ = findElem(t, "bypass", "timed", "100.64.0.0")
	assertPairedIntervalElements(t, "bypass", "timed")
	assertNftMatches(t, "bypass", "timed", []string{"100.64.0.0", "100.64.1.5", "8.8.8.8", "23.200.229.191", "9.9.9.9", "198.51.100.1", "198.51.100.65"}, []string{"192.168.1.1"})

	// Verify case 4c: auto-merge timed set preserves merged start IP and refreshes /32.
	beforeMergedTimed := findElem(t, "bypass", "timed_merged", "23.61.214.50")
	wTimedMerged := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "timed_merged"})
	if err := wTimedMerged.AddIPs(nil, ips("23.61.214.42", "23.61.214.50")); err != nil {
		t.Fatalf("timed_merged AddIPs failed: %v", err)
	}
	afterMergedTimed := findElem(t, "bypass", "timed_merged", "23.61.214.50")
	if afterMergedTimed.Expires <= beforeMergedTimed.Expires {
		t.Fatalf("timed_merged 23.61.214.50 Expires did not refresh: before=%v after=%v", beforeMergedTimed.Expires, afterMergedTimed.Expires)
	}
	assertPairedIntervalElements(t, "bypass", "timed_merged")
	assertNftMatches(t, "bypass", "timed_merged", []string{"23.61.214.42", "23.61.214.43", "23.61.214.50"}, []string{"23.61.214.44", "23.61.214.51"})

	// Verify case 4d: interval + timeout set without default timeout preserves per-element timeouts.
	wIvNoDef := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "iv_nodef"})
	if err := wIvNoDef.AddIPs(nil, ips("6.6.6.7", "6.6.6.9")); err != nil {
		t.Fatalf("iv_nodef AddIPs failed: %v", err)
	}
	noDefElem := findElem(t, "bypass", "iv_nodef", "6.6.6.7")
	if noDefElem.Timeout != 10*time.Minute || noDefElem.Expires <= 0 {
		t.Fatalf("iv_nodef 6.6.6.7 per-element timeout overwritten: Timeout=%v Expires=%v", noDefElem.Timeout, noDefElem.Expires)
	}
	assertPairedIntervalElements(t, "bypass", "iv_nodef")
	assertNftMatches(t, "bypass", "iv_nodef", []string{"6.6.6.7", "6.6.6.9"}, []string{"6.6.6.8"})

	// Verify case 4e: plain + timeout set without default timeout preserves per-element timeouts.
	wPlainNoDef := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "plain_nodef"})
	if err := wPlainNoDef.AddIPs(nil, ips("7.7.7.7", "7.7.7.9")); err != nil {
		t.Fatalf("plain_nodef AddIPs failed: %v", err)
	}
	plainNoDefElem := findElem(t, "bypass", "plain_nodef", "7.7.7.7")
	if plainNoDefElem.Timeout != 10*time.Minute || plainNoDefElem.Expires <= 0 {
		t.Fatalf("plain_nodef 7.7.7.7 per-element timeout overwritten: Timeout=%v Expires=%v", plainNoDefElem.Timeout, plainNoDefElem.Expires)
	}
	assertNftMatches(t, "bypass", "plain_nodef", []string{"7.7.7.7", "7.7.7.9"}, []string{"7.7.7.8"})

	wMark := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "markset"})
	if err := wMark.AddIPs(nil, ips("1.2.3.4")); err == nil {
		t.Fatal("expected mark set to be rejected by netlinkLookup")
	}
	wConst := NewWriter(nil, &config.NftSet{Family: "ip", Table: "bypass", Set: "constset"})
	if err := wConst.AddIPs(nil, ips("1.2.3.4")); err == nil {
		t.Fatal("expected constant set to be rejected by netlinkLookup")
	}
}
