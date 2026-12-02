package nftset

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/google/nftables"
	"gooddns/internal/config"
)

// lookupRetryInterval keeps a missing table/set or a permission error from
// turning every DNS answer into a fresh netlink round trip. The cached error is
// returned until the interval expires, then the lookup is retried once.
const (
	lookupRetryInterval = 30 * time.Second

	// maxBatchIPs caps each netlink element list so the nested
	// NFTA_SET_ELEM_LIST_ELEMENTS attribute stays well below mdlayher/netlink's
	// 65,535-byte uint16 nla_len wraparound threshold (512 interval elements
	// take ~10.2 KiB).
	maxBatchIPs = 256

	// maxIntervalFallbackOps caps EEXIST-triggered binary-split and replace calls
	// per writeSet invocation to prevent synchronous netlink amplification on
	// responses with many overlapping addresses.
	maxIntervalFallbackOps = 64

	// intervalLinearThreshold switches binary splitting to per-pair retries once
	// a sub-chunk is small enough that bisecting no longer saves netlink calls.
	intervalLinearThreshold = 4
)

type target struct {
	family nftables.TableFamily
	table  string
	set    string

	// lookup, add, and replace resolve and mutate the set and are overridable in tests.
	lookup  func(*target) (*nftables.Set, error)
	add     func(*nftables.Set, []nftables.SetElement) error
	replace func(*nftables.Set, []nftables.SetElement) error

	mu       sync.Mutex
	resolved *nftables.Set
	retryAt  time.Time
	lastErr  error
}

type Writer struct {
	cn      *target
	foreign *target
	writeFn func(t *target, ips []net.IP) error
}

func NewWriter(cn, foreign *config.NftSet) *Writer {
	return &Writer{cn: newTarget(cn), foreign: newTarget(foreign), writeFn: writeSet}
}

func newTarget(cfg *config.NftSet) *target {
	if cfg == nil {
		return nil
	}
	if cfg.V6 {
		slog.Warn("ignoring IPv6 nftables set: gooddns only writes IPv4 elements",
			"table", cfg.Table, "set", cfg.Set)
		return nil
	}
	t := &target{table: cfg.Table, set: cfg.Set}
	switch cfg.Family {
	case "inet":
		t.family = nftables.TableFamilyINet
	case "ip":
		t.family = nftables.TableFamilyIPv4
	case "ip6":
		// gooddns writes IPv4 elements only; an ip6 set can never be used.
		// Returning nil keeps Enabled() honest.
		slog.Warn("ignoring IPv6 nftables set: gooddns only writes IPv4 elements",
			"table", cfg.Table, "set", cfg.Set)
		return nil
	default:
		slog.Warn("ignoring nftables set with unsupported family",
			"family", cfg.Family, "table", cfg.Table, "set", cfg.Set)
		return nil
	}
	return t
}

func (w *Writer) Enabled() bool { return w.cn != nil || w.foreign != nil }

// Configured reports whether the given side (cn or foreign) has a target that
// can actually be written. An ignored ip6 target is not configured.
func (w *Writer) Configured(cn bool) bool {
	if cn {
		return w.cn != nil
	}
	return w.foreign != nil
}

func (w *Writer) AddIPs(cn, foreign []net.IP) error {
	var errs []error
	for _, side := range []struct {
		name   string
		target *target
		ips    []net.IP
	}{{"cn", w.cn, cn}, {"foreign", w.foreign, foreign}} {
		if side.target == nil || len(side.ips) == 0 {
			continue
		}
		if err := w.writeFn(side.target, side.ips); err != nil {
			errs = append(errs, fmt.Errorf("%s target %s/%s: %w", side.name, side.target.table, side.target.set, err))
		}
	}
	return errors.Join(errs...)
}

// dedupIPv4 extracts IPv4 addresses in order, dropping nil, non-IPv4, and
// duplicate entries.
//
// Deduplication matters because an upstream may legally return the same address
// twice and splitByChina preserves that, so one answer could carry the same
// element many times in a single netlink message. A hostile upstream could fill
// an answer with copies of one address; the set is a set, so only one of them
// means anything. Addresses that differ only in their IPv4-mapped form are the
// same element after To4.
func dedupIPv4(ips []net.IP) [][4]byte {
	seen := make(map[[4]byte]struct{}, len(ips))
	addrs := make([][4]byte, 0, len(ips))
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		var key [4]byte
		copy(key[:], v4)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		addrs = append(addrs, key)
	}
	return addrs
}

// plainElements converts deduplicated IPv4 addresses to hash-set elements,
// allocating an independent 4-byte slice for each Key.
func plainElements(addrs [][4]byte) []nftables.SetElement {
	elems := make([]nftables.SetElement, 0, len(addrs))
	for _, addr := range addrs {
		key := make([]byte, net.IPv4len)
		copy(key, addr[:])
		elems = append(elems, nftables.SetElement{Key: key})
	}
	return elems
}

// setElements converts addresses to nftables elements, dropping anything that is
// not IPv4 and any duplicate.
func setElements(ips []net.IP) []nftables.SetElement {
	return plainElements(dedupIPv4(ips))
}

// nextIPv4 increments addr by 1 in big-endian byte order across all 4 octets.
// It returns false for 255.255.255.255, which has no exclusive upper bound.
func nextIPv4(addr [4]byte) ([4]byte, bool) {
	next := addr
	for i := net.IPv4len - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			return next, true
		}
	}
	return [4]byte{}, false
}

// intervalPair builds the closed [addr, addr+1) half-open element pair required
// by nf_tables sets configured with flags interval.
func intervalPair(addr [4]byte) ([2]nftables.SetElement, bool) {
	end, ok := nextIPv4(addr)
	if !ok {
		return [2]nftables.SetElement{}, false
	}
	startKey := make([]byte, net.IPv4len)
	copy(startKey, addr[:])
	endKey := make([]byte, net.IPv4len)
	copy(endKey, end[:])
	return [2]nftables.SetElement{
		{Key: startKey},
		{Key: endKey, IntervalEnd: true},
	}, true
}

func netlinkAdd(set *nftables.Set, elems []nftables.SetElement) error {
	conn := &nftables.Conn{}
	if err := conn.SetAddElements(set, elems); err != nil {
		return fmt.Errorf("add elements: %w", err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	return nil
}

func netlinkReplace(set *nftables.Set, elems []nftables.SetElement) error {
	conn := &nftables.Conn{}
	if err := conn.SetDeleteElements(set, elems); err != nil {
		return fmt.Errorf("delete elements: %w", err)
	}
	if err := conn.SetAddElements(set, elems); err != nil {
		return fmt.Errorf("add elements: %w", err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	return nil
}

func shouldForgetSet(err error) bool {
	return !errors.Is(err, syscall.ENOSPC) && !errors.Is(err, syscall.ENOMEM)
}

func flattenPairs(pairs [][2]nftables.SetElement) []nftables.SetElement {
	elems := make([]nftables.SetElement, 0, len(pairs)*2)
	for _, pair := range pairs {
		elems = append(elems, pair[0], pair[1])
	}
	return elems
}

func writeSet(t *target, ips []net.IP) error {
	addrs := dedupIPv4(ips)
	if len(addrs) == 0 {
		return nil
	}
	set, err := t.setID()
	if err != nil {
		return err
	}
	add := t.add
	if add == nil {
		add = netlinkAdd
	}
	replace := t.replace
	if replace == nil {
		replace = netlinkReplace
	}

	if !set.Interval {
		for start := 0; start < len(addrs); start += maxBatchIPs {
			end := min(start+maxBatchIPs, len(addrs))
			if err := add(set, plainElements(addrs[start:end])); err != nil {
				if shouldForgetSet(err) {
					// The set may have been recreated underneath us; resolve it again on
					// the next write.
					t.forgetSet()
				}
				return fmt.Errorf("write %s/%s: %w", t.table, t.set, err)
			}
		}
		return nil
	}

	pairs := make([][2]nftables.SetElement, 0, len(addrs))
	for _, addr := range addrs {
		pair, ok := intervalPair(addr)
		if !ok {
			continue
		}
		pairs = append(pairs, pair)
	}
	if len(pairs) == 0 {
		return nil
	}

	budget := maxIntervalFallbackOps
	for start := 0; start < len(pairs); start += maxBatchIPs {
		end := min(start+maxBatchIPs, len(pairs))
		chunk := pairs[start:end]
		err := add(set, flattenPairs(chunk))
		if err == nil {
			continue
		}
		if !errors.Is(err, syscall.EEXIST) {
			if shouldForgetSet(err) {
				t.forgetSet()
			}
			return fmt.Errorf("write %s/%s: %w", t.table, t.set, err)
		}
		if err := resolveIntervalEEXIST(t, set, add, replace, chunk, &budget); err != nil {
			return err
		}
	}
	return nil
}

func resolveIntervalEEXIST(
	t *target,
	set *nftables.Set,
	add, replace func(*nftables.Set, []nftables.SetElement) error,
	chunk [][2]nftables.SetElement,
	budget *int,
) error {
	handleSingleEEXIST := func(pair [2]nftables.SetElement) error {
		if !set.HasTimeout {
			// Already covered by a wider interval in the set; keep cached set.
			return nil
		}
		if *budget <= 0 {
			return nil
		}
		*budget--
		repErr := replace(set, pair[:])
		if repErr == nil || errors.Is(repErr, syscall.EEXIST) {
			// When a wider CIDR covers pair, the atomic delete+add batch returns
			// both ENOENT (delete) and EEXIST (add), leaving the wider CIDR untouched.
			return nil
		}
		if shouldForgetSet(repErr) {
			t.forgetSet()
		}
		return fmt.Errorf("write %s/%s: %w", t.table, t.set, repErr)
	}

	if len(chunk) == 1 {
		return handleSingleEEXIST(chunk[0])
	}

	if len(chunk) <= intervalLinearThreshold {
		for _, pair := range chunk {
			if *budget <= 0 {
				return nil
			}
			*budget--
			singleErr := add(set, pair[:])
			if singleErr == nil {
				continue
			}
			if errors.Is(singleErr, syscall.EEXIST) {
				if err := handleSingleEEXIST(pair); err != nil {
					return err
				}
				continue
			}
			if shouldForgetSet(singleErr) {
				t.forgetSet()
			}
			return fmt.Errorf("write %s/%s: %w", t.table, t.set, singleErr)
		}
		return nil
	}

	mid := len(chunk) / 2
	for _, sub := range [2][][2]nftables.SetElement{chunk[:mid], chunk[mid:]} {
		if *budget <= 0 {
			return nil
		}
		*budget--
		subErr := add(set, flattenPairs(sub))
		if subErr == nil {
			continue
		}
		if errors.Is(subErr, syscall.EEXIST) {
			if err := resolveIntervalEEXIST(t, set, add, replace, sub, budget); err != nil {
				return err
			}
			continue
		}
		if shouldForgetSet(subErr) {
			t.forgetSet()
		}
		return fmt.Errorf("write %s/%s: %w", t.table, t.set, subErr)
	}
	return nil
}

// setID returns the cached nftables set, resolving it on first use. Failed
// lookups are cached for lookupRetryInterval.
func (t *target) setID() (*nftables.Set, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.resolved != nil {
		return t.resolved, nil
	}
	if time.Now().Before(t.retryAt) {
		return nil, t.lastErr
	}
	lookup := t.lookup
	if lookup == nil {
		lookup = netlinkLookup
	}
	set, err := lookup(t)
	if err != nil {
		t.retryAt = time.Now().Add(lookupRetryInterval)
		t.lastErr = err
		return nil, err
	}
	t.resolved = set
	t.retryAt = time.Time{}
	t.lastErr = nil
	return set, nil
}

// forgetSet forgets the resolved set after a write failed, so the next write
// resolves it again. The failure backoff is cleared with it: that backoff
// belongs to the previous lookup attempt, and keeping it would leave the set
// unusable for the whole retry interval even though it has just been recreated.
func (t *target) forgetSet() {
	t.mu.Lock()
	t.resolved = nil
	t.retryAt = time.Time{}
	t.lastErr = nil
	t.mu.Unlock()
}

func validateSet(table, name string, set *nftables.Set) error {
	if set == nil {
		return fmt.Errorf("get set %s/%s: empty set descriptor", table, name)
	}
	if set.IsMap {
		return fmt.Errorf("set %s/%s is a map, want an IPv4 address set", table, name)
	}
	if set.Constant {
		return fmt.Errorf("set %s/%s is constant and cannot be updated", table, name)
	}
	if set.Concatenation || set.KeyType != nftables.TypeIPAddr {
		return fmt.Errorf("set %s/%s has key type %q (concat=%v), want ipv4_addr", table, name, set.KeyType.Name, set.Concatenation)
	}
	return nil
}

func netlinkLookup(t *target) (*nftables.Set, error) {
	conn := &nftables.Conn{}
	tbl, err := conn.ListTableOfFamily(t.table, t.family)
	if err != nil {
		return nil, fmt.Errorf("find table %s: %w", t.table, err)
	}
	set, err := conn.GetSetByName(tbl, t.set)
	if err != nil {
		return nil, fmt.Errorf("get set %s: %w", t.set, err)
	}
	if err := validateSet(t.table, t.set, set); err != nil {
		return nil, err
	}
	return set, nil
}

// SetWriteFunc replaces the netlink backend. Passing nil restores it. The hook
// exists so a caller can observe or redirect writes — tests use it to assert
// what would be added without a real nftables table — and must be set before
// the Writer is used concurrently.
func (w *Writer) SetWriteFunc(fn func(ips []net.IP) error) {
	if fn == nil {
		w.writeFn = writeSet
		return
	}
	w.writeFn = func(_ *target, ips []net.IP) error { return fn(ips) }
}
