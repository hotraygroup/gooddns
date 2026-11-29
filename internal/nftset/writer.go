package nftset

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/google/nftables"
	"gooddns/internal/config"
)

// lookupRetryInterval keeps a missing table/set or a permission error from
// turning every DNS answer into a fresh netlink round trip. The cached error is
// returned until the interval expires, then the lookup is retried once.
const lookupRetryInterval = 30 * time.Second

type target struct {
	family nftables.TableFamily
	table  string
	set    string

	// lookup resolves the set and is overridable in tests.
	lookup func(*target) (*nftables.Set, error)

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

// setElements converts addresses to nftables elements, dropping anything that is
// not IPv4 and any duplicate.
//
// Deduplication matters because an upstream may legally return the same address
// twice and splitByChina preserves that, so one answer could carry the same
// element many times in a single netlink message. A hostile upstream could fill
// an answer with copies of one address; the set is a set, so only one of them
// means anything. Addresses that differ only in their IPv4-mapped form are the
// same element after To4.
func setElements(ips []net.IP) []nftables.SetElement {
	seen := make(map[[4]byte]struct{}, len(ips))
	elems := make([]nftables.SetElement, 0, len(ips))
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
		elems = append(elems, nftables.SetElement{Key: v4})
	}
	return elems
}

func writeSet(t *target, ips []net.IP) error {
	elems := setElements(ips)
	if len(elems) == 0 {
		return nil
	}
	set, err := t.setID()
	if err != nil {
		return err
	}
	// Only the element add needs a live connection; the table and set were
	// resolved once and are reused for every answer.
	conn := &nftables.Conn{}
	if err := conn.SetAddElements(set, elems); err != nil {
		t.forgetSet()
		return fmt.Errorf("add elements to %s/%s: %w", t.table, t.set, err)
	}
	if err := conn.Flush(); err != nil {
		// The set may have been recreated underneath us; resolve it again on
		// the next write.
		t.forgetSet()
		return fmt.Errorf("flush %s/%s: %w", t.table, t.set, err)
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
