package nftset

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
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

	// nftaSetElemKeyEnd matches linux/netfilter/nf_tables.h NFTA_SET_ELEM_KEY_END
	// (unexported in github.com/google/nftables).
	nftaSetElemKeyEnd = 10

	// setMetadataRefreshTTL bounds how long a resolved *nftables.Set descriptor
	// is trusted so atomic ruleset reloads that alter Timeout or flags take
	// effect without restarting gooddns.
	setMetadataRefreshTTL = 5 * time.Minute

	maxDurationMillis = uint64(math.MaxInt64 / time.Millisecond)
)

type elemInfo struct {
	key           []byte
	keyEnd        []byte
	timeout       time.Duration
	expires       time.Duration
	hasTimeout    bool
	hasExpiration bool
	widerInterval bool
	intervalEnd   bool
}

func millisToDuration(ms uint64) time.Duration {
	if ms > maxDurationMillis {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ms) * time.Millisecond
}

type target struct {
	family nftables.TableFamily
	table  string
	set    string

	// lookup, add, replace, get, and now resolve and mutate the set and are
	// overridable in tests.
	lookup  func(*target) (*nftables.Set, error)
	add     func(*nftables.Set, []nftables.SetElement) error
	replace func(*nftables.Set, []nftables.SetElement) error
	get     func(*nftables.Set, [][4]byte) (map[[4]byte]elemInfo, error)
	now     func() time.Time

	mu         sync.Mutex
	resolved   *nftables.Set
	resolvedAt time.Time
	retryAt    time.Time
	lastErr    error
}

func (t *target) nowTime() time.Time {
	if t != nil && t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *target) timeout() time.Duration {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.resolved != nil && t.resolved.Timeout > 0 {
		return t.resolved.Timeout
	}
	return 0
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

// MinTimeout returns the smallest positive default timeout reported by the
// resolved nftables sets for the requested sides, or 0 if none has resolved
// with a positive timeout.
func (w *Writer) MinTimeout(wantCN, wantForeign bool) time.Duration {
	if w == nil {
		return 0
	}
	var minT time.Duration
	consider := func(t *target) {
		d := t.timeout()
		if d > 0 && (minT == 0 || d < minT) {
			minT = d
		}
	}
	if wantCN {
		consider(w.cn)
	}
	if wantForeign {
		consider(w.foreign)
	}
	return minT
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

func netlinkAddExcl(set *nftables.Set, elems []nftables.SetElement) error {
	if set == nil || set.Table == nil || len(elems) == 0 {
		return nil
	}
	elemList := make([]netlink.Attribute, 0, len(elems))
	for i, el := range elems {
		keyVal, err := netlink.MarshalAttributes([]netlink.Attribute{
			{Type: unix.NFTA_DATA_VALUE, Data: el.Key},
		})
		if err != nil {
			return fmt.Errorf("marshal element key %d: %w", i, err)
		}
		item := []netlink.Attribute{
			{Type: unix.NFTA_SET_ELEM_KEY | unix.NLA_F_NESTED, Data: keyVal},
		}
		if el.IntervalEnd {
			var flagBuf [4]byte
			binary.BigEndian.PutUint32(flagBuf[:], unix.NFT_SET_ELEM_INTERVAL_END)
			item = append(item, netlink.Attribute{Type: unix.NFTA_SET_ELEM_FLAGS, Data: flagBuf[:]})
		}
		encodedItem, err := netlink.MarshalAttributes(item)
		if err != nil {
			return fmt.Errorf("marshal element entry %d: %w", i, err)
		}
		elemList = append(elemList, netlink.Attribute{
			Type: unix.NFTA_LIST_ELEM | unix.NLA_F_NESTED,
			Data: encodedItem,
		})
	}
	encodedList, err := netlink.MarshalAttributes(elemList)
	if err != nil {
		return fmt.Errorf("marshal element list: %w", err)
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_TABLE, Data: []byte(set.Table.Name + "\x00")},
		{Type: unix.NFTA_SET_NAME, Data: []byte(set.Name + "\x00")},
		{Type: unix.NFTA_SET_ELEM_LIST_ELEMENTS | unix.NLA_F_NESTED, Data: encodedList},
	})
	if err != nil {
		return fmt.Errorf("marshal newsetelem: %w", err)
	}

	var batchData [4]byte
	batchData[1] = unix.NFNETLINK_V0
	binary.BigEndian.PutUint16(batchData[2:], unix.NFNL_SUBSYS_NFTABLES)
	batch := []netlink.Message{
		{
			Header: netlink.Header{
				Type:  netlink.HeaderType(unix.NFNL_MSG_BATCH_BEGIN),
				Flags: netlink.Request,
			},
			Data: batchData[:],
		},
		{
			Header: netlink.Header{
				Type:  netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_NEWSETELEM),
				Flags: netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl,
			},
			Data: append([]byte{byte(set.Table.Family), unix.NFNETLINK_V0, 0, 0}, attrs...),
		},
		{
			Header: netlink.Header{
				Type:  netlink.HeaderType(unix.NFNL_MSG_BATCH_END),
				Flags: netlink.Request,
			},
			Data: batchData[:],
		},
	}

	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return fmt.Errorf("dial netlink: %w", err)
	}
	defer conn.Close()

	if _, err := conn.SendMessages(batch); err != nil {
		return fmt.Errorf("add elements excl send: %w", err)
	}
	if _, err := conn.Receive(); err != nil {
		return fmt.Errorf("add elements excl receive: %w", err)
	}
	return nil
}

func shouldForgetSet(err error) bool {
	return !errors.Is(err, syscall.ENOSPC) && !errors.Is(err, syscall.ENOMEM)
}

func queryNetlinkElem(conn *netlink.Conn, family byte, tableBytes, nameBytes []byte, addr [4]byte) (elemInfo, bool, error) {
	keyVal, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_DATA_VALUE, Data: addr[:]},
	})
	if err != nil {
		return elemInfo{}, false, fmt.Errorf("marshal element key: %w", err)
	}
	keyAttr, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_ELEM_KEY | unix.NLA_F_NESTED, Data: keyVal},
	})
	if err != nil {
		return elemInfo{}, false, fmt.Errorf("marshal element entry: %w", err)
	}
	elemList, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_LIST_ELEM | unix.NLA_F_NESTED, Data: keyAttr},
	})
	if err != nil {
		return elemInfo{}, false, fmt.Errorf("marshal element list: %w", err)
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_TABLE, Data: tableBytes},
		{Type: unix.NFTA_SET_NAME, Data: nameBytes},
		{Type: unix.NFTA_SET_ELEM_LIST_ELEMENTS | unix.NLA_F_NESTED, Data: elemList},
	})
	if err != nil {
		return elemInfo{}, false, fmt.Errorf("marshal getsetelem: %w", err)
	}

	req := netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_GETSETELEM),
			Flags: netlink.Request,
		},
		Data: append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attrs...),
	}
	msgs, err := conn.Execute(req)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return elemInfo{}, false, nil
		}
		return elemInfo{}, false, fmt.Errorf("get element: %w", err)
	}
	return decodeSingleSetElement(msgs)
}

func netlinkGetElems(set *nftables.Set, addrs [][4]byte) (map[[4]byte]elemInfo, error) {
	if set == nil || set.Table == nil || len(addrs) == 0 {
		return nil, nil
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("dial netlink: %w", err)
	}
	defer conn.Close()

	found := make(map[[4]byte]elemInfo, len(addrs))
	tableBytes := []byte(set.Table.Name + "\x00")
	nameBytes := []byte(set.Name + "\x00")
	family := byte(set.Table.Family)

	for _, addr := range addrs {
		elem, ok, err := queryNetlinkElem(conn, family, tableBytes, nameBytes, addr)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		// Linux nft_set_rbtree never emits NFTA_SET_ELEM_KEY_END on single-key
		// GETSETELEM; querying addr+1 with flags=0 reveals wider intervals that
		// start at addr because disjoint [from, to) ranges return key == addr.
		if set.Interval && bytes.Equal(elem.key, addr[:]) && len(elem.keyEnd) == 0 {
			if next, hasNext := nextIPv4(addr); hasNext {
				nextElem, nextOK, err := queryNetlinkElem(conn, family, tableBytes, nameBytes, next)
				if err != nil {
					return nil, err
				}
				if nextOK && bytes.Equal(nextElem.key, addr[:]) {
					elem.widerInterval = true
				}
			}
		}
		found[addr] = elem
	}
	return found, nil
}

func decodeSingleSetElement(msgs []netlink.Message) (elemInfo, bool, error) {
	wantType := netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_NEWSETELEM)
	for _, msg := range msgs {
		if msg.Header.Type != wantType || len(msg.Data) < 4 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(msg.Data[4:])
		if err != nil {
			return elemInfo{}, false, fmt.Errorf("decode set element list: %w", err)
		}
		ad.ByteOrder = binary.BigEndian
		for ad.Next() {
			if ad.Type() != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
				continue
			}
			listDec, err := netlink.NewAttributeDecoder(ad.Bytes())
			if err != nil {
				return elemInfo{}, false, fmt.Errorf("decode element list: %w", err)
			}
			listDec.ByteOrder = binary.BigEndian
			for listDec.Next() {
				if listDec.Type() != unix.NFTA_LIST_ELEM {
					continue
				}
				elem, err := decodeElemAttrs(listDec.Bytes())
				if err != nil {
					return elemInfo{}, false, err
				}
				if !elem.intervalEnd && len(elem.key) > 0 {
					return elem, true, nil
				}
			}
			if err := listDec.Err(); err != nil {
				return elemInfo{}, false, fmt.Errorf("iterate element list: %w", err)
			}
		}
		if err := ad.Err(); err != nil {
			return elemInfo{}, false, fmt.Errorf("iterate set element response: %w", err)
		}
	}
	return elemInfo{}, false, nil
}

func decodeElemAttrs(b []byte) (elemInfo, error) {
	var elem elemInfo
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		return elem, fmt.Errorf("decode element attrs: %w", err)
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_SET_ELEM_KEY:
			elem.key, err = decodeElemData(ad.Bytes())
			if err != nil {
				return elem, err
			}
		case nftaSetElemKeyEnd:
			elem.keyEnd, err = decodeElemData(ad.Bytes())
			if err != nil {
				return elem, err
			}
		case unix.NFTA_SET_ELEM_FLAGS:
			elem.intervalEnd = (ad.Uint32() & unix.NFT_SET_ELEM_INTERVAL_END) != 0
		case unix.NFTA_SET_ELEM_TIMEOUT:
			elem.timeout = millisToDuration(ad.Uint64())
			elem.hasTimeout = true
		case unix.NFTA_SET_ELEM_EXPIRATION:
			elem.expires = millisToDuration(ad.Uint64())
			elem.hasExpiration = true
		}
	}
	if err := ad.Err(); err != nil {
		return elem, fmt.Errorf("iterate element attrs: %w", err)
	}
	return elem, nil
}

func decodeElemData(b []byte) ([]byte, error) {
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		return nil, fmt.Errorf("decode element data: %w", err)
	}
	ad.ByteOrder = binary.BigEndian
	var val []byte
	for ad.Next() {
		if ad.Type() == unix.NFTA_DATA_VALUE {
			val = append([]byte(nil), ad.Bytes()...)
		}
	}
	if err := ad.Err(); err != nil {
		return nil, fmt.Errorf("iterate element data: %w", err)
	}
	return val, nil
}

// shouldPreserveTimedElem reports whether an existing element in a timed set
// must not be deleted+re-added: wider/merged intervals, custom per-element
// timeouts differing from the set default, permanent elements, or elements
// already holding >= full set timeout remaining lifetime.
func shouldPreserveTimedElem(set *nftables.Set, elem elemInfo, addr [4]byte) bool {
	if set.Interval {
		if elem.widerInterval || !bytes.Equal(elem.key, addr[:]) {
			return true
		}
		if len(elem.keyEnd) > 0 && !bytes.Equal(elem.keyEnd, addr[:]) {
			return true
		}
		if _, ok := nextIPv4(addr); !ok {
			return true
		}
	}
	if !elem.hasExpiration && !elem.hasTimeout {
		return true
	}
	if elem.hasTimeout && elem.timeout > 0 && elem.timeout != set.Timeout {
		return true
	}
	if elem.hasExpiration && elem.expires >= set.Timeout {
		return true
	}
	return false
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
		if set.HasTimeout {
			add = netlinkAddExcl
		} else {
			add = netlinkAdd
		}
	}
	if set.Timeout > 0 {
		replace := t.replace
		if replace == nil {
			replace = netlinkReplace
		}
		get := t.get
		if get == nil {
			get = netlinkGetElems
		}
		return writeTimedSet(t, set, add, replace, get, addrs)
	}
	return writeAddOnly(t, set, add, addrs, nil)
}

func writeAddOnly(
	t *target,
	set *nftables.Set,
	add func(*nftables.Set, []nftables.SetElement) error,
	addrs [][4]byte,
	budget *int,
) error {
	valid := addrs
	if set.Interval {
		filtered := make([][4]byte, 0, len(addrs))
		for _, addr := range addrs {
			if _, ok := nextIPv4(addr); ok {
				filtered = append(filtered, addr)
			}
		}
		if len(filtered) == 0 {
			return nil
		}
		valid = filtered
	}

	if budget == nil {
		b := maxIntervalFallbackOps
		budget = &b
	}
	allowEEXIST := set.Interval || set.HasTimeout
	for start := 0; start < len(valid); start += maxBatchIPs {
		end := min(start+maxBatchIPs, len(valid))
		chunk := valid[start:end]
		err := add(set, encodeSetElements(set.Interval, chunk))
		if err == nil {
			continue
		}
		if !allowEEXIST || !errors.Is(err, syscall.EEXIST) {
			if shouldForgetSet(err) {
				// The set may have been recreated underneath us; resolve it again on
				// the next write.
				t.forgetSet()
			}
			return fmt.Errorf("write %s/%s: %w", t.table, t.set, err)
		}
		if err := resolveAddEEXIST(t, set, add, chunk, budget); err != nil {
			return err
		}
	}
	return nil
}

func encodeSetElements(interval bool, addrs [][4]byte) []nftables.SetElement {
	if !interval {
		return plainElements(addrs)
	}
	elems := make([]nftables.SetElement, 0, len(addrs)*2)
	for _, addr := range addrs {
		pair, ok := intervalPair(addr)
		if !ok {
			continue
		}
		elems = append(elems, pair[0], pair[1])
	}
	return elems
}

func writeTimedSet(
	t *target,
	set *nftables.Set,
	add, replace func(*nftables.Set, []nftables.SetElement) error,
	get func(*nftables.Set, [][4]byte) (map[[4]byte]elemInfo, error),
	addrs [][4]byte,
) error {
	inspectCount := min(len(addrs), maxIntervalFallbackOps, maxBatchIPs)
	inspect := addrs[:inspectCount]
	existing, err := get(set, inspect)
	if err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) {
			return writeAddOnly(t, set, add, addrs, nil)
		}
		if shouldForgetSet(err) {
			t.forgetSet()
		}
		return fmt.Errorf("write %s/%s: %w", t.table, t.set, err)
	}

	var toRefresh, toAdd [][4]byte
	for _, addr := range inspect {
		if elem, ok := existing[addr]; ok {
			if !shouldPreserveTimedElem(set, elem, addr) {
				toRefresh = append(toRefresh, addr)
			}
			continue
		}
		toAdd = append(toAdd, addr)
	}
	toAdd = append(toAdd, addrs[inspectCount:]...)

	budget := maxIntervalFallbackOps
	if len(toRefresh) > 0 {
		if elems := encodeSetElements(set.Interval, toRefresh); len(elems) > 0 {
			if err := replace(set, elems); err != nil {
				if !errors.Is(err, syscall.ENOENT) && !(set.Interval && errors.Is(err, syscall.EEXIST)) {
					if shouldForgetSet(err) {
						t.forgetSet()
					}
					return fmt.Errorf("write %s/%s: %w", t.table, t.set, err)
				}
				if err := resolveRefreshFailure(t, set, add, replace, toRefresh, err, &budget); err != nil {
					return err
				}
			}
		}
	}

	if len(toAdd) > 0 {
		return writeAddOnly(t, set, add, toAdd, &budget)
	}
	return nil
}

func resolveRefreshFailure(
	t *target,
	set *nftables.Set,
	add, replace func(*nftables.Set, []nftables.SetElement) error,
	chunk [][4]byte,
	chunkErr error,
	budget *int,
) error {
	if len(chunk) == 1 {
		if set.Interval && errors.Is(chunkErr, syscall.EEXIST) {
			return nil
		}
		if errors.Is(chunkErr, syscall.ENOENT) {
			if *budget <= 0 {
				return nil
			}
			single := encodeSetElements(set.Interval, chunk)
			if len(single) == 0 {
				return nil
			}
			*budget--
			addErr := add(set, single)
			if addErr == nil || errors.Is(addErr, syscall.EEXIST) {
				return nil
			}
			if shouldForgetSet(addErr) {
				t.forgetSet()
			}
			return fmt.Errorf("write %s/%s: %w", t.table, t.set, addErr)
		}
		if shouldForgetSet(chunkErr) {
			t.forgetSet()
		}
		return fmt.Errorf("write %s/%s: %w", t.table, t.set, chunkErr)
	}

	if len(chunk) <= intervalLinearThreshold {
		for _, addr := range chunk {
			single := encodeSetElements(set.Interval, [][4]byte{addr})
			if len(single) == 0 {
				continue
			}
			if *budget <= 0 {
				return nil
			}
			*budget--
			repErr := replace(set, single)
			if repErr == nil || (set.Interval && errors.Is(repErr, syscall.EEXIST)) {
				continue
			}
			if errors.Is(repErr, syscall.ENOENT) {
				if *budget <= 0 {
					return nil
				}
				*budget--
				addErr := add(set, single)
				if addErr == nil || errors.Is(addErr, syscall.EEXIST) {
					continue
				}
				if shouldForgetSet(addErr) {
					t.forgetSet()
				}
				return fmt.Errorf("write %s/%s: %w", t.table, t.set, addErr)
			}
			if shouldForgetSet(repErr) {
				t.forgetSet()
			}
			return fmt.Errorf("write %s/%s: %w", t.table, t.set, repErr)
		}
		return nil
	}

	mid := len(chunk) / 2
	for _, sub := range [2][][4]byte{chunk[:mid], chunk[mid:]} {
		elems := encodeSetElements(set.Interval, sub)
		if len(elems) == 0 {
			continue
		}
		if *budget <= 0 {
			return nil
		}
		*budget--
		subErr := replace(set, elems)
		if subErr == nil {
			continue
		}
		if errors.Is(subErr, syscall.ENOENT) || (set.Interval && errors.Is(subErr, syscall.EEXIST)) {
			if err := resolveRefreshFailure(t, set, add, replace, sub, subErr, budget); err != nil {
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

func resolveAddEEXIST(
	t *target,
	set *nftables.Set,
	add func(*nftables.Set, []nftables.SetElement) error,
	chunk [][4]byte,
	budget *int,
) error {
	if len(chunk) == 1 {
		// Already present or covered by a wider interval; skip without
		// replacing so uninspected, custom-timeout, or permanent entries are
		// never overwritten.
		return nil
	}

	if len(chunk) <= intervalLinearThreshold {
		for _, addr := range chunk {
			if *budget <= 0 {
				return nil
			}
			*budget--
			singleErr := add(set, encodeSetElements(set.Interval, [][4]byte{addr}))
			if singleErr == nil || errors.Is(singleErr, syscall.EEXIST) {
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
	for _, sub := range [2][][4]byte{chunk[:mid], chunk[mid:]} {
		if *budget <= 0 {
			return nil
		}
		*budget--
		subErr := add(set, encodeSetElements(set.Interval, sub))
		if subErr == nil {
			continue
		}
		if errors.Is(subErr, syscall.EEXIST) {
			if err := resolveAddEEXIST(t, set, add, sub, budget); err != nil {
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

// setID returns the cached nftables set, resolving it on first use and refreshing
// its metadata after setMetadataRefreshTTL. Failed lookups are cached for
// lookupRetryInterval.
func (t *target) setID() (*nftables.Set, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowTime()
	if t.resolved != nil && now.Sub(t.resolvedAt) < setMetadataRefreshTTL {
		return t.resolved, nil
	}
	if t.resolved == nil && now.Before(t.retryAt) {
		return nil, t.lastErr
	}
	lookup := t.lookup
	if lookup == nil {
		lookup = netlinkLookup
	}
	set, err := lookup(t)
	if err != nil {
		t.resolved = nil
		t.resolvedAt = time.Time{}
		t.retryAt = now.Add(lookupRetryInterval)
		t.lastErr = err
		return nil, err
	}
	t.resolved = set
	t.resolvedAt = now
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
	t.resolvedAt = time.Time{}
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
