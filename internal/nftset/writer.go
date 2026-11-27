package nftset

import (
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/google/nftables"
	"gooddns/internal/config"
)

type target struct {
	family nftables.TableFamily
	table  string
	set    string
	v6     bool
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
		t.family, t.v6 = nftables.TableFamilyIPv6, true
		slog.Warn("ignoring IPv6 nftables set: gooddns only writes IPv4 elements",
			"table", cfg.Table, "set", cfg.Set)
	default:
		slog.Warn("ignoring nftables set with unsupported family",
			"family", cfg.Family, "table", cfg.Table, "set", cfg.Set)
		return nil
	}
	return t
}

func (w *Writer) Enabled() bool { return w.cn != nil || w.foreign != nil }

func (w *Writer) AddIPs(cn, foreign []net.IP) error {
	var errs []error
	for _, side := range []struct {
		name   string
		target *target
		ips    []net.IP
	}{{"cn", w.cn, cn}, {"foreign", w.foreign, foreign}} {
		if side.target == nil || len(side.ips) == 0 || side.target.v6 {
			continue
		}
		if err := w.writeFn(side.target, side.ips); err != nil {
			errs = append(errs, fmt.Errorf("%s target %s/%s: %w", side.name, side.target.table, side.target.set, err))
		}
	}
	return errors.Join(errs...)
}

func writeSet(t *target, ips []net.IP) error {
	elems := make([]nftables.SetElement, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			elems = append(elems, nftables.SetElement{Key: v4})
		}
	}
	if len(elems) == 0 {
		return nil
	}
	conn := &nftables.Conn{}
	tbl, err := conn.ListTableOfFamily(t.table, t.family)
	if err != nil {
		return fmt.Errorf("find table %s: %w", t.table, err)
	}
	set, err := conn.GetSetByName(tbl, t.set)
	if err != nil {
		return fmt.Errorf("get set %s: %w", t.set, err)
	}
	if err := conn.SetAddElements(set, elems); err != nil {
		return fmt.Errorf("add elements to %s/%s: %w", t.table, t.set, err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush %s/%s: %w", t.table, t.set, err)
	}
	return nil
}
