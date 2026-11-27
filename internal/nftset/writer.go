package nftset

import (
	"fmt"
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
}

func NewWriter(cn, foreign *config.NftSet) *Writer {
	return &Writer{cn: newTarget(cn), foreign: newTarget(foreign)}
}

func newTarget(cfg *config.NftSet) *target {
	if cfg == nil {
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
	default:
		return nil
	}
	return t
}

func (w *Writer) Enabled() bool { return w.cn != nil || w.foreign != nil }

func (w *Writer) AddIPs(cn, foreign []net.IP) error {
	if !w.Enabled() {
		return nil
	}
	if err := add(w.cn, cn); err != nil {
		return err
	}
	return add(w.foreign, foreign)
}

func add(t *target, ips []net.IP) error {
	if t == nil || len(ips) == 0 || t.v6 {
		return nil
	}
	return writeSet(t, ips)
}

func writeSet(t *target, ips []net.IP) error {
	conn := &nftables.Conn{}
	tbl, err := conn.ListTableOfFamily(t.table, t.family)
	if err != nil {
		return fmt.Errorf("find table %s: %w", t.table, err)
	}
	set, err := conn.GetSetByName(tbl, t.set)
	if err != nil {
		return fmt.Errorf("get set %s: %w", t.set, err)
	}
	elems := make([]nftables.SetElement, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			elems = append(elems, nftables.SetElement{Key: v4})
		}
	}
	if len(elems) == 0 {
		return nil
	}
	if err := conn.SetAddElements(set, elems); err != nil {
		return fmt.Errorf("add elements: %w", err)
	}
	return conn.Flush()
}
