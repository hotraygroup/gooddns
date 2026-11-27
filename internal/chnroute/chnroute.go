package chnroute

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"go4.org/netipx"
)

type Set struct{ s *netipx.IPSet }

func (s *Set) IsChinaAddr(a netip.Addr) bool { return a.IsValid() && s.s.Contains(a) }
func (s *Set) IsChina(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return ok && s.IsChinaAddr(a.Unmap())
}
func (s *Set) Prefixes() []netip.Prefix { return s.s.Prefixes() }
func (s *Set) Len() int                 { return len(s.Prefixes()) }
func LoadFile(path string) (*Set, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var b netipx.IPSetBuilder
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		v := strings.TrimSpace(sc.Text())
		if v == "" || strings.HasPrefix(v, "#") {
			continue
		}
		p, e := netip.ParsePrefix(v)
		if e != nil {
			return nil, fmt.Errorf("line %d: %w", line, e)
		}
		b.AddPrefix(p)
	}
	if e := sc.Err(); e != nil {
		return nil, e
	}
	s, e := b.IPSet()
	if e != nil {
		return nil, e
	}
	return &Set{s: s}, nil
}
func (s *Set) WritePrefixes(w io.Writer) error {
	for _, p := range s.Prefixes() {
		if _, e := fmt.Fprintln(w, p); e != nil {
			return e
		}
	}
	return nil
}
func (s *Set) WriteFile(path string) error {
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return e
	}
	return AtomicUpdate(path, s.WritePrefixes)
}
func AtomicUpdate(path string, write func(io.Writer) error) error {
	tmp := path + ".tmp"
	f, e := os.Create(tmp)
	if e != nil {
		return e
	}
	cleanup := func() { os.Remove(tmp) }
	if e = write(f); e != nil {
		f.Close()
		cleanup()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		cleanup()
		return e
	}
	if e = f.Close(); e != nil {
		cleanup()
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		cleanup()
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e == nil {
		if e = d.Sync(); e != nil {
			log.Printf("sync directory %s: %v", filepath.Dir(path), e)
		}
		d.Close()
	}
	return nil
}
