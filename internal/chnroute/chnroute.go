package chnroute

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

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
	ipv4 := 0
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
		// The China table is IPv4-only by design; ignore IPv6 rows so a
		// mixed APNIC dump still loads, but require at least one IPv4 prefix
		// so a comment-only or IPv6-only file cannot silently classify every
		// address as non-China.
		if !p.Addr().Is4() {
			continue
		}
		b.AddPrefix(p)
		ipv4++
	}
	if e := sc.Err(); e != nil {
		return nil, e
	}
	if ipv4 == 0 {
		return nil, fmt.Errorf("no IPv4 prefixes found")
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
	// Resolve a symlinked chnroute-file (and a symlinked parent directory)
	// before renaming, otherwise the atomic replace would swap the link for a
	// regular file and leave its target stale.
	target := resolveTarget(path)
	mode := os.FileMode(0o644)
	if info, err := os.Stat(target); err == nil {
		// Preserve the mode external consumers already rely on.
		mode = info.Mode().Perm()
	}
	tmp := target + ".tmp"
	// O_NOFOLLOW prevents a pre-created symlink at the temporary path from
	// redirecting a refresh (often run as root) to an attacker-chosen file.
	f, e := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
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
	if e = os.Rename(tmp, target); e != nil {
		cleanup()
		return e
	}
	d, e := os.Open(filepath.Dir(target))
	if e == nil {
		if e = d.Sync(); e != nil {
			slog.Warn("sync chnroute directory", "path", filepath.Dir(target), "error", e)
		}
		d.Close()
	}
	return nil
}

// resolveTarget follows symlinks on the parent directory and on the file
// itself (when it exists), returning a real path for the atomic rename.
func resolveTarget(path string) string {
	dir, base := filepath.Split(path)
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		path = filepath.Join(resolved, base)
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return path
}
