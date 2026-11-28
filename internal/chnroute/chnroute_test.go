package chnroute

import (
	"errors"
	"go4.org/netipx"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestWriteAndLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "china_ip.txt")
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("1.2.3.0/24"))
	ips, _ := b.IPSet()
	set := &Set{s: ips}
	if err := set.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsChinaAddr(netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("prefix did not survive round trip")
	}
}
func TestAtomicUpdateWritesTmpThenRenames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	os.WriteFile(path, []byte("old"), 0600)
	err := AtomicUpdate(path, func(w io.Writer) error {
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if string(b) != "old" {
			t.Errorf("target during write = %q", b)
		}
		_, e = io.WriteString(w, "new")
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "new" {
		t.Fatalf("got %q", b)
	}
	if _, e := os.Stat(path + ".tmp"); !os.IsNotExist(e) {
		t.Fatal("tmp remains")
	}
}
func TestAtomicUpdateDoesNotFollowSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real")
	linkPath := filepath.Join(dir, "link")
	if err := os.WriteFile(realPath, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := AtomicUpdate(linkPath, func(w io.Writer) error {
		_, e := io.WriteString(w, "new")
		return e
	}); err != nil {
		t.Fatal(err)
	}
	// A refresh may run as root. It must never write through a symlink planted
	// at the configured path, so the link is replaced rather than followed.
	if b, _ := os.ReadFile(realPath); string(b) != "old" {
		t.Fatalf("symlink target was overwritten: %q", b)
	}
	info, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("symlink should have been replaced by a regular file")
	}
	if b, _ := os.ReadFile(linkPath); string(b) != "new" {
		t.Fatalf("link path = %q, want new", b)
	}
}

func TestAtomicUpdatePreservesMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := AtomicUpdate(path, func(w io.Writer) error {
		_, e := io.WriteString(w, "new")
		return e
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Fatalf("mode = %o, want 640", got)
	}
}

func TestAtomicUpdateKeepsOldFileOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	os.WriteFile(path, []byte("old"), 0600)
	want := errors.New("fail")
	err := AtomicUpdate(path, func(io.Writer) error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("err=%v", err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "old" {
		t.Fatalf("got %q", b)
	}
	if _, e := os.Stat(path + ".tmp"); !os.IsNotExist(e) {
		t.Fatal("tmp remains")
	}
}
func TestConcurrentReadDuringUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	os.WriteFile(path, []byte("alpha\n"), 0600)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			v := "alpha\n"
			if i%2 == 0 {
				v = "bravo\n"
			}
			if e := AtomicUpdate(path, func(w io.Writer) error { _, e := io.WriteString(w, v); return e }); e != nil {
				return
			}
		}
	}()
	for i := 0; i < 500; i++ {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if !strings.EqualFold(string(b), "alpha\n") && string(b) != "bravo\n" {
			t.Fatalf("torn content %q", b)
		}
	}
	wg.Wait()
}

func TestLoadFileRejectsEmptySnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, []byte("# generated list\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("LoadFile accepted a comment-only file with no IPv4 prefixes")
	}
}

func TestLoadFileRejectsIPv6OnlySnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v6.txt")
	if err := os.WriteFile(path, []byte("2001:db8::/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("LoadFile accepted a file with no IPv4 prefixes")
	}
}

func TestLoadFileIgnoresIPv6Prefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.txt")
	if err := os.WriteFile(path, []byte("2001:db8::/32\n1.2.3.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if set.Len() != 1 {
		t.Fatalf("prefix count = %d, want only the IPv4 prefix", set.Len())
	}
	if !set.IsChinaAddr(netip.MustParseAddr("1.2.3.4")) {
		t.Error("IPv4 prefix was not loaded")
	}
}

func TestParseAPNICRejectsTruncatedCNRow(t *testing.T) {
	if _, err := ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.0.0\n")); err == nil {
		t.Fatal("ParseAPNIC accepted a truncated CN IPv4 row")
	}
}

func TestAtomicUpdateRejectsSymlinkedTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "china.txt")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	err := AtomicUpdate(path, func(w io.Writer) error {
		_, e := io.WriteString(w, "attacker-controlled\n")
		return e
	})
	if err == nil {
		t.Fatal("AtomicUpdate followed a symlinked temporary path")
	}
	data, readErr := os.ReadFile(victim)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "safe\n" {
		t.Fatalf("symlink target was modified: %q", data)
	}
}
