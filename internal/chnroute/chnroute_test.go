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
