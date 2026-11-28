package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"gooddns/internal/chnroute"
	"gooddns/internal/config"
)

func TestRunHelpSucceeds(t *testing.T) {
	if err := run([]string{"-h"}, io.Discard); err != nil {
		t.Fatalf("run(-h) = %v, want nil", err)
	}
}

func TestLoadFirstChinaFileSkipsUnreadableCandidate(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "china_ip_list.txt")
	if err := os.WriteFile(valid, []byte("# generated list\n1.0.0.0/8\n"), 0o644); err != nil {
		t.Fatalf("write test list: %v", err)
	}

	set, used, err := loadFirstChinaFile([]string{filepath.Join(dir, "missing.txt"), valid})
	if err != nil {
		t.Fatalf("loadFirstChinaFile: %v", err)
	}
	if used != valid {
		t.Fatalf("used path = %q, want %q", used, valid)
	}
	if !set.IsChina(net.ParseIP("1.2.3.4")) {
		t.Fatal("loaded set does not contain 1.2.3.4")
	}
}

func TestLoadFirstChinaFileReportsAllFailures(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.txt")
	second := filepath.Join(dir, "second.txt")
	if _, _, err := loadFirstChinaFile([]string{first, second}); err == nil {
		t.Fatal("loadFirstChinaFile returned nil error for missing files")
	}
	if _, _, err := loadFirstChinaFile(nil); err == nil {
		t.Fatal("loadFirstChinaFile returned nil error for an empty candidate list")
	}
}

func TestChinaFileCandidatesStartWithConfiguredPathAndIncludeBundledList(t *testing.T) {
	configured := filepath.Join(t.TempDir(), "china.txt")
	paths := chinaFileCandidates(configured)
	if len(paths) == 0 || paths[0] != configured {
		t.Fatalf("paths = %v, want configured path first", paths)
	}
	want := filepath.Join("etc", "china_ip_list.txt")
	found := false
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		if seen[path] {
			t.Fatalf("duplicate candidate %q in %v", path, paths)
		}
		seen[path] = true
		if path == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("paths = %v, want bundled candidate %q", paths, want)
	}
}

func TestLoadFirstChinaFileSkipsEmptyCandidate(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.txt")
	valid := filepath.Join(dir, "china_ip_list.txt")
	if err := os.WriteFile(empty, []byte("# comment only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valid, []byte("1.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	set, used, err := loadFirstChinaFile([]string{empty, valid})
	if err != nil {
		t.Fatalf("loadFirstChinaFile: %v", err)
	}
	if used != valid {
		t.Fatalf("used path = %q, want %q", used, valid)
	}
	if set.Len() == 0 || !set.IsChina(net.ParseIP("1.2.3.4")) {
		t.Fatal("loaded set is not usable")
	}
}

// refreshChina must treat a non-positive interval as "no periodic refresh"
// rather than letting time.NewTicker panic. Refreshing is an optimisation; the
// daemon serves from the loaded table either way.
func TestRefreshChinaToleratesNonPositiveInterval(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("refreshChina panicked on a non-positive interval: %v", r)
		}
	}()
	var ptr atomic.Pointer[chnroute.Set]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, interval := range []time.Duration{0, -time.Second} {
		refreshChina(ctx, &config.Config{
			ChnrouteFile:    filepath.Join(t.TempDir(), "china.txt"),
			ChnrouteRefresh: interval,
		}, &ptr)
	}
}
