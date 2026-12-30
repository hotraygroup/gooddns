package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gooddns/internal/chnroute"
	"gooddns/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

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

// APNIC rate-limits Go's default "Go-http-client/1.1" User-Agent with HTTP 429,
// so every scheduled China IP refresh failed and the table on disk stayed
// stale. fetchAPNIC must identify itself with a non-default User-Agent.
func TestFetchAPNICIdentifiesItselfToAvoidRateLimit(t *testing.T) {
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })

	var gotUA string
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotUA = req.Header.Get("User-Agent")
		wireUA := gotUA
		if wireUA == "" {
			wireUA = "Go-http-client/1.1"
		}
		status, statusText, body := http.StatusOK, "200 OK", "apnic|CN|ipv4|1.0.0.0|256|20110414|allocated\n"
		if wireUA == "Go-http-client/1.1" {
			status, statusText, body = http.StatusTooManyRequests, "429 Too Many Requests", "Too Many Requests\n"
		}
		return &http.Response{
			StatusCode: status,
			Status:     statusText,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})

	set, err := fetchAPNIC(context.Background())
	if err != nil {
		t.Fatalf("fetchAPNIC() = %v (User-Agent sent: %q)", err, gotUA)
	}
	if want := "gooddns/" + version; gotUA != want {
		t.Fatalf("User-Agent = %q, want %q", gotUA, want)
	}
	if !set.IsChina(net.ParseIP("1.0.0.1")) {
		t.Fatal("fetched set does not contain 1.0.0.1")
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

// A truncated APNIC download parses cleanly: fewer rows, every one valid. The
// refresh loop used to install whatever came back, so a cut-off transfer would
// silently reroute every .cn name to the foreign upstream and into the foreign
// nftables set. plausibleChinaTable is the guard; the startup file loader
// refused an empty table but the refresh path had no equivalent.
func TestPlausibleChinaTableRejectsATruncatedDump(t *testing.T) {
	parse := func(body string) *chnroute.Set {
		set, err := chnroute.ParseAPNIC(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return set
	}

	if plausibleChinaTable(nil) {
		t.Fatal("a nil table was judged plausible")
	}
	if plausibleChinaTable(parse("apnic|CN|ipv4|1.0.0.0|256|20110414|allocated\n")) {
		t.Fatal("a one-prefix table was judged plausible: a truncated download would be installed")
	}

	// Len() reports the *merged* prefix count, not the row count: 100 contiguous
	// /24 rows collapse to 3 prefixes. The fixture must therefore use blocks with
	// a gap between them, or it measures netipx's compaction rather than the
	// guard. Real APNIC data is sparse enough that ~7000 rows stay ~5500 prefixes.
	spread := func(base byte, n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "apnic|CN|ipv4|10.%d.%d.0|256|20110414|allocated\n", base, i*2)
		}
		return b.String()
	}
	if !plausibleChinaTable(parse(spread(1, minRefreshPrefixes+1))) {
		t.Fatalf("a %d-prefix table was rejected", minRefreshPrefixes+1)
	}

	// The boundary is inclusive: exactly the floor passes.
	if !plausibleChinaTable(parse(spread(2, minRefreshPrefixes))) {
		t.Fatalf("a table of exactly %d prefixes was rejected; the bound is >=", minRefreshPrefixes)
	}
	// One below the floor is refused.
	if plausibleChinaTable(parse(spread(3, minRefreshPrefixes-1))) {
		t.Fatalf("a %d-prefix table was accepted; the bound is >=", minRefreshPrefixes-1)
	}
}
