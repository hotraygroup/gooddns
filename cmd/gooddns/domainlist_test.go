package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gooddns/internal/config"
)

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLoadDomainListsLocalAndErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "direct.txt")
	if err := os.WriteFile(path, []byte("baidu.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{Group: config.GroupCN, Path: path}},
	}, nil)
	if err != nil {
		t.Fatalf("loadDomainLists: %v", err)
	}
	if g, ok := mgr.Matcher().Match("www.baidu.com."); !ok || g != config.GroupCN {
		t.Fatalf("Match = (%q, %v), want (cn, true)", g, ok)
	}

	// Missing local file fails startup.
	if _, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{Group: config.GroupCN, Path: filepath.Join(dir, "missing.txt")}},
	}, nil); err == nil {
		t.Fatal("expected error for missing local domain list")
	}

	// Invalid local file syntax fails startup.
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("<html>not a list</html>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{Group: config.GroupForeign, Path: bad}},
	}, nil); err == nil {
		t.Fatal("expected error for invalid local domain list")
	}
}

func TestLoadDomainListsCacheFallbackAndStaleRefresh(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "gfw.txt")
	if err := os.WriteFile(cachePath, []byte("google.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprintln(w, "youtube.com")
	}))
	defer srv.Close()

	// Fresh cache: 0 HTTP requests during startup.
	mgr, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:     config.GroupForeign,
			URL:       srv.URL + "/gfw.txt",
			CacheFile: cachePath,
			Refresh:   time.Hour,
		}},
	}, srv.Client())
	if err != nil {
		t.Fatalf("loadDomainLists fresh cache: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("HTTP hits = %d, want 0 when fresh cache exists", hits.Load())
	}
	if g, ok := mgr.Matcher().Match("www.google.com."); !ok || g != config.GroupForeign {
		t.Fatalf("Match = (%q, %v), want (foreign, true)", g, ok)
	}

	// Stale cache loads immediately without HTTP, then triggers async refresh in Refresh().
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(cachePath, old, old); err != nil {
		t.Fatal(err)
	}
	mgrStale, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:     config.GroupForeign,
			URL:       srv.URL + "/gfw.txt",
			CacheFile: cachePath,
			Refresh:   time.Hour,
		}},
	}, srv.Client())
	if err != nil {
		t.Fatalf("loadDomainLists stale cache: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("HTTP hits during startup = %d, want 0 even for stale cache", hits.Load())
	}
	if g, ok := mgrStale.Matcher().Match("www.google.com."); !ok || g != config.GroupForeign {
		t.Fatalf("stale cache Match = (%q, %v), want (foreign, true)", g, ok)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgrStale.Refresh(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitForCondition(t, 10*time.Second, func() bool {
		_, ok := mgrStale.Matcher().Match("www.youtube.com.")
		return ok && hits.Load() >= 1
	}, "stale cache did not trigger async remote refresh")
}

func TestLoadDomainListsFirstBootDownloadAndBackgroundRetry(t *testing.T) {
	dir := t.TempDir()

	// Successful first boot writes cache file atomically and compiles rules.
	cacheOK := filepath.Join(dir, "ok.txt")
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = fmt.Fprintln(w, "github.com")
	}))
	defer srvOK.Close()

	mgrOK, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:     config.GroupForeign,
			URL:       srvOK.URL,
			CacheFile: cacheOK,
			Refresh:   time.Hour,
		}},
	}, srvOK.Client())
	if err != nil {
		t.Fatalf("loadDomainLists first boot: %v", err)
	}
	if g, ok := mgrOK.Matcher().Match("gist.github.com."); !ok || g != config.GroupForeign {
		t.Fatalf("Match = (%q, %v), want (foreign, true)", g, ok)
	}
	diskData, err := os.ReadFile(cacheOK)
	if err != nil || string(diskData) != "github.com\n" {
		t.Fatalf("cached file = %q, err=%v", string(diskData), err)
	}

	// Failed startup remote download does NOT fail startup; Refresh retries and recovers.
	var status atomic.Int32
	status.Store(http.StatusInternalServerError)
	srvRetry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status.Load() != http.StatusOK {
			http.Error(w, "unavailable", int(status.Load()))
			return
		}
		_, _ = fmt.Fprintln(w, "recovered.example")
	}))
	defer srvRetry.Close()

	cacheRetry := filepath.Join(dir, "retry.txt")
	mgrRetry, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:     config.GroupForeign,
			URL:       srvRetry.URL,
			CacheFile: cacheRetry,
			Refresh:   time.Hour,
		}},
	}, srvRetry.Client())
	if err != nil {
		t.Fatalf("loadDomainLists returned error on transient remote failure: %v", err)
	}
	if mgrRetry.Matcher().Len() != 0 {
		t.Fatalf("initial Len = %d, want 0 while remote failed", mgrRetry.Matcher().Len())
	}
	mgrRetry.retryInitial = 15 * time.Millisecond
	mgrRetry.retryMax = 30 * time.Millisecond

	status.Store(http.StatusOK)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgrRetry.Refresh(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitForCondition(t, 10*time.Second, func() bool {
		_, ok := mgrRetry.Matcher().Match("api.recovered.example.")
		return ok
	}, "background retry did not recover failed remote list")
}

func TestRefreshRemoteETagHashDedupAndRejection(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "remote.txt")

	var mu sync.Mutex
	mode := "init"
	var sawETag atomic.Bool
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		cur := mode
		mu.Unlock()
		switch cur {
		case "init":
			w.Header().Set("ETag", `"etag-1"`)
			_, _ = fmt.Fprintln(w, "initial.example")
		case "not-modified":
			if r.Header.Get("If-None-Match") == `"etag-1"` {
				sawETag.Store(true)
			}
			w.WriteHeader(http.StatusNotModified)
		case "same-body":
			w.Header().Set("ETag", `"etag-2"`)
			_, _ = fmt.Fprintln(w, "initial.example")
		case "bad-500":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "bad-html":
			_, _ = fmt.Fprintln(w, "<html>error page</html>")
		case "bad-empty":
			_, _ = fmt.Fprintln(w, "# comment only")
		case "bad-truncated":
			w.Header().Set("Content-Length", "100")
			_, _ = fmt.Fprintln(w, "short.example")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Close hijack or simply return: net/http closes connection after handler when written < Content-Length?
			// Actually httptest writes what we wrote and closes cleanly after handler returns when chunked isn't used or panics?
			// Trigger explicit hijack close so Content-Length mismatch occurs cleanly on client read.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, herr := hj.Hijack(); herr == nil {
					_ = conn.Close()
				}
			}
		case "update":
			w.Header().Set("ETag", `"etag-3"`)
			_, _ = fmt.Fprintln(w, "updated.example")
		}
	}))
	defer srv.Close()

	mgr, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:     config.GroupForeign,
			URL:       srv.URL,
			CacheFile: cachePath,
			Refresh:   15 * time.Millisecond,
		}},
	}, srv.Client())
	if err != nil {
		t.Fatalf("loadDomainLists: %v", err)
	}
	initPtr := mgr.Matcher()
	initInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	oldMod := time.Now().Add(-time.Minute)
	if err := os.Chtimes(cachePath, oldMod, oldMod); err != nil {
		t.Fatal(err)
	}
	initInfo, _ = os.Stat(cachePath)

	setMode := func(m string) {
		mu.Lock()
		mode = m
		mu.Unlock()
	}

	setMode("not-modified")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.Refresh(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitForCondition(t, 5*time.Second, sawETag.Load, "server did not see If-None-Match")
	if mgr.Matcher() != initPtr {
		t.Fatal("Matcher pointer changed on 304 Not Modified")
	}

	// Same body under 200 OK must not swap Matcher pointer or rewrite disk cache.
	baseHits := hits.Load()
	setMode("same-body")
	waitForCondition(t, 5*time.Second, func() bool { return hits.Load() >= baseHits+2 }, "same-body poll did not run")
	if mgr.Matcher() != initPtr {
		t.Fatal("Matcher pointer changed on identical body")
	}
	afterSameInfo, err := os.Stat(cachePath)
	if err != nil || !afterSameInfo.ModTime().Equal(initInfo.ModTime()) {
		t.Fatalf("cache file rewritten despite identical hash")
	}

	// Invalid responses must preserve initPtr and existing rules.
	for _, bad := range []string{"bad-500", "bad-html", "bad-empty", "bad-truncated"} {
		baseHits = hits.Load()
		setMode(bad)
		waitForCondition(t, 5*time.Second, func() bool { return hits.Load() >= baseHits+2 }, bad+" poll did not run")
		if mgr.Matcher() != initPtr {
			t.Fatalf("Matcher pointer changed on %s", bad)
		}
		if g, ok := mgr.Matcher().Match("initial.example."); !ok || g != config.GroupForeign {
			t.Fatalf("lost rules after %s", bad)
		}
	}

	// Valid updated list swaps pointer and writes cache atomically.
	setMode("update")
	waitForCondition(t, 5*time.Second, func() bool {
		_, ok := mgr.Matcher().Match("updated.example.")
		return ok
	}, "updated domain list never took effect")
	if mgr.Matcher() == initPtr {
		t.Fatal("Matcher pointer did not change after update")
	}
	if _, ok := mgr.Matcher().Match("initial.example."); ok {
		t.Fatal("old rule survived update")
	}
}

func TestRefreshLocalFileReloadAndBadReloadFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "local.txt")
	if err := os.WriteFile(path, []byte("one.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:   config.GroupCN,
			Path:    path,
			Refresh: 15 * time.Millisecond,
		}},
	}, nil)
	if err != nil {
		t.Fatalf("loadDomainLists: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.Refresh(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Write invalid syntax temporarily: old rule must stay intact.
	if err := os.WriteFile(path, []byte("bad line here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if g, ok := mgr.Matcher().Match("one.example."); !ok || g != config.GroupCN {
		t.Fatalf("old rule lost after invalid local reload: (%q, %v)", g, ok)
	}

	// Write valid updated file: reloaded cleanly.
	if err := os.WriteFile(path, []byte("two.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 5*time.Second, func() bool {
		g, ok := mgr.Matcher().Match("two.example.")
		return ok && g == config.GroupCN
	}, "local file reload did not take effect")
}

func TestStaleCacheRetriesWithBackoffAndTouchesMtime(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "stale.txt")
	if err := os.WriteFile(cachePath, []byte("cached.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(cachePath, old, old); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "temporary failure", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprintln(w, "cached.example")
	}))
	defer srv.Close()

	mgr, err := loadDomainLists(context.Background(), &config.Config{
		DomainLists: []config.DomainList{{
			Group:     config.GroupForeign,
			URL:       srv.URL,
			CacheFile: cachePath,
			Refresh:   time.Hour,
		}},
	}, srv.Client())
	if err != nil {
		t.Fatalf("loadDomainLists: %v", err)
	}
	initPtr := mgr.Matcher()
	mgr.retryInitial = 15 * time.Millisecond
	mgr.retryMax = 30 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.Refresh(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitForCondition(t, 5*time.Second, func() bool {
		info, statErr := os.Stat(cachePath)
		return calls.Load() >= 3 && statErr == nil && info.ModTime().After(old.Add(time.Minute))
	}, "stale cache retry did not succeed and refresh mtime")

	if mgr.Matcher() != initPtr {
		t.Fatal("Matcher pointer changed even though remote content stayed identical")
	}
	if g, ok := mgr.Matcher().Match("sub.cached.example."); !ok || g != config.GroupForeign {
		t.Fatalf("lost cached rules: (%q, %v)", g, ok)
	}
}

func TestLoadDomainListsReturnsContextCanceledDuringStartupFetch(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		_, err := loadDomainLists(ctx, &config.Config{
			DomainLists: []config.DomainList{{
				Group:     config.GroupForeign,
				URL:       srv.URL,
				CacheFile: filepath.Join(t.TempDir(), "gfw.txt"),
				Refresh:   time.Hour,
			}},
		}, srv.Client())
		resCh <- result{err: err}
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("startup fetch did not reach HTTP server")
	}
	cancel()

	select {
	case res := <-resCh:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("loadDomainLists err = %v, want context.Canceled", res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("loadDomainLists did not abort on context cancel")
	}
}

func TestRedactURLStripsSecret(t *testing.T) {
	got := redactURL("https://user:secret-token@example.com/gfw.txt?x=1")
	if strings.Contains(got, "secret-token") {
		t.Fatalf("redactURL leaked secret: %q", got)
	}
	if !strings.Contains(got, "example.com/gfw.txt") {
		t.Fatalf("redactURL lost host/path: %q", got)
	}
}
