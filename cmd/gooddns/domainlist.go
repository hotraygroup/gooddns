package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"gooddns/internal/config"
	"gooddns/internal/domainlist"
)

const (
	domainListStartupTimeout = 5 * time.Second
	domainListFetchTimeout   = 30 * time.Second
	domainListRetryInitial   = 5 * time.Second
	domainListRetryMax       = 5 * time.Minute
)

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Redacted()
}

type domainListEntry struct {
	cfg          config.DomainList
	hash         [32]byte
	etag         string
	lastModified string
	loaded       bool
	stale        bool
}

type domainListManager struct {
	entries      []domainListEntry
	sets         []*domainlist.RuleSet
	ptr          atomic.Pointer[domainlist.Matcher]
	mu           sync.Mutex
	client       *http.Client
	retryInitial time.Duration
	retryMax     time.Duration
}

func (m *domainListManager) Matcher() *domainlist.Matcher {
	if m == nil {
		return nil
	}
	return m.ptr.Load()
}

type domainFetchResult struct {
	idx     int
	rs      *domainlist.RuleSet
	raw     []byte
	sum     [32]byte
	etag    string
	lastMod string
	err     error
}

func loadDomainLists(ctx context.Context, cfg *config.Config, client *http.Client) (*domainListManager, error) {
	var lists []config.DomainList
	if cfg != nil {
		lists = cfg.DomainLists
	}
	if client == nil {
		client = &http.Client{Timeout: domainListFetchTimeout}
	}
	m := &domainListManager{
		entries:      make([]domainListEntry, len(lists)),
		sets:         make([]*domainlist.RuleSet, len(lists)),
		client:       client,
		retryInitial: domainListRetryInitial,
		retryMax:     domainListRetryMax,
	}
	if len(lists) == 0 {
		m.ptr.Store(domainlist.Compile())
		return m, nil
	}

	var pendingRemote []int
	for i, dl := range lists {
		m.entries[i].cfg = dl
		if dl.URL == "" {
			rs, sum, err := domainlist.LoadFile(dl.Path, dl.Group)
			if err != nil {
				return nil, fmt.Errorf("load domain list %s: %w", dl.Path, err)
			}
			m.sets[i] = rs
			m.entries[i].hash = sum
			m.entries[i].loaded = true
			slog.Info("loaded domain list from file", "group", dl.Group, "path", dl.Path, "rules", rs.Len())
			continue
		}

		if dl.CacheFile != "" {
			rs, sum, err := domainlist.LoadFile(dl.CacheFile, dl.Group)
			if err == nil && rs.Len() > 0 {
				m.sets[i] = rs
				m.entries[i].hash = sum
				m.entries[i].loaded = true
				if info, statErr := os.Stat(dl.CacheFile); statErr == nil && dl.Refresh > 0 && time.Since(info.ModTime()) >= dl.Refresh {
					m.entries[i].stale = true
				}
				slog.Info("loaded domain list from cache", "group", dl.Group, "path", dl.CacheFile, "rules", rs.Len())
				continue
			}
			if err == nil {
				err = errors.New("empty cached domain list")
			}
			if !errors.Is(err, os.ErrNotExist) {
				slog.Warn("could not load cached domain list; fetching remote URL",
					"group", dl.Group, "path", dl.CacheFile, "url", redactURL(dl.URL), "error", err)
			}
		}
		pendingRemote = append(pendingRemote, i)
	}

	if len(pendingRemote) > 0 {
		fetchCtx, cancel := context.WithTimeout(ctx, domainListStartupTimeout)
		results := make([]domainFetchResult, len(pendingRemote))
		var wg sync.WaitGroup
		for k, idx := range pendingRemote {
			wg.Add(1)
			go func(slot, entryIdx int, dl config.DomainList) {
				defer wg.Done()
				rs, raw, sum, etag, lastMod, _, err := fetchDomainList(fetchCtx, client, dl, "", "")
				results[slot] = domainFetchResult{
					idx: entryIdx, rs: rs, raw: raw, sum: sum,
					etag: etag, lastMod: lastMod, err: err,
				}
			}(k, idx, m.entries[idx].cfg)
		}
		wg.Wait()
		cancel()

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		for _, res := range results {
			dl := m.entries[res.idx].cfg
			if res.err == nil && res.rs != nil && res.rs.Len() > 0 {
				if dl.CacheFile != "" {
					if err := domainlist.WriteFile(dl.CacheFile, res.raw); err != nil {
						slog.Warn("could not cache domain list on disk; continuing with in-memory table",
							"group", dl.Group, "path", dl.CacheFile, "error", err)
					}
				}
				m.sets[res.idx] = res.rs
				m.entries[res.idx].hash = res.sum
				m.entries[res.idx].etag = res.etag
				m.entries[res.idx].lastModified = res.lastMod
				m.entries[res.idx].loaded = true
				slog.Info("loaded domain list from remote URL", "group", dl.Group, "url", redactURL(dl.URL), "rules", res.rs.Len())
			} else {
				slog.Warn("could not load remote domain list at startup; retrying in background",
					"group", dl.Group, "url", redactURL(dl.URL), "cache_file", dl.CacheFile, "error", res.err)
			}
		}
	}

	m.ptr.Store(domainlist.Compile(m.sets...))
	return m, nil
}

func fetchDomainList(ctx context.Context, client *http.Client, dl config.DomainList, etag, lastModified string) (rs *domainlist.RuleSet, raw []byte, sum [32]byte, newETag, newLastMod string, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dl.URL, nil)
	if err != nil {
		return nil, nil, [32]byte{}, "", "", false, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, [32]byte{}, "", "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && (etag != "" || lastModified != "") {
		return nil, nil, [32]byte{}, "", "", true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, [32]byte{}, "", "", false, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}

	raw, err = io.ReadAll(io.LimitReader(resp.Body, domainlist.MaxListBytes+1))
	if err != nil {
		return nil, nil, [32]byte{}, "", "", false, err
	}
	if len(raw) > domainlist.MaxListBytes {
		return nil, nil, [32]byte{}, "", "", false, fmt.Errorf("response exceeds %d bytes", domainlist.MaxListBytes)
	}
	if resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength {
		return nil, nil, [32]byte{}, "", "", false, fmt.Errorf("truncated response: got %d of %d bytes", len(raw), resp.ContentLength)
	}

	rs, err = domainlist.Parse(bytes.NewReader(raw), dl.Group)
	if err != nil {
		return nil, nil, [32]byte{}, "", "", false, err
	}
	if rs.Len() == 0 {
		return nil, nil, [32]byte{}, "", "", false, errors.New("remote domain list contains no rules")
	}
	sum = sha256.Sum256(raw)
	return rs, raw, sum, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), false, nil
}

func (m *domainListManager) Refresh(ctx context.Context) {
	if m == nil {
		return
	}
	var wg sync.WaitGroup
	for i := range m.entries {
		entry := m.entries[i]
		dl := entry.cfg
		if dl.URL == "" && dl.Refresh <= 0 {
			continue
		}
		if dl.URL != "" && dl.Refresh <= 0 && entry.loaded {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			m.refreshEntry(ctx, idx)
		}(i)
	}
	wg.Wait()
}

func (m *domainListManager) refreshEntry(ctx context.Context, i int) {
	entry := &m.entries[i]
	dl := entry.cfg

	retryCap := m.retryMax
	if dl.Refresh > 0 && dl.Refresh < retryCap {
		retryCap = dl.Refresh
	}
	initialBackoff := m.retryInitial
	if initialBackoff <= 0 || initialBackoff > retryCap {
		initialBackoff = retryCap
	}
	backoff := initialBackoff
	staleAttempted := false

	for {
		var wait time.Duration
		switch {
		case !entry.loaded:
			wait = backoff
		case entry.stale && !staleAttempted:
			wait = 0
			staleAttempted = true
		case entry.stale:
			wait = backoff
		case dl.Refresh > 0:
			wait = dl.Refresh
		default:
			return
		}

		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		} else if ctx.Err() != nil {
			return
		}

		if dl.URL == "" {
			rs, sum, err := domainlist.LoadFile(dl.Path, dl.Group)
			if err != nil {
				slog.Warn("failed to reload domain list file; keeping the current rules",
					"path", dl.Path, "error", err)
				continue
			}
			if sum == entry.hash {
				continue
			}
			m.mu.Lock()
			m.sets[i] = rs
			m.ptr.Store(domainlist.Compile(m.sets...))
			m.mu.Unlock()
			entry.hash = sum
			slog.Info("domain list file reloaded", "group", dl.Group, "path", dl.Path, "rules", rs.Len())
			continue
		}

		etag, lastMod := "", ""
		if entry.loaded {
			etag, lastMod = entry.etag, entry.lastModified
		}
		fetchCtx, cancel := context.WithTimeout(ctx, domainListFetchTimeout)
		rs, raw, sum, newETag, newLastMod, notMod, err := fetchDomainList(fetchCtx, m.client, dl, etag, lastMod)
		cancel()

		if notMod {
			if entry.stale && dl.CacheFile != "" {
				now := time.Now()
				_ = os.Chtimes(dl.CacheFile, now, now)
			}
			entry.stale = false
			backoff = initialBackoff
			slog.Debug("remote domain list not modified", "group", dl.Group, "url", redactURL(dl.URL))
			continue
		}
		if err != nil {
			slog.Warn("failed to refresh remote domain list; keeping the current rules",
				"group", dl.Group, "url", redactURL(dl.URL), "error", err)
			if !entry.loaded || entry.stale {
				backoff *= 2
				if backoff > retryCap {
					backoff = retryCap
				}
			}
			continue
		}

		wasStale := entry.stale
		entry.stale = false
		backoff = initialBackoff
		entry.etag = newETag
		entry.lastModified = newLastMod
		if entry.loaded && sum == entry.hash {
			if wasStale && dl.CacheFile != "" {
				now := time.Now()
				_ = os.Chtimes(dl.CacheFile, now, now)
			}
			slog.Debug("remote domain list unchanged", "group", dl.Group, "url", redactURL(dl.URL))
			continue
		}
		if dl.CacheFile != "" {
			if err := domainlist.WriteFile(dl.CacheFile, raw); err != nil {
				slog.Warn("failed to write refreshed domain list cache",
					"group", dl.Group, "path", dl.CacheFile, "error", err)
			}
		}
		m.mu.Lock()
		m.sets[i] = rs
		m.ptr.Store(domainlist.Compile(m.sets...))
		m.mu.Unlock()
		entry.hash = sum
		entry.loaded = true
		slog.Info("remote domain list refreshed", "group", dl.Group, "url", redactURL(dl.URL), "rules", rs.Len())
	}
}
