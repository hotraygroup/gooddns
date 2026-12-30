package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/config"
	"gooddns/internal/nftset"
	"gooddns/internal/querylog"
	"gooddns/internal/server"
	"gooddns/internal/upstream"
)

const apnicURL = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"

// minRefreshPrefixes is the floor below which a fetched table is treated as
// damaged rather than authoritative. CN's real figure is roughly 5500; a
// truncated download can parse to a handful of valid rows, and installing one
// would reroute every .cn name to the foreign upstream. Low enough that a
// genuine change in the data would have to be catastrophic to trip it.
const minRefreshPrefixes = 100

var version = "dev"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		slog.Error("gooddns stopped", "error", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("gooddns", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configPath := flags.String("c", "/etc/gooddns/gooddns.conf", "configuration file")
	showVersion := flags.Bool("v", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// -h is a successful request for usage, not a failure.
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *showVersion {
		_, err := fmt.Fprintf(stdout, "gooddns %s\n", version)
		return err
	}

	file, err := os.Open(*configPath)
	if err != nil {
		return fmt.Errorf("open config %s: %w", *configPath, err)
	}
	cfg, parseErr := config.Parse(file)
	closeErr := file.Close()
	if parseErr != nil {
		return fmt.Errorf("parse config: %w", parseErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close config: %w", closeErr)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.ChnrouteRefresh <= 0 {
		return fmt.Errorf("chnroute-refresh must be positive, got %s", cfg.ChnrouteRefresh)
	}
	configureLogging(cfg.LogLevel)
	if err := os.MkdirAll(filepath.Dir(cfg.ChnrouteFile), 0o755); err != nil {
		// A read-only filesystem or a missing /var/lib must not block startup
		// when a bundled snapshot is available; persistence is retried on the
		// next refresh.
		slog.Warn("could not create chnroute directory",
			"path", filepath.Dir(cfg.ChnrouteFile), "error", err)
	}

	china, err := loadChina(cfg)
	if err != nil {
		return err
	}
	var chinaPtr atomic.Pointer[chnroute.Set]
	chinaPtr.Store(china)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	domainLists, err := loadDomainLists(ctx, cfg, nil)
	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return nil
		}
		return err
	}

	// The per-server -drop-ipv6 mark travels with the address into the group
	// constructor; rebuilding the groups from bare strings here would silently
	// discard the policy the configuration just parsed. Appending in
	// configuration order keeps a member's position within each group stable.
	var cnMembers, foreignMembers []upstream.Member
	for _, item := range cfg.Upstreams {
		member := upstream.Member{Addr: item.Addr, DropIPv6: item.DropIPv6}
		if item.Group == config.GroupCN {
			cnMembers = append(cnMembers, member)
		} else {
			foreignMembers = append(foreignMembers, member)
		}
	}
	cnGroup := upstream.NewGroupWith(cnMembers, cfg.UpstreamTimeout)
	foreignGroup := upstream.NewGroupWith(foreignMembers, cfg.UpstreamTimeout)
	answerCache := cache.New(cfg.CacheSize, cfg.CacheMaxTTL)
	nftWriter := nftset.NewWriter(cfg.NftSetCN, cfg.NftSetForeign)
	dnsServer := server.New(server.Options{
		UDPBinds: cfg.UDPBinds, TCPBinds: cfg.TCPBinds,
		UpstreamTimeout: cfg.UpstreamTimeout, CacheMaxTTL: cfg.CacheMaxTTL,
		MaxInflight: cfg.MaxInflight,
		DomainList:  domainLists.Matcher,
	}, cnGroup, foreignGroup, chinaPtr.Load, answerCache, nftWriter)

	// The query pipe is opened before serving and removed on the way out, so a
	// stopped daemon leaves no FIFO behind for the next start to trip over. A
	// failure here is not fatal: losing the debug stream must never cost DNS
	// service.
	queryLog, err := querylog.Open(cfg.QueryLogFile)
	if err != nil {
		slog.Warn("could not open the query log pipe; continuing without it",
			"path", cfg.QueryLogFile, "error", err)
		queryLog = nil
	}
	if queryLog != nil {
		defer func() {
			if err := queryLog.Close(); err != nil {
				slog.Warn("failed to remove the query log pipe", "path", cfg.QueryLogFile, "error", err)
			}
		}()
	}
	dnsServer.SetQueryLog(queryLog)

	go refreshChina(ctx, cfg, &chinaPtr)
	go domainLists.Refresh(ctx)
	slog.Info("starting DNS server", "udp_binds", cfg.UDPBinds, "tcp_binds", cfg.TCPBinds,
		"cn_upstreams", len(cnMembers), "foreign_upstreams", len(foreignMembers),
		"drop_ipv6_upstreams", countDropIPv6(cnMembers)+countDropIPv6(foreignMembers),
		"domain_lists", len(cfg.DomainLists), "domain_list_rules", domainLists.Matcher().Len(),
		"nftsets_enabled", nftWriter.Enabled())
	if err := dnsServer.Serve(ctx); err != nil {
		return err
	}
	return nil
}

// countDropIPv6 reports how many upstreams decline to provide IPv6 endpoints,
// so an operator can see the policy in the startup line.
func countDropIPv6(members []upstream.Member) int {
	count := 0
	for _, member := range members {
		if member.DropIPv6 {
			count++
		}
	}
	return count
}

func configureLogging(name string) {
	level := new(slog.LevelVar)
	switch strings.ToLower(name) {
	case "debug":
		level.Set(slog.LevelDebug)
	case "warn":
		level.Set(slog.LevelWarn)
	case "error":
		level.Set(slog.LevelError)
	default:
		level.Set(slog.LevelInfo)
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
}

func loadChina(cfg *config.Config) (*chnroute.Set, error) {
	candidates := chinaFileCandidates(cfg.ChnrouteFile)
	china, usedPath, loadErr := loadFirstChinaFile(candidates)
	if loadErr == nil {
		if usedPath != cfg.ChnrouteFile {
			slog.Info("using bundled China IP ranges", "path", usedPath, "configured_path", cfg.ChnrouteFile)
		}
		return china, nil
	}
	slog.Warn("could not load China IP ranges from disk; fetching APNIC data", "paths", candidates, "error", loadErr)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	china, fetchErr := fetchAPNIC(ctx)
	if fetchErr != nil {
		return nil, fmt.Errorf("load China IP ranges from disk (%v) and APNIC (%w)", loadErr, fetchErr)
	}
	if err := china.WriteFile(cfg.ChnrouteFile); err != nil {
		// The table is valid in memory, which is all the resolver needs.
		// A read-only /var/lib is a normal container setup; refusing to start
		// over a persistence failure would take the service down for a cache
		// miss. refreshChina retries the write on the next tick.
		slog.Warn("could not persist China IP ranges; continuing with the in-memory table",
			"path", cfg.ChnrouteFile, "error", err)
	} else {
		slog.Info("loaded China IP ranges from APNIC", "prefixes", china.Len(), "path", cfg.ChnrouteFile)
	}
	return china, nil
}

// chinaFileCandidates returns the configured chnroute file first, followed by
// the bundled snapshot in the working tree and common install locations. The
// bundled list makes offline startup work before the first APNIC refresh.
func chinaFileCandidates(configured string) []string {
	var paths []string
	seen := make(map[string]struct{}, 6)
	add := func(path string) {
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		paths = append(paths, path)
	}
	add(configured)
	if executable, err := os.Executable(); err == nil {
		dir := filepath.Dir(executable)
		add(filepath.Join(dir, "etc", "china_ip_list.txt"))
		add(filepath.Join(dir, "..", "etc", "china_ip_list.txt"))
		add(filepath.Join(dir, "..", "share", "gooddns", "china_ip_list.txt"))
	}
	add(filepath.Join("etc", "china_ip_list.txt"))
	add("/usr/share/gooddns/china_ip_list.txt")
	add("/etc/gooddns/china_ip_list.txt")
	return paths
}

func loadFirstChinaFile(paths []string) (*chnroute.Set, string, error) {
	if len(paths) == 0 {
		return nil, "", errors.New("no China IP list candidates")
	}
	var errs []error
	for _, path := range paths {
		china, err := chnroute.LoadFile(path)
		if err == nil && china.Len() > 0 {
			return china, path, nil
		}
		if err == nil {
			err = errors.New("empty China IP table")
		}
		errs = append(errs, fmt.Errorf("%s: %w", path, err))
	}
	return nil, "", errors.Join(errs...)
}

func fetchAPNIC(ctx context.Context) (*chnroute.Set, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, apnicURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "gooddns/"+version)
	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("APNIC: unexpected status %s", response.Status)
	}
	return chnroute.ParseAPNIC(response.Body)
}

// plausibleChinaTable reports whether a freshly fetched table looks like a real
// APNIC dump rather than a damaged one.
//
// A truncated download still parses: the scanner sees fewer rows, every one of
// them valid, so ParseAPNIC cannot tell a cut-off transfer from a short one.
// Installing such a table would classify almost every address as non-China,
// send .cn traffic to the foreign upstream and write it into the foreign
// nftables set — silently, until the next refresh.
//
// The floor is far below the real figure (~5500 prefixes for CN) and is a
// sanity bound, not a policy: a genuine collapse of Chinese allocations to under
// a hundred entries is not something a refresh should act on unattended. When
// it trips, the current table is kept.
func plausibleChinaTable(set *chnroute.Set) bool {
	return set != nil && set.Len() >= minRefreshPrefixes
}

func refreshChina(ctx context.Context, cfg *config.Config, chinaPtr *atomic.Pointer[chnroute.Set]) {
	// run() rejects a non-positive interval before reaching here, but
	// time.NewTicker panics on one and this function is a plausible target for
	// a future caller. Refreshing is an optimisation, never a requirement: a
	// bad interval means "do not refresh", not "crash the daemon".
	if cfg.ChnrouteRefresh <= 0 {
		slog.Warn("chnroute-refresh is not positive; periodic refresh disabled",
			"interval", cfg.ChnrouteRefresh)
		return
	}
	ticker := time.NewTicker(cfg.ChnrouteRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			china, err := fetchAPNIC(refreshCtx)
			cancel()
			if err != nil {
				slog.Warn("failed to refresh China IP ranges", "error", err)
				continue
			}
			// Refuse a table too small to be a real APNIC dump; see
			// plausibleChinaTable for why a truncated one parses cleanly.
			if !plausibleChinaTable(china) {
				slog.Warn("refusing an implausibly small China IP table; keeping the current one",
					"prefixes", china.Len(), "minimum", minRefreshPrefixes)
				continue
			}
			if err := chnroute.AtomicUpdate(cfg.ChnrouteFile, china.WritePrefixes); err != nil {
				slog.Warn("failed to write refreshed China IP ranges", "error", err)
			}
			chinaPtr.Store(china)
			slog.Info("China IP ranges refreshed", "prefixes", china.Len())
		}
	}
}
