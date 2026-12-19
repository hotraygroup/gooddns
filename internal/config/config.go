// Package config parses and validates the gooddns configuration file.
//
// The file format is a line-oriented directive list in the style of smartdns:
// one directive per line, arguments separated by whitespace, lines beginning
// with '#' are comments, and a trailing '\' continues the directive on the
// next line. Values are parsed strictly: a malformed directive is an error,
// never silently ignored.
package config

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Group identifies an upstream server group.
type Group string

const (
	GroupCN      Group = "cn"
	GroupForeign Group = "foreign"
)

// NftSet is one nftables set target, parsed from
// "#4:<family>#<table>#<set>" (or "#6:...", which is accepted and kept as-is).
type NftSet struct {
	Family string // "inet" | "ip" | "ip6"
	Table  string
	Set    string
	V6     bool // parsed from the "#6:" marker; gooddns skips these sets
}

// Upstream is one upstream DNS server, the group it belongs to, and whether it
// is allowed to provide IPv6 endpoints. A marked server is not asked AAAA
// questions at all, and its other replies are filtered before they are used.
type Upstream struct {
	Addr     string // "1.2.3.4" or "1.2.3.4:53"
	Group    Group
	DropIPv6 bool
}

// DomainList is one configured domain routing list. A regular list is bound to
// a single group ("cn" or "foreign"). A mixed list (Mixed=true, Group empty)
// reads the group from each rule line. Either Path (a local file) or URL (an
// http/https resource, cached on disk at CacheFile) is set.
type DomainList struct {
	Group     Group
	Mixed     bool
	Path      string
	URL       string
	CacheFile string
	Refresh   time.Duration
}

// Config is the fully resolved configuration. Every field is populated when
// Parse returns; defaults are applied for anything the file did not set.
type Config struct {
	UDPBinds        []string
	TCPBinds        []string
	Upstreams       []Upstream
	DomainLists     []DomainList
	NftSetCN        *NftSet
	NftSetForeign   *NftSet
	ChnrouteFile    string
	ChnrouteRefresh time.Duration
	CacheSize       int
	CacheMaxTTL     time.Duration
	UpstreamTimeout time.Duration
	MaxInflight     int
	LogLevel        string
	// QueryLogFile is the named pipe that receives one line per query. Empty
	// disables the feature.
	QueryLogFile string
}

const (
	defaultBind            = "[::]:53"
	defaultChnrouteFile    = "/var/lib/gooddns/china_ip.txt"
	defaultChnrouteRefresh = 24 * time.Hour
	defaultCacheSize       = 4096
	defaultCacheMaxTTL     = 600 * time.Second
	defaultUpstreamTimeout = 2 * time.Second
	defaultMaxInflight     = 256
	defaultLogLevel        = "info"

	// minChnrouteRefresh keeps the APNIC refresh ticker meaningful. A ticker
	// with a sub-second period fires again immediately after each fetch, so a
	// misconfigured interval becomes a continuous polling loop against APNIC.
	minChnrouteRefresh = time.Second

	// maxLimit bounds cache-size and max-inflight. Neither value can be used
	// as given when it is absurd: make(chan struct{}, MaxInt) succeeds because
	// the element is zero-sized, so the in-flight limit silently stops
	// existing, and the LRU accepts any size and then grows until the process
	// is killed. The bound is generous enough that no real deployment meets
	// it, and low enough to catch a typo before it becomes an outage.
	maxLimit = 1 << 20

	// minUpstreamTimeout is the smallest budget the upstream layer can split
	// into a positive UDP attempt (two thirds) and a TCP retry. Integer
	// division makes 1ns round to a zero deadline, which fails every query
	// regardless of upstream health; 2ns is the first value that survives.
	minUpstreamTimeout = 2 * time.Nanosecond
)

// parser accumulates only what the configuration file explicitly set, so that
// defaults can be filled in afterwards without overriding explicit values
// (including explicit zero values such as "cache-size 0").
type parser struct {
	cfg                  Config
	chnrouteFileSet      bool
	chnrouteRefreshSet   bool
	cacheSizeSet         bool
	cacheMaxTTLSet       bool
	upstreamTimeoutSet   bool
	maxInflightSet       bool
	logLevelSet          bool
	domainListRefreshSet []bool
}

// Parse reads a configuration file and returns it with defaults applied.
// It does not perform cross-directive semantic validation; call Validate for
// that.
func Parse(r io.Reader) (*Config, error) {
	p := &parser{}
	sc := bufio.NewScanner(r)

	var buf strings.Builder
	startLine := 0
	lineNo := 0

	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if lineNo == 1 {
			// An editor on Windows may save the file with a UTF-8 BOM. It is not
			// whitespace, so TrimSpace leaves it attached and the first directive
			// reads as an unknown one, failing an otherwise valid file.
			line = strings.TrimPrefix(line, "\ufeff")
		}

		if buf.Len() == 0 {
			startLine = lineNo
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
		}

		// A trailing backslash joins the next physical line into this
		// directive. '#' only starts a comment at the beginning of a line,
		// because nftset values themselves begin with '#'.
		right := strings.TrimRight(line, " \t")
		if strings.HasSuffix(right, "\\") {
			buf.WriteString(strings.TrimSuffix(right, "\\"))
			buf.WriteByte(' ')
			continue
		}

		buf.WriteString(line)
		text := buf.String()
		buf.Reset()
		if err := p.parseLine(text); err != nil {
			return nil, fmt.Errorf("line %d: %w", startLine, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if buf.Len() > 0 {
		return nil, fmt.Errorf("line %d: unexpected end of file after line continuation", startLine)
	}

	p.applyDefaults()
	return &p.cfg, nil
}

func (p *parser) applyDefaults() {
	c := &p.cfg
	if len(c.UDPBinds) == 0 {
		c.UDPBinds = []string{defaultBind}
	}
	if len(c.TCPBinds) == 0 {
		c.TCPBinds = []string{defaultBind}
	}
	if !p.chnrouteFileSet {
		c.ChnrouteFile = defaultChnrouteFile
	}
	if !p.chnrouteRefreshSet {
		c.ChnrouteRefresh = defaultChnrouteRefresh
	}
	if !p.cacheSizeSet {
		c.CacheSize = defaultCacheSize
	}
	if !p.cacheMaxTTLSet {
		c.CacheMaxTTL = defaultCacheMaxTTL
	}
	if !p.upstreamTimeoutSet {
		c.UpstreamTimeout = defaultUpstreamTimeout
	}
	if !p.maxInflightSet {
		c.MaxInflight = defaultMaxInflight
	}
	if !p.logLevelSet {
		c.LogLevel = defaultLogLevel
	}
	for i := range c.DomainLists {
		if c.DomainLists[i].URL != "" {
			if !p.domainListRefreshSet[i] {
				c.DomainLists[i].Refresh = defaultChnrouteRefresh
			}
			if c.DomainLists[i].CacheFile == "" {
				label := string(c.DomainLists[i].Group)
				if c.DomainLists[i].Mixed {
					label = "mixed"
				}
				sum := sha256.Sum256([]byte(label + "\x00" + c.DomainLists[i].URL))
				c.DomainLists[i].CacheFile = filepath.Join(filepath.Dir(c.ChnrouteFile), fmt.Sprintf("domain-list-%s-%x.txt", label, sum[:6]))
			}
		}
	}
}

func (p *parser) parseLine(line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}

	switch fields[0] {
	case "bind":
		return p.parseBind(fields, &p.cfg.UDPBinds)
	case "bind-tcp":
		return p.parseBind(fields, &p.cfg.TCPBinds)
	case "server":
		return p.parseServer(fields)
	case "domain-list":
		return p.parseDomainList(fields)
	case "nftset":
		return p.parseNftSet(fields)
	case "chnroute-file":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		p.cfg.ChnrouteFile = fields[1]
		p.chnrouteFileSet = true
		return nil
	case "chnroute-refresh":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		d, err := time.ParseDuration(fields[1])
		if err != nil {
			return fmt.Errorf("chnroute-refresh: invalid duration %q: %w", fields[1], err)
		}
		if d < minChnrouteRefresh {
			return fmt.Errorf("chnroute-refresh: must be at least %s, got %s", minChnrouteRefresh, d)
		}
		p.cfg.ChnrouteRefresh = d
		p.chnrouteRefreshSet = true
		return nil
	case "cache-size":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			return fmt.Errorf("cache-size: invalid integer %q: %w", fields[1], err)
		}
		if n < 0 {
			return fmt.Errorf("cache-size: must not be negative, got %d", n)
		}
		if n > maxLimit {
			return fmt.Errorf("cache-size: must be at most %d, got %d", maxLimit, n)
		}
		p.cfg.CacheSize = n
		p.cacheSizeSet = true
		return nil
	case "cache-max-ttl":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			return fmt.Errorf("cache-max-ttl: invalid number of seconds %q: %w", fields[1], err)
		}
		if n < 0 {
			return fmt.Errorf("cache-max-ttl: must not be negative, got %d", n)
		}
		// time.Duration is int64 nanoseconds; larger values wrap negative and
		// would silently disable the cache.
		if int64(n) > int64(math.MaxInt64)/int64(time.Second) {
			return fmt.Errorf("cache-max-ttl: %d seconds is too large", n)
		}
		p.cfg.CacheMaxTTL = time.Duration(n) * time.Second
		p.cacheMaxTTLSet = true
		return nil
	case "upstream-timeout":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		d, err := time.ParseDuration(fields[1])
		if err != nil {
			return fmt.Errorf("upstream-timeout: invalid duration %q: %w", fields[1], err)
		}
		if d < minUpstreamTimeout {
			// The upstream splits this budget into a UDP attempt (two
			// thirds) and a TCP retry. At 1ns integer division rounds that
			// share to a zero-length deadline, which fails every query
			// regardless of upstream health, so no usable value is rejected.
			return fmt.Errorf("upstream-timeout: must be at least %s, got %s", minUpstreamTimeout, d)
		}
		p.cfg.UpstreamTimeout = d
		p.upstreamTimeoutSet = true
		return nil
	case "max-inflight":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			return fmt.Errorf("max-inflight: invalid integer %q: %w", fields[1], err)
		}
		if n <= 0 {
			return fmt.Errorf("max-inflight: must be positive, got %d", n)
		}
		if n > maxLimit {
			return fmt.Errorf("max-inflight: must be at most %d, got %d", maxLimit, n)
		}
		p.cfg.MaxInflight = n
		p.maxInflightSet = true
		return nil
	case "log-level":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		switch strings.ToLower(fields[1]) {
		case "debug", "info", "warn", "error":
			p.cfg.LogLevel = strings.ToLower(fields[1])
		default:
			return fmt.Errorf("log-level: want debug, info, warn or error, got %q", fields[1])
		}
		p.logLevelSet = true
		return nil
	case "query-log-file":
		if err := wantArgs(fields, 1); err != nil {
			return err
		}
		// A relative path would be resolved against whatever working directory
		// the service manager happens to use, so the pipe the operator watches
		// and the one the daemon writes need not be the same file. Require an
		// absolute path and say why.
		if !filepath.IsAbs(fields[1]) {
			return fmt.Errorf("query-log-file: path must be absolute, got %q", fields[1])
		}
		p.cfg.QueryLogFile = fields[1]
		return nil
	default:
		return fmt.Errorf("unknown directive %q", fields[0])
	}
}

func (p *parser) parseBind(fields []string, dst *[]string) error {
	if err := wantArgs(fields, 1); err != nil {
		return err
	}
	addr := fields[1]
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s: address %q must be host:port: %w", fields[0], addr, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%s: invalid port %q", fields[0], port)
	}
	for _, existing := range *dst {
		if existing == addr {
			return fmt.Errorf("%s: duplicate address %q", fields[0], addr)
		}
	}
	*dst = append(*dst, addr)
	return nil
}

func (p *parser) parseServer(fields []string) error {
	if len(fields) < 2 {
		return errors.New("server: missing address")
	}
	addr := fields[1]
	if err := validateServerAddr(addr); err != nil {
		return fmt.Errorf("server: %w", err)
	}

	group := GroupForeign
	dropIPv6 := false
	rest := fields[2:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "-group":
			if i+1 >= len(rest) {
				return errors.New("server: -group requires a value")
			}
			g, err := parseGroup(rest[i+1])
			if err != nil {
				return fmt.Errorf("server: %w", err)
			}
			group = g
			i++
		case "-drop-ipv6":
			dropIPv6 = true
		default:
			return fmt.Errorf("server: unexpected argument %q", rest[i])
		}
	}

	p.cfg.Upstreams = append(p.cfg.Upstreams, Upstream{Addr: addr, Group: group, DropIPv6: dropIPv6})
	return nil
}

func (p *parser) parseDomainList(fields []string) error {
	if len(fields) < 3 {
		return errors.New(`domain-list: want "domain-list <cn|foreign|mixed> <path-or-url> [-file <cache-path>] [-refresh <duration>]"`)
	}
	dl := DomainList{}
	if fields[1] == "mixed" {
		dl.Mixed = true
	} else {
		group, err := parseGroup(fields[1])
		if err != nil {
			return fmt.Errorf("domain-list: %w", err)
		}
		dl.Group = group
	}
	target := fields[2]
	if strings.Contains(target, "://") {
		if err := validateHTTPURL(target); err != nil {
			return fmt.Errorf("domain-list: %w", err)
		}
		dl.URL = target
	} else {
		dl.Path = target
	}

	var fileSet, refreshSet bool
	rest := fields[3:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "-file":
			if i+1 >= len(rest) {
				return errors.New("domain-list: -file requires a path")
			}
			if strings.HasPrefix(rest[i+1], "-") {
				return fmt.Errorf("domain-list: -file requires a path, got %q", rest[i+1])
			}
			if dl.URL == "" {
				return errors.New("domain-list: -file is only valid with an http/https URL")
			}
			if fileSet {
				return errors.New("domain-list: duplicate -file argument")
			}
			dl.CacheFile = rest[i+1]
			fileSet = true
			i++
		case "-refresh":
			if i+1 >= len(rest) {
				return errors.New("domain-list: -refresh requires a duration")
			}
			if refreshSet {
				return errors.New("domain-list: duplicate -refresh argument")
			}
			d, err := time.ParseDuration(rest[i+1])
			if err != nil {
				return fmt.Errorf("domain-list: invalid refresh duration %q: %w", rest[i+1], err)
			}
			if d < minChnrouteRefresh {
				return fmt.Errorf("domain-list: refresh must be at least %s, got %s", minChnrouteRefresh, d)
			}
			dl.Refresh = d
			refreshSet = true
			i++
		default:
			return fmt.Errorf("domain-list: unexpected argument %q", rest[i])
		}
	}

	p.cfg.DomainLists = append(p.cfg.DomainLists, dl)
	p.domainListRefreshSet = append(p.domainListRefreshSet, refreshSet)
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("invalid URL %q", raw)
	}
	return nil
}

func (p *parser) parseNftSet(fields []string) error {
	if err := wantArgs(fields, 2); err != nil {
		return err
	}
	group, err := parseGroup(fields[1])
	if err != nil {
		return fmt.Errorf("nftset: %w", err)
	}
	set, err := parseNftSetValue(fields[2])
	if err != nil {
		return fmt.Errorf("nftset: %w", err)
	}
	switch group {
	case GroupCN:
		p.cfg.NftSetCN = set
	case GroupForeign:
		p.cfg.NftSetForeign = set
	}
	return nil
}

// validateServerAddr accepts "IP" or "IP:port" (where IP may be an IPv6
// literal, optionally bracketed when a port is present).
func validateServerAddr(addr string) error {
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if net.ParseIP(host) == nil {
			return fmt.Errorf("invalid IP %q", host)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", port)
		}
		return nil
	}
	if net.ParseIP(addr) == nil {
		return fmt.Errorf("invalid IP %q", addr)
	}
	return nil
}

func parseGroup(s string) (Group, error) {
	switch Group(s) {
	case GroupCN:
		return GroupCN, nil
	case GroupForeign:
		return GroupForeign, nil
	default:
		return "", fmt.Errorf("unknown group %q (want \"cn\" or \"foreign\")", s)
	}
}

// parseNftSetValue parses "#4:inet#table#set" (or "#6:..."). The IP family
// prefix is accepted for either family and dropped; both families are
// accepted because the nftset writer decides which ones it actually writes.
func parseNftSetValue(v string) (*NftSet, error) {
	var rest string
	v6 := false
	switch {
	case strings.HasPrefix(v, "#4:"):
		rest = strings.TrimPrefix(v, "#4:")
	case strings.HasPrefix(v, "#6:"):
		rest = strings.TrimPrefix(v, "#6:")
		v6 = true
	default:
		return nil, fmt.Errorf("value %q must start with \"#4:\" or \"#6:\"", v)
	}
	parts := strings.Split(rest, "#")
	if len(parts) != 3 {
		return nil, fmt.Errorf("value %q must be \"#4:<family>#<table>#<set>\"", v)
	}
	for _, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("value %q has an empty segment", v)
		}
	}
	switch parts[0] {
	case "inet", "ip", "ip6":
	default:
		return nil, fmt.Errorf("value %q has unsupported family %q (want inet, ip or ip6)", v, parts[0])
	}
	return &NftSet{Family: parts[0], Table: parts[1], Set: parts[2], V6: v6}, nil
}

// wantArgs checks that the directive has exactly n arguments after its name.
func wantArgs(fields []string, n int) error {
	if len(fields)-1 != n {
		return fmt.Errorf("%s: want %d argument(s), got %d", fields[0], n, len(fields)-1)
	}
	return nil
}

// Validate performs cross-directive semantic checks: each upstream group must
// have at least one server. Per-directive format errors are reported by Parse.
func (c *Config) Validate() error {
	var cn, foreign int
	for _, u := range c.Upstreams {
		switch u.Group {
		case GroupCN:
			cn++
		case GroupForeign:
			foreign++
		}
	}
	if cn == 0 {
		return errors.New("config: cn group has no upstream servers")
	}
	if foreign == 0 {
		return errors.New("config: foreign group has no upstream servers")
	}
	if c.UpstreamTimeout < minUpstreamTimeout {
		return fmt.Errorf("config: upstream-timeout must be at least %s, got %s", minUpstreamTimeout, c.UpstreamTimeout)
	}
	if c.MaxInflight <= 0 {
		return fmt.Errorf("config: max-inflight must be positive, got %d", c.MaxInflight)
	}
	if c.MaxInflight > maxLimit {
		return fmt.Errorf("config: max-inflight must be at most %d, got %d", maxLimit, c.MaxInflight)
	}
	if c.CacheSize < 0 || c.CacheSize > maxLimit {
		return fmt.Errorf("config: cache-size must be between 0 and %d, got %d", maxLimit, c.CacheSize)
	}
	if c.ChnrouteRefresh < minChnrouteRefresh {
		return fmt.Errorf("config: chnroute-refresh must be at least %s, got %s", minChnrouteRefresh, c.ChnrouteRefresh)
	}
	chnrouteClean := ""
	if c.ChnrouteFile != "" {
		chnrouteClean = filepath.Clean(c.ChnrouteFile)
	}
	queryLogClean := ""
	if c.QueryLogFile != "" {
		queryLogClean = filepath.Clean(c.QueryLogFile)
	}
	seenCache := make(map[string]struct{}, len(c.DomainLists))
	localPaths := make(map[string]struct{}, len(c.DomainLists))
	for i, dl := range c.DomainLists {
		if dl.Mixed {
			if dl.Group != "" {
				return fmt.Errorf("config: domain-list %d: mixed list must not set a group", i)
			}
		} else if _, err := parseGroup(string(dl.Group)); err != nil {
			return fmt.Errorf("config: domain-list %d: %w", i, err)
		}
		hasPath := dl.Path != ""
		hasURL := dl.URL != ""
		if hasPath == hasURL {
			return fmt.Errorf("config: domain-list %d: must specify exactly one of Path or URL", i)
		}
		if hasURL {
			if err := validateHTTPURL(dl.URL); err != nil {
				return fmt.Errorf("config: domain-list %d: %w", i, err)
			}
		} else if dl.CacheFile != "" {
			return fmt.Errorf("config: domain-list %d: CacheFile is only valid with URL", i)
		}
		if dl.Refresh != 0 && dl.Refresh < minChnrouteRefresh {
			return fmt.Errorf("config: domain-list %d: refresh must be at least %s, got %s", i, minChnrouteRefresh, dl.Refresh)
		}
		if hasPath {
			localPaths[filepath.Clean(dl.Path)] = struct{}{}
		}
		if dl.CacheFile != "" {
			clean := filepath.Clean(dl.CacheFile)
			if chnrouteClean != "" && clean == chnrouteClean {
				return fmt.Errorf("config: domain-list %d: cache file %q collides with chnroute-file", i, dl.CacheFile)
			}
			if queryLogClean != "" && clean == queryLogClean {
				return fmt.Errorf("config: domain-list %d: cache file %q collides with query-log-file", i, dl.CacheFile)
			}
			if _, exists := seenCache[clean]; exists {
				return fmt.Errorf("config: domain-list %d: duplicate cache file %q", i, dl.CacheFile)
			}
			seenCache[clean] = struct{}{}
		}
	}
	for i, dl := range c.DomainLists {
		if dl.CacheFile == "" {
			continue
		}
		if _, collides := localPaths[filepath.Clean(dl.CacheFile)]; collides {
			return fmt.Errorf("config: domain-list %d: cache file %q collides with a local domain-list path", i, dl.CacheFile)
		}
	}
	return nil
}
