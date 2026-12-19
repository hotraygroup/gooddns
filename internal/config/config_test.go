package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseFullConfig(t *testing.T) {
	c, err := Parse(strings.NewReader(`
bind [::]:5353
bind 0.0.0.0:5354
bind-tcp [::]:5353
server 223.5.5.5 -group cn
server 119.29.29.29:53 -group cn
server 8.8.8.8 -group foreign
nftset cn #4:inet#gooddns#cn_v4
nftset foreign #4:inet#gooddns#foreign_v4
chnroute-file /tmp/china_ip.txt
chnroute-refresh 12h
cache-size 100
cache-max-ttl 300
upstream-timeout 5s
max-inflight 64
log-level debug
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.UDPBinds) != 2 || c.UDPBinds[0] != "[::]:5353" {
		t.Errorf("UDPBinds = %v", c.UDPBinds)
	}
	if len(c.Upstreams) != 3 {
		t.Fatalf("Upstreams = %d, want 3", len(c.Upstreams))
	}
	if c.Upstreams[0].Addr != "223.5.5.5" || c.Upstreams[0].Group != GroupCN {
		t.Errorf("Upstreams[0] = %+v", c.Upstreams[0])
	}
	if c.Upstreams[1].Addr != "119.29.29.29:53" {
		t.Errorf("Upstreams[1].Addr = %q", c.Upstreams[1].Addr)
	}
	if c.Upstreams[2].Group != GroupForeign {
		t.Errorf("Upstreams[2].Group = %q", c.Upstreams[2].Group)
	}
	if c.NftSetCN == nil || c.NftSetCN.Family != "inet" || c.NftSetCN.Table != "gooddns" || c.NftSetCN.Set != "cn_v4" {
		t.Errorf("NftSetCN = %+v", c.NftSetCN)
	}
	if c.NftSetForeign == nil || c.NftSetForeign.Set != "foreign_v4" {
		t.Errorf("NftSetForeign = %+v", c.NftSetForeign)
	}
	if c.ChnrouteFile != "/tmp/china_ip.txt" {
		t.Errorf("ChnrouteFile = %q", c.ChnrouteFile)
	}
	if c.ChnrouteRefresh.String() != "12h0m0s" {
		t.Errorf("ChnrouteRefresh = %v", c.ChnrouteRefresh)
	}
	if c.CacheSize != 100 || c.CacheMaxTTL.Seconds() != 300 {
		t.Errorf("cache = %d %v", c.CacheSize, c.CacheMaxTTL)
	}
	if c.UpstreamTimeout.Seconds() != 5 {
		t.Errorf("UpstreamTimeout = %v", c.UpstreamTimeout)
	}
	if c.MaxInflight != 64 {
		t.Errorf("MaxInflight = %d, want 64", c.MaxInflight)
	}
	if c.LogLevel != "debug" {
		t.Errorf("LogLevel = %q", c.LogLevel)
	}
}

func TestParseDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader("server 8.8.8.8 -group foreign\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.UDPBinds) != 1 || c.UDPBinds[0] != "[::]:53" {
		t.Errorf("UDPBinds default = %v", c.UDPBinds)
	}
	if c.ChnrouteFile != "/var/lib/gooddns/china_ip.txt" {
		t.Errorf("ChnrouteFile default = %q", c.ChnrouteFile)
	}
	if c.ChnrouteRefresh != 24*time.Hour {
		t.Errorf("ChnrouteRefresh default = %v", c.ChnrouteRefresh)
	}
	if c.CacheSize != 4096 || c.CacheMaxTTL.Seconds() != 600 {
		t.Errorf("cache defaults = %d %v", c.CacheSize, c.CacheMaxTTL)
	}
	if c.UpstreamTimeout.Seconds() != 2 {
		t.Errorf("UpstreamTimeout default = %v", c.UpstreamTimeout)
	}
	if c.MaxInflight != 256 {
		t.Errorf("MaxInflight default = %d, want 256", c.MaxInflight)
	}
	if c.LogLevel != "info" {
		t.Errorf("LogLevel default = %q", c.LogLevel)
	}
}

func TestParseNftSetCombinations(t *testing.T) {
	cases := []struct {
		name        string
		in          string
		wantCN      bool
		wantForeign bool
	}{
		{"both", "nftset cn #4:inet#t#s\nnftset foreign #4:inet#t#f\n", true, true},
		{"only cn", "nftset cn #4:inet#t#s\n", true, false},
		{"only foreign", "nftset foreign #4:inet#t#f\n", false, true},
		{"neither", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse(strings.NewReader(tc.in))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if (c.NftSetCN != nil) != tc.wantCN {
				t.Errorf("NftSetCN present = %v, want %v", c.NftSetCN != nil, tc.wantCN)
			}
			if (c.NftSetForeign != nil) != tc.wantForeign {
				t.Errorf("NftSetForeign present = %v, want %v", c.NftSetForeign != nil, tc.wantForeign)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	cases := []string{
		"nftset cn #4:inet#t\n",               // 缺 set 段
		"nftset cn #4:inet\n",                 // 缺 table#set
		"nftset cn inet#t#s\n",                // 缺 #4: 前缀
		"nftset bogus #4:inet#t#s\n",          // 未知分组
		"server 8.8.8.8 -group bogus\n",       // 未知分组
		"server notanip -group cn\n",          // 非法 IP
		"server 8.8.8.8:notaport -group cn\n", // 非法端口
		"server 8.8.8.8:70000 -group cn\n",    // 端口超出范围
		"server 8.8.8.8:0 -group cn\n",        // 端口 0 不可用
		"server 8.8.8.8: -group cn\n",         // 空端口
		"bogus-directive value\n",             // 未知指令
		"cache-size notanumber\n",             // 非法整数
		"chnroute-refresh notaduration\n",     // 非法时长
		"bind 1.2.3.4\n",                      // bind 缺端口
		"bind-tcp notanaddr\n",                // bind-tcp 非法地址
	}
	for _, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", in)
		}
	}
}

func TestParseAcceptsIPv6ServerWithPort(t *testing.T) {
	c, err := Parse(strings.NewReader("server [2001:4860:4860::8888]:53 -group foreign\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Upstreams) != 1 || c.Upstreams[0].Addr != "[2001:4860:4860::8888]:53" {
		t.Fatalf("Upstreams = %+v", c.Upstreams)
	}
}

func TestParseCommentsAndContinuation(t *testing.T) {
	c, err := Parse(strings.NewReader("# a comment\n\nserver 8.8.8.8 \\\n  -group foreign\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Upstreams) != 1 || c.Upstreams[0].Addr != "8.8.8.8" {
		t.Errorf("continuation failed: %+v", c.Upstreams)
	}
}

func TestValidateRequiresBothGroups(t *testing.T) {
	c, err := Parse(strings.NewReader("server 8.8.8.8 -group foreign\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate should fail: cn group empty")
	}

	c2, _ := Parse(strings.NewReader("server 223.5.5.5 -group cn\n"))
	if err := c2.Validate(); err == nil {
		t.Error("Validate should fail: foreign group empty")
	}

	c3, _ := Parse(strings.NewReader("server 223.5.5.5 -group cn\nserver 8.8.8.8 -group foreign\n"))
	if err := c3.Validate(); err != nil {
		t.Errorf("Validate should pass: %v", err)
	}
}

// upstream-timeout is split into a UDP attempt and a TCP retry, with the UDP
// attempt getting two thirds of the budget. A timeout below 3ns makes that
// split round to a zero-length deadline, so every query fails at the UDP step
// no matter how healthy the upstream is. Such a value can never work, so
// reject it at parse time instead of letting it silently disable resolution.
func TestParseRejectsUpstreamTimeoutBelowUDPBudget(t *testing.T) {
	for _, in := range []string{"upstream-timeout 1ns\n"} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) accepted a timeout with no usable UDP budget", strings.TrimSpace(in))
		}
	}
	for _, in := range []string{"upstream-timeout 2ns\n", "upstream-timeout 3ns\n", "upstream-timeout 1ms\n"} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("Parse(%q) rejected a usable timeout: %v", strings.TrimSpace(in), err)
		}
	}
}

// Validate is a second entry point: main can build a Config without going
// through Parse, so the same floor has to be enforced there.
func TestValidateRejectsUpstreamTimeoutBelowUDPBudget(t *testing.T) {
	c := &Config{
		Upstreams:       []Upstream{{Addr: "223.5.5.5:53", Group: GroupCN}, {Addr: "8.8.8.8:53", Group: GroupForeign}},
		UpstreamTimeout: 1 * time.Nanosecond,
		MaxInflight:     16,
		ChnrouteRefresh: time.Hour,
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate accepted a timeout with no usable UDP budget")
	}
	c.UpstreamTimeout = 2 * time.Nanosecond
	if err := c.Validate(); err != nil {
		t.Errorf("Validate rejected a usable timeout: %v", err)
	}
}

func TestParseExplicitZeroOverridesDefault(t *testing.T) {
	c, err := Parse(strings.NewReader("cache-size 0\ncache-max-ttl 0\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.CacheSize != 0 {
		t.Errorf("CacheSize = %d, want explicit 0 (default 4096 must not win)", c.CacheSize)
	}
	if c.CacheMaxTTL != 0 {
		t.Errorf("CacheMaxTTL = %v, want explicit 0", c.CacheMaxTTL)
	}
}

func TestParseRejectsInvalidRuntimeValues(t *testing.T) {
	cases := []string{
		"upstream-timeout 0s\n",
		"upstream-timeout -1s\n",
		"max-inflight 0\n",
		"max-inflight -1\n",
		"chnroute-refresh 0s\n",
		"chnroute-refresh -1h\n",
		"log-level verbose\n",
		"bind 127.0.0.1:0\n",
		"bind 127.0.0.1:65536\n",
		"bind 127.0.0.1:notaport\n",
		"bind 127.0.0.1:53\nbind 127.0.0.1:53\n",
		"cache-max-ttl 9223372037\n",
		"nftset cn #4:bridge#t#s\n",
	}
	for _, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", strings.TrimSpace(in))
		}
	}
}

func TestParseCRLFFile(t *testing.T) {
	c, err := Parse(strings.NewReader("server 8.8.8.8 \\\r\n  -group foreign\r\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Upstreams) != 1 || c.Upstreams[0].Group != GroupForeign {
		t.Errorf("CRLF continuation failed: %+v", c.Upstreams)
	}
}

func TestParseNftSetIPv6PrefixAccepted(t *testing.T) {
	c, err := Parse(strings.NewReader("nftset cn #6:ip6#t#s6\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.NftSetCN == nil || c.NftSetCN.Family != "ip6" || c.NftSetCN.Table != "t" || c.NftSetCN.Set != "s6" {
		t.Errorf("NftSetCN = %+v", c.NftSetCN)
	}
}

func TestParseServerDefaultsToForeignGroup(t *testing.T) {
	c, err := Parse(strings.NewReader("server 8.8.8.8\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Upstreams) != 1 || c.Upstreams[0].Group != GroupForeign {
		t.Errorf("default group = %+v, want foreign", c.Upstreams)
	}
}

func TestParseNftSetRemembersV6Marker(t *testing.T) {
	c, err := Parse(strings.NewReader("nftset cn #6:inet#t#s\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.NftSetCN == nil || !c.NftSetCN.V6 || c.NftSetCN.Family != "inet" {
		t.Fatalf("NftSetCN = %+v, want V6 marker preserved", c.NftSetCN)
	}
}

// max-inflight and cache-size become a channel capacity and an LRU size. An
// absurd value does not fail fast: make(chan struct{}, MaxInt) succeeds
// because the element is zero-sized, so the limit silently stops existing, and
// the LRU accepts the size and grows until the process is killed. Reject values
// above what a resolver can plausibly serve.
func TestParseRejectsAbsurdLimits(t *testing.T) {
	for _, in := range []string{
		"max-inflight 9223372036854775807\n",
		"max-inflight 100000000\n",
		"cache-size 9223372036854775807\n",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) accepted an unserviceable limit", strings.TrimSpace(in))
		}
	}
	// Values a real deployment uses must still parse.
	for _, in := range []string{"max-inflight 1\n", "max-inflight 65535\n", "cache-size 1048576\n"} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("Parse(%q) rejected a usable value: %v", strings.TrimSpace(in), err)
		}
	}
}

// A tiny refresh interval makes the ticker fire continuously: each fetch or
// failure is followed immediately by another tick. Minimum is one second —
// below that, refreshing is indistinguishable from a tight polling loop.
func TestParseRejectsSubSecondRefreshInterval(t *testing.T) {
	if _, err := Parse(strings.NewReader("chnroute-refresh 1ms\n")); err == nil {
		t.Error("Parse accepted a 1ms APNIC refresh interval")
	}
	if _, err := Parse(strings.NewReader("chnroute-refresh 1s\n")); err != nil {
		t.Errorf("Parse rejected a 1s refresh interval: %v", err)
	}
}

// An editor on Windows may save a config with a UTF-8 BOM. It is not
// whitespace, so TrimSpace left it attached and the first directive read as
// unknown — an otherwise valid file failing on its first line. Cheap to accept,
// confusing to debug without the fix.
func TestParseAcceptsAUTF8BOM(t *testing.T) {
	base := "bind 127.0.0.1:5353\nserver 1.1.1.1 -group cn\nserver 8.8.8.8 -group foreign\n"
	for name, input := range map[string]string{
		"with a BOM":   "\xef\xbb\xbf" + base,
		"without one":  base,
		"BOM and CRLF": "\xef\xbb\xbf" + strings.ReplaceAll(base, "\n", "\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(input))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(cfg.Upstreams) != 2 {
				t.Fatalf("upstreams = %d, want 2", len(cfg.Upstreams))
			}
		})
	}
}

func TestParseServerDropIPv6(t *testing.T) {
	c, err := Parse(strings.NewReader(`
server 223.5.5.5 -group cn
server 8.8.8.8 -group foreign -drop-ipv6
server 1.1.1.1 -drop-ipv6 -group foreign
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []struct {
		addr string
		drop bool
	}{{"223.5.5.5", false}, {"8.8.8.8", true}, {"1.1.1.1", true}}
	if len(c.Upstreams) != len(want) {
		t.Fatalf("Upstreams = %d, want %d", len(c.Upstreams), len(want))
	}
	for i, w := range want {
		if c.Upstreams[i].Addr != w.addr || c.Upstreams[i].DropIPv6 != w.drop {
			t.Errorf("Upstreams[%d] = %+v, want addr %q drop %v", i, c.Upstreams[i], w.addr, w.drop)
		}
	}
}

func TestParseServerRejectsUnknownOption(t *testing.T) {
	for _, in := range []string{
		"server 8.8.8.8 -drop-ip6\n",        // typo: must not be silently ignored
		"server 8.8.8.8 -drop-ipv6=yes\n",   // the flag is a bare switch
		"server 8.8.8.8 -drop-ipv6 maybe\n", // a stray value after the switch
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected an error, got nil", in)
		}
	}
}

func TestParseRejectsTheRemovedGlobalDropIPv6Directive(t *testing.T) {
	// The directive is gone, not deprecated. Ignoring it would leave an
	// operator believing IPv6 is dropped while every AAAA is passed through.
	_, err := Parse(strings.NewReader("drop-ipv6 yes\n"))
	if err == nil {
		t.Fatal("the removed global drop-ipv6 directive was accepted")
	}
	if !strings.Contains(err.Error(), "unknown directive") {
		t.Fatalf("error = %v, want it to name the directive as unknown", err)
	}
}

func TestParseQueryLogFile(t *testing.T) {
	c, err := Parse(strings.NewReader("query-log-file /run/gooddns/query.fifo\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.QueryLogFile != "/run/gooddns/query.fifo" {
		t.Fatalf("QueryLogFile = %q", c.QueryLogFile)
	}
}

func TestQueryLogFileIsDisabledByDefault(t *testing.T) {
	c, err := Parse(strings.NewReader("server 8.8.8.8 -group foreign\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.QueryLogFile != "" {
		t.Fatalf("QueryLogFile = %q, want empty (disabled)", c.QueryLogFile)
	}
}

func TestQueryLogFileRejectsARelativePath(t *testing.T) {
	// A relative path resolves against whatever working directory the service
	// manager happens to use, so the pipe the operator watches and the one the
	// daemon writes need not be the same file.
	_, err := Parse(strings.NewReader("query-log-file query.fifo\n"))
	if err == nil {
		t.Fatal("a relative path was accepted")
	}
	if !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("error = %v, want it to say the path must be absolute", err)
	}
}

func TestQueryLogFileRequiresExactlyOneArgument(t *testing.T) {
	for _, in := range []string{"query-log-file\n", "query-log-file /a /b\n"} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected an error", in)
		}
	}
}

func TestParseDomainListLocalAndRemote(t *testing.T) {
	c, err := Parse(strings.NewReader(`
chnroute-file /var/cache/gooddns/china_ip.txt
domain-list cn /etc/gooddns/direct.txt
domain-list cn /etc/gooddns/direct-watch.txt -refresh 10m
domain-list foreign https://example.com/gfw.txt
domain-list foreign https://example.com/proxy.txt -file /var/cache/gooddns/proxy.txt -refresh 6h
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.DomainLists) != 4 {
		t.Fatalf("DomainLists = %d, want 4", len(c.DomainLists))
	}

	localStatic := c.DomainLists[0]
	if localStatic.Group != GroupCN || localStatic.Path != "/etc/gooddns/direct.txt" || localStatic.URL != "" || localStatic.CacheFile != "" || localStatic.Refresh != 0 {
		t.Errorf("localStatic = %+v", localStatic)
	}

	localWatch := c.DomainLists[1]
	if localWatch.Group != GroupCN || localWatch.Path != "/etc/gooddns/direct-watch.txt" || localWatch.Refresh != 10*time.Minute {
		t.Errorf("localWatch = %+v", localWatch)
	}

	remoteDefault := c.DomainLists[2]
	if remoteDefault.Group != GroupForeign || remoteDefault.URL != "https://example.com/gfw.txt" || remoteDefault.Refresh != defaultChnrouteRefresh {
		t.Errorf("remoteDefault = %+v", remoteDefault)
	}
	if filepath.Dir(remoteDefault.CacheFile) != "/var/cache/gooddns" || !strings.HasPrefix(filepath.Base(remoteDefault.CacheFile), "domain-list-foreign-") {
		t.Errorf("remoteDefault.CacheFile = %q, want under /var/cache/gooddns", remoteDefault.CacheFile)
	}

	remoteCustom := c.DomainLists[3]
	if remoteCustom.Group != GroupForeign || remoteCustom.CacheFile != "/var/cache/gooddns/proxy.txt" || remoteCustom.Refresh != 6*time.Hour {
		t.Errorf("remoteCustom = %+v", remoteCustom)
	}
}

func TestParseDomainListMixed(t *testing.T) {
	c, err := Parse(strings.NewReader(`
chnroute-file /var/cache/gooddns/china_ip.txt
domain-list mixed /etc/gooddns/custom.txt
domain-list mixed /etc/gooddns/custom-watch.txt -refresh 10m
domain-list mixed https://example.com/custom.txt
domain-list mixed https://example.com/custom2.txt -file /var/cache/gooddns/custom2.txt -refresh 6h
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.DomainLists) != 4 {
		t.Fatalf("DomainLists = %d, want 4", len(c.DomainLists))
	}
	localStatic := c.DomainLists[0]
	if !localStatic.Mixed || localStatic.Group != "" || localStatic.Path != "/etc/gooddns/custom.txt" || localStatic.URL != "" || localStatic.CacheFile != "" || localStatic.Refresh != 0 {
		t.Errorf("localStatic = %+v", localStatic)
	}
	localWatch := c.DomainLists[1]
	if !localWatch.Mixed || localWatch.Group != "" || localWatch.Path != "/etc/gooddns/custom-watch.txt" || localWatch.Refresh != 10*time.Minute {
		t.Errorf("localWatch = %+v", localWatch)
	}
	remoteDefault := c.DomainLists[2]
	if !remoteDefault.Mixed || remoteDefault.URL != "https://example.com/custom.txt" || remoteDefault.Refresh != defaultChnrouteRefresh {
		t.Errorf("remoteDefault = %+v", remoteDefault)
	}
	if filepath.Dir(remoteDefault.CacheFile) != "/var/cache/gooddns" || !strings.HasPrefix(filepath.Base(remoteDefault.CacheFile), "domain-list-mixed-") {
		t.Errorf("remoteDefault.CacheFile = %q, want domain-list-mixed-* under /var/cache/gooddns", remoteDefault.CacheFile)
	}
	remoteCustom := c.DomainLists[3]
	if !remoteCustom.Mixed || remoteCustom.CacheFile != "/var/cache/gooddns/custom2.txt" || remoteCustom.Refresh != 6*time.Hour {
		t.Errorf("remoteCustom = %+v", remoteCustom)
	}
}

func TestParseDomainListMixedRejectsInvalidSyntax(t *testing.T) {
	cases := []string{
		"domain-list mixed\n",
		"domain-list mixed /etc/gooddns/custom.txt -file /var/lib/gooddns/cache.txt\n",
		"domain-list mixed ftp://example.com/custom.txt\n",
		"domain-list mixed file:///etc/passwd\n",
		"domain-list mixed https://example.com/custom.txt -refresh 500ms\n",
		"domain-list mixed https://example.com/custom.txt -refresh 1m -refresh 2m\n",
		"domain-list mixed https://example.com/custom.txt -bogus\n",
	}
	for _, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", strings.TrimSpace(in))
		}
	}
}

func TestValidateDomainListMixed(t *testing.T) {
	base := func(lists []DomainList) *Config {
		return &Config{
			Upstreams: []Upstream{
				{Addr: "223.5.5.5:53", Group: GroupCN},
				{Addr: "8.8.8.8:53", Group: GroupForeign},
			},
			ChnrouteFile:    "/var/lib/gooddns/china_ip.txt",
			ChnrouteRefresh: time.Hour,
			UpstreamTimeout: time.Second,
			MaxInflight:     16,
			DomainLists:     lists,
		}
	}
	if err := base([]DomainList{{Mixed: true, Path: "/etc/gooddns/custom.txt"}}).Validate(); err != nil {
		t.Errorf("Validate rejected a valid mixed local list: %v", err)
	}
	if err := base([]DomainList{{Mixed: true, URL: "https://example.com/custom.txt"}}).Validate(); err != nil {
		t.Errorf("Validate rejected a valid mixed remote list: %v", err)
	}
	if err := base([]DomainList{{Mixed: true, Group: GroupCN, Path: "/etc/gooddns/custom.txt"}}).Validate(); err == nil {
		t.Error("Validate accepted mixed list with a fixed Group")
	}
}

func TestParseDomainListRejectsInvalidSyntax(t *testing.T) {
	cases := []string{
		"domain-list\n",
		"domain-list foreign\n",
		"domain-list unknown /etc/gooddns/list.txt\n",
		"domain-list cn /etc/gooddns/list.txt -file /var/lib/gooddns/cache.txt\n",
		"domain-list foreign ftp://example.com/gfw.txt\n",
		"domain-list foreign file:///etc/passwd\n",
		"domain-list foreign https:///missing-host.txt\n",
		"domain-list foreign https://:443/gfw.txt\n",
		"domain-list foreign https://example.com/gfw.txt -file\n",
		"domain-list foreign https://example.com/gfw.txt -file -refresh 1h\n",
		"domain-list foreign https://example.com/gfw.txt -file /a -file /b\n",
		"domain-list foreign https://example.com/gfw.txt -refresh\n",
		"domain-list foreign https://example.com/gfw.txt -refresh 500ms\n",
		"domain-list foreign https://example.com/gfw.txt -refresh 1m -refresh 2m\n",
		"domain-list foreign https://example.com/gfw.txt -bogus\n",
	}
	for _, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", strings.TrimSpace(in))
		}
	}
}

func TestValidateDomainLists(t *testing.T) {
	base := func(lists []DomainList) *Config {
		return &Config{
			Upstreams: []Upstream{
				{Addr: "223.5.5.5:53", Group: GroupCN},
				{Addr: "8.8.8.8:53", Group: GroupForeign},
			},
			ChnrouteFile:    "/var/lib/gooddns/china_ip.txt",
			ChnrouteRefresh: time.Hour,
			UpstreamTimeout: time.Second,
			MaxInflight:     16,
			DomainLists:     lists,
		}
	}

	// Duplicate cache files between two remote lists.
	dupCfg := base([]DomainList{
		{Group: GroupForeign, URL: "https://a.example/list.txt", CacheFile: "/var/lib/gooddns/shared.txt"},
		{Group: GroupCN, URL: "https://b.example/list.txt", CacheFile: "/var/lib/gooddns/../gooddns/shared.txt"},
	})
	if err := dupCfg.Validate(); err == nil {
		t.Error("Validate accepted duplicate cache paths")
	}

	// Remote cache file colliding with chnroute-file.
	chnCollide := base([]DomainList{
		{Group: GroupForeign, URL: "https://a.example/list.txt", CacheFile: "/var/lib/gooddns/china_ip.txt"},
	})
	if err := chnCollide.Validate(); err == nil {
		t.Error("Validate accepted cache path colliding with chnroute-file")
	}

	// Remote cache file colliding with query-log-file.
	logCollide := base([]DomainList{
		{Group: GroupForeign, URL: "https://a.example/list.txt", CacheFile: "/run/gooddns/query.fifo"},
	})
	logCollide.QueryLogFile = "/run/gooddns/query.fifo"
	if err := logCollide.Validate(); err == nil {
		t.Error("Validate accepted cache path colliding with query-log-file")
	}

	// Remote cache file colliding with local domain-list path (even when remote comes first).
	localCollide := base([]DomainList{
		{Group: GroupForeign, URL: "https://a.example/list.txt", CacheFile: "/etc/gooddns/custom.txt"},
		{Group: GroupCN, Path: "/etc/gooddns/custom.txt"},
	})
	if err := localCollide.Validate(); err == nil {
		t.Error("Validate accepted cache path colliding with local domain-list path")
	}

	// Invalid programmatic DomainList entries.
	badEntries := [][]DomainList{
		{{Group: Group("other"), Path: "/etc/gooddns/a.txt"}},
		{{Group: GroupCN}},
		{{Group: GroupCN, Path: "/etc/gooddns/a.txt", URL: "https://a.example/list.txt"}},
		{{Group: GroupCN, URL: "ftp://a.example/list.txt"}},
		{{Group: GroupCN, Path: "/etc/gooddns/a.txt", CacheFile: "/var/lib/gooddns/cache.txt"}},
		{{Group: GroupCN, Path: "/etc/gooddns/a.txt", Refresh: 100 * time.Millisecond}},
	}
	for i, lists := range badEntries {
		if err := base(lists).Validate(); err == nil {
			t.Errorf("case %d: Validate accepted invalid DomainLists %+v", i, lists)
		}
	}

	// Valid programmatic DomainLists pass.
	validCfg := base([]DomainList{
		{Group: GroupCN, Path: "/etc/gooddns/direct.txt"},
		{Group: GroupForeign, URL: "https://a.example/gfw.txt", CacheFile: "/var/lib/gooddns/gfw.txt", Refresh: time.Minute},
	})
	if err := validCfg.Validate(); err != nil {
		t.Errorf("Validate rejected valid config: %v", err)
	}
}
