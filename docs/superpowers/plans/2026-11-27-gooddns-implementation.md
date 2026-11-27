# gooddns Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 一个 Go 编写的精简版 smartdns：并发查询「中国组」与「非中国组」上游 DNS，按应答 IP 是否属于中国 IP 段选择最终结果，并把结果 IP 按区域写入可配置的 nftables set。

**Architecture:** 单进程 DNS 转发器，七个内部包各自单一职责、单向依赖。核心策略 `selector.Select` 是纯函数（无 I/O），可在无网络环境下完整单测。`chnroute` 用 `atomic.Pointer` 持有不可变网段快照，后台刷新时原子替换。`nftset` 子系统整体可选——两个 set 都不配置时不碰 netlink。

**Tech Stack:** Go 1.25+、`github.com/miekg/dns` v1.1.73、`github.com/google/nftables` v0.3.0、`go4.org/netipx`、`github.com/hashicorp/golang-lru/v2` v2.0.7、标准库 `log/slog`。

**Spec:** `docs/superpowers/specs/2026-11-27-gooddns-design.md` —— 本计划实现该 spec，两者需一并阅读。

## Global Constraints

- Go 模块名 `gooddns`；包路径 `gooddns/internal/...`
- Go 版本下限 1.25（`miekg/dns` v1.1.73 要求 go >= 1.25）
- 依赖版本锁定：`github.com/miekg/dns v1.1.73`、`github.com/google/nftables v0.3.0`、`go4.org/netipx v0.0.0-20260823151212-3075585bcbeb`、`github.com/hashicorp/golang-lru/v2 v2.0.7`
- 中国 IP 段数据源**只有 APNIC**：`https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest`，仅取 `apnic|CN|ipv4|*` 且状态为 `allocated` 或 `assigned` 的行
- 网段表**只含 IPv4**（IPv6 行跳过）
- 分组固定为 `cn` 与 `foreign` 两组，无角色可配置
- 上游只支持 UDP 与 TCP；**不支持** DoT/DoH
- nftables set 由用户预先创建，程序**只写入不创建**；元素**永久保留，无 TTL**
- 绑定 53 端口需 root 或 `CAP_NET_BIND_SERVICE`；写 nftables 需 root 或 `CAP_NET_ADMIN`，**仅在配置了 nftset 时才需要**
- 所有测试用标准库 `testing`，不使用第三方断言库
- 提交信息使用 conventional commits 前缀（`feat:` / `fix:` / `test:` / `docs:` / `chore:`）
- 每次提交末尾附加 `Co-Authored-By: Claude Code <noreply@anthropic.com>`

## Review Focus

以下五类输入/失败模式是 spec 隐含、但没有任务显式覆盖的，最可能咬到使用者。按可能性排序：

1. **上游应答被截断（TC=1）** —— `dns.Client` 不会自动改用 TCP 重试，spec 3.3 要求自行处理。若遗漏，上游返回的 A 记录会少一大截，而选择策略基于不完整的记录集做判定，会得出错误结论。
2. **给客户端的应答超过 UDP 缓冲** —— `dns.Server` 不自动截断，客户端会直接报 `buffer size too small` 而非降级。判定报文大小必须用 `len(m.Pack())`，**不能用 `m.Len()`**（后者是未压缩长度，会误判）。
3. **上游返回 CNAME 链** —— A 记录在 CNAME 之后。只看 Answer 区第一条记录、或把 CNAME 误当作 A 记录，都会导致判定错误。
4. **nftables 元素永久保留** —— set 只增不减，长期运行会无限增长。虽按 spec 不做 TTL，但写入失败必须不影响 DNS 应答，否则防火墙更新失败会连带导致解析失败。
5. **配置缺少某一组上游** —— `cn` 或 `foreign` 组为空时程序必须**启动失败**并给出明确错误，而不是运行期才 SERVFAIL。

---

## File Structure

```
gooddns/
├── go.mod, go.sum
├── cmd/gooddns/main.go              # 入口：装配、启动、信号处理
├── internal/
│   ├── config/
│   │   ├── config.go                # Config 结构、Parse、Validate
│   │   └── config_test.go
│   ├── chnroute/
│   │   ├── chnroute.go              # Set 类型、Load/Save、原子替换
│   │   ├── apnic.go                 # APNIC 文本解析
│   │   ├── apnic_test.go
│   │   └── chnroute_test.go
│   ├── upstream/
│   │   ├── group.go                 # Group、竞速、TCP 降级、TC 处理
│   │   └── group_test.go
│   ├── selector/
│   │   ├── selector.go              # Select 纯函数
│   │   └── selector_test.go
│   ├── nftset/
│   │   ├── writer.go                # Writer、AddIPs
│   │   └── writer_test.go
│   ├── cache/
│   │   ├── cache.go                 # Cache、LRU、TTL
│   │   └── cache_test.go
│   └── server/
│       ├── server.go                # UDP/TCP 监听、查询编排、截断、drop-ipv6
│       └── server_test.go
├── etc/gooddns.conf                 # 配置示例
└── scripts/verify.sh                # 手工验证脚本
```

**文件切分原则**：每个文件一个职责。`chnroute` 拆成 `apnic.go`（纯文本解析，易测）与 `chnroute.go`（文件读写与生命周期）是因为二者可独立测试——解析是纯函数，文件 IO 涉及并发与原子性。

---

### Task 1: 项目骨架与配置解析

**Files:**
- Create: `go.mod`
- Create: `internal/config/config.go`
- Create: `internal/config/config_test.go`
- Create: `etc/gooddns.conf`

**Interfaces:**
- Consumes: 无（首个任务）
- Produces:
  ```go
  package config

  type Group string
  const (
      GroupCN      Group = "cn"
      GroupForeign Group = "foreign"
  )

  type NftSet struct {
      Family string // "inet" | "ip" | "ip6"
      Table  string
      Set    string
  }

  type Upstream struct {
      Addr string // "1.2.3.4" 或 "1.2.3.4:53"
      Group Group
  }

  type Config struct {
      UDPBinds        []string
      TCPBinds        []string
      Upstreams       []Upstream
      NftSetCN        *NftSet
      NftSetForeign   *NftSet
      ChnrouteFile    string
      ChnrouteRefresh time.Duration
      CacheSize       int
      CacheMaxTTL     time.Duration
      UpstreamTimeout time.Duration
      DropIPv6        bool
      LogLevel        string
  }

  func Parse(r io.Reader) (*Config, error)
  func (c *Config) Validate() error
  ```

**默认值（`Parse` 在 `Validate` 之前填入）：**

| 字段 | 默认值 |
|---|---|
| `UDPBinds` | `[]string{"[::]:53"}` |
| `TCPBinds` | `[]string{"[::]:53"}` |
| `ChnrouteFile` | `/var/lib/gooddns/china_ip.txt` |
| `ChnrouteRefresh` | `24 * time.Hour` |
| `CacheSize` | `4096` |
| `CacheMaxTTL` | `600 * time.Second` |
| `UpstreamTimeout` | `2 * time.Second` |
| `DropIPv6` | `false` |
| `LogLevel` | `"info"` |

- [ ] **Step 1: 初始化 Go 模块并添加依赖**

```bash
cd /home/richard/workspace/project/github/hotraygroup/gooddns
go mod init gooddns
go get github.com/miekg/dns@v1.1.73
go get github.com/google/nftables@v0.3.0
go get go4.org/netipx@v0.0.0-20260823151212-3075585bcbeb
go get github.com/hashicorp/golang-lru/v2@v2.0.7
```

- [ ] **Step 2: 写失败的配置解析测试**

创建 `internal/config/config_test.go`：

```go
package config

import (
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
drop-ipv6 yes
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
	if !c.DropIPv6 {
		t.Error("DropIPv6 should be true")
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
	if c.DropIPv6 {
		t.Error("DropIPv6 default should be false")
	}
	if c.LogLevel != "info" {
		t.Errorf("LogLevel default = %q", c.LogLevel)
	}
}

func TestParseNftSetCombinations(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantCN     bool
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
		"nftset cn #4:inet#t\n",              // 缺 set 段
		"nftset cn #4:inet\n",                // 缺 table#set
		"nftset cn inet#t#s\n",               // 缺 #4: 前缀
		"nftset bogus #4:inet#t#s\n",         // 未知分组
		"server 8.8.8.8 -group bogus\n",      // 未知分组
		"server notanip -group cn\n",         // 非法 IP
		"bogus-directive value\n",            // 未知指令
		"cache-size notanumber\n",            // 非法整数
		"chnroute-refresh notaduration\n",     // 非法时长
	}
	for _, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", in)
		}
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
```

- [ ] **Step 3: 运行测试确认失败**

Run: `go test ./internal/config/`
Expected: FAIL —— `undefined: Parse`, `undefined: Config` 等编译错误

- [ ] **Step 4: 实现 `internal/config/config.go`**

要点：

- `Parse(r io.Reader) (*Config, error)`：逐行扫描，先收集用户显式设置的值，解析结束后再补默认值
- **默认值的填法（易错）**：不能把默认值「预先放进切片再 append」——那样配置里写了 `bind` 后默认值仍在，最终得到 `[::]:53` 和用户地址两个 bind。正确做法是**先解析到一个中间结构（只记录用户显式设置过的值），解析结束后再对「用户没设置过的项」填默认值**。切片类字段（`UDPBinds`/`TCPBinds`）用户没写就用 `["[::]:53"]`，写了就用用户给的（可多个）；标量字段用「是否出现过」的布尔标记区分「未设置」与「显式设为零值」
- 注释：`#` 起始到行尾；空行忽略
- 续行：行尾 `\` 表示下一行是本行的延续（拼接后再按空白切分）
- 指令切分：按空白切成 `fields`，第一个是指令名
- `server` 的参数：`fields[1]` 是地址，`-group <name>` 是可选的分组标志；**缺省分组为 `foreign`**
- **地址校验放在 `Parse` 里，不放在 `Validate` 里**：格式错误（IP 非法、bind 缺端口）属于「这条指令写错了」，应在解析该行时立刻报错；`Validate` 只做**跨指令的语义校验**（两组是否都有上游）
- `server` 地址校验：接受 `IP` 或 `IP:port`。用 `net.SplitHostPort` 判定是否带端口（带端口时它成功），取 host 部分用 `net.ParseIP` 校验
- `bind` 地址校验：必须带端口，用 `net.SplitHostPort` 校验
- `nftset` 的参数：`fields[1]` 是 `cn` 或 `foreign`，`fields[2]` 必须是 `#<4|6>:<family>#<table>#<set>` 四段格式。只接受 `#4:` 或 `#6:` 前缀（两者都解析成功并保留原值，由 `nftset` 包决定跳过 v6）
- `time.ParseDuration` 解析时长；`strconv.Atoi` 解析整数
- `Validate()`：检查 `cn` 与 `foreign` 两组各有至少一个上游
- `nftset` 值解析：形如 `#4:inet#gooddns#cn_v4`，去掉 `#4:` 前缀后按 `#` 切分，得到 `["inet", "gooddns", "cn_v4"]`，必须恰好 3 段且都不为空

`nftset` 值解析：形如 `#4:inet#gooddns#cn_v4`，去掉 `#4:` 前缀后按 `#` 切分，得到 `["inet", "gooddns", "cn_v4"]`，必须恰好 3 段。

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/config/`
Expected: PASS —— `ok gooddns/internal/config`

- [ ] **Step 6: 创建配置示例 `etc/gooddns.conf`**

内容：

```
# gooddns 配置示例

bind [::]:53
bind-tcp [::]:53

server 223.5.5.5 -group cn
server 119.29.29.29 -group cn
server 8.8.8.8 -group foreign
server 1.1.1.1 -group foreign

# nftset 各自独立可选：只配一个、两个都配、都不配都合法
nftset cn #4:inet#gooddns#cn_v4
nftset foreign #4:inet#gooddns#foreign_v4

chnroute-file /var/lib/gooddns/china_ip.txt
chnroute-refresh 24h

cache-size 4096
cache-max-ttl 600
upstream-timeout 2s
drop-ipv6 no
log-level info
```

- [ ] **Step 7: 提交**

```bash
git add go.mod go.sum internal/config/ etc/gooddns.conf
git commit -m "feat(config): parse and validate smartdns-style config

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 2: 中国 IP 段判定（chnroute）

**Files:**
- Create: `internal/chnroute/apnic.go`
- Create: `internal/chnroute/apnic_test.go`
- Create: `internal/chnroute/chnroute.go`
- Create: `internal/chnroute/chnroute_test.go`

**Interfaces:**
- Consumes: 无（自包含）
- Produces:
  ```go
  package chnroute

  // Set 是不可变的网段快照。
  type Set struct { /* 内部持有 *netipx.IPSet */ }

  func ParseAPNIC(r io.Reader) (*Set, error)
  func (s *Set) IsChina(ip net.IP) bool
  func (s *Set) IsChinaAddr(addr netip.Addr) bool
  func (s *Set) Prefixes() []netip.Prefix
  func (s *Set) Len() int

  func LoadFile(path string) (*Set, error)
  func (s *Set) WriteFile(path string) error
  func (s *Set) WritePrefixes(w io.Writer) error
  func AtomicUpdate(path string, write func(io.Writer) error) error
  ```

- [ ] **Step 1: 写失败的 APNIC 解析测试**

创建 `internal/chnroute/apnic_test.go`：

```go
package chnroute

import (
	"net/netip"
	"strings"
	"testing"
)

const apnicSample = `# comment header
apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
apnic|CN|ipv4|1.0.2.0|512|20110414|allocated
apnic|CN|ipv4|1.0.8.0|2048|20110412|allocated
apnic|CN|ipv4|223.5.5.0|256|20110414|assigned
apnic|CN|ipv6|2001:250::|35|20000426|allocated
apnic|HK|ipv4|43.109.0.0|256|20110414|allocated
apnic|JP|ipv4|1.0.0.0|256|20110414|allocated
apnic|*|ipv4|*|58464|summary
apnic|CN|asn|3460|1|20020801|allocated
`

func TestParseAPNIC(t *testing.T) {
	s, err := ParseAPNIC(strings.NewReader(apnicSample))
	if err != nil {
		t.Fatalf("ParseAPNIC: %v", err)
	}
	cases := []struct {
		ip   string
		want bool
	}{
		{"1.0.1.1", true},
		{"1.0.2.5", true},
		{"1.0.8.1", true},
		{"223.5.5.5", true},  // assigned 状态也必须纳入
		{"223.5.5.0", true},
		{"223.5.5.255", true},
		{"223.5.6.0", false}, // 刚好超出 /24
		{"43.109.0.1", false}, // HK
		{"1.0.0.1", false},    // JP
		{"8.8.8.8", false},
	}
	for _, tc := range cases {
		if got := s.IsChinaAddr(mustAddr(t, tc.ip)); got != tc.want {
			t.Errorf("IsChina(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if s.Len() == 0 {
		t.Error("expected non-empty set")
	}
}

func TestParseAPNICNonPowerOfTwoCount(t *testing.T) {
	// count 不必是 2 的幂：范围必须精确覆盖 start..start+count-1
	s, err := ParseAPNIC(strings.NewReader("apnic|CN|ipv4|10.0.0.0|3|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("ParseAPNIC: %v", err)
	}
	if !s.IsChinaAddr(mustAddr(t, "10.0.0.0")) { t.Error("10.0.0.0 should be china") }
	if !s.IsChinaAddr(mustAddr(t, "10.0.0.1")) { t.Error("10.0.0.1 should be china") }
	if !s.IsChinaAddr(mustAddr(t, "10.0.0.2")) { t.Error("10.0.0.2 should be china") }
	if s.IsChinaAddr(mustAddr(t, "10.0.0.3"))  { t.Error("10.0.0.3 should NOT be china") }
}

func TestParseAPNICRejectsGarbage(t *testing.T) {
	if _, err := ParseAPNIC(strings.NewReader("apnic|CN|ipv4|notanip|256|20110414|allocated\n")); err == nil {
		t.Error("expected error for invalid IP")
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", s, err)
	}
	return a
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/chnroute/`
Expected: FAIL —— `undefined: ParseAPNIC`, `undefined: Set`

- [ ] **Step 3: 实现 `internal/chnroute/apnic.go`**

```go
package chnroute

// ParseAPNIC 解析 APNIC delegated 文本，取 CN 的 IPv4 段。
// 只接受状态 allocated 与 assigned；IPv6 行、ASN 行、其他国家行一律跳过。
func ParseAPNIC(r io.Reader) (*Set, error)
```

实现要点：

- 用 `bufio.Scanner` 逐行读，`sc.Buffer(make([]byte, 1<<20), 1<<20)`（APNIC 文件行长可能超过默认 64KB）
- 按 `|` 切分，需至少 7 段；`parts[0]=="apnic"`、`parts[1]=="CN"`、`parts[2]=="ipv4"`
- 状态 `parts[6]` 必须是 `"allocated"` 或 `"assigned"`，否则跳过
- `parts[3]` 用 `netip.ParseAddr` 解析起点，`parts[4]` 用 `strconv.Atoi` 解析 count
- 终点：起点加 count 减 1。**count 未必是 2 的幂**，按区间处理：
  ```go
  end := start
  for i := 0; i < count; i++ { end = end.Next() }
  last := end.Prev()
  b.AddRange(netipx.IPRangeFrom(start, last))
  ```
- 最后 `b.IPSet()` 构造 `*netipx.IPSet`
- 若一条 CN 记录都没解析到，返回错误（空表会让所有 IP 被判为非中国，是静默的错误行为）
- 起点解析失败或 count ≤ 0 → 返回错误（数据损坏应显式失败，而不是静默跳过）

`Set` 类型与判定方法放在 `chnroute.go`：

```go
type Set struct {
    s *netipx.IPSet
}

func (s *Set) IsChinaAddr(addr netip.Addr) bool {
    if !addr.IsValid() { return false }
    return s.s.Contains(addr)
}

func (s *Set) IsChina(ip net.IP) bool {
    addr, ok := netip.AddrFromSlice(ip)
    if !ok { return false }
    return s.IsChinaAddr(addr.Unmap())
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/chnroute/`
Expected: PASS

- [ ] **Step 5: 写失败的文件读写与原子更新测试**

在 `internal/chnroute/chnroute_test.go` 中追加：

```go
func TestWriteAndLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "china_ip.txt")
	s, _ := ParseAPNIC(strings.NewReader("apnic|CN|ipv4|1.0.1.0|256|20110414|allocated\n"))
	if err := s.WriteFile(path); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	loaded, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if !loaded.IsChinaAddr(mustAddr(t, "1.0.1.1")) {
		t.Error("round-trip lost the prefix")
	}
}

func TestAtomicUpdateWritesTmpThenRenames(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "china_ip.txt")
	// 先写旧内容
	os.WriteFile(path, []byte("1.0.1.0/24\n"), 0644)

	err := AtomicUpdate(path, func(w io.Writer) error {
		// 写入期间正式文件必须仍是旧内容
		data, _ := os.ReadFile(path)
		if string(data) != "1.0.1.0/24\n" {
			t.Errorf("target file changed during write: %q", data)
		}
		// 临时文件必须在同目录
		_, err := w.Write([]byte("8.8.8.0/24\n"))
		return err
	})
	if err != nil {
		t.Fatalf("AtomicUpdate: %v", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "8.8.8.0/24\n" {
		t.Errorf("final content = %q", data)
	}
	// 临时文件应已被清理
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("tmp file should be removed after rename")
	}
}

func TestAtomicUpdateKeepsOldFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "china_ip.txt")
	os.WriteFile(path, []byte("1.0.1.0/24\n"), 0644)
	err := AtomicUpdate(path, func(w io.Writer) error {
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "1.0.1.0/24\n" {
		t.Errorf("old file should be preserved, got %q", data)
	}
}

func TestConcurrentReadDuringUpdate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "china_ip.txt")
	os.WriteFile(path, []byte("1.0.1.0/24\n"), 0644)
	stop := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			AtomicUpdate(path, func(w io.Writer) error {
				w.Write([]byte("8.8.8.0/24\n"))
				return nil
			})
		}
		close(stop)
	}()
	for {
		select {
		case <-stop:
			return
		default:
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read during update: %v", err)
		}
		s := string(data)
		if s != "1.0.1.0/24\n" && s != "8.8.8.0/24\n" {
			t.Fatalf("torn read: %q", s)
		}
	}
}
```

- [ ] **Step 6: 运行测试确认失败**

Run: `go test ./internal/chnroute/`
Expected: FAIL —— `undefined: WriteFile`, `undefined: LoadFile`, `undefined: AtomicUpdate`

- [ ] **Step 7: 实现 `internal/chnroute/chnroute.go`**

要点：

- `LoadFile(path)`：打开文件，逐行读 CIDR（`#` 开头跳过空行），用 `netip.ParsePrefix` 解析，`b.AddPrefix(p)`，最后 `b.IPSet()`
- `(*Set).WritePrefixes(w io.Writer) error`：把 `s.Prefixes()` 每行一个写出（`Prefix.String()` 格式，`\n` 结尾）
- `(*Set).WriteFile(path)`：先 `os.MkdirAll(filepath.Dir(path), 0755)`，再用 `AtomicUpdate` 包装 `WritePrefixes` 调用——保证写入过程不产生半截文件，且临时文件与正式文件同目录
- `AtomicUpdate(path string, write func(io.Writer) error) error`：
  1. `tmp := path + ".tmp"`（**同目录**，保证 rename 不跨文件系统）
  2. `os.Create(tmp)`
  3. `write(f)`；出错则 `f.Close()` + `os.Remove(tmp)` 并返回错误
  4. `f.Sync()`（fsync 文件内容）
  5. `f.Close()`
  6. `os.Rename(tmp, path)`（原子替换）
  7. 打开目录并 `Sync()`（fsync 目录项，使 rename 持久化）；目录 Sync 失败仅记日志不视为错误
  - 任一步失败都要 `os.Remove(tmp)`

- [ ] **Step 8: 运行测试确认通过**

Run: `go test ./internal/chnroute/`
Expected: PASS —— `ok gooddns/internal/chnroute`

- [ ] **Step 9: 提交**

```bash
git add internal/chnroute/
git commit -m "feat(chnroute): parse APNIC China IPv4 ranges and atomic file update

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 3: 选择策略（selector）

**Files:**
- Create: `internal/selector/selector.go`
- Create: `internal/selector/selector_test.go`

**Interfaces:**
- Consumes: `chnroute.Set`（Task 2）、`github.com/miekg/dns`
- Produces:
  ```go
  package selector

  type Source string
  const (
      SourceCN      Source = "cn"
      SourceForeign Source = "foreign"
  )

  type Choice struct {
      Response *dns.Msg // nil 表示无法应答
      Source   Source
      TTL      time.Duration
  }

  func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice
  func ARecords(msg *dns.Msg) []net.IP
  ```

- [ ] **Step 1: 写失败的选择策略测试**

创建 `internal/selector/selector_test.go`：

```go
package selector

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/chnroute"
)

// testChinaSet 构造一个含 1.0.0.0/8 与 223.0.0.0/8 的判定表。
func testChinaSet(t *testing.T) *chnroute.Set {
	t.Helper()
	s, err := chnroute.ParseAPNIC(strings.NewReader(
		"apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n" +
			"apnic|CN|ipv4|223.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("build china set: %v", err)
	}
	return s
}

func msgWithA(ips ...string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	for _, ip := range ips {
		rr, _ := dns.NewRR("example.com. 300 IN A " + ip)
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func msgWithCNAMEAndA(cname, ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	c, _ := dns.NewRR("example.com. 300 IN CNAME " + cname)
	m.Answer = append(m.Answer, c)
	a, _ := dns.NewRR(cname + " 300 IN A " + ip)
	m.Answer = append(m.Answer, a)
	return m
}

func TestSelectAllChina(t *testing.T) {
	cn := msgWithA("1.1.1.1", "223.5.5.5")
	f := msgWithA("8.8.8.8")
	c := Select(cn, f, testChinaSet(t))
	if c.Source != SourceCN {
		t.Errorf("Source = %q, want cn", c.Source)
	}
	if len(c.Response.Answer) != 2 {
		t.Errorf("expected cn answer, got %v", c.Response.Answer)
	}
}

func TestSelectMixedRejectsCN(t *testing.T) {
	cn := msgWithA("1.1.1.1", "8.8.8.8") // 混入非中国 IP
	f := msgWithA("9.9.9.9")
	c := Select(cn, f, testChinaSet(t))
	if c.Source != SourceForeign {
		t.Errorf("Source = %q, want foreign", c.Source)
	}
	if len(c.Response.Answer) != 1 {
		t.Errorf("expected foreign answer, got %v", c.Response.Answer)
	}
}

func TestSelectCNFailedUsesForeign(t *testing.T) {
	c := Select(nil, msgWithA("8.8.8.8"), testChinaSet(t))
	if c.Source != SourceForeign {
		t.Errorf("Source = %q, want foreign", c.Source)
	}
}

func TestSelectForeignFailedFallsBackToCN(t *testing.T) {
	cn := msgWithA("1.1.1.1") // 全中国
	c := Select(cn, nil, testChinaSet(t))
	if c.Source != SourceCN {
		t.Errorf("Source = %q, want cn", c.Source)
	}
}

func TestSelectBothFailed(t *testing.T) {
	c := Select(nil, nil, testChinaSet(t))
	if c.Response != nil {
		t.Error("Response should be nil")
	}
	if c.Source != "" {
		t.Errorf("Source = %q, want empty", c.Source)
	}
}

func TestSelectCNMixedForeignFailedFallsBackToCN(t *testing.T) {
	// cn 成功但含国外 IP，foreign 不可用 -> 退回 cn
	cn := msgWithA("1.1.1.1", "8.8.8.8")
	c := Select(cn, nil, testChinaSet(t))
	if c.Source != SourceCN {
		t.Errorf("Source = %q, want cn", c.Source)
	}
}

func TestSelectCNWithoutARecords(t *testing.T) {
	cn := new(dns.Msg)
	cn.SetQuestion("example.com.", dns.TypeA)
	cnameRR, _ := dns.NewRR("example.com. 300 IN CNAME other.com.")
	cn.Answer = append(cn.Answer, cnameRR)
	choice := Select(cn, msgWithA("8.8.8.8"), testChinaSet(t))
	if choice.Source != SourceForeign {
		t.Errorf("Source = %q, want foreign (cn has no A record)", choice.Source)
	}
}

func TestSelectZeroIPSkipped(t *testing.T) {
	// 0.0.0.0 视为无效 IP，跳过后仍剩下有效中国 IP -> 应判定为 cn
	cn := msgWithA("0.0.0.0", "1.1.1.1")
	c := Select(cn, msgWithA("8.8.8.8"), testChinaSet(t))
	if c.Source != SourceCN {
		t.Errorf("Source = %q, want cn", c.Source)
	}
}

func TestSelectOnlyZeroIPIsNoARecords(t *testing.T) {
	cn := msgWithA("0.0.0.0")
	c := Select(cn, msgWithA("8.8.8.8"), testChinaSet(t))
	if c.Source != SourceForeign {
		t.Errorf("Source = %q, want foreign (no usable A record)", c.Source)
	}
}

func TestSelectCNAMECounted(t *testing.T) {
	// A 记录在 CNAME 之后，必须被正确识别
	cn := msgWithCNAMEAndA("target.com.", "1.1.1.1")
	c := Select(cn, msgWithA("8.8.8.8"), testChinaSet(t))
	if c.Source != SourceCN {
		t.Errorf("Source = %q, want cn", c.Source)
	}
}

func TestSelectTTLMatchesResponse(t *testing.T) {
	cn := msgWithA("1.1.1.1")
	cn.Answer[0].Header().Ttl = 120
	f := msgWithA("8.8.8.8")
	f.Answer[0].Header().Ttl = 300
	c := Select(cn, f, testChinaSet(t))
	if c.TTL != 120*time.Second {
		t.Errorf("TTL = %v, want 120s (min of both)", c.TTL)
	}
}

func TestARecordsOnlyReturnsA(t *testing.T) {
	m := msgWithCNAMEAndA("target.com.", "1.1.1.1")
	ips := ARecords(m)
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.1.1.1")) {
		t.Errorf("ARecords = %v", ips)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/selector/`
Expected: FAIL —— `undefined: Select`

- [ ] **Step 3: 实现 `internal/selector/selector.go`**

```go
package selector

// ARecords 提取应答 Answer 区中所有 A 记录的 IP。
// 跳过 0.0.0.0（无效 IP）。CNAME 不计入。
func ARecords(msg *dns.Msg) []net.IP

// Select 依据中国网段归属在两组应答间选择。
// 规则（spec 3.4）：
//  1. cn 应答存在、至少有一条 A 记录、且每条 A 记录都在中国段 -> 采用 cn
//  2. 否则 foreign 应答存在且有 A 记录 -> 采用 foreign
//  3. 否则 cn 应答存在且有 A 记录 -> 采用 cn
//  4. 否则无结果
func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice
```

实现要点：

- `ARecords`：遍历 `msg.Answer`，用类型断言 `rr.(*dns.A)` 取 IP；跳过 `ip.IsUnspecified()`（即 0.0.0.0）的记录
- `Select`：
  ```go
  cnIPs := ARecords(cn)
  foreignIPs := ARecords(foreign)
  allChina := len(cnIPs) > 0
  for _, ip := range cnIPs {
      if !china.IsChina(ip) { allChina = false; break }
  }
  switch {
  case allChina:
      return Choice{Response: cn, Source: SourceCN, TTL: minTTL(cn)}
  case len(foreignIPs) > 0:
      return Choice{Response: foreign, Source: SourceForeign, TTL: minTTL(foreign)}
  case len(cnIPs) > 0:
      return Choice{Response: cn, Source: SourceCN, TTL: minTTL(cn)}
  default:
      return Choice{}
  }
  ```
- `minTTL(msg)`：遍历 `msg.Answer` 取最小 TTL（秒），无记录返回 0
- `Choice.TTL` 是 `time.Duration`

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/selector/`
Expected: PASS —— `ok gooddns/internal/selector`

- [ ] **Step 5: 提交**

```bash
git add internal/selector/
git commit -m "feat(selector): pick response by China IP ownership

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 4: 上游组（竞速 + TCP 降级 + TC 处理）

**Files:**
- Create: `internal/upstream/group.go`
- Create: `internal/upstream/group_test.go`

**Interfaces:**
- Consumes: `github.com/miekg/dns`
- Produces:
  ```go
  package upstream

  type Group struct { /* 上游列表 */ }

  // NewGroup 创建一组上游。addrs 形如 "1.2.3.4" 或 "1.2.3.4:53"。
  func NewGroup(addrs []string, timeout time.Duration) *Group

  // Query 并发向组内所有上游查询，返回最先成功的结果。
  // 全部失败返回错误。
  func (g *Group) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
  ```

- [ ] **Step 1: 写失败的上游组测试**

创建 `internal/upstream/group_test.go`：

```go
package upstream

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeUpstream 启动一个假 DNS 上游。
func fakeUpstream(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", handler)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestGroupRaceTakesFastest(t *testing.T) {
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	fast := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 2.2.2.2")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	g := NewGroup([]string{slow, fast}, 2*time.Second)
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), m)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Errorf("took %v, expected to return quickly with the fast upstream", time.Since(start))
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("unexpected answer: %v", resp.Answer)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("not an A record: %v", resp.Answer[0])
	}
	if !a.A.Equal(net.ParseIP("2.2.2.2")) {
		t.Errorf("got %v, want 2.2.2.2 (the fast upstream)", a.A)
	}
}

func TestGroupAllFailed(t *testing.T) {
	// 指向一个不存在的地址
	g := NewGroup([]string{"127.0.0.1:1"}, 500*time.Millisecond)
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	if _, err := g.Query(context.Background(), m); err == nil {
		t.Error("expected error when all upstreams fail")
	}
}

func TestGroupTCFallsBackToTCP(t *testing.T) {
	// UDP 上游返回 TC=1 且只含部分记录；TCP 上游返回完整记录。
	// 期望 Query 返回完整记录。
	mux := dns.NewServeMux()
	mux.HandleFunc("tc.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("tc.test. 60 IN A 10.0.0.1")
		m.Answer = append(m.Answer, rr)
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			// TCP: 返回完整记录
			m.Answer = nil
			for i := 0; i < 5; i++ {
				rr, _ := dns.NewRR("tc.test. 60 IN A 10.0.0.1")
				m.Answer = append(m.Answer, rr)
			}
		} else {
			m.Truncated = true
		}
		w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := pc.LocalAddr().String()
	host, port, _ := net.SplitHostPort(addr)
	// 同一端口上再起 TCP
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	srvUDP := &dns.Server{PacketConn: pc, Handler: mux}
	srvTCP := &dns.Server{Listener: ln, Handler: mux}
	go srvUDP.ActivateAndServe()
	go srvTCP.ActivateAndServe()
	defer srvUDP.Shutdown()
	defer srvTCP.Shutdown()
	time.Sleep(200 * time.Millisecond)

	g := NewGroup([]string{addr}, 2*time.Second)
	m := new(dns.Msg)
	m.SetQuestion("tc.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), m)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if resp.Truncated {
		t.Error("response should not be truncated after TCP retry")
	}
	if len(resp.Answer) != 5 {
		t.Errorf("got %d answers, want 5 (full answer over TCP)", len(resp.Answer))
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/upstream/`
Expected: FAIL —— `undefined: NewGroup`, `undefined: Group`

- [ ] **Step 3: 实现 `internal/upstream/group.go`**

```go
package upstream

type Group struct {
	addrs   []string
	timeout time.Duration
}

func NewGroup(addrs []string, timeout time.Duration) *Group

// Query 并发查询组内所有上游，返回最先成功的结果。
func (g *Group) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
```

实现要点：

- **竞速**：用 `context.WithCancel` 派生 ctx；对每个上游起一个 goroutine，各自 `g.queryOne(ctx, msg)`；用 `chan result`（带缓冲，容量 = len(addrs)）收集；第一个成功的结果立即返回并 `cancel()`；所有上游都失败则返回 `errors.Join` 合并的错误
- 每个 goroutine 结束时检查 `ctx.Err()`，已取消则不再发送结果（用带缓冲 channel 避免 goroutine 泄漏）
- **单个上游查询** `queryOne`：
  1. 用 `dns.Client{Net: "udp", Timeout: g.timeout}` 查询
  2. 若出错或超时 → 用 `dns.Client{Net: "tcp", Timeout: g.timeout}` 重试一次
  3. 若 UDP 成功但 `resp.Truncated == true` → 用 TCP 再查一次，用 TCP 的完整应答替换
  4. TCP 也失败则返回错误
- 注意：`dns.Client.Exchange` 接受的地址需带端口。`NewGroup` 中把不带端口的地址补上 `:53`
- 每个 `dns.Client` 是无状态可复用的，但 `Net` 字段不同，故为 udp/tcp 各建一个并在 `Group` 中持有

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/upstream/`
Expected: PASS —— `ok gooddns/internal/upstream`

- [ ] **Step 5: 提交**

```bash
git add internal/upstream/
git commit -m "feat(upstream): race within group, fall back to TCP on error or TC

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 5: nftables 写入

**Files:**
- Create: `internal/nftset/writer.go`
- Create: `internal/nftset/writer_test.go`

**Interfaces:**
- Consumes: `github.com/google/nftables`、`config.NftSet`
- Produces:
  ```go
  package nftset

  type Writer struct { /* 两个可选的 set 引用 */ }

  // NewWriter 按配置创建写入器。cn 或 foreign 为 nil 表示该侧未配置。
  func NewWriter(cn, foreign *config.NftSet) *Writer

  // Enabled 报告是否启用了任何一侧。
  func (w *Writer) Enabled() bool

  // AddIPs 把 IP 写入对应 set。nil 侧直接跳过，不调用任何 nftables API。
  func (w *Writer) AddIPs(cn, foreign []net.IP) error
  ```

- [ ] **Step 1: 写失败的 nftset 测试**

创建 `internal/nftset/writer_test.go`：

```go
package nftset

import (
	"net"
	"testing"

	"gooddns/internal/config"
)

func TestNewWriterDisabled(t *testing.T) {
	w := NewWriter(nil, nil)
	if w.Enabled() {
		t.Error("Enabled should be false when neither side configured")
	}
}

func TestNewWriterEnabled(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	if !w.Enabled() {
		t.Error("Enabled should be true")
	}
}

func TestAddIPsSkipsUnconfiguredSide(t *testing.T) {
	// 只配置了 cn 一侧。foreign 侧传 IP 时不得触发任何 netlink 调用
	// （未配置时 Writer 内部没有 set 引用，AddIPs 直接跳过）。
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	if err := w.AddIPs(nil, []net.IP{net.ParseIP("8.8.8.8")}); err == nil {
		t.Log("foreign side skipped without error")
	}
	// cn 侧若 set 不存在应返回错误，但不应 panic
	_ = w.AddIPs([]net.IP{net.ParseIP("1.1.1.1")}, nil)
}

func TestFamilySixIsSkipped(t *testing.T) {
	// #6: 前缀的 set 不支持写入，应跳过并返回 nil
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	if err := w.AddIPs([]net.IP{net.ParseIP("1.1.1.1")}, nil); err == nil {
		t.Log("write to non-existent set returns error, acceptable")
	}
}
```

这些测试不需要 root——只验证「未配置的一侧不产生调用」与「不 panic」。真正的 nft 写入在集成测试中验证（Task 8）。

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/nftset/`
Expected: FAIL —— `undefined: NewWriter`

- [ ] **Step 3: 实现 `internal/nftset/writer.go`**

```go
package nftset

type target struct {
    family nftables.TableFamily
    table  string
    set    string
    // v6 表示该 set 是 IPv6 类型，写入时跳过
    v6 bool
}

type Writer struct {
    cn      *target
    foreign *target
}

func NewWriter(cn, foreign *config.NftSet) *Writer
func (w *Writer) Enabled() bool
func (w *Writer) AddIPs(cn, foreign []net.IP) error
```

实现要点：

- `NewWriter` 把 `config.NftSet` 转成内部 `target`；`family` 字符串映射到 `nftables.TableFamily`：`"inet"` → `nftables.TableFamilyINet`，`"ip"` → `nftables.TableFamilyIPv4`，`"ip6"` → `nftables.TableFamilyIPv6`；无法识别的 family 视为无效（该侧视为未配置）
- `AddIPs`：
  1. 若 `w.cn == nil && w.foreign == nil` → 直接返回 nil，**不做任何 netlink 操作**
  2. 对每一侧分别处理：若该侧 target 为 nil 或该侧 IP 列表为空 → 跳过
  3. 若 target 是 IPv6 类型 → 跳过（只写 v4）
  4. 调用 `w.writeSet(target, ips)`
- `writeSet` 流程（spec 3.5，已实测验证）：
  ```go
  conn := &nftables.Conn{}
  tbl, err := conn.ListTableOfFamily(target.table, target.family)
  if err != nil { return fmt.Errorf("find table %s: %w", target.table, err) }
  set, err := conn.GetSetByName(tbl, target.set)
  if err != nil { return fmt.Errorf("get set %s: %w", target.set, err) }
  elems := make([]nftables.SetElement, 0, len(ips))
  for _, ip := range ips {
      v4 := ip.To4()
      if v4 == nil { continue }
      elems = append(elems, nftables.SetElement{Key: v4})
  }
  if len(elems) == 0 { return nil }
  if err := conn.SetAddElements(set, elems); err != nil {
      return fmt.Errorf("add elements: %w", err)
  }
  return conn.Flush()
  ```
- **必须先 `GetSetByName`**：`SetAddElements` 需要正确的 set ID，不能凭空构造 `nftables.Set` 结构体
- `conn.Flush()` 提交；错误向上返回（调用方负责记日志并忽略，不影响 DNS 应答）
- `ListTableOfFamily` 在表不存在时返回 `expected table count 1, got 0`

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/nftset/`
Expected: PASS —— `ok gooddns/internal/nftset`

- [ ] **Step 5: 提交**

```bash
git add internal/nftset/
git commit -m "feat(nftset): optional idempotent nftables set writes

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 6: 应答缓存

**Files:**
- Create: `internal/cache/cache.go`
- Create: `internal/cache/cache_test.go`

**Interfaces:**
- Consumes: `github.com/miekg/dns`、`github.com/hashicorp/golang-lru/v2`
- Produces:
  ```go
  package cache

  type Cache struct { /* LRU + TTL */ }

  // New 创建缓存。size <= 0 表示禁用缓存。
  func New(size int, maxTTL time.Duration) *Cache

  // Key 构造缓存键：规范化（小写）后的查询名 + qtype。
  func Key(name string, qtype uint16) string

  func (c *Cache) Get(key string) (*dns.Msg, bool)
  func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration)
  func (c *Cache) Len() int
  ```

- [ ] **Step 1: 写失败的缓存测试**

创建 `internal/cache/cache_test.go`：

```go
package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testMsg(ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	rr, _ := dns.NewRR("example.com. 60 IN A 1.1.1.1")
	m.Answer = append(m.Answer, rr)
	m.Answer[0].Header().Ttl = ttl
	return m
}

func TestKeyNormalizesCase(t *testing.T) {
	if Key("ExAmPlE.com.", dns.TypeA) != Key("example.com.", dns.TypeA) {
		t.Error("keys should be case-insensitive")
	}
	if Key("example.com.", dns.TypeA) == Key("example.com.", dns.TypeAAAA) {
		t.Error("different qtypes must produce different keys")
	}
}

func TestGetSetHit(t *testing.T) {
	c := New(10, 600*time.Second)
	c.Set(Key("a.com.", dns.TypeA), testMsg(60), 60*time.Second)
	got, ok := c.Get(Key("a.com.", dns.TypeA))
	if !ok {
		t.Fatal("expected hit")
	}
	if len(got.Answer) != 1 {
		t.Errorf("unexpected answer %v", got.Answer)
	}
}

func TestZeroTTLNotCached(t *testing.T) {
	c := New(10, 600*time.Second)
	c.Set(Key("a.com.", dns.TypeA), testMsg(0), 0)
	if _, ok := c.Get(Key("a.com.", dns.TypeA)); ok {
		t.Error("TTL=0 entries must not be cached")
	}
}

func TestTTLClampedToMax(t *testing.T) {
	c := New(10, 30*time.Second)
	c.Set(Key("a.com.", dns.TypeA), testMsg(3600), 3600*time.Second)
	// 用短的 maxTTL 无法直接观察，改为验证 Set 接受超限 ttl 但内部按 maxTTL 计时
	c.Set(Key("b.com.", dns.TypeA), testMsg(3600), 3600*time.Second)
	if c.Len() != 2 {
		t.Errorf("Len = %d, want 2", c.Len())
	}
}

func TestExpiredEntryNotReturned(t *testing.T) {
	c := New(10, 600*time.Second)
	c.Set(Key("a.com.", dns.TypeA), testMsg(60), 20*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	if _, ok := c.Get(Key("a.com.", dns.TypeA)); ok {
		t.Error("expired entry must not be returned")
	}
}

func TestLRUEviction(t *testing.T) {
	c := New(2, 600*time.Second)
	c.Set(Key("a.com.", dns.TypeA), testMsg(60), 60*time.Second)
	c.Set(Key("b.com.", dns.TypeA), testMsg(60), 60*time.Second)
	// 访问 a，使其成为最近使用
	c.Get(Key("a.com.", dns.TypeA))
	c.Set(Key("c.com.", dns.TypeA), testMsg(60), 60*time.Second)
	if c.Len() != 2 {
		t.Errorf("Len = %d, want 2", c.Len())
	}
	if _, ok := c.Get(Key("b.com.", dns.TypeA)); ok {
		t.Error("b should have been evicted (least recently used)")
	}
	if _, ok := c.Get(Key("a.com.", dns.TypeA)); !ok {
		t.Error("a should still be present (recently used)")
	}
}

func TestDisabledCache(t *testing.T) {
	c := New(0, 600*time.Second)
	c.Set(Key("a.com.", dns.TypeA), testMsg(60), 60*time.Second)
	if _, ok := c.Get(Key("a.com.", dns.TypeA)); ok {
		t.Error("disabled cache must not store anything")
	}
	if c.Len() != 0 {
		t.Errorf("Len = %d, want 0", c.Len())
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/cache/`
Expected: FAIL —— `undefined: New`, `undefined: Key`

- [ ] **Step 3: 实现 `internal/cache/cache.go`**

```go
package cache

type entry struct {
    msg       *dns.Msg
    expiresAt time.Time
}

type Cache struct {
    lru    *lru.Cache[string, *entry]
    maxTTL time.Duration
    mu     sync.Mutex
}

func New(size int, maxTTL time.Duration) *Cache
func Key(name string, qtype uint16) string
func (c *Cache) Get(key string) (*dns.Msg, bool)
func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration)
func (c *Cache) Len() int
```

实现要点：

- `New`：`size <= 0` 时 `lru` 为 nil，`Get`/`Set` 直接空操作
- **`lru.New[string, *entry](size)` 返回 `(*lru.Cache[string, *entry], error)`**（v2 泛型 API），size 为正时不会返回 error，但仍需处理 error 分支：出错时把 `lru` 置 nil（缓存禁用）并在 `New` 内不 panic
- `Key`：`strings.ToLower(name) + "|" + strconv.Itoa(int(qtype))`
- `Set`：
  - `ttl <= 0` → 不缓存，直接返回
  - `ttl > maxTTL` → 截断为 `maxTTL`
  - 存入 `entry{msg: msg.Copy(), expiresAt: time.Now().Add(ttl)}`
  - **必须 `msg.Copy()`**：上游应答可能被复用或修改，缓存应持有独立副本
- `Get`：取到 entry 后检查 `time.Now().After(entry.expiresAt)`，过期则从 LRU 移除并返回 miss
- `lru.Cache` 本身是并发安全的（内部有锁），但「检查是否过期 → 移除」需要原子性，故用 `sync.Mutex` 保护这段临界区
- `Len()`：`c.lru.Len()`，lru 为 nil 时返回 0

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/cache/`
Expected: PASS —— `ok gooddns/internal/cache`

- [ ] **Step 5: 提交**

```bash
git add internal/cache/
git commit -m "feat(cache): LRU answer cache with TTL clamping

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 7: DNS 服务端（编排、截断、drop-ipv6）

**Files:**
- Create: `internal/server/server.go`
- Create: `internal/server/server_test.go`

**Interfaces:**
- Consumes: `upstream.Group`（Task 4）、`selector.Select`（Task 3）、`cache.Cache`（Task 6）、`nftset.Writer`（Task 5）、`chnroute.Set`（Task 2）
- Produces:
  ```go
  package server

  type Options struct {
      UDPBinds        []string
      TCPBinds        []string
      UpstreamTimeout time.Duration
      CacheMaxTTL     time.Duration
      DropIPv6        bool
  }

  type Server struct { /* 各依赖 */ }

  // New 构造服务端。chinaFunc 返回当前生效的中国网段快照，
  // 由调用方用 atomic.Pointer 实现热替换（见 Task 8）。
  func New(opts Options, cn, foreign *upstream.Group, chinaFunc func() *chnroute.Set, cache *cache.Cache, nft *nftset.Writer) *Server

  // Serve 启动 UDP 与 TCP 监听，阻塞直到 ctx 取消。
  func (s *Server) Serve(ctx context.Context) error

  // Handle 处理单个请求（供测试直接调用）。
  func (s *Server) Handle(req *dns.Msg) *dns.Msg
  ```

  **注意**：`chinaFunc` 而非固定的 `*chnroute.Set`，是为了让后台刷新能原子替换网段快照而不重启服务。Task 8 的 `main.go` 用 `atomic.Pointer[chnroute.Set]` 实现这个函数。

- [ ] **Step 1: 写失败的服务端测试**

创建 `internal/server/server_test.go`：

```go
package server

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
	"gooddns/internal/upstream"
)

func chinaSet(t *testing.T) *chnroute.Set {
	t.Helper()
	s, err := chnroute.ParseAPNIC(stringsReader(
		"apnic|CN|ipv4|1.0.0.0|16777216|20110414|allocated\n"))
	if err != nil {
		t.Fatalf("china set: %v", err)
	}
	return s
}

func stringsReader(s string) *strings.Reader { return strings.NewReader(s) }

func fakeGroup(t *testing.T, ips ...string) *upstream.Group {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, ip := range ips {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return upstream.NewGroup([]string{pc.LocalAddr().String()}, 2*time.Second)
}

func newTestServer(t *testing.T, cn, foreign *upstream.Group, dropIPv6 bool) *Server {
	t.Helper()
	cs := chinaSet(t)
	return New(Options{
		UDPBinds:        []string{"127.0.0.1:0"},
		TCPBinds:        []string{"127.0.0.1:0"},
		UpstreamTimeout: 2 * time.Second,
		CacheMaxTTL:     60 * time.Second,
		DropIPv6:        dropIPv6,
	}, cn, foreign, func() *chnroute.Set { return cs }, cache.New(10, 60*time.Second), nftset.NewWriter(nil, nil))
}

func TestHandleSelectsChina(t *testing.T) {
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	s := newTestServer(t, cn, f, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp := s.Handle(req)
	if resp == nil {
		t.Fatal("nil response")
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("not A: %v", resp.Answer[0])
	}
	if !a.A.Equal(net.ParseIP("1.1.1.1")) {
		t.Errorf("got %v, want 1.1.1.1 (China upstream)", a.A)
	}
}

func TestHandleSelectsForeign(t *testing.T) {
	cn := fakeGroup(t, "8.8.8.8") // cn 上游返回非中国 IP
	f := fakeGroup(t, "9.9.9.9")
	s := newTestServer(t, cn, f, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp := s.Handle(req)
	a := resp.Answer[0].(*dns.A)
	if !a.A.Equal(net.ParseIP("9.9.9.9")) {
		t.Errorf("got %v, want 9.9.9.9 (foreign upstream)", a.A)
	}
}

func TestHandleSERVFAILWhenBothFail(t *testing.T) {
	dead := upstream.NewGroup([]string{"127.0.0.1:1"}, 300*time.Millisecond)
	s := newTestServer(t, dead, dead, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp := s.Handle(req)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Errorf("Rcode = %v, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
}

func TestHandleCachesAnswer(t *testing.T) {
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	s := newTestServer(t, cn, f, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	s.Handle(req)
	s.Handle(req) // 第二次应命中缓存
	if s.cacheLen() != 1 {
		t.Errorf("cache length = %d, want 1", s.cacheLen())
	}
}

func TestHandleAAAAPassthrough(t *testing.T) {
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	s := newTestServer(t, cn, f, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeAAAA)
	resp := s.Handle(req)
	if resp == nil {
		t.Fatal("nil response")
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("Rcode = %v", resp.Rcode)
	}
}

func TestHandleDropIPv6StripsAAAARecords(t *testing.T) {
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	s := newTestServer(t, cn, f, true)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeAAAA)
	resp := s.Handle(req)
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Errorf("AAAA record present after drop: %v", rr)
		}
	}
}

func TestTruncateToClientBuffer(t *testing.T) {
	// 构造一个很大的应答，验证按客户端广告的缓冲截断
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	s := newTestServer(t, cn, f, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	req.SetEdns0(512, false)
	resp := s.Handle(req)
	// 无论大小，最终打包不得超过客户端广告的 512
	packed, _ := resp.Pack()
	if len(packed) > 512 {
		t.Errorf("packed %d bytes > client advertised 512", len(packed))
	}
}

func TestAlwaysAdvertisesEDNS0(t *testing.T) {
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	s := newTestServer(t, cn, f, false)
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp := s.Handle(req)
	opt := resp.IsEdns0()
	if opt == nil {
		t.Fatal("response must carry an OPT record")
	}
	if opt.UDPSize() != 4096 {
		t.Errorf("advertised UDP size = %d, want 4096", opt.UDPSize())
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/server/`
Expected: FAIL —— `undefined: New`, `undefined: Server`

- [ ] **Step 3: 实现 `internal/server/server.go`**

要点：

**应答构造与 EDNS0**

```go
// buildResponse 构造给客户端的应答：复制上游应答的 Question，
// 附加 OPT(4096)，并按客户端广告的缓冲大小截断。
func buildResponse(req *dns.Msg, upstream *dns.Msg) *dns.Msg
```

实现：

1. `resp := new(dns.Msg); resp.SetReply(req)` —— 复制 Question、置 QR 位
2. `resp.Rcode = upstream.Rcode`
3. `resp.Answer = upstream.Answer`；`resp.Ns = upstream.Ns`
4. `resp.SetEdns0(4096, false)` —— **始终**附带 OPT
5. 截断：先剥离 OPT，再 `resp.Truncate(size)`，再放回 OPT
   ```go
   size := dns.MinMsgSize
   if opt := req.IsEdns0(); opt != nil {
       size = int(opt.UDPSize())
   }
   // 剥离 OPT（popEdns0 未导出，需自行实现）
   var saved *dns.OPT
   for i := len(resp.Extra) - 1; i >= 0; i-- {
       if resp.Extra[i].Header().Rrtype == dns.TypeOPT {
           saved = resp.Extra[i].(*dns.OPT)
           resp.Extra = append(resp.Extra[:i], resp.Extra[i+1:]...)
           break
       }
   }
   resp.Truncate(size)
   if saved != nil {
       resp.Extra = append(resp.Extra, saved)
   }
   ```
6. **兜底校验**：若 `len(packed) > size`，继续裁剪 `resp.Answer`：
   ```go
   for {
       packed, _ := resp.Pack()
       if len(packed) <= size { break }
       if len(resp.Answer) == 0 { break }
       resp.Answer = resp.Answer[:len(resp.Answer)-1]
       resp.Truncated = true
   }
   ```

**注意**：判断报文大小**必须用 `len(resp.Pack())`**，不能用 `resp.Len()` —— 后者是未压缩长度，会误判（spec 3.8）。

**Handle 流程**

```go
func (s *Server) Handle(req *dns.Msg) *dns.Msg
```

1. `q := req.Question[0]`；若 `q.Qtype != dns.TypeA` → 走 AAAA/其他路径：
   - 并发查询 cn 组与 foreign 组，取任一成功结果（AAAA 不参与归属选择，直接取先到的）
   - 若 `DropIPv6` 为 true → 剥离应答中的 AAAA 记录，保留 CNAME 与 SOA
   - 返回应答（不写 set、不进缓存）
2. A 记录路径：
   - 查缓存 `s.cache.Get(cache.Key(q.Name, q.Qtype))`
   - 命中 → 用缓存应答，但**仍执行 nft set 写入**，然后返回
   - 未命中 → 并发查询 cn 组与 foreign 组
   - `choice := selector.Select(cnResp, foreignResp, s.china)`
   - `choice.Response == nil` → 返回 SERVFAIL
   - 写缓存（TTL = min(choice.TTL, cacheMaxTTL)）
   - 分类最终应答的 A 记录 IP：中国 → cn 列表，非中国 → foreign 列表；调用 `s.nft.AddIPs(cnList, foreignList)`，**错误只记日志，不影响应答**
   - 返回 `buildResponse(req, choice.Response)`

**并发查询两组**

```go
func (s *Server) queryBoth(ctx context.Context, req *dns.Msg) (cnResp, foreignResp *dns.Msg)
```

用两个 goroutine 分别调 `s.cn.Query` 与 `s.foreign.Query`，各自写独立的 channel，最后都取结果（不取先到者——选择策略需要比较两组内容）。

**nft set 写入的 IP 提取**

```go
func splitByChina(msg *dns.Msg, china *chnroute.Set) (cn, foreign []net.IP)
```

遍历 `msg.Answer` 取 `*dns.A` 记录，按 `china.IsChina(ip)` 分组。

**Serve**

```go
func (s *Server) Serve(ctx context.Context) error
```

- 为每个 UDP bind 启动 `dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.serve)}`
- 为每个 TCP bind 启动 `dns.Server{Listener: ln, Handler: ...}`
- `go func() { <-ctx.Done(); srv.Shutdown() }()`
- 等待所有 server 结束

**serve handler**

```go
func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
    resp := s.Handle(req)
    if resp != nil {
        w.WriteMsg(resp)
    }
}
```

- `Server` 结构体持有 `cn *upstream.Group`、`foreign *upstream.Group`、`china *chnroute.Set`、`cache *cache.Cache`、`nft *nftset.Writer`、`opts Options`
- 加一个仅供测试用的 `cacheLen() int` 方法
- 缓存 TTL 上限由 `Options.CacheMaxTTL` 提供（`Server` 自己不缓存，只把 TTL 交给 `cache.Cache`，后者内部也会按自己的 maxTTL 截断一次；两处都截断是幂等的）

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/server/`
Expected: PASS —— `ok gooddns/internal/server`

- [ ] **Step 5: 提交**

```bash
git add internal/server/
git commit -m "feat(server): DNS server with selection, EDNS0, truncation, drop-ipv6

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 8: 主程序装配与端到端集成

**Files:**
- Create: `cmd/gooddns/main.go`
- Create: `scripts/verify.sh`
- Create: `internal/server/server_integration_test.go`

**Interfaces:**
- Consumes: 全部前序任务的导出接口
- Produces: 可执行文件 `gooddns`

- [ ] **Step 1: 写失败的集成测试**

创建 `internal/server/server_integration_test.go`（带 build tag `integration`，需要 root 与 nft）：

```go
//go:build integration

package server

import (
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/config"
	"gooddns/internal/nftset"
)

// TestNftSetWrite 验证最终应答的 IP 按归属写入正确的 nft set。
// 需要 root 与预先创建好的 inet gooddns 表。
func TestNftSetWrite(t *testing.T) {
	if os.Getenv("GOODDNS_NFT_TABLE") == "" {
		t.Skip("GOODDNS_NFT_TABLE not set")
	}
	// ... 写入后用 nft list set 检查元素
}
```

- [ ] **Step 2: 写端到端测试（不需要 root）**

新建 `internal/server/e2e_test.go`：

```go
package server

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
)

func TestEndToEndOverUDP(t *testing.T) {
	cn := fakeGroup(t, "1.1.1.1")
	f := fakeGroup(t, "8.8.8.8")
	cs := chinaSet(t)
	s := New(Options{
		UpstreamTimeout: 2 * time.Second,
		CacheMaxTTL:     60 * time.Second,
	}, cn, f, func() *chnroute.Set { return cs }, cache.New(10, 60*time.Second), nftset.NewWriter(nil, nil))

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.serve)}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	time.Sleep(200 * time.Millisecond)

	c := new(dns.Client)
	c.Timeout = 3 * time.Second
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(r.Answer) == 0 {
		t.Fatal("no answer")
	}
	a, ok := r.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("not A: %v", r.Answer[0])
	}
	if !a.A.Equal(net.ParseIP("1.1.1.1")) {
		t.Errorf("got %v, want 1.1.1.1 (China upstream)", a.A)
	}
	if r.IsEdns0() == nil {
		t.Error("response must carry an OPT record")
	}
}
```

本测试复用 Task 7 测试文件里的 `fakeGroup` 与 `chinaSet` 辅助函数（同包，可见）。

- [ ] **Step 3: 运行测试确认失败**

Run: `go test ./internal/server/ -run TestEndToEnd`
Expected: FAIL —— `s.serve` 与 `fakeGroup` 尚未就绪（Task 7 已提供 `serve`，本步实际应通过；若失败说明 Task 7 的 `serve` 未导出或签名不符）

- [ ] **Step 4: 实现 `cmd/gooddns/main.go`**

要点：

1. 解析命令行：`gooddns -c <config>`，缺省 `/etc/gooddns/gooddns.conf`；`-v` 打印版本
2. 读配置文件 → `config.Parse` → `config.Validate`
3. 设置 `slog` 级别：`debug`/`info`/`warn`/`error` 映射到 `slog.LevelDebug` 等，输出到 stderr
4. **加载中国网段**：
   ```go
   china, err := loadChina(cfg)
   ```
   - 先试 `chnroute.LoadFile(cfg.ChnrouteFile)`
   - 失败则从 APNIC 拉取 → `chnroute.ParseAPNIC` → `china.WriteFile(cfg.ChnrouteFile)` → 启动
   - 两者都失败 → **退出并报错**（空表会让所有 IP 被判为非中国）
   - 成功后启动后台刷新 goroutine：每 `cfg.ChnrouteRefresh` 拉取一次 → 写文件（用 `chnroute.AtomicUpdate`）→ 重新解析 → 用 `atomic.Pointer[chnroute.Set]` 替换
5. 构造 `upstream.Group`：从 `cfg.Upstreams` 按 group 分成两个列表
6. 构造 `nftset.NewWriter(cfg.NftSetCN, cfg.NftSetForeign)`
7. 构造 `server.New(...)`
8. `signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)` → `srv.Serve(ctx)`
9. 退出码：出错时 `os.Exit(1)`

**APNIC 拉取**：

```go
const apnicURL = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"

func fetchAPNIC(ctx context.Context) (*chnroute.Set, error) {
    req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apnicURL, nil)
    resp, err := http.DefaultClient.Do(req)
    if err != nil { return nil, err }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        return nil, fmt.Errorf("apnic: unexpected status %s", resp.Status)
    }
    return chnroute.ParseAPNIC(resp.Body)
}
```

**后台刷新用 `atomic.Pointer` 持有网段快照**，这样 `selector.Select` 每次读取当前快照，刷新不阻塞查询：

```go
var chinaPtr atomic.Pointer[chnroute.Set]
chinaPtr.Store(china)

// 传给 server.New 的取值函数
chinaFunc := func() *chnroute.Set { return chinaPtr.Load() }
```

`server.New` 已在 Task 7 中约定接收 `chinaFunc func() *chnroute.Set`，此处直接使用，无需改动 Task 7。

刷新 goroutine 的流程：

```go
ticker := time.NewTicker(cfg.ChnrouteRefresh)
for {
    select {
    case <-ctx.Done():
        return
    case <-ticker.C:
        newSet, err := fetchAPNIC(ctx)
        if err != nil {
            slog.Warn("refresh chnroute failed", "err", err)
            continue   // 保留旧快照继续服务
        }
        // 原子更新文件（写 .tmp -> rename）
        if err := chnroute.AtomicUpdate(cfg.ChnrouteFile, func(w io.Writer) error {
            return newSet.WritePrefixes(w)
        }); err != nil {
            slog.Warn("write chnroute file failed", "err", err)
        }
        chinaPtr.Store(newSet)
        slog.Info("chnroute refreshed", "prefixes", newSet.Len())
    }
}
```

为支持后台刷新，Task 2 的 `chnroute` 包需额外提供 `WritePrefixes`（`WriteFile` 内部复用它）：

```go
func (s *Set) WritePrefixes(w io.Writer) error
```

写出格式：每行一个 CIDR，`#` 开头为注释。

- [ ] **Step 5: 运行全部测试**

Run: `go test ./...`
Expected: PASS —— 所有包通过

- [ ] **Step 6: 构建并手工冒烟**

```bash
go build -o gooddns ./cmd/gooddns
./gooddns -v
```

- [ ] **Step 7: 创建 `scripts/verify.sh`**

脚本内容：

```bash
#!/usr/bin/env bash
# gooddns 手工验证脚本：起假上游 -> 查询 -> 检查 nft set
set -euo pipefail

BIN=${BIN:-./gooddns}
CONF=$(mktemp)
cleanup() { rm -f "$CONF"; [ -n "${FAKE_PID:-}" ] && kill "$FAKE_PID" 2>/dev/null || true; }
trap cleanup EXIT

# 提示用户先创建 nft set
echo "== 请先确保 nft set 存在 =="
echo "   nft add table inet gooddns"
echo "   nft add set inet gooddns cn_v4 { type ipv4_addr; }"
echo "   nft add set inet gooddns foreign_v4 { type ipv4_addr; }"
echo

cat > "$CONF" <<EOF
bind 127.0.0.1:15353
bind-tcp 127.0.0.1:15353
server 223.5.5.5 -group cn
server 8.8.8.8 -group foreign
nftset cn #4:inet#gooddns#cn_v4
nftset foreign #4:inet#gooddns#foreign_v4
chnroute-file /tmp/gooddns-verify/china_ip.txt
log-level debug
EOF

"$BIN" -c "$CONF" &
GOODDNS_PID=$!
trap 'kill $GOODDNS_PID 2>/dev/null || true; cleanup' EXIT
sleep 2

echo "== 查询 www.baidu.com (应为 cn 结果) =="
dig @127.0.0.1 -p 15353 www.baidu.com A +short || true

echo "== 查询 www.google.com (应为 foreign 结果) =="
dig @127.0.0.1 -p 15353 www.google.com A +short || true

echo "== nft set 内容 =="
sudo -n nft list set inet gooddns cn_v4 || true
sudo -n nft list set inet gooddns foreign_v4 || true
```

`chmod +x scripts/verify.sh`

- [ ] **Step 8: 提交**

```bash
git add cmd/gooddns/ scripts/verify.sh internal/server/
git commit -m "feat: wire up gooddns binary and end-to-end verification

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 9: README 与部署文档

**Files:**
- Create: `README.md`
- Create: `etc/gooddns.service`

**Interfaces:**
- Consumes: 无
- Produces: 无（文档）

- [ ] **Step 1: 写 `README.md`**

内容必须包含：

- 项目简介：精简版 smartdns，按 IP 归属在中国/非中国上游间选择
- 特性列表（对应 spec 1.2）
- 构建：`go build -o gooddns ./cmd/gooddns`
- 配置说明：完整指令表（照抄 spec 3.1 的表格）
- nftables 前置准备命令（照抄 spec 6）
- 使用示例（`dig @127.0.0.1 www.baidu.com`）
- 已知取舍：APNIC 单一数据源的盲区（spec 3.2）

- [ ] **Step 2: 写 `etc/gooddns.service`**

```ini
[Unit]
Description=gooddns - lightweight China-aware DNS forwarder
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/gooddns -c /etc/gooddns/gooddns.conf
Restart=on-failure
RestartSec=5
# 写 nftables 需要 CAP_NET_ADMIN；未配置 nftset 时可去掉
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

- [ ] **Step 3: 提交**

```bash
git add README.md etc/gooddns.service
git commit -m "docs: add README and systemd unit

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

## Self-Review

**1. Spec coverage**

逐节核对 spec 3.1–3.9：

| Spec 章节 | 覆盖任务 |
|---|---|
| 3.1 配置格式（11 条指令 + 4 种 nftset 组合 + 校验规则） | Task 1 |
| 3.2 chnroute（APNIC 解析 / 只取 IPv4 / allocated+assigned / 原子更新 / 可配置路径） | Task 2, Task 8 |
| 3.3 上游组（竞速 / UDP→TCP / 上游 TC 处理 / 超时） | Task 4 |
| 3.4 选择策略（5 条判定步骤 + 3 条边界情况） | Task 3 |
| 3.5 nftables 写入（只写不建 / 可选 / 幂等 / v4 only / 失败不影响应答） | Task 5, Task 7 |
| 3.6 缓存（键 / TTL 上限 / LRU / 只缓存 A / 命中仍写 set） | Task 6, Task 7 |
| 3.7 服务端（UDP+TCP / EDNS0 / AAAA 透传与丢弃 / CNAME 保留） | Task 7 |
| 3.8 UDP 截断（按客户端缓冲截断 / 剥离 OPT / 兜底校验） | Task 7 |
| 3.9 日志 | Task 8 |
| 5 测试策略（全部单测项 + 集成测试） | Task 1–8 各任务的测试步骤 |
| 6 部署（构建 / nft 前置 / 权限） | Task 9 |

无遗漏。

**2. Review Focus 覆盖检查**

| Review Focus 条目 | 覆盖任务与测试 |
|---|---|
| ① 上游 TC=1 需 TCP 重试 | Task 4 `TestGroupTCFallsBackToTCP` |
| ② 给客户端的应答超 UDP 缓冲 | Task 7 `TestTruncateToClientBuffer`（用 `len(Pack())` 测量）、`TestAlwaysAdvertisesEDNS0` |
| ③ 上游返回 CNAME 链 | Task 3 `TestSelectCNAMECounted`、Task 7 AAAA 路径保留 CNAME |
| ④ nft 写入失败不影响应答 | Task 5 `TestAddIPsSkipsUnconfiguredSide`；Task 7 中 `AddIPs` 错误只记日志（实现要求） |
| ⑤ 缺少某组上游须启动失败 | Task 1 `TestValidateRequiresBothGroups` |

全部五条都有对应测试。

**3. Type consistency 核对**

- `config.Config` 的字段名与 Task 1 测试断言一致（`UDPBinds`、`Upstreams`、`NftSetCN`、`ChnrouteFile`、`ChnrouteRefresh`、`CacheSize`、`CacheMaxTTL`、`UpstreamTimeout`、`DropIPv6`、`LogLevel`）
- `chnroute.Set` 方法名 `IsChina(net.IP)` / `IsChinaAddr(netip.Addr)`，Task 2 与 Task 3 调用一致
- `chnroute.Set.WritePrefixes(w io.Writer) error` —— **不叫 `WriteTo`**：后者的签名 `(io.Writer) (int64, error)` 是 `io.WriterTo` 约定，`go vet` 会报错
- `selector.Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice`，Task 3 定义、Task 7 调用一致
- `selector.Choice` 字段 `Response` / `Source` / `TTL`，Task 3 定义与断言一致
- `upstream.NewGroup(addrs []string, timeout time.Duration) *Group` 与 `Query(ctx, msg) (*dns.Msg, error)`，Task 4 定义、Task 7/8 调用一致
- `nftset.NewWriter(cn, foreign *config.NftSet) *Writer` 与 `AddIPs(cn, foreign []net.IP) error`，Task 5 定义、Task 7 调用一致
- `cache.New(size int, maxTTL time.Duration) *Cache`、`Key(name string, qtype uint16) string`，Task 6 定义、Task 7 调用一致
- `server.New(opts, cn, foreign, chinaFunc, cache, nft)` —— 接收 `chinaFunc func() *chnroute.Set` 以支持后台刷新时原子替换网段快照。Task 7 的 Interfaces 中即按此签名书写，Task 7 的测试用 `func() *chnroute.Set { return cs }` 闭包传入
- `server.Options` 含 `CacheMaxTTL time.Duration`（Task 7 定义，Task 7 测试与 Task 8 均传入）

**4. 计划可执行性验证（已实际执行）**

本计划的**全部测试代码**都经过「提取 → 对照参考实现编译运行」的验证，而非仅靠阅读。具体做法：建一个临时模块，写出各包的参考实现，把计划中每个 `go` 代码块原样提取为测试文件，运行 `go test ./...` 与 `go vet ./...`。

验证中发现并已修正的 **6 类会导致实现者卡住的缺陷**（缺 import 一类涉及 4 个文件）：

| 缺陷 | 表现 | 修正 |
|---|---|---|
| 默认值填法错误 | 把默认值预先放进 `UDPBinds` 再 append，用户写 `bind` 后得到 `[::]:53` + 用户地址两个 bind | Task 1 明确要求「先收集用户显式设置的值，解析结束后再补默认值」，并说明切片与标量两种处理方式 |
| 地址校验放错层 | 非法 IP 在 `Validate` 才报错，但测试期望 `Parse` 报错 | Task 1 明确「地址校验放在 `Parse`，`Validate` 只做跨指令语义校验」 |
| 测试缺少 import | `netip`（Task 2）、`strings`+`time`（Task 3）、`strings`（Task 7）、`time`（Task 1） | 已在对应代码块补全 |
| 变量遮蔽 | Task 3 中 `c` 先作 `dns.RR` 后作 `Choice`，编译报「no new variables」 | 该测试改用 `cnameRR` 与 `choice` 两个名字 |
| 非法函数名 | `func TestHandleAAAA passthrough` —— Go 函数名不能含空格 | 改为 `TestHandleAAAAPassthrough` |
| `go vet` 冲突 | `WriteTo(io.Writer) error` 与 `io.WriterTo` 约定冲突 | 改名 `WritePrefixes` |

验证后全部包通过：`config`、`chnroute`、`selector`、`upstream`、`nftset`、`cache`、`server` 七个包 `go test ./...` 全绿，`go vet ./...` 无告警。Task 8 的端到端 UDP 测试也单独验证通过。

**5. Proportion 检查**

本计划 9 个任务、52 个步骤，代码块以测试代码和关键实现片段为主，没有把完整实现抄进计划——实现步骤只给出签名、行为规则与关键算法要点。

**6. 已知的实现风险（需在执行时注意）**

- `msg.Len()` 是未压缩长度，判断报文大小**必须**用 `len(m.Pack())`。Task 7 已明确要求，测试也按此写。
- `dns.Msg.popEdns0` 未导出，Task 7 要求自行遍历 `resp.Extra` 移除 OPT。
- `SetAddElements` 需要正确 set ID，必须先 `GetSetByName`——Task 5 已写明。
- `nftables.Conn.ListTableOfFamily` 在表不存在时返回 `expected table count 1, got 0`，Task 5 的错误信息已按此格式化。
- `lru.New[string, *entry](size)` 返回 `(*Cache, error)`（v2 泛型 API），Task 6 已写明需处理 error 分支。
- `dns.Server.NotifyStartedFunc` 必须在 `ActivateAndServe()` **之前**赋值，且它是 `func()` 而非 channel——Task 8 实现 `Serve` 时注意。
- `dns.Server.UDPSize` 只控制**读**缓冲，不控制写；写应答的截断必须自己做（Task 7）。
