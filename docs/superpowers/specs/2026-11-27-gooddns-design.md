# gooddns 设计规格

一个精简版的 smartdns：Go 实现的 DNS 转发器，按「解析结果 IP 是否属于中国 IP 段」在两组上游 DNS 之间做选择，并把结果 IP 按区域写入 nftables set。

## 1. 目标与范围

### 1.1 目标

gooddns 监听 DNS 请求，同时向上游「中国组」和「非中国组」并发查询，根据应答 IP 的归属地选择最终结果，并将最终结果中的 IP 按中国 / 非中国分类写入两个可配置的 nftables set，供防火墙做逐 IP 的策略路由。

### 1.2 范围

**包含：**

- 多上游 DNS，每个标记为 `cn` 或 `foreign`
- 并发查询上游，组内竞速（最快成功者胜）
- 基于 APNIC 中国网段表的归属判定与结果选择
- 最终应答 IP 写入 nftables set（永久保留，不自动建表）
- DNS 应答缓存
- UDP + TCP 服务端，UDP + TCP 上游（超时自动降级 TCP）

**不包含（明确排除）：**

- DNS over TLS / DNS over HTTPS（服务端与上游均不支持）
- IPv6 业务逻辑（AAAA 不参与选择、不写 set，仅原样透传）
- nftables table / set 的自动创建
- nftables 元素的 TTL 过期（元素永久保留）
- 多组 / 角色可配置的分组（分组固定为 cn / foreign 两组）
- 域名规则、hosts 文件、DDNS、speed-check 等 smartdns 其他特性
- 缓存预加载、缓存持久化到磁盘

### 1.3 成功标准

- 客户端查询一个中国站点（cn 上游返回中国 IP）时，最终应答为 cn 上游结果。
- 客户端查询一个境外站点（cn 上游返回非中国 IP）时，最终应答为 foreign 上游结果。
- cn 上游不可用时，最终应答为 foreign 上游结果。
- cn 与 foreign 上游均不可用时，返回 SERVFAIL。
- 最终应答中的 IP 按归属分别出现在配置的 cn set 与 foreign set 中。
- 上述行为可由自动化测试覆盖。

## 2. 架构

### 2.1 组件划分

每个组件单一职责，通过明确定义的接口通信，可独立测试。

```
cmd/gooddns/main.go        入口：解析配置、装配各组件、启动、信号处理
internal/config/           配置解析与校验（smartdns 风格 key-value）
internal/chnroute/         中国 IP 段：APNIC 拉取、解析、本地缓存、归属判定
internal/upstream/         上游组管理：组内竞速查询、UDP→TCP 降级
internal/selector/         选择策略：归属判定 + 降级链（纯函数）
internal/nftset/           nftables 元素写入（幂等）
internal/cache/            最终应答缓存
internal/server/           DNS 服务端：UDP/TCP 监听、查询编排
```

**依赖方向（单向，无环）：**

```
main → config
main → chnroute → (net/http, netipx)
main → upstream → (miekg/dns)
main → selector → chnroute
main → nftset → (google/nftables)
main → cache
main → server → upstream, selector, cache, nftset
```

### 2.2 核心接口

```go
// chnroute: 中国 IP 段判定
type Set struct { /* 内部持有 netipx.IPSet */ }
func (s *Set) IsChina(ip net.IP) bool
func (s *Set) IsChinaAddr(addr netip.Addr) bool

// selector: 纯函数策略，无 I/O、无网络依赖
type Choice struct {
    Response *dns.Msg   // 选中的应答；nil 表示无法应答
    Source   string     // "cn" | "foreign" | "" 
}
func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice

// upstream: 上游组
type Group struct { /* 一组同区域的上游 */ }
func (g *Group) Query(ctx, msg *dns.Msg) (*dns.Msg, error)

// nftset: 幂等写入
type Writer struct { /* table/family/set 标识 */ }
func (w *Writer) AddIPs(ips []net.IP) error

// cache: 最终应答缓存
type Cache struct { }
func (c *Cache) Get(key string) (*dns.Msg, bool)
func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration)
```

### 2.3 数据流

```
客户端 A 记录查询
  │
  ├─ server: 查缓存
  │    ├─ 命中 → 直接应答（仍写 nft set）
  │    └─ 未命中 ↓
  │
  ├─ 并发查询：
  │    ├─ cn 组：组内上游竞速，最快成功者胜
  │    └─ foreign 组：同上
  │
  ├─ selector.Select(cnResp, foreignResp, china)
  │    ├─ cn 成功 且 全部 A 记录 IP 都在中国段 → 采用 cn
  │    ├─ cn 成功 但含非中国 IP → 采用 foreign
  │    │    └─ foreign 失败 → 退回 cn
  │    ├─ cn 失败 → 采用 foreign
  │    │    └─ foreign 失败 → SERVFAIL
  │    └─ 两者都失败 → SERVFAIL
  │
  ├─ 写缓存（TTL = min(cn.TTL, foreign.TTL)，上限由配置约束）
  ├─ 按最终应答的 A 记录 IP 分类写 nft set
  └─ 应答客户端
```

### 2.4 关键设计决策

**selector 为纯函数。** 输入两组应答与中国段表，输出选中结果与来源。不触碰网络、不做 I/O。这使得最核心的策略逻辑可以在没有网络的环境下被完整单元测试覆盖。

**nft set 写入与应答解耦。** 写 set 失败不导致查询失败（记日志即可）——DNS 解析成功但防火墙路由未更新，远好于让用户完全解析不了。

**上游组内竞速而非全成功。** 单个上游延迟高或抖动不应拖垮整个组；任一上游失败时该组仍可能由其他上游成功满足。

**判定用「全部 IP 在中国段」。** 只要应答中混入一个非中国 IP，即认为这不是一个「中国解析结果」，改用 foreign 组结果。避免了混合应答带来的路由歧义。

## 3. 详细设计

### 3.1 配置格式

smartdns 风格 key-value。`#` 起始为注释，空行忽略。支持续行（行尾 `\`）。

```
bind [::]:53
bind-tcp [::]:53

server 223.5.5.5 -group cn
server 119.29.29.29 -group cn
server 8.8.8.8 -group foreign
server 1.1.1.1 -group foreign

nftset cn #4:inet#gooddns#cn_v4
nftset foreign #4:inet#gooddns#foreign_v4

chnroute-file /var/lib/gooddns/china_ip.txt
chnroute-refresh 24h

cache-size 4096
cache-max-ttl 600
log-level info
```

**指令语义：**

| 指令 | 说明 |
|---|---|
| `bind [addr]:port` | UDP 监听地址，可重复。缺省 `[::]:53` |
| `bind-tcp [addr]:port` | TCP 监听地址，可重复。缺省 `[::]:53` |
| `server <ip>[:port] -group <cn\|foreign>` | 上游 DNS，分组。缺省分组为 `foreign` |
| `nftset <cn\|foreign> #4:<family>#<table>#<set>` | 目标 nft set。缺省不写 set |
| `chnroute-file <path>` | 中国网段本地缓存文件路径 |
| `chnroute-refresh <duration>` | 后台刷新间隔，缺省 `24h` |
| `cache-size <n>` | 缓存条目上限，缺省 `4096`；`0` 禁用缓存 |
| `cache-max-ttl <seconds>` | 缓存 TTL 上限，缺省 `600` |
| `upstream-timeout <duration>` | 单个上游查询超时，缺省 `2s` |
| `log-level <debug\|info\|warn\|error>` | 日志级别，缺省 `info` |

**nftset 语法**沿用 smartdns 的 `#4:family#table#set` 格式（源自 smartdns `src/dns_conf/nftset.c`）。`#4:` 表示 IPv4 元素类型；本项目只写 A 记录，故仅需 `#4:`。

**校验规则**（任一不满足则启动失败并给出明确错误）：

- 每组至少配置一个上游（`cn` 与 `foreign` 都必须非空）
- `server` 地址必须是合法 IP
- `bind` 地址必须合法
- `nftset` 必须给出完整的 family#table#set 三段
- `chnroute-file` 路径的父目录须可创建

### 3.2 中国 IP 段（chnroute）

**数据源**：APNIC delegated statistics。

- URL：`https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest`
- 格式：`apnic|CN|ipv4|<start>|<count>|<date>|allocated`
- 解析：取 `apnic|CN|ipv4|*` 且末段为 `allocated` 或 `assigned` 的行，将 `[start, start+count)` 转成 IP 区间。**count 不一定是 2 的幂**（IPv4 恰好都是，IPv6 则有 19/21/35 等值），故按区间而非单前缀处理
- 规模：实测 v4 8713 段 + v6 1975 段 = 10688 行；经区间合并后约 7700 个前缀

**判定数据结构**：`go4.org/netipx` 的 `IPSetBuilder`，构建后调用 `IPSet.Contains(addr)` 做二分查找。

**加载流程**：

```
启动
  ├─ 读本地缓存文件（chnroute-file）
  │    ├─ 存在且可解析 → 加载，后台安排刷新
  │    └─ 不存在 → 拉取 APNIC → 写入缓存文件 → 加载
  ├─ 拉取失败且无本地缓存 → 退出并报错
  └─ 加载成功后，每 chnroute-refresh 间隔后台拉取并原子替换（写临时文件 + rename）
```

**为什么启动时拉不到数据就退出**：空网段表会让所有 IP 都被判定为非中国，导致所有查询都走 foreign 路由。这是个静默的错误行为，宁可启动失败。

**缓存文件格式**：每行一个 CIDR，`#` 开头为注释。程序自己写出，格式与 17mon/china_ip_list 兼容，便于人工检查与外部工具消费。

### 3.3 上游组（upstream）

**组内竞速**：

```
Query(ctx, msg):
  对组内每个上游并发发起查询（各自 goroutine + context timeout）
  谁先返回成功应答就采用，其余取消
  全部失败 → 返回错误
```

**UDP → TCP 降级**：每个上游先用 UDP 查询；若 UDP 超时或出错，改用 TCP 重试一次。上游协议在配置中固定为 UDP（不引入 per-upstream 协议配置，减少配置面）。

**超时**：默认 2s / 上游，可配置。全局 `upstream-timeout` 指令。

**并发安全**：`dns.Client` 无状态，可安全复用；每个 Group 持有一个 `*dns.Client` 与一个上游列表。

### 3.4 选择策略（selector）

纯函数。

```go
func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice
```

**判定步骤：**

1. 从 cn 应答中提取所有 A 记录的 IP
2. 若 cn 应答存在且至少有一条 A 记录，且**每一条**都满足 `china.IsChina(ip)` → 采用 cn
3. 否则若 foreign 应答存在且有 A 记录 → 采用 foreign
4. 否则若 cn 应答存在且有 A 记录 → 采用 cn（foreign 不可用的回退）
5. 否则 → 无结果（SERVFAIL）

**边界情况：**

- 应答含 CNAME 链：A 记录可能出现在 CNAME 之后。只取应答 A 记录区段（Answer 区）中 type=A 的记录，CNAME 不影响判定。
- 应答含多条 A 记录且部分为 0.0.0.0：视为无效 IP，跳过判定；若跳过导致 A 记录为空，则该应答视为「无可用 A 记录」。
- TTL 取值：cn 与 foreign 都成功时取 `min`；只有一个成功时取该成功的 TTL。

**`cn` 应答不含 A 记录**（例如只有 CNAME 或空应答）：视为 cn 失败，走 foreign 路径。

### 3.5 nftables 写入（nftset）

**行为**：程序**不创建** table 与 set，只往已存在的 set 中添加元素。若 table 或 set 不存在，记 error 日志并跳过写入（不影响 DNS 应答）。

**写入内容**：仅最终应答中的 A 记录 IP，按 `china.IsChina(ip)` 分为两组：

- 中国 IP → 写入配置的 cn set
- 非中国 IP → 写入配置的 foreign set

**地址族**：只写 `#4:`（IPv4）。若配置给的是 `#6:`，跳过并记 warning。

**失败处理**：写 set 失败**不影响** DNS 应答，记 error 日志继续。

**实现**：`github.com/google/nftables`。流程（已实测验证）：

1. `Conn.ListTables()` 找到 family 与名称匹配的 table
2. `Conn.GetSetByName(table, setName)` 取 set 定义（拿到 set ID）
3. `Conn.SetAddElements(set, elements)` 加入元素，`Conn.Flush()` 提交

`SetAddElements` 需要正确的 set ID，因此不能凭空构造 `Set` 结构体——必须先 `GetSetByName`。

**需 root 或 `CAP_NET_ADMIN`**。netlink 权限不足时报 `operation not permitted`。

**幂等性**：`nft add element` 对已存在元素不报错（实测第二次添加同一 IP 成功）。因此无需先读取 set 现有内容，重复写入安全。

**配置未指定 nftset**：完全跳过 nftables 相关代码路径，不做任何 netlink 操作。

### 3.6 缓存（cache）

**键**：查询名 + 类型 + （EDNS0 DO 位若有影响则纳入）。本项目只处理 A 记录，键为 `name|type`（name 小写规范化）。

**值**：完整的 DNS 应答报文（`*dns.Msg`）。

**TTL**：取自上游应答，受 `cache-max-ttl` 上限约束。`0` 表示不缓存（应答中 TTL=0 的记录不缓存）。

**淘汰**：条目数超 `cache-size` 时按 LRU 淘汰。`cache-size` 为 0 时禁用缓存。

**与 nft set 的关系**：缓存命中时**仍然**执行 nft set 写入（元素永久保留且幂等，重复写入无害），确保防火墙侧不丢失条目。

**并发**：读写加锁。

### 3.7 服务端（server）

**监听**：UDP + TCP，各自按配置地址列表绑定。默认 `[::]:53`。

**处理流程**（见 2.3 数据流）。

**EDNS0**：透传客户端的 OPT 记录到上游，返回时保留上游应答的 OPT。

**AAAA 查询**：原样透传上游应答——按 qtype 分发到 A / 非 A 两条路径，非 A 路径直接返回上游应答，不参与选择、不写 set、不缓存。

**CNAME 链**：上游应答中的 CNAME 记录原样保留在最终应答中。

**EDNS Client Subnet**：不解析 ECS，若客户端携带 ECS 则透传给上游（上游自行决定）。

**并发处理**：每个查询在独立 goroutine 中处理。

### 3.8 日志

使用标准库 `log/slog`，输出到 stderr。

| 级别 | 内容 |
|---|---|
| debug | 每次查询的组别选择过程、上游响应耗时 |
| info | 启动配置摘要、上游健康状态变化、网段表加载结果 |
| warn | nft set 写入失败、上游重试 |
| error | 上游组失败、配置错误、网段表加载失败 |

## 4. 依赖

| 依赖 | 版本 | 用途 |
|---|---|---|
| `github.com/miekg/dns` | v1.1.73 | DNS 报文解析与收发 |
| `github.com/google/nftables` | v0.3.0 | nftables netlink 写入 |
| `go4.org/netipx` | v0.0.0-20260823151212 | IP 段集合的构建与查找 |

均已实测可拉取并编译。

## 5. 测试策略

**单元测试（无网络依赖）：**

- `config`：各指令解析、错误配置必须报错
- `chnroute`：APNIC 文本解析（含边界：非 CN 行、allocated/assigned、count 转 CIDR）；`IsChina` 判定
- `selector`：选择策略全部分支 —— 全中国、含国外 IP、cn 失败、foreign 失败、两者失败、无 A 记录、0.0.0.0
- `cache`：TTL 上限、LRU 淘汰、TTL=0 不缓存
- `upstream`：组内竞速（用假上游）、UDP→TCP 降级、超时
- `nftset`：元素分类逻辑（真 nft 写入需要 root，用 build tag 或接口注入做单测）

**集成测试：**

- 启动本地假 DNS 上游（UDP），配置一组 cn / 一组 foreign，各自返回预置应答
- 查询并断言：最终应答内容、选择的来源组
- 断言 nft set 中元素正确（需 root，单独测试或 `-tags integration`）

**手工验证脚本：**

- `scripts/verify.sh`：起假上游 → 查询 → `nft list set` 检查元素

## 6. 部署

**构建**：`go build -o gooddns ./cmd/gooddns`

**nftables 前置准备**（由用户或部署脚本完成，程序不自动建）：

```
nft add table inet gooddns
nft add set inet gooddns cn_v4 { type ipv4_addr; }
nft add set inet gooddns foreign_v4 { type ipv4_addr; }
```

**权限**：绑定 53 端口与写 nftables 都需要 root 或相应 capability。

**systemd 服务**：提供 `gooddns.service` 示例。

## 7. 目录结构

```
gooddns/
├── cmd/gooddns/main.go
├── internal/
│   ├── config/config.go, config_test.go
│   ├── chnroute/chnroute.go, apnic.go, apnic_test.go, chnroute_test.go
│   ├── upstream/group.go, group_test.go
│   ├── selector/selector.go, selector_test.go
│   ├── nftset/writer.go, writer_test.go
│   ├── cache/cache.go, cache_test.go
│   └── server/server.go, server_test.go
├── etc/gooddns.conf
├── scripts/verify.sh
├── docs/superpowers/specs/2026-11-27-gooddns-design.md
├── go.mod
└── README.md
```
