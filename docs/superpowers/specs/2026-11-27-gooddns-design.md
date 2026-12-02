# gooddns 设计规格

一个精简版的 smartdns：Go 实现的 DNS 转发器，按「解析结果 IP 是否属于中国 IP 段」在两组上游 DNS 之间做选择，并把结果 IP 按区域写入 nftables set。

## 1. 目标与范围

### 1.1 目标

gooddns 监听 DNS 请求，同时向上游「中国组」和「非中国组」并发查询，根据应答 IP 的归属地选择最终结果，并将最终结果中的 IP 按中国 / 非中国分类写入 nftables set，供防火墙做逐 IP 的策略路由。

写入 nftables set 是**可选**的：cn 与 foreign 两个目标各自独立配置——只配一个、两个都配、都不配都合法。都不配时不启用 nftables 子系统。

### 1.2 范围

**包含：**

- 多上游 DNS，每个标记为 `cn` 或 `foreign`
- 并发查询上游，组内竞速（最快成功者胜）
- 基于 APNIC 中国网段表的归属判定与结果选择
- 最终应答 IP 写入 nftables set（永久保留，不自动建表）；**cn / foreign 两个 set 各自独立可选**
- DNS 应答缓存
- UDP + TCP 服务端，UDP + TCP 上游（超时自动降级 TCP）

**不包含（明确排除）：**

- DNS over TLS / DNS over HTTPS（服务端与上游均不支持）
- IPv6 地址参与中国/非中国判定（AAAA 不参与、不写 set；但 AAAA/HTTPS/SVCB 发往哪个组跟随 IPv4 路由结论，见 `2026-12-02-ipv6-follows-ipv4-route-design.md`；是否提供 v6 端点由每台上游的 `-drop-ipv6` 决定，见 `2026-11-30-per-upstream-drop-ipv6-design.md`）
- nftables table / set 的自动创建
- nftables 元素的 TTL 过期（元素永久保留）
- 多组 / 角色可配置的分组（分组固定为 cn / foreign 两组）
- 域名规则、hosts 文件、DDNS、speed-check 等 smartdns 其他特性
- 缓存预加载、缓存持久化到磁盘
- DNS over TLS / HTTPS、DNSSEC 验证、ECS 解析

### 1.3 成功标准

- 客户端查询一个中国站点（cn 上游返回中国 IP）时，最终应答为 cn 上游结果。
- 客户端查询一个境外站点（cn 上游返回非中国 IP）时，最终应答为 foreign 上游结果。
- cn 上游不可用时，最终应答为 foreign 上游结果。
- cn 与 foreign 上游均不可用时，返回 SERVFAIL。
- 最终应答中的 IP 按归属分别出现在配置的 cn set 与 foreign set 中（仅写入已配置的那一侧）。
- 两个 nftset 都不配置时，程序正常运行，不做任何 netlink 操作，不需要 root 权限。
- 标记了 `-drop-ipv6` 的上游不接收 AAAA 查询，其应答中不含任何 AAAA 记录，但保留 CNAME 链与 SOA。
- AAAA/HTTPS/SVCB 跟随同一域名的 IPv4 路由：优先组没有该类型记录或查询失败时回退另一组，NXDOMAIN 不回退。
- A 记录较多的域名（应答超过 512 字节）客户端仍能正常收到完整应答，不会因 UDP 超长而失败。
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

// nftset: 幂等写入；cn / foreign 两个目标各自可为 nil（未配置）
type Writer struct { /* 两个可选的 set 引用 */ }
func (w *Writer) AddIPs(cn, foreign []net.IP) error   // nil 侧不写

// cache: 最终应答缓存
type Cache struct { }
func (c *Cache) Get(key string) (*dns.Msg, bool)
func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration)
```

### 2.3 数据流

```
客户端查询
  │
  ├─ qtype == A：
  │    ├─ server: 查缓存
  │    │    ├─ 命中 → 直接应答（仍写 nft set）
  │    │    └─ 未命中 ↓
  │    │
  │    ├─ 并发查询：
  │    │    ├─ cn 组：组内上游竞速，最快成功者胜
  │    │    └─ foreign 组：同上
  │    │
  │    ├─ selector.Select(cnResp, foreignResp, china)
  │    │    ├─ cn 成功 且 全部 A 记录 IP 都在中国段 → 采用 cn
  │    │    ├─ cn 成功 但含非中国 IP → 采用 foreign
  │    │    │    └─ foreign 失败 → 退回 cn
  │    │    ├─ cn 失败 → 采用 foreign
  │    │    │    └─ foreign 失败 → SERVFAIL
  │    │    └─ 两者都失败 → SERVFAIL
  │    │
  │    ├─ 写缓存（TTL = 被选中应答的 TTL（见 §3.4），上限由配置约束）
  │    ├─ 按最终应答的 A 记录 IP 分类：
  │    │    ├─ 中国 IP → 写 cn set（若已配置）
  │    │    └─ 非中国 IP → 写 foreign set（若已配置）
  │    └─ 应答客户端
  │
  └─ qtype != A（AAAA 等）：
       ├─ AAAA / HTTPS / SVCB（类 IN）：按 IPv4 路由选择优先组，
       │  优先组无该类型记录或失败时回退另一组，见
       │  `2026-12-02-ipv6-follows-ipv4-route-design.md`
       ├─ 其余类型：两组并发透传竞速
       └─ 每台上游的 `-drop-ipv6` 标记在组内过滤，见
          `2026-11-30-per-upstream-drop-ipv6-design.md`
```

**nft set 写入是可选的**：cn / foreign 两个 set 各自独立配置，只配一个、两个都配、都不配都合法。都不配时整个 nftables 子系统不启用，程序不做任何 netlink 操作，也不需要 root 权限。

### 2.4 关键设计决策

**selector 为纯函数。** 输入两组应答与中国段表，输出选中结果与来源。不触碰网络、不做 I/O。这使得最核心的策略逻辑可以在没有网络的环境下被完整单元测试覆盖。

**nft set 写入与应答解耦。** 写 set 失败不导致查询失败（记日志即可）——DNS 解析成功但防火墙路由未更新，远好于让用户完全解析不了。

**nft set 写入整体可选。** cn 与 foreign 两个目标各自独立配置。都不配置时 nftables 子系统完全不启用，程序不碰 netlink，也就不需要 root 或 `CAP_NET_ADMIN`——这让 gooddns 可以作为一个纯 DNS 转发器部署。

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
upstream-timeout 2s
max-inflight 256
log-level info
```

`nftset` 两行各自独立：只写其中一行、只写两行、都不写都合法。都不写时不启用 nftables 子系统，程序不需要 root 权限。

**指令语义：**

| 指令 | 说明 |
|---|---|
| `bind [addr]:port` | UDP 监听地址，可重复。缺省 `[::]:53` |
| `bind-tcp [addr]:port` | TCP 监听地址，可重复。缺省 `[::]:53` |
| `server <ip>[:port] [-group <cn\|foreign>] [-drop-ipv6]` | 上游 DNS，分组。缺省分组为 `foreign`。`-drop-ipv6` 标记该上游不提供 v6 端点，语义见 `2026-11-30-per-upstream-drop-ipv6-design.md` |
| `nftset <cn\|foreign> #4:<family>#<table>#<set>` | 目标 nft set，**cn 与 foreign 各自独立可选**。未配置的一侧完全不写入，也不做任何 netlink 操作 |
| `chnroute-file <path>` | 中国网段本地缓存文件路径，缺省 `/var/lib/gooddns/china_ip.txt`。父目录自动创建 |
| `chnroute-refresh <duration>` | 后台刷新间隔，缺省 `24h` |
| `cache-size <n>` | 缓存条目上限，缺省 `4096`，上限 `1048576`；`0` 禁用缓存 |
| `cache-max-ttl <seconds>` | 缓存 TTL 上限，缺省 `600` |
| `upstream-timeout <duration>` | 单个上游查询超时，缺省 `2s`，必须 ≥ `2ns`（`1ns` 时 UDP 的 2/3 预算整数除法取整为零，所有查询必然失败） |
| `max-inflight <n>` | 同时处理的**客户端查询**上限，缺省 `256`，上限 `1048576`。一个配额代表一次需要转发上游的查询：它会向 cn 与 foreign 各发起一次，组内再按上游地址数并发；达到上限后新查询直接返回 SERVFAIL。命中缓存的查询不占用配额 |
| `log-level <debug\|info\|warn\|error>` | 日志级别，缺省 `info` |

**nftset 语法**沿用 smartdns 的 `#4:family#table#set` 格式（源自 smartdns `src/dns_conf/nftset.c`）。`#4:` 表示 IPv4 元素类型；本项目只写 A 记录，故仅需 `#4:`。

**校验规则**（任一不满足则启动失败并给出明确错误）：

- 每组至少配置一个上游（`cn` 与 `foreign` 都必须非空）
- `server` 地址必须是合法 IP
- `bind` 地址必须合法
- `nftset` 若出现，必须给出完整的 family#table#set 三段
- `chnroute-file` 路径的父目录须可创建

**nftset 的四种组合**（全部合法，无需任何一条都必须写）：

| 配置 | 行为 |
|---|---|
| 只配 `nftset cn ...` | 只写中国 IP，foreign IP 不写入 |
| 只配 `nftset foreign ...` | 只写非中国 IP，中国 IP 不写入 |
| 两个都配 | 两类 IP 分别写入各自的 set |
| 都不配 | **完全不写任何 set**，程序不做任何 netlink 操作，也不需要 root/CAP_NET_ADMIN 权限 |

对应地，未配置的一侧在运行时被直接跳过：分类阶段照常把 IP 分成中国/非中国两类，但未配置的那一类被丢弃，不产生任何写入动作。

### 3.2 中国 IP 段（chnroute）

**数据源**：**只用 APNIC delegated statistics**，单一数据源。

- URL：`https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest`
- 格式：`apnic|CN|ipv4|<start>|<count>|<date>|<status>`
- 解析：取国家字段为 `CN`、类型为 `ipv4`、状态为 `allocated` 或 `assigned` 的行，将 `[start, start+count)` 转成 IP 区间。**count 未必是 2 的幂**，故按区间而非单前缀处理（IPv4 段的 count 恰好都是 2 的幂，但解析器不依赖这一点）
- 状态值：实测 CN 的 ipv4 行只有两种状态——`allocated`（8713 行）与 `assigned`（84 行），**两者都要纳入**。文件中的 `summary` 行国家字段是 `*`，会被 CN 过滤掉，不需特殊处理
- 规模：8797 行；经区间合并后约 5500 个前缀（实测 `netipx.IPSetBuilder` 合并 8797 个区间得到 5499 个前缀）

**只取 IPv4**：本项目的业务逻辑只处理 A 记录（AAAA 透传或丢弃，都不参与判定），因此网段表只加载 IPv4 部分。APNIC 文件中的 IPv6 行直接跳过。这既省内存，也让「中国 IP」的含义与实际写入 set 的内容严格一致。

**判定数据结构**：`go4.org/netipx` 的 `IPSetBuilder`，构建后调用 `IPSet.Contains(addr)` 做二分查找。

**单一数据源的已知取舍**：APNIC 的 CN 分配不等于「实际在中国运营的地址空间」。中国运营商与云厂商有部分地址注册在**香港、新加坡**等 APNIC 其他分区下，实测约有 635 个前缀（其中含 `43.0.0.0/10`、`8.160.0.0/11` 等阿里云/腾讯海外段）在中国运营但不在 APNIC-CN 名单内，这些地址会被判为「非中国」。

本项目**确定只使用 APNIC 单一数据源**，不合并其他来源。理由：
- APNIC 是权威的注册数据，日更、格式稳定、许可清晰（无 17mon 的 CC-BY-NC-SA 非商业限制）
- 单一数据源意味着判定语义唯一且可解释——「中国 IP」= APNIC 登记给 CN 的地址空间，边界清晰无歧义
- 避免多源更新频率不一致带来的维护复杂度

已知代价：注册在境外但实际在中国运营的地址段会被判为非中国，导致对应域名的 cn 应答被拒绝、改用 foreign 应答。这是可接受的——这类地址段本就属于「境外节点」，走 foreign 路由在网络层面通常也是正确的。

**加载流程**：

```
启动
  ├─ 读本地缓存文件（chnroute-file，路径可配置）
  │    ├─ 存在且可解析 → 加载，后台安排刷新
  │    └─ 不存在 → 拉取 APNIC → 写入缓存文件 → 加载
  ├─ 拉取失败且无本地缓存 → 退出并报错
  └─ 加载成功后，每 chnroute-refresh 间隔后台拉取并原子替换
```

**缓存文件路径可配置**：`chnroute-file <path>` 指定中国 IP 段文件的存放路径。默认 `/var/lib/gooddns/china_ip.txt`。父目录在启动时自动创建（`os.MkdirAll`）。

**原子更新（防读写冲突）**：刷新时**先写临时文件，写完再 rename 为正式文件**。临时文件与正式文件**在同一目录**，命名为 `<正式文件名>.tmp`（例如 `china_ip.txt.tmp`）。

- 同目录是 rename 生效的前提：跨文件系统的 rename 会失败（`EXDEV`），同目录则 rename 是原子的。
- 先写临时文件可避免「正在写入的半截文件」被读进程看到。
- 刷新流程：写 `<path>.tmp` → `fsync` → `rename` 到 `<path>` → 目录 `fsync`。rename 是原子操作，读进程要么看到旧的完整文件，要么看到新的完整文件，不会看到中间状态。
- 失败时删除临时文件，保留旧的正式文件继续服务。
- **不跟随最终符号链接**：刷新通常以 root 运行，若 `<path>` 是攻击者在可写目录里放置的链接，跟随链接会覆盖任意已有文件。rename 直接替换链接本身并记一条 warning；需要保留链接语义时应把 `chnroute-file` 配成真实文件路径。临时路径用 `O_NOFOLLOW` 打开，防止预置链接改写临时文件。目录本身须为 root 所有且不可被普通用户写入。

**刷新时的读**：刷新不会阻塞正在进行的查询判定。判定用的网段表是内存中的不可变快照，后台刷新完成后用新快照原子替换指针（`atomic.Pointer`）。

**为什么启动时拉不到数据就退出**：空网段表会让所有 IP 都被判定为非中国，导致所有查询都走 foreign 路由。这是个静默的错误行为，宁可启动失败。

**缓存文件格式**：每行一个 CIDR，`#` 开头为注释。程序自己写出，采用通用的 `CIDR` 列表格式，便于人工检查与外部工具消费（如 `grep`、`ipcalc`）。

### 3.3 上游组（upstream）

**组内竞速**：

```
Query(ctx, msg):
  对组内每个上游并发发起查询（各自 goroutine + context timeout）
  可判定为最终答案的应答 → 立即采用，取消其余
  负应答 → 保留并按质量排序，等一个短宽限期看是否有 peer 给出记录
  宽限期到期或全部返回 → 返回已保留的最佳应答；全部失败 → 返回错误
```

**「可判定为最终答案」的条件**（缺一不可）：

1. 成功 rcode、未截断
2. 携带与查询匹配的记录：owner 在 qname 或其 CNAME 链上、class 与问题一致、类型为所请求的类型（CNAME 仅在被请求时算数；ANY 接受任意非签名记录；RRSIG 仅在 RRSIG 查询时算数）
3. CNAME 结构合法：同一 owner 不声明两个目标、无环、CNAME owner 上无其他数据

「匹配」而非「任意记录」是必需的：一个损坏或恶意的上游可以只附一条无关记录就赢得竞速，取消正握着真正答案的 peer——这正是竞速逻辑要防止的失败。

**cn 组额外条件**：所有 A 记录必须都是中国 IP（见 §3.4）。不满足的应答不取消其余上游，但仍保留为候选——peer 可能给出符合策略的答案。

**负应答的宽限期**：NODATA/NXDOMAIN 等不立即胜出，按其信息量排序（NODATA > NXDOMAIN > 截断 > REFUSED > SERVFAIL），并等待 `upstream-timeout/2`（上限 1 秒）以便慢一点的 peer 给出真正的记录。没有这个窗口，一条陈旧的负缓存就会压过健康的上游；窗口太长，每个不存在的名字都要等满超时。

**策略拒绝的应答不进入宽限期**：它携带记录、只是不符合策略，应该给可能符合策略的 peer 完整预算。

**cn 决定性的情形不必等 foreign**：cn 返回全部中国 IP 的应答时，`Select` 的首个分支必然选它，缓存 TTL 与 nft 分类也都取自 cn，foreign 的应答不影响任何结果，因此直接结束竞速。

**UDP → TCP 降级**：每个上游先用 UDP 查询；若 UDP 超时或出错，改用 TCP 重试一次。上游协议在配置中固定为 UDP（不引入 per-upstream 协议配置，减少配置面）。

**必须向客户端广告 EDNS0**：向客户端应答时始终附带 OPT 记录，UDP 缓冲大小设为 4096。这不只是「支持 EDNS0」，而是正确性的必要条件——原因见 3.8「UDP 截断」。

**超时**：默认 2s / 上游，可配置。全局 `upstream-timeout` 指令。该预算覆盖 UDP 尝试与 TCP 重试：UDP 只使用前 2/3，剩余 1/3 留给 TCP——否则 UDP 超时会耗尽调用方 deadline，使只能走 TCP 的上游被误判为失败。

**并发安全**：`dns.Client` 无状态，可安全复用；每个 Group 持有一个 `*dns.Client` 与一个上游列表。

**事务 ID**：发给上游的查询用 `dns.Id()` 重新随机生成事务 ID，**不复用客户端 ID**。否则攻击者知道 qname 后只需猜中临时源端口即可伪造应答（缓存投毒）；随机 ID 让每条查询额外获得 16 位熵，`validateResponse` 会校验它。

**上游查询的 TC 处理**：`dns.Client` **不会**在收到 TC=1 时自动改用 TCP 重试（实测确认：上游返回 TC=1 且只含 2 条 A 记录时，客户端原样收到这 2 条记录，不会自动补全为 40 条）。因此上游查询必须自行处理：若应答 `Truncated == true`，改用 TCP 重发一次，用完整应答替换。

这一条与 3.8「客户端侧截断」是**两个不同的问题**，都要处理：
- 上游侧 TC：上游的应答被截断 → 我们需要 TCP 重试拿完整答案
- 客户端侧截断：我们给客户端的应答太大 → 我们需要设置 TC 让客户端用 TCP 重试

### 3.4 选择策略（selector）

纯函数。

```go
func Select(cn, foreign *dns.Msg, china *chnroute.Set) Choice
```

**判定步骤：**

1. 从 cn 应答中提取所有 A 记录的 IP
2. 若 cn 应答存在且至少有一条 A 记录，且**每一条**都满足 `china.IsChina(ip)` → 采用 cn
3. 否则若 foreign 应答存在且有 A 记录 → 采用 foreign
4. 否则若 cn 有 A 记录，且 foreign **未给出可用应答** → 采用 cn（foreign 不可用的回退）
5. 否则（cn 有 A 但非全部中国 IP，foreign 给出了应答——含 NXDOMAIN/NODATA）→ 采用 foreign 的应答
6. 否则 → 只在 NODATA（NOERROR 无 A）与 NXDOMAIN 之间排序取优；协议失败（REFUSED/SERVFAIL/NOTAUTH/FORMERR/NOTIMP 等）**不可选**，因此两组都失败时返回 SERVFAIL

**第 4、5 步的取舍**：「cn 的 IP 必须全部属于中国」这条规则的目的是避免把国外地址写进 foreign 分流集合。若 cn 返回混合地址而 foreign 已经明确作答（哪怕是 NXDOMAIN），采用 cn 的混合应答会让国外地址进入 foreign set——正是规则要防止的。因此只有 foreign **完全没有可用应答**时，cn 的混合应答才作为兜底。

**「foreign 给出可用应答」的判定**：rcode 为 NOERROR 或 NXDOMAIN，且消息是应答而非查询。SERVFAIL/REFUSED/FORMERR 描述的是这一刻的故障，不是名字的状态，不算可用应答。

**边界情况：**

- 应答含 CNAME 链：A 记录可能出现在 CNAME 之后。只取应答 A 记录区段（Answer 区）中 type=A 的记录，CNAME 不影响判定。
- 应答含多条 A 记录且部分为 0.0.0.0：视为无效 IP，跳过判定；若跳过导致 A 记录为空，则该应答视为「无可用 A 记录」。`0.0.0.0` 同样**不写入 nft set**：它是「无地址」的标记而非目的地，写入后会让分流与防火墙规则把它当真实地外部地址匹配。判定与写入必须使用同一套过滤规则。
- TTL 取值：**缓存寿命**取自**被选中**的那份应答。选中的是正向应答时用该组的记录 TTL；选中的是负应答时用其 authority SOA（RFC 2308 的 `min(SOA TTL, MINIMUM)`），无 SOA 则不缓存。被拒绝的那一组的 A TTL **不得**参与——否则会把一个已被策略否决的应答的寿命强加给真正在服务的应答。回给客户端的 TTL 取被选中应答自身的记录 TTL，再受 `cache-max-ttl` 截断。

**`cn` 应答不含 A 记录**（例如只有 CNAME 或空应答）：视为 cn 失败，走 foreign 路径。

### 3.5 nftables 写入（nftset）

**行为**：程序**不创建** table 与 set，只往已存在的 set 中添加元素。若 table 或 set 不存在，记 error 日志并跳过写入（不影响 DNS 应答）。

**写入是可选的**：cn 与 foreign 两个 set 各自独立。未配置的一侧不写入任何内容。当两侧都未配置时，整个 nftables 子系统不启用，程序不做任何 netlink 操作，**运行不需要 root 或 CAP_NET_ADMIN**。

**写入内容**：仅**实际交付给客户端的应答**中的 A 记录 IP（即经过截断之后的那份），按 `china.IsChina(ip)` 分为两组：

- 中国 IP → 写入配置的 cn set（若该 set 已配置）
- 非中国 IP → 写入配置的 foreign set（若该 set 已配置）

分类本身无条件进行（无论是否配置了 set，都照常判定 IP 归属），只是未配置的一侧被丢弃不写。这样「只写一侧」与「两侧都写」共用同一套代码路径。

**地址族**：只写 IPv4。配置 `#6:` 或 `family=ip6` 时该目标被视为不可用（记 warning），`Enabled()` 保持 false，避免日志声称 nftables 已启用却永远写不进去。

**失败处理**：写 set 失败**不影响** DNS 应答，记 warning 继续；失败日志限速为每 30s 一条，防止一个写错的 set 为每条应答刷屏。

**去重**：nftables 元素永久保留，重复添加相同 IP 集合没有意义。服务端按规范化（排序、去重）后的 IP 集合哈希去重，同一集合 1 分钟内只写一次，避免缓存命中路径被客户端放大成 netlink 写入风暴。去重只在**写入成功后**记账；写入失败立即释放，下一条应答可重试（否则 set 会在失败后空置整整一个窗口）。两个目标都未配置时 `writeNFT` 直接返回，不做哈希也不增长去重表。去重表上限 8192 条，达到上限时清空（代价仅是少量重复写入）；过期扫描每个去重窗口（1 分钟）最多一次，避免每条应答都遍历整个表。

**实现**：`github.com/google/nftables`。流程（已实测验证）：

1. 首次写入时 `Conn.ListTableOfFamily` 找到 table，再用 `Conn.GetSetByName` 取 set 定义（拿到 set ID）
2. 解析结果按目标缓存并复用；解析失败缓存 30s，期间不再重试
3. 每次写入用新的 `Conn` 执行 `Conn.SetAddElements(set, elements)` 与 `Conn.Flush()`；失败时丢弃缓存，下次重新解析

`SetAddElements` 需要正确的 set ID，因此不能凭空构造 `Set` 结构体——必须先 `GetSetByName`。

**需 root 或 `CAP_NET_ADMIN`**。netlink 权限不足时报 `operation not permitted`。

**幂等性**：`nft add element` 对已存在元素不报错（实测第二次添加同一 IP 成功）。因此无需先读取 set 现有内容，重复写入安全。

**未配置的一侧**：该侧的 set 引用为空，分类结果直接丢弃，不调用任何 nftables API。

### 3.6 缓存（cache）

**键**：查询名 + 类型 + 类 + EDNS0 DO 位 + CD 位 + **chnroute 代次**（name 小写规范化）。代次在路由表更换时递增，因此刷新后不会继续用旧策略选出的应答——「cn 的 IP 必须全部属于中国」是在填充缓存时判定的，跨表重放等于用旧策略处理新数据。DO 位会改变上游是否返回 RRSIG；CD 位允许验证型上游返回未通过验证的数据。两者都会改变应答，因此必须参与键。携带 ECS、DAU、DHU 或 N3U 的请求**不读写缓存**：前三者是 DNSSEC 算法/哈希能力的声明，会让上游返回裁剪过的结果，编入键会把条目数乘以客户端可任意组合的维度；ECS 的应答取决于客户端子网，若把子网纳入键，客户端可用任意子网填满缓存。

**值**：完整的 DNS 应答报文（`*dns.Msg`）。

**TTL**：取自上游应答，受 `cache-max-ttl` 上限约束。`0` 表示不缓存（应答中 TTL=0 的记录不缓存）。

该上限同时作用于**回给客户端的应答**（Answer/Authority/Additional 三段，OPT 除外）：只限缓存寿命而不限应答 TTL 时，未命中缓存的那一次查询会把上游原始 TTL（例如 300 秒）交给客户端，使客户端缓存时间超过本进程允许的时限，命中与未命中看到的 TTL 也会跳变。截断只降不升，低于上限的 TTL 保持原值。`cache-max-ttl 0` 仅关闭缓存，不把应答 TTL 归零。

**淘汰**：条目数超 `cache-size` 时按 LRU 淘汰。`cache-size` 为 0 时禁用缓存。

**体积上限**：单条应答超过 8 KiB（按**未压缩**线格式计算）时**不缓存**（仍正常返回）。`cache-size` 只限制条目数；若攻击者控制权威区返回上千条 A 记录，每条几十 KiB，按条目计数会让默认 4096 条缓存膨胀到数百 MiB，构成远程内存耗尽。超过上限的应答照常应答（必要时按 UDP 上限截断），只是不进入缓存。

**只缓存 A 记录查询**：非 A 查询（AAAA 等）不进缓存——每次都要取上游最新结果，标记上游的应答每次都要重新剥离 AAAA，缓存收益低且语义易出错。

**路由结论缓存**：A 查询选中后额外记录「该域名的 A 记录是否全部在中国」的布尔值，供 AAAA/HTTPS/SVCB 选路使用。键为域名 + 中国网段表 generation + CD 位（DO 只影响 RRSIG，不改变 A 记录，故不参与），TTL 取自该 A 应答并受 `cache-max-ttl` 约束，条目上限 8192，按窗口清理过期项。它不保存应答内容，只保存选路结论；`cache-size 0` / `cache-max-ttl 0` 时不保留，每条 IPv6 查询重新探测。完整语义见 `2026-12-02-ipv6-follows-ipv4-route-design.md`。

**与 nft set 的关系**：缓存命中时**仍然**执行 nft set 写入（元素永久保留且幂等，重复写入无害），确保防火墙侧不丢失条目。未配置任何 nftset 时此步骤整体跳过。

**并发**：读写加锁；`Set` 与 `Get` 的过期删除使用同一把锁，避免删除刚写入的新条目。

### 3.7 服务端（server）

**监听**：UDP + TCP，各自按配置地址列表绑定。默认 `[::]:53`。

**处理流程**（见 2.3 数据流）。

**EDNS0**：**始终**在应答中附带 OPT 记录，UDP 缓冲大小 4096，并回显请求的 DO 位（RFC 3225）。原因见 3.8「UDP 截断」——这不是可选特性，而是避免响应过大时客户端直接收包失败的必要条件。客户端请求里带的 ECS 等子选项原样透传给上游。

**panic 隔离**：`miekg/dns` 调用 `Handler.ServeDNS` 时**不做 recover**，处理函数里任何一处 panic 都会终止整个进程，连同所有监听器与其他在途查询。因此每个请求的处理入口都带 `recover`：捕获后记录 panic 值与堆栈，并向该客户端返回 SERVFAIL，进程继续服务后续请求。发送 SERVFAIL 这一步本身也用 `recover` 包裹——否则一个已经断开的连接会让兜底路径二次 panic，正好绕过防护。一次 panic 只会影响触发它的那一个查询。

**AAAA / HTTPS / SVCB 查询**：按 qtype 分发到 A / 非 A 两条路径。类 IN 的 AAAA、HTTPS、SVCB 不参与中国/非中国地址判定，但**跟随同一域名的 IPv4 路由**选择优先组：

- IPv4 选中 cn → IPv6 优先 cn；IPv4 选中 foreign 或没有可用 IPv4 结论 → 优先 foreign
- 优先组给出该类型的记录（AAAA，或 HTTPS/SVCB 记录）时直接使用，即使另一组先应答
- 优先组 NXDOMAIN 时保留 NXDOMAIN，不回退
- 优先组 NODATA、截断、REFUSED 等失败、超时，或该组上游全部带 `-drop-ipv6` 时，使用另一组的可用应答
- 两组都没有可用应答且至少一组报告「没有可用上游」时，返回 NOERROR + 合成 SOA；否则 SERVFAIL
- 没有已缓存的 IPv4 结论时，向 cn 组并发探测一次 A 记录；探测与 IPv6 查询并行，结论按域名缓存
- 携带 ECS/DAU/DHU/N3U 的查询转发这些选项给探测，但不写路由缓存

完整语义见 `2026-12-02-ipv6-follows-ipv4-route-design.md`。AAAA 应答不参与选择、不写 set、不缓存。

每台上游的 `-drop-ipv6` 标记仍在组内生效，过滤器在应答进入竞速之前运行，完整语义见 `2026-11-30-per-upstream-drop-ipv6-design.md`：

- 未标记的上游：**原样透传**其 AAAA 应答
- 标记了 `-drop-ipv6` 的上游：**不接收 AAAA 查询**；其其他应答中的 AAAA 记录全部剥离，只保留 CNAME 链与 SOA

该剥离作用于**透传路径**——除类 IN 的 A 查询以外的每一条查询，而不只是 AAAA 查询。类 IN 的 A 查询豁免过滤，因为 A 应答本就不含 IPv6 端点。标记上游对 `ANY` 查询的应答同样会被剥离，`HTTPS`/`SVCB` 记录中的 `ipv6hint` 键值也会被移除（保留 `ipv4hint` 等同条记录中的 IPv4 信息）。现代客户端默认查询 HTTPS/SVCB，若只拦截 AAAA，`ipv6hint` 仍会让客户端拿到 IPv6 地址，绕过基于 IPv4 的策略路由。

剥离时的附带修正：

- `mandatory` 中列出的 `ipv6hint` 一并移除（RFC 9460 要求 mandatory 的每个键都必须真实存在，否则整条记录被客户端拒绝）；清空后的 `mandatory` 键整体删除。
- 覆盖被改动 RRset 的 `RRSIG` 一并移除（AAAA 被删、SVCB/HTTPS 被改写后签名已不成立），避免留下无法验证的孤立签名。
- 只有剥离后**成为 NODATA**（只剩 CNAME/RRSIG）时才合成 SOA；仍有 A 等记录的 `ANY`/`HTTPS` 正值应答不会附带 SOA，避免为整个名字制造假的负缓存信息。错误应答（REFUSED/SERVFAIL 等）与被截断的应答也不合成 SOA，它们不是 RFC 2308 的负应答形态。

**标记上游为何直接跳过 AAAA 查询**：该上游已被声明不提供 v6 端点，问它只会浪费一次往返并让竞速等满预算。两组的上游全部被标记时，服务端不发起任何查询，直接返回 NOERROR + 合成 SOA；只标记了路由优先组时，AAAA 回退到另一组；没有任何组给出可用应答时返回 NODATA 而不是 SERVFAIL。对仍被查询的其他 qtype，剥离保留 CNAME 与 SOA 语义，客户端不会拿到 IPv6 端点绕过基于 IPv4 的策略路由。

**被标记上游应答的剥离结果**：
- RCODE：沿用上游（通常 NOERROR；若上游返回 NXDOMAIN 也沿用）
- Answer 区：CNAME 记录保留，AAAA 记录剥离
- Authority 区：保留非 IPv6 记录（含上游 SOA）；若剥离后成为 NODATA 且没有 SOA，构造一个最小 SOA（`minimum 60`）
- Additional 区：无 AAAA，SVCB/HTTPS 的 `ipv6hint` 键值剥离

构造最小 SOA 时，`hostmaster.` + qname 可能超过 255 字节的域名线格式上限，而 `Pack()` 仍会成功，导致严格解析器拒绝整个应答。因此仅当 `dns.IsDomainName` 接受该名字时才拼接；否则 mailbox 回退为 `hostmaster.`。

这样客户端看到的是「该名称没有 IPv6 地址」，不会反复重试，也不会拿到 IPv6 地址绕过基于 IPv4 的策略路由。

**已实测的上游应答结构**（用于验证上述剥离逻辑）：

- 带 CNAME 的 AAAA 应答（`www.qq.com. AAAA`）：Answer 区为 `CNAME` + 2 条 `AAAA`。剥离 AAAA 后 CNAME 完整保留，符合预期。
- NODATA 应答（`twitter.com. AAAA`）：rcode=NOERROR，Answer 区为空，**SOA 位于 Authority 区**。这正是标准 NODATA 形态，剥离逻辑把 SOA 留在 Authority 区即可得到同样的结果。

**CNAME 链**：上游应答中的 CNAME 记录原样保留在最终应答中。

**并发处理**：每个查询在独立 goroutine 中处理。

### 3.8 UDP 截断（关键正确性要求）

**问题**：DNS over UDP 的单报文上限是 512 字节（无 EDNS0）或客户端广告的缓冲大小。超出时必须设置 TC 位并截断应答，否则客户端收包失败。

**实测发现 1 —— `miekg/dns` 的 Server 不会自动截断应答**。`dns.Server` 只用 `UDPSize`（默认 512）作为**读**缓冲，写应答时不做任何截断（源码 `server.go` 的 `WriteMsg` 直接 `m.Pack()` 后写出）。

后果实测（本地起一个返回 40 条 A 记录的假服务器，不做任何截断）：

- 客户端广告 EDNS0=512 → 服务端发出 986 字节 → **客户端报 `dns: buffer size too small`，直接失败**
- 客户端不带 EDNS0 → 同样失败

也就是说，若不做处理，遇到 A 记录较多的域名（如实测 `www.douyin.com.` 23 条、`www.163.com.` 18 条、`www.bytedance.com.` 18 条）时，客户端会**收不到应答**，而不是降级重试。

**解决**：应答客户端前，按客户端广告的缓冲大小截断，但**不超过自身广告的 4096 字节**：

```go
size := dns.MinMsgSize            // 512，无 EDNS0 时的上限
if opt := req.IsEdns0(); opt != nil {
    size = int(opt.UDPSize())     // 客户端广告的缓冲大小
}
if size > 4096 {                  // 自身广告的上限
    size = 4096
}
resp.Truncate(size)               // 置 TC 位并裁剪记录
```

上限很重要：若客户端广告 65535 就回 65535 字节，一个 37 字节的伪造源地址查询可换来约 52 KB（约 1400 倍）的分片 UDP 应答，把解析器变成高倍率反射器。TCP 路径仍使用 `dns.MaxMsgSize`，大应答在 TCP 上不受影响。

实测该修复生效（按**线上真实字节数**测量，非重新打包长度）：

- 客户端不带 EDNS0 → 499 字节、29 条记录、TC=1（客户端据此改用 TCP 重试）
- 客户端广告 EDNS0=512 → 499 字节、29 条记录、TC=1
- 客户端广告 EDNS0=1232 或 4096 → 915 字节、40 条记录、TC=0（完整应答）

**测量方法的重要说明**：`Msg.Len()` 返回的是**未压缩**的长度，而 `Msg.Pack()` 会做名称压缩，两者不等。用 `Len()` 判断报文大小会得出错误结论——实测 `Truncate(512)` 后 `Len()` 报 673/746，但**线上实际只有 499 字节**。判断报文是否超限必须用 `len(m.Pack())`，不能用 `m.Len()`。

**实现策略**：

- 始终在应答中附带 OPT，UDP size = 4096（客户端即使不广告也能收下完整应答）。这是对 RFC 6891 §7「应答方不得对无 OPT 的请求附 OPT」的**有意偏离**：该条款的前提是应答方能按客户端的真实能力作答，而实测表明不附 OPT 时客户端按 512 字节收包，遇到多 A 记录的域名直接失败（见上文实测）。附 OPT 让客户端能收下完整应答，且因为截断预算仍是 `min(客户端广告, 4096)`，并未扩大反射面
- 截断前**先剥离 OPT**：`resp.IsEdns0()` 取出并从 `resp.Extra` 中移除
- 对剩余部分调用 `resp.Truncate(size)`
- 把 OPT 放回 `resp.Extra`
- **兜底校验**：用 `len(resp.Pack())` 检查最终大小，若仍超过 `size`，继续裁剪 `resp.Answer` 直到满足

剥离 OPT 的必要性：`Msg.Truncate` 内部会把 OPT 弹出、扣除其长度后再计算预算，而它计算预算用的 `msgLenWithCompressionMap` 不计 OPT 的实际开销且忽略压缩效果。剥离后再截断，预算计算与最终打包结果一致，不会出现「截断了但还是超限」的情况。

注意 `popEdns0` 是 `miekg/dns` 的未导出方法，需自行实现移除：遍历 `resp.Extra`，找到 `Rrtype == dns.TypeOPT` 的记录并从切片中删除。

- **客户端侧与上游侧是两个独立问题**，都要处理（上游侧见 3.3）

### 3.9 日志

使用标准库 `log/slog`，输出到 stderr。

| 级别 | 内容 |
|---|---|
| debug | 每次查询的组别选择过程、上游响应耗时 |
| info | 启动配置摘要、上游健康状态变化、网段表加载结果 |
| warn | nft set 写入失败、上游重试 |
| error | 上游组失败、配置错误、网段表加载失败 |

### 3.10 明确的已知限制

以下行为是有意为之，不是缺陷。逐条列出以免被当作 bug 反复审查。

**不是通用递归解析器。** 只服务普通单问题查询，外加对 A 查询的 cn/foreign 策略。以下不支持，收到时要么原样转发要么拒绝：

- **AXFR / IXFR / TKEY**：多报文交换。`queryOne` 只做一次请求-响应，区域传送客户端只会拿到第一条（如果拿到）。这类查询不在设计范围内。
- **SIG(0) 与 TSIG**：应答头与 EDNS 段被重写，签名无法保留，因此都以 NOTIMP 拒绝而不是返回一个未签名应答。
- **DNSSEC 验证**：本进程不验证签名，也不设置 AD 位。它保留上游的 RRSIG 及其证明（NSEC/NSEC3），让验证型客户端自行验证；如果上游未提供证明，客户端会判 bogus，这是转发器的固有边界。
- **EDNS 版本 > 0**：以 BADVERS 拒绝（RFC 6891 §6.1.3）。
- **COOKIE**：不向上游转发。本进程不签发 server cookie，转发客户端的只会招来一个客户端无法完成的 BADCOOKIE 协商。
- **逐上游的 `max-inflight`**：配额按客户端查询计，不是按上游连接计。一个配额可对应「两个组 × 组内上游数」次并发交换。
- **`max-inflight` 不按来源客户端分配。** 配额是全局的：一个未伪造源地址的客户端可以用互不相同的名字占满全部配额，其他客户端在这段窗口内全部收到 SERVFAIL。这是配额语义本身决定的，不是实现缺陷——按客户端配额需要一个可信的客户端身份，而 UDP 源地址可以伪造、NAT 后的合法客户端又会共享同一个地址。

  实测（`max-inflight=2`，四个并发的缓存未命中，每个上游 500 ms）：2 个查询得到应答，2 个立即 SERVFAIL；同一时刻缓存命中仍在 0.49 ms 返回，因为命中不占配额。

  缓解手段属于部署层而不是本进程：把 `max-inflight` 设得高于预期并发峰值，或在前端（如 dnsdist）按来源限速。若要在进程内解决，需要先决定「按来源配额」在源地址可伪造的前提下意味着什么——那是设计决策。
- **QCLASS=ANY**：合法的通配 class（RFC 1035 §3.2.5），净化器与竞速都按通配处理，因此一个 IN 记录可以回答它。但它走的是透传分支（`isA` 要求 `ClassINET`），**不参与中国策略、不写 nft、不缓存**。通配 class 查询在实践中仅见于调试，且透传路径不产生路由副作用，所以这不构成策略绕过。

**非 A 应答是「净化后透传」，不是原样透传。** 保留 Answer 中属于 qname/CNAME 链且类型匹配的记录、Authority 中属于应答区的 SOA 与 NSEC/NSEC3 及其 RRSIG，丢弃 Additional（OPT 除外）。代价是 MX/NS/SRV 的 glue 记录丢失；收益是恶意的无关记录无法进入客户端与缓存。若需要 glue，应显式扩展白名单而不是取消净化。

**DNAME 后的地址应答丢失 DNAME 及其 RRSIG。** A/AAAA 应答若经过 DNAME 重写，应答中的 DNAME 记录会被丢弃，只保留合成的 CNAME。理由与 §3.7 相同：无法校验的祖先 DNAME 是一条「重定向整棵子树」的注入向量。代价是验证型客户端看到没有 DNAME 覆盖的 CNAME，会判为 bogus；非验证型客户端沿 CNAME 正常解析。若需要保留，应实现「DNAME 目标与合成 CNAME 的替换关系一致」这一校验后再放行。

**nft set 元素只增不减。** 元素是永久的，不在进程内 reconcile。路由表刷新把某个地址从中国改判为国外后，它仍留在 cn set 里，同时也会被写入 foreign set。这是有意的：集合用于分流规则，元素的生命周期属于运维。需要严格反映当前策略时，由外部规则定期重建集合。

**`upstream-timeout` 是全组等待的代价。** 以下情形会等满预算，是设计取舍而非缺陷：

- cn 返回**混合**应答（部分 IP 非中国）且某个 cn 上游无响应：等满预算，因为另一个 cn 上游可能给出全部中国的应答。
- 路由表刷新后首个查询：缓存按代次失效，每个活跃名字多一次回源。
- **旧的全局丢弃模式下 AAAA 查询等满预算**：所有 AAAA 应答都会被过滤器清空，没有任何应答能让竞速提前结束，每个 AAAA 查询都会等满预算——实测 1 ms 上游 + 黑洞对端时客户端 RTT 1201 ms。改为每上游 `-drop-ipv6` 标记后，标记上游不参与 AAAA 竞速，未标记上游的真实应答可以正常结束竞速，这项延迟惩罚不复存在；见 `2026-11-30-per-upstream-drop-ipv6-design.md` §7。

## 4. 依赖

| 依赖 | 版本 | 用途 |
|---|---|---|
| `github.com/miekg/dns` | v1.1.73 | DNS 报文解析与收发 |
| `github.com/google/nftables` | v0.3.0 | nftables netlink 写入 |
| `go4.org/netipx` | v0.0.0-20260823151212 | IP 段集合的构建与查找 |

均已实测可拉取并编译。

## 5. 测试策略

**单元测试（无网络依赖）：**

- `config`：各指令解析、错误配置必须报错；nftset 的四种组合（只 cn / 只 foreign / 两个 / 都不配）都能正确解析；`server` 行的 `-drop-ipv6` 标记与选项乱序都能正确解析，已移除的全局 `drop-ipv6` 指令必须报错
- `chnroute`：APNIC 文本解析（含边界：非 CN 行、非 CN 国家、`allocated` 与 `assigned` 两种状态都要纳入、`count` 转区间、IPv6 行被跳过、`summary` 行被忽略）；`IsChina` 判定
- `chnroute` 原子更新：写 `.tmp` → rename；刷新过程中并发读取始终得到完整文件（可用 goroutine 循环读文件验证）
- `selector`：选择策略全部分支 —— 全中国、含国外 IP、cn 失败、foreign 失败、两者失败、无 A 记录、0.0.0.0
- `cache`：TTL 上限、LRU 淘汰、TTL=0 不缓存
- `upstream`：组内竞速（用假上游）、UDP→TCP 降级、超时、**上游返回 TC=1 时改用 TCP 重试**
- `nftset`：元素分类逻辑（真 nft 写入需要 root，用 build tag 或接口注入做单测）；**未配置的一侧不产生任何写入调用**
- `ipv6`（每上游 `-drop-ipv6`）：被标记上游的应答剥离后保留 CNAME 与 SOA、不含任何 AAAA 记录；未标记上游的应答原样返回
- IPv6 选路：AAAA/HTTPS/SVCB 优先组跟随 IPv4 路由；优先组 NODATA/失败/被标记时回退，NXDOMAIN 不回退；首次查询的 A 探测、路由缓存 generation/TTL、ECS 探测不缓存均有覆盖
- **UDP 截断**：应答超过客户端缓冲时正确置 TC 并裁剪；客户端不带 EDNS0 与带 EDNS0=512/1232/4096 四种情况都验证**线上真实字节数**（用 `len(Pack())` 测量，不用 `Msg.Len()`）不超限

**集成测试：**

- 启动本地假 DNS 上游（UDP），配置一组 cn / 一组 foreign，各自返回预置应答
- 查询并断言：最终应答内容、选择的来源组
- 起一个返回 40 条 A 记录的假上游，断言客户端能收到完整应答（验证截断逻辑）
- 断言 nft set 中元素正确（需 root，单独测试或 `-tags integration`）

**手工验证脚本：**

- `scripts/verify.sh`：起假上游 → 查询 → `nft list set` 检查元素

## 6. 部署

**构建**：`go build -o gooddns ./cmd/gooddns`

**nftables 前置准备**（由用户或部署脚本完成，程序不自动建）。**只创建配置里实际用到的 set**：

```
nft add table inet gooddns

# 若配置了 nftset cn ...:
nft add set inet gooddns cn_v4 { type ipv4_addr; }

# 若配置了 nftset foreign ...:
nft add set inet gooddns foreign_v4 { type ipv4_addr; }
```

**权限**：
- 绑定 53 端口需要 root 或 `CAP_NET_BIND_SERVICE`
- 写 nftables 需要 root 或 `CAP_NET_ADMIN`——**仅在配置了 nftset 时才需要**
- 两个 nftset 都不配置时，程序不碰 netlink，无额外权限要求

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
