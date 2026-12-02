# gooddns

gooddns 是一个用 Go 编写的精简版 SmartDNS 转发器。它并发查询中国和非中国上游 DNS，再按应答 A 记录的 IP 归属选择最终结果，并可把 IP 写入对应的 nftables set。

## 特性

- 多个上游 DNS 固定分为 `cn` 与 `foreign` 两组；每组内部并发竞速。
- 并发查询两组，根据 APNIC 中国 IPv4 网段判断采用哪组结果；一组失败时使用另一组的成功结果。
- 支持 UDP 与 TCP 客户端连接，以及上游 UDP 查询失败或截断时回退到 TCP。
- 支持 A 记录答案缓存、客户端 EDNS0 缓冲限制和 UDP 截断。
- AAAA、HTTPS、SVCB 跟随同一域名的 IPv4 路由：IPv4 选中 cn 就用 cn 的应答，IPv4 选中 foreign 或没有结论就用 foreign。优先组没有该类型记录（NODATA）或查询失败时回退到另一组；优先组返回 NXDOMAIN 时不回退。首次 AAAA 查询会并发探测 cn 的 A 记录来确定路由，结论按域名缓存，受 `cache-max-ttl` 约束。
- 用 `-drop-ipv6` 标记的上游不接收 AAAA 查询；它对其他类型查询的应答中，AAAA 记录与 HTTPS/SVCB 的 `ipv6hint` 会被剥离。类 IN 的 A 查询不受该标记影响。优先组的上游全部被标记时，AAAA 回退到另一组；两组全部被标记时，AAAA 查询不发给任何上游，立即返回 NODATA（带合成 SOA）。
- 可选地将最终答案中的中国和非中国 IPv4 地址分别写入 nftables set。set 需要预先创建，gooddns 不会创建或清理 set 元素。
- 仓库提供 APNIC 数据快照：`etc/china_ip_list.txt`，于 2026-11-27 生成，含 5,499 个 IPv4 前缀；配置的 `chnroute-file` 不可读时会自动尝试该快照及常见安装位置，便于离线启动。运行时会按 `chnroute-refresh` 周期从 APNIC 更新。

## 构建和运行

需要 Go 1.25 或更新版本。

```sh
go build -o gooddns ./cmd/gooddns
./gooddns -v
./gooddns -c ./etc/gooddns.conf
```

默认配置路径是 `/etc/gooddns/gooddns.conf`。程序会先读取配置的 `chnroute-file`；文件不可读时依次尝试程序目录、工作目录的 `etc/china_ip_list.txt`，以及 `/usr/share/gooddns/`、`/etc/gooddns/` 下的同名快照；仍不可用则从 APNIC 下载并保存。若所有来源都失败，程序会报错退出。

## 配置

每行一个指令，空行和以 `#` 开头的行会忽略；行尾 `\` 可续行。

| 指令 | 说明 |
|---|---|
| `bind <host:port>` | UDP 监听地址，可重复；默认 `[::]:53` |
| `bind-tcp <host:port>` | TCP 监听地址，可重复；默认 `[::]:53` |
| `server <ip[:port]> [-group cn\|foreign] [-drop-ipv6]` | 上游 DNS，可重复；未指定组时默认为 `foreign`；`cn` 与 `foreign` 都至少需要一个上游。`-drop-ipv6` 标记该上游不提供 IPv6 端点：类 IN 的 AAAA 查询不会发给它；它对其他类型查询的应答中，AAAA 记录与 HTTPS/SVCB 的 `ipv6hint` 会被剥离。类 IN 的 A 查询完全不受影响。AAAA/HTTPS/SVCB 的优先组由同一域名的 A 记录路由决定，详见下文「IPv6 选路」 |
| `nftset cn #4:<family>#<table>#<set>` | 中国 IP 的 nftables 目标；可省略 |
| `nftset foreign #4:<family>#<table>#<set>` | 非中国 IP 的 nftables 目标；可省略 |
| `chnroute-file <path>` | 中国 IP 前缀本地文件；默认 `/var/lib/gooddns/china_ip.txt`。若使用符号链接，请直接配置真实文件：刷新会替换链接本身而非写入其目标 |
| `chnroute-refresh <duration>` | APNIC 刷新周期；默认 `24h`，最小 `1s`（更短的周期会退化成对 APNIC 的连续轮询） |
| `cache-size <n>` | 缓存条目上限；默认 `4096`，`0` 禁用缓存，最大 `1048576`。单条应答超过 8 KiB 时不缓存（仍正常返回） |
| `cache-max-ttl <seconds>` | 缓存 TTL 上限；默认 `600` 秒，`0` 禁用缓存。同时作为返回给客户端的 TTL 上限，避免客户端缓存时间超过本进程允许的时限。注意这是**上限**：它只会截短上游给的 TTL，不会延长；上游给 47 秒的应答仍然只缓存 47 秒 |
| `upstream-timeout <duration>` | 单个上游的总预算（含 UDP 尝试与 TCP 重试）；默认 `2s`，最小 `2ns` |
| `max-inflight <n>` | 同时处理的**客户端查询**上限；默认 `256`，最大 `1048576`。一个配额代表一次需要转发上游的查询（它会向两个组各发起一次，组内再按上游数并发）；命中缓存的查询不占用配额；达到上限后新查询直接返回 SERVFAIL |
| `log-level <debug\|info\|warn\|error>` | 日志级别；默认 `info` |
| `query-log-file <绝对路径>` | 实时查询日志的命名管道；默认不启用。程序启动时创建（已存在的路径会被先删除再重建），退出时删除。每行一条查询：时间、协议、客户端、名称、类型、rcode、耗时、应答条数、缓存命中。无读端时丢弃该行，绝不阻塞查询 |

示例配置：

```conf
bind 127.0.0.1:53
bind-tcp 127.0.0.1:53

server 223.5.5.5 -group cn
server 119.29.29.29 -group cn
server 8.8.8.8 -group foreign
# -drop-ipv6：该上游不提供 IPv6 端点。AAAA 查询不发给它，其他应答中的
# AAAA 与 ipv6hint 会被剥离；A 查询不受影响。
# server 1.1.1.1 -group foreign -drop-ipv6

nftset cn #4:inet#gooddns#cn_v4
nftset foreign #4:inet#gooddns#foreign_v4

chnroute-file /var/lib/gooddns/china_ip.txt
chnroute-refresh 24h
cache-size 4096
cache-max-ttl 600
upstream-timeout 2s
max-inflight 256
log-level info
# query-log-file /var/lib/gooddns/query.fifo
```

只配置一个或两个 `nftset` 都有效；两行都省略时程序不会访问 nftables。解析完成后可使用：

```sh
dig @127.0.0.1 www.baidu.com A
```

### 缓存覆盖范围

缓存只覆盖**类 IN 的 A 记录查询**。以下查询一律直连上游，不读也不写缓存：

- AAAA、ANY、HTTPS、SVCB、TXT、MX、NS 等所有非 A 类型
- 非 IN 类的查询（例如 CHAOS）
- 携带 ECS（EDNS Client Subnet）或 DAU/DHU/N3U 的查询——这些会让上游返回客户端专属的答案，缓存它们等于把一个人的答案发给所有人

非 A 查询不缓存还有一个原因：每条应答都要按 `-drop-ipv6` 规则剥离 IPv6 端点，缓存收益低且容易出错。

实践中的表现是：`dig AAAA` 永远走上游，而 `dig A` 在 TTL 内会命中。这正是查询日志里同一条 `cache=miss` 反复出现在 AAAA 上的原因。

### IPv6 选路

AAAA、HTTPS、SVCB 不参与中国/非中国地址判定，但它们**跟随同一域名的 IPv4 路由**：

- A 记录全部是中国 IP → 优先使用 cn 组
- A 记录含非中国 IP、没有 A 记录、查询失败，或没有可用的 IPv4 结论 → 优先使用 foreign 组

优先组给出该类型的记录时直接使用，即使另一组先应答；优先组返回 NXDOMAIN 时也保留 NXDOMAIN。优先组没有该类型记录（NODATA）、被截断、返回 REFUSED 等失败应答、超时，或该组所有上游都带 `-drop-ipv6` 时，使用另一组的应答。两组都没有可用应答且至少一组「没有可用上游」时返回 NOERROR + 合成 SOA，否则 SERVFAIL。

路由结论的来源：

- 已经查过该域名的 A 记录：直接复用选择结果
- 只查了 AAAA：并发向 cn 组探测一次 A 记录（与 AAAA 查询并行），再用同样的「全部是中国地址」规则判定；若两个组的 IPv6 应答都已到达而探测仍未完成，最多再等 50ms，然后按未定默认 foreign 返回
- 结论按域名、网段表 generation 和 CD 位缓存，TTL 取自 A 应答并受 `cache-max-ttl` 约束；携带 ECS/DAU/DHU/N3U 的查询会转发这些选项但不写路由缓存

路由结论依赖答案缓存：`cache-size 0` 或 `cache-max-ttl 0` 时不保留路由结论，每条 AAAA 都会重新探测 A。完整语义见 `docs/superpowers/specs/2026-12-02-ipv6-follows-ipv4-route-design.md`。

### 实时查询日志

配置 `query-log-file` 后，程序创建一个命名管道并逐条写入查询摘要：

```
2026-12-01T12:20:48.800+08:00 UDP 127.0.0.1:55647 www.baidu.com. A NOERROR 0s 3ans cache=hit
```

字段依次为：时间、协议、客户端地址、查询名称、类型、rcode、耗时、应答条数、缓存是否命中。

**用 `cat` 查看，不要用 `tail -f`。** GNU `tail -f` 靠 `stat` 判断文件是否增长，而命名管道的大小恒为 0，所以它不会跟随输出：

```sh
cat /var/lib/gooddns/query.fifo
```

管道以 `0600` 创建，属主是运行 gooddns 的用户。以 root 运行时，普通用户需要用 `sudo cat`——日志行包含客户端地址和他们查询的域名，默认只给属主读是有意的。

程序启动时会删除该路径上已有的任何内容再重建管道，退出时删除它。没有读端时写入会被丢弃（并计数），绝不会阻塞 DNS 查询——这是有意的：一个没人看的日志行不值得让一个查询卡住。

### nftables 准备

只创建配置里实际使用的 set。以下命令创建两个示例 set：

```sh
nft add table inet gooddns
nft add set inet gooddns cn_v4 '{ type ipv4_addr; }'
nft add set inet gooddns foreign_v4 '{ type ipv4_addr; }'
```

gooddns 同时兼容普通单 IP 集合（`{ type ipv4_addr; }`）与带 `flags interval` 的区间集合（如 OpenWrt `fw4` 或与 CIDR 网段共用的集合）：检测到 `flags interval` 时会自动写入闭合的 `[IP, IP+1)` 单地址区间。

绑定 53 端口需要 root 或 `CAP_NET_BIND_SERVICE`。配置了 nftset 时，写入 set 需要 root 或 `CAP_NET_ADMIN`；未配置 nftset 时不需要该权限。nftables 元素永久保留，需要由系统管理规则决定何时清理。

示例验证脚本位于 `scripts/verify.sh`，会查询配置的公开上游并检查 nftables set。

## 迁移

全局 `drop-ipv6` 指令已移除，含该指令的旧配置会在启动时报 `unknown directive "drop-ipv6"` 失败。删除该行，并按原意给对应的 `server` 行加 `-drop-ipv6`：

- 原来写 `drop-ipv6 yes`，希望所有上游都不提供 v6：给每一行 `server` 加 `-drop-ipv6`。
- 只想禁用境外上游（常见情形）：只给 `-group foreign` 的行加标记，国内上游的 AAAA 仍然可用。
- 原来写 `drop-ipv6 no`：直接删掉，无需添加任何标记。

注意全局 `yes` 与「全部标记」不完全等价：前者查询上游后剥离并保留 CNAME 链，后者根本不查询、AAAA 查询立即返回 NODATA。若需要旧的剥离行为，只能逐台保留未标记并接受 v6 记录到达客户端。

## 中国 IP 数据说明

默认快照按 APNIC delegated statistics 数据生成，只包含 `apnic|CN|ipv4` 中状态为 `allocated` 或 `assigned` 的范围；APNIC 文件中的 IPv6 范围不参与判断。运行时后台刷新失败时保留当前内存快照并继续服务。

APNIC 注册国家不完全等同于网络实际运营位置。部分中国运营的地址段注册在香港、新加坡等其他地区，因此可能被分类为非中国。gooddns 有意只使用 APNIC 这一数据源，不混合其他列表。

## 服务管理

`etc/gooddns.service` 提供了一个 systemd 示例。按本机安装路径和配置文件位置修改 `ExecStart` 后，可复制到 `/etc/systemd/system/` 使用。
