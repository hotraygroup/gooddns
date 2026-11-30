# 本机分流部署设计（gooddns + overlay 客户端）

- 日期：2026-11-30
- 状态：已批准（第五版：脱敏 + 三轮对抗性审查修复）
- 范围：本机发起的 IPv4 流量；不改 gooddns 代码，不改 overlay 客户端的管理端配置

## 0. 脱敏约定

本文**不记录**具体域名、IP、主机名、接口名和产品名。所有环境相关值用占位符表示，由部署脚本在运行时从系统读取（附录 A）。实际值只存在于部署机的配置与运行状态中，不得写进仓库。

## 1. 意图

overlay 客户端当前选中全流量出口（`0.0.0.0/0`），本机全部外网流量经隧道。同时客户端通过 systemd-resolved 的 `~.` 路由域接管了全部 DNS，国内域名经境外上游解析成海外 CDN 地址，进一步把国内流量推上隧道。

目标：本机访问国内目的地直连 `<物理网卡>`，其余走 overlay 出口；DNS 由 gooddns 按应答 IP 归属在 cn / foreign 两组上游间选择。所有系统级设置由一个部署脚本统一管理，可重复执行、可回滚、开机生效。

## 2. 目标 / 非目标 / 反目标

**目标**

- 本机发起的 IPv4 流量：目的地址被 gooddns 判定为国内的，走 `<物理网卡>` 直连；其余走 overlay 出口。
- DNS：国内域名解析出国内 IP，境外域名解析出境外 IP（gooddns 已实现）。
- nft 链、路由规则、路由表、DNAT、集合播种全部由 `/usr/local/bin/gooddns-split` 统一创建和回收。
- 开机自动生效，gooddns / overlay 客户端重启后不失效。

**非目标**

- 不把本机做成局域网网关（不处理 forward 流量）。
- 不做 IPv6 分流（gooddns 只判定 IPv4，AAAA 透传）。
- 不修改 gooddns 的 Go 代码。
- 不修改 overlay 客户端的管理端配置。

**反目标**

- DNS 自环：gooddns 查询被 DNAT 的上游地址后打回自己。
- 破坏 overlay 控制面：覆盖客户端的防环标记，或把客户端明细路由（国内节点）拽出隧道。
- 静默失效：客户端上游地址或物理网关变化后，分流悄悄不工作且没有可观测信号。
- 故障放大：任一步骤失败导致 DNS 全面不可用。

## 3. 现状与实测约束

**overlay 客户端**

- 安装两条规则：`105: from all lookup main suppress_prefixlength 0` 与 `110: not from all fwmark <overlay fwmark> lookup <overlay 路由表>`。
- `<overlay 路由表>` 默认 `default dev <overlay 网卡>`；另有若干私网段与两个国内公网节点，后者必须继续走隧道。
- 客户端会为控制面连接自行选路：实测管理端/中继连接的源地址是 `<LAN IP>`，不是 `<overlay IP>`。

**DNS 现状**

- `/etc/resolv.conf` → `127.0.0.53`（systemd-resolved stub）。
- 客户端通过 D-Bus 给 `<overlay 网卡>` 下发：`DNS=<overlay IP>`、`Domains=<内网域名> ~<反解域> ~.`、`DefaultRoute=true`。
- `<物理网卡>` 的 DNS 没有路由域，正常查询用不到。
- 客户端内嵌解析器监听 `<overlay IP>:53`，上游为 `<境外 DNS A/B>`，查询经隧道发出。
- 客户端日志里可见上游超时记录，说明该上游本身不稳定。
- `DNSRouteInterval` 约 60 秒，手工改 resolved 会被重放覆盖。

**gooddns**

- 监听 `127.0.0.1:1053`（UDP+TCP），写 `<gooddns 表>` 的 `<cn 集合>` / `<foreign 集合>`。
- 国内段文件约 5500 条 IPv4 前缀，24 小时刷新。
- gooddns 只写集合，不创建表或集合。

**关键实测**

1. 经隧道查国内 DNS 得到海外 CDN 地址；把该 DNS 的 `/32` 临时指向 `<物理网卡>` 后得到国内地址。**DNS 正确性依赖 DNS 查询本身直连。**
2. 在 gooddns 的表内建 `type route hook output priority mangle` 链，对 `<cn 集合>` 打 `meta mark` 后，包**确实被重路由**到 `<物理网卡>`（内核日志 `OUT=<物理网卡>`，conntrack 计数可证）。
3. 只打标不 NAT 时，IP 头源地址仍是 `<overlay IP>`，上游丢弃，连接失败（`http=000`）。
4. 增加 `postrouting masquerade` 后，同一请求成功；conntrack 回包元组被改写为 `<LAN IP>`。
5. socket 看到的本地地址仍是 `<overlay IP>`（路由在 `connect()` 时按 `sk_mark=0` 选定），实际出口由 output 钩子重路由决定。
6. 把两个国内 DNS 加入 `<cn 集合>` 后，直查它们返回国内 IP；临时 gooddns 实例对国内域名返回国内 IP、对境外域名返回境外 IP。
7. 集合排除语法 `ip daddr @A ip daddr != @B` 与 `meta mark 0` 守卫均已实测通过。
8. **启动就绪不可依赖 `network-online.target`**：两个 wait-online 都是 masked，该 target 是事后被动激活的（实测激活时间晚于开机数天）。`<overlay 路由表>`/`<overlay fwmark>` 也可能在客户端连上管理端之后才出现。

**平台约束**

- nftables 的 set 是表内对象，跨表不能引用，打标链必须建在 gooddns 的表内。
- 当前 `iproute2` 的 `ip rule` 不支持 nft 选择器。
- `<分流 fwmark>` 必须与 `<overlay fwmark>` 不同，且当前未被任何软件占用。

## 4. 方案选择

### 4.1 路由层

- **A 全量路由表**：把国内段文件生成约 5500 条前缀写入分流表，配 `ip rule`。无同步窗口，但表大，且与"只路由解析出来的 IP"目标不符。
- **B eBPF `cgroup/connect4`**：connect 前按目的 IP 打 `SO_MARK`。动态，但需 `bpftool`/`clang` 与常驻加载器，且 nft set 不能被 BPF 直接读取。
- **C 外部同步集合 → 路由表**：脚本每数秒扫集合写 `/32`。表小，但有同步窗口，新 IP 的首次连接仍走隧道。
- **D nft 打标 + fwmark 路由 + masquerade（选中）**：output 钩子给 `<cn 集合>` 打分流标记，`ip rule fwmark` 指向分流表（`default via <物理网关> dev <物理网卡>`），postrouting 对带标记的包做 masquerade 修正源地址。

选择 D：完全动态、无同步窗口、不维护大路由表；`output` 钩子只处理本机发起流量，天然不影响 forward。代价是每条国内连接多一条 conntrack 和一次 SNAT。

### 4.2 DNS 层

- **D1 关闭客户端 DNS + resolved 全局指向 gooddns**：不依赖客户端上游地址；但会触发隧道重连，且需把 `<overlay IP>` 加入 gooddns 的 foreign 组以解析内网名。
- **D2 DNAT 客户端上游（选中）**：把目标为 `<境外 DNS A/B>` 的 53 端口流量重定向到 `127.0.0.1:1053`。不改客户端配置、不重启隧道、内网域名仍由客户端自己回答。

选择 D2：改动面最小，内网域名路径完全不变。

## 5. 设计

### 5.1 组件

`/usr/local/bin/gooddns-split`（Python 3，root，0755），六个动作。所有会改系统状态的动作都持有 `/run/gooddns-split/lock` 上的 `flock -w 20`，避免定时器与手动执行并发。

**参数分两层存放：**

- `/etc/gooddns-split.conf`（持久，首次安装时写入）：
  - `split_fwmark`、`split_table`、`split_pref` —— 本方案自用的固定值，安装后不再变化。
- `/run/gooddns-split/state.json`（运行期，可丢失）：
  - 运行期发现的物理网关、`<overlay fwmark>`、`<overlay 路由表>`、`<overlay 网卡>`、DNAT 目标列表、已安装 DNAT 的指纹。

动作：

- `apply`：先做就绪等待（见 5.7），再创建 gooddns 的表与集合、播种国内 DNS、构建 `overlay_v4`、装打标链、装 fwmark 规则与分流表；**同一次客户端状态读取里把 nameserver 列表写入 state**，供首个 `refresh` 直接使用。**不安装 DNAT。**
- `refresh`（15 秒）：短超时就绪检查；重新发现客户端 fwmark/表号，变化则重写规则；重读物理网关并 `route replace`；**增量**更新 `overlay_v4`（先加后删）；校验并补建打标链、规则、分流表；探测 `127.0.0.1:1053` 可应答后，按 state 中的目标安装/修复 DNAT；**仅在缺失或目标指纹不一致时改 DNAT**；无变化时静默。
- `drift`（5 分钟）：用客户端的 JSON 状态输出读取 `dnsServers[]`；字段缺失、为空、`enabled=false` 或命令失败时**不动作**，只告警；读到有效列表且与 state 不一致时才更新 state、重写 DNAT。
- `status`：规则、路由、计数器、探针、自环检查、漂移检查、`rp_filter` 检查。计数器为零时报告"尚未观测到流量"，不作为失败。
- `remove`：撤打标链、NAT 表、fwmark 规则、分流表、`overlay_v4`；**不删除**播种的 `<cn 集合>` 元素。

`overlay_v4` 的 IP 来源（按 5A）：先取 `<overlay 路由表>` 的明细路由；管理端与中继用于排除的主机名取自客户端 JSON 状态输出的 `management.url` 与 `relays.details[].uri`，用 `getent ahostsv4` 解析；解析失败则用 `ss -tnp` 中客户端已建立连接的对端 IP 兜底；两者都失败则跳过并告警（`meta mark 0` 守卫仍保护客户端自身流量）。

自环检查遍历 gooddns **全部**上游组（cn 与 foreign），任一上游等于 DNAT 目标即告警并返回非零。

systemd：

- `gooddns-split.service`：`Type=oneshot`、`RemainAfterExit=yes`、`After=<overlay 客户端>.service`、`Wants=<overlay 客户端>.service`、`Before=gooddns.service`、`ExecStart=gooddns-split apply`、`ExecStop=gooddns-split remove`、`WantedBy=multi-user.target`。
- gooddns 增加 drop-in：`Wants=gooddns-split.service`（不用 `Requires=`：gooddns 对缺失集合有 30 秒重试，集合晚到不致命；`Wants=` 避免 overlay 慢启动导致整轮开机没有 gooddns）。
- `gooddns-split-refresh.service` + `.timer`：`OnBootSec=15s`、`OnUnitActiveSec=15s`。
- `gooddns-split-drift.service` + `.timer`：`OnBootSec=30s`、`OnUnitActiveSec=5min`。

### 5.2 打标（建在 gooddns 的表内）

```
table inet <gooddns 表> {
  set <cn 集合>      { type ipv4_addr; }
  set <foreign 集合> { type ipv4_addr; }
  set overlay_v4     { type ipv4_addr; }

  chain output {
    type route hook output priority mangle; policy accept;
    ip daddr @<cn 集合> ip daddr != @overlay_v4 meta mark 0 meta mark set <分流 fwmark> counter
  }
}
```

- `meta mark 0` 守卫：不覆盖客户端已设置的 `<overlay fwmark>`，避免破坏其防环语义。
- `overlay_v4` 来源：客户端明细路由（排除默认）+ 管理端地址 + 中继地址，全部从运行状态读取。
- 集合与播种：`nft add element inet <gooddns 表> <cn 集合> { <国内 DNS A>, <国内 DNS B> }`，地址从 gooddns 配置的 cn 组读取。

### 5.3 路由

```
ip route replace default via <物理网关> dev <物理网卡> table <分流路由表>
ip rule add fwmark <分流 fwmark> lookup <分流路由表> pref <分流 pref>
```

- 网关由 `ip -4 -j route show table main default dev <物理网卡>` 取 metric 最小者。
- `<分流 pref>` 取客户端两条规则之间未被占用的优先级；`apply`/`refresh` 前检测冲突。
- 幂等：`route replace` + 定向增删规则，禁止 `flush`。

### 5.4 源地址修正

```
table ip gooddns_nat {
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    meta mark <分流 fwmark> oifname "<物理网卡>" masquerade
  }
}
```

没有这条，重路由后的包源地址仍是 `<overlay IP>`，上游会丢；这是整条链路的必要环节。

### 5.5 DNS DNAT

```
table ip gooddns_dnat {
  chain output {
    type nat hook output priority -110; policy accept;
    ip daddr <境外 DNS A> udp dport 53 dnat to 127.0.0.1:1053
    ip daddr <境外 DNS A> tcp dport 53 dnat to 127.0.0.1:1053
    ip daddr <境外 DNS B> udp dport 53 dnat to 127.0.0.1:1053
    ip daddr <境外 DNS B> tcp dport 53 dnat to 127.0.0.1:1053
  }
}
```

- 优先级取 `dstnat - 10`（`-110`），明确跑在系统已有的 `ip nat` OUTPUT 链（Docker/iptables-nft，同为 `dstnat`）之前，不依赖同优先级链的注册顺序。
- 目标地址来自 state（由 `drift` 更新），不硬编码。
- 独立表，不触碰 ufw / iptables-nft 的过滤表。
- 必须同时覆盖 UDP 与 TCP。
- **只在 gooddns 可应答后安装**：`refresh` 先探测 `127.0.0.1:1053`，失败则跳过本轮。这样 gooddns 启动失败时 DNS 仍走客户端原路径，不会全面断掉。
- **只在缺失或目标指纹变化时改**：`refresh` 比对 state 中的指纹，一致则完全不动表；避免每 15 秒删建导致在途查询失败。

### 5.6 gooddns 配置前置

- cn 组上游、`<cn 集合>` 名称、`<gooddns 表>` 名称均从 gooddns 配置读取，不硬编码。
- foreign 组不得包含任何 DNAT 目标地址；`apply` 与 `status` 都做这项自环检查，命中则告警并返回非零。

### 5.7 启动与就绪

`apply` 在启动阶段必须显式等待三个条件，每个都带超时（合计上限 60 秒），超时则非零退出并写明缺哪一项；由于 gooddns 用 `Wants=` 而非 `Requires=`，这不会阻止 gooddns 启动：

1. `main` 表存在 `default dev <物理网卡>`；
2. `<overlay 路由表>` 有 `default` 路由，可从其 `dev` 得到 `<overlay 网卡>`；
3. `ip rule` 中存在带 `fwmark` 的规则，可得到 `<overlay fwmark>` 与 `<overlay 路由表>`。

顺序：

1. `<overlay 客户端>.service` 启动并安装规则。
2. `gooddns-split.service` 执行 `apply`：建对象、装链与规则，不装 DNAT；同时把 nameserver 列表写入 state。
3. `gooddns.service` 启动（`Wants` + `Before`）。
4. 首个 `refresh`（≤15 秒）探测 gooddns 成功、且 state 已有目标时安装 DNAT。
5. `drift` 在开机 30 秒时首次运行，之后每 5 分钟校正上游目标。

在步骤 4 之前，DNS 走客户端原路径，功能正常；不存在"DNAT 指向不存在的解析器"的窗口。若 `apply` 失败，`refresh` 仍会按持久配置自愈；gooddns 照常运行，只是分流暂不生效。

### 5.8 回滚

```
systemctl disable --now gooddns-split-refresh.timer gooddns-split-drift.timer
rm -f /etc/systemd/system/gooddns.service.d/split.conf
systemctl daemon-reload
systemctl disable --now gooddns-split.service   # ExecStop=remove
```

先移除 gooddns 的 drop-in 再停 split：`Wants=` 不会连带停掉 gooddns，但保留 drop-in 的话，之后每次启动 gooddns 都会把 split 拉回来。

`remove` 之后：打标链、NAT 表、fwmark 规则、分流表、`overlay_v4` 全部消失；播种的 `<cn 集合>` 元素保留（无害）。流量回到 overlay 全量出口。**在途的国内连接会因源地址从 `<LAN IP>` 切回 `<overlay IP>` 而中断一次**，客户端重连即可。

### 5.9 验证

- `gooddns-split status`：规则、表项、计数器、探针、自环与漂移检查、`rp_filter` 检查。
- **计数器为零时报告"尚未观测到流量"**，不作为失败（链刚建立或客户端缓存命中时属正常）；超过一个观测窗口仍为零才升为告警。
- 查 gooddns 得到国内 IP；`ip route get <该 IP> mark <分流 fwmark>` 命中分流表。
- `curl http://<该 IP>/` 连接成功。
- 境外目的地址仍走 overlay 出口。
- 内网域名解析不受影响。
- 物理网关变化后 15 秒内自动校正。
- 客户端上游变化后 `drift` 重写 DNAT，`status` 报警。
- `rp_filter` 必须为 `2`（loose）；为 `1`（strict）时 `status` 明确告警，因为回包会在 `<物理网卡>` 上被丢。

## 6. 已知限制

1. **只覆盖经过 gooddns 的流量**：浏览器 DoH、应用硬编码 IP、变更前的客户端 DNS 缓存、IPv6 都不会进入 `<cn 集合>`，因此仍走隧道。
2. **连接中途被重新分类**：一个长连接先经隧道建立，之后其目的 IP 才进入 `<cn 集合>`；下一批包会被重路由并 SNAT，源地址中途改变，服务端可能 RST。表现为一次性重连。若要消除，需要按 conntrack 排除已建立连接，第一版不做。
3. **每条国内连接多一条 conntrack 与一次 SNAT**；对端看到的源地址是 `<LAN IP>`（再经上游网关 NAT）。
4. **socket 本地地址不变**：读取本地地址做绑定、或把 `getsockname()` 写进载荷的应用（WebRTC、SIP 等）会通告 `<overlay IP>` 而线上源是 `<LAN IP>`，对端可能不可达。
5. **MSS 按 `<overlay 网卡>` 的 MTU 协商**，走 `<物理网卡>` 时偏保守，不影响可用性。
6. **DNAT 依赖客户端上游地址**：由 `drift` 校正，最长 5 分钟窗口。
7. **gooddns 不可用时 DNS 不受影响**（DNAT 只在探测通过后安装）；但分流依赖 gooddns 的解析结果，gooddns 长时间不可用时分流会退化。
8. **IPv6 不分流**：AAAA 透传，v6 流量仍走隧道；可用 gooddns 的 `server ... -drop-ipv6` 标记缓解。
9. **分流 fwmark 是全局命名空间**，需保留并避免与其他软件冲突。
10. **overlay 控制面必须排除**：管理端、中继、明细路由里的国内节点都写入 `overlay_v4`，否则可能被中途改源。
11. **物理网关变更窗口**：最长等于 `refresh` 间隔（15 秒）。
12. **容器 / 虚拟机流量不覆盖**：forward 路径不经过 output 钩子；本机若运行容器，其出站流量仍按原路径。
13. **单一物理网卡假设**：多网卡或第二层 VPN 会让 masquerade 的 `oifname` 失配。
14. **`<foreign 集合>` 在本方案中没有消费者**，可在 gooddns 配置中关闭以减少 netlink 写入。
15. **`rp_filter` 必须保持 loose（`2`）**：回包的目的地址是 `<overlay IP>` 但到达 `<物理网卡>`，strict 模式会丢弃。
16. **转发流量产生的 ICMP 错误**由本机生成，若目的地址是国内 IP，也会被打标并改源；概率低，但属于同类副作用。
17. **依赖客户端当前为全流量出口形态**（存在 `not fwmark ... lookup` 规则）。取消出口节点后规则形态改变，`apply` 的就绪等待会超时，分流不会启用。
18. **撤除或剔除元素会打断在途连接**：`remove`、`overlay_v4` 删除过期元素、客户端 fwmark 变化重写规则，都会让相关连接因源地址或路由切换而中断一次。

## 7. 已定决策与剩余实现项

**已定（本版采纳）**

- 依赖语义：gooddns 用 `Wants=gooddns-split.service`，不用 `Requires=`。
- 分流参数：持久化在 `/etc/gooddns-split.conf`；`/run` 只存运行期发现值。
- `overlay_v4` 的 IP 来源：`<overlay 路由表>` 明细 + 管理端/中继主机名解析（失败用已建立连接兜底）。
- DNAT 安装时机：gooddns 可应答之后；目标由 `apply` 预写、`drift` 校正。
- DNAT 链优先级：`dstnat - 10`。

**仍交给实现者**

- `refresh` 间隔（15 秒）与是否再加 NetworkManager 事件钩子。
- `apply` 就绪等待的总超时（建议 60 秒）。
- `apply` 自环命中时"告警但继续"还是"直接失败"（建议失败）。
- `remove` 是否删除整个 gooddns 表（建议保留）。

## 8. 验收标准

- 重启后无需人工干预，集合、打标链、fwmark 规则、分流表、DNAT 全部就位。
- 国内域名解析出国内 IP，`ip route get ... mark <分流 fwmark>` 命中分流表，实际连接成功。
- 境外域名与 overlay 控制面流量仍走 `<overlay 网卡>`。
- 内网域名解析不受影响。
- 物理网关变化后 15 秒内自动校正。
- 客户端上游变化后 5 分钟内校正并告警。
- gooddns 启动失败时 DNS 仍可用。
- 执行回滚后系统回到 overlay 全量出口状态，无残留规则。

## 9. 修订记录

- v1：外部同步集合到路由表。
- v2：改为 nft 打标 + fwmark 路由 + masquerade（实测重路由与 SNAT 均成立）。
- v3：脱敏；补 `meta mark 0` 守卫、overlay 控制面排除、覆盖率限制、上游漂移检测、幂等 `apply`、自愈 `refresh`、服务依赖。
- v4：修正就绪判定（不依赖 `network-online.target`）；DNAT 延后到 gooddns 可应答之后；拆分 15 秒自愈与 5 分钟漂移；`remove` 不再删播种元素；增量更新排除集；加锁；修正附录 A 的接口来源；补充连接中途重分类、容器、单网卡、`getsockname` 等限制。
- v5：分流参数改为持久配置；`apply` 预写 DNAT 目标、`drift` 开机 30 秒首跑；`drift` 改用客户端 JSON 状态且空/失败不动作；自环检查覆盖全部上游组；DNAT 改为变更驱动并固定 `dstnat - 10` 优先级；依赖改为 `Wants=`；补充 `rp_filter`、ICMP 错误、全流量出口前置、撤除打断在途连接等限制。

## 附录 A：参数来源

| 占位符 | 含义 | 运行时来源 |
|---|---|---|
| `<物理网卡>` | 承载真实出口的网卡 | `ip -o route show default` 中 metric 最小的 `dev`，排除 overlay 网卡 |
| `<物理网关>` | 物理网卡默认网关 | `ip -j route show table main default dev <物理网卡>` 的 `gateway` |
| `<LAN IP>` | 本机物理网卡地址 | `<物理网卡>` 上的 IPv4 地址 |
| `<overlay 路由表>` | 客户端的策略路由表 | `ip -j rule show` 中带 `fwmark` 的规则的 `table` |
| `<overlay fwmark>` | 客户端的防环标记 | 同上规则的 `fwmark` |
| `<overlay 网卡>` | 客户端创建的隧道网卡 | `<overlay 路由表>` 中 `default` 路由的 `dev` |
| `<overlay IP>` | 本机在 overlay 网络中的地址 | `<overlay 网卡>` 上的 IPv4 地址 |
| `<内网域名>` / `<反解域>` | 客户端内网搜索域 | `resolvectl domain <overlay 网卡>` |
| `<境外 DNS A/B>` | 客户端下发的上游 | 客户端状态输出中的 nameserver 列表 |
| `<国内 DNS A/B>` | gooddns 的 cn 组上游 | gooddns 配置中所有 `server ... -group cn` |
| `<gooddns 表>` / `<cn 集合>` / `<foreign 集合>` | gooddns 的 nft 目标 | gooddns 配置中的 `nftset cn` / `nftset foreign` |
| `<分流路由表>` | 本次部署自建的路由表 | 实现时选一个未占用的表号 |
| `<分流 fwmark>` | 本次部署自用的标记 | 实现时选一个未被 `ip rule` 占用的值 |
| `<分流 pref>` | 分流规则的优先级 | 客户端两条规则之间未被占用的值 |
