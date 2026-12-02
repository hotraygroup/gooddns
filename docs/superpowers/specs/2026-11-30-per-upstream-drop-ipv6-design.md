# 每上游 drop-ipv6 设计规格

把 `drop-ipv6` 从一条全局指令变成 `server` 行的开关，语义是「这台上游不提供 IPv6 端点」。本规格取代 `2026-11-27-gooddns-design.md` §1.2、§2.3、§3.1 中把 `drop-ipv6` 当作全局指令的表述。

> 2026-12-02 更新：AAAA/HTTPS/SVCB 发往哪个组，改由同一域名的 IPv4 路由决定，见 `2026-12-02-ipv6-follows-ipv4-route-design.md`。本文中「AAAA 不参与选择」仍然指不参与中国/非中国地址判定；`-drop-ipv6` 的组内过滤、跳过 AAAA 与全组标记时的 NODATA 语义不变。

## 1. 目标与范围

### 1.1 目标

运维常遇到的不对称是：国内上游支持 AAAA，境外上游走隧道、提供 AAAA 只会把客户端引向不可达的 v6 地址。全局开关无法表达这种差异——要么全丢，要么全留。

改造后，判断「这台上游能不能给 v6 答案」由每台服务器自己的标记决定，应答也按**产生它的上游**处理。

### 1.2 范围

**包含：**

- `server` 行新增 `-drop-ipv6` 开关，可与 `-group` 以任意顺序出现
- 标记上游不接收 AAAA 查询
- 标记上游应答中的 IPv6 端点（AAAA 记录、SVCB/HTTPS 的 `ipv6hint`）在该应答参与竞速之前剥离
- 所有上游都标记时，AAAA 查询立即返回 NODATA，不再等满 `upstream-timeout`

**不包含：**

- 全局 `drop-ipv6` 指令的向后兼容（直接移除，见 §4）
- 按域名或按客户端选择是否丢弃 v6
- AAAA 应答参与中国/非中国地址判定（仍然不参与；发往哪个组由 A 记录路由决定，见 2026-12-02 规格）

### 1.3 成功标准

- cn 上游标记、foreign 未标记时，AAAA 查询只发往 foreign 组，应答内容与关闭该特性时一致。
- 两台上游都标记时，AAAA 查询在 1 个 RTT 内返回 NOERROR + SOA，且没有任何上游收到该查询。
- 未标记上游的行为与本次改造之前逐字节一致。
- ANY / HTTPS 应答里来自标记上游的 `ipv6hint` 不会出现在客户端应答中。

## 2. 配置

```
server 223.5.5.5   -group cn
server 8.8.8.8     -group foreign
server 2001:db8::1 -group foreign -drop-ipv6
```

- `-drop-ipv6` 是裸开关，出现即启用；`-drop-ipv6=yes` 之类的写法报错，而不是被忽略。
- 未出现的服务器默认为 `false`。
- 选项顺序无关，未知选项仍然报错。
- 一个组里部分或全部上游被标记都合法，不做校验期拒绝。

`config.Upstream` 增加字段：

```go
type Upstream struct {
    Addr     string
    Group    Group
    DropIPv6 bool
}
```

`config.Config.DropIPv6` 删除。

## 3. 运行时语义

### 3.1 三条规则

按查询类型分三种情况。`isA` 沿用服务端的定义：`qtype == A && qclass == IN`。

1. **AAAA 查询**：标记上游**不被查询**。组内其余上游正常竞速。服务端按该域名的 IPv4 路由严格选定单一目标组；若目标整组成员都被标记，则不发起任何 AAAA 查询、直接返回合成 NODATA（不回退到另一组，见更新后的 `2026-12-02-ipv6-follows-ipv4-route-design.md`）。
2. **非 A 查询**（ANY、HTTPS、SVCB、TXT、RRSIG、AAAA 以外的类型）：照常查询全部上游。标记上游的应答在**进入 classify 之前**剥离 AAAA 与 `ipv6hint`；剥离清空的是这个问题本可使用的应答时，按 NODATA 处理并在 qname 上补一条合成 SOA；被剥离的记录若本就只是消毒器会丢掉的垃圾，则整个应答原样透传，绝不因此打开负缓存宽限窗口。
3. **A 查询**：不做任何 v6 过滤，与今天的 A 路径完全一致。

第 1 条与第 2 条的分界是「这台上游是否被允许提供 v6 端点」，第 3 条的分界是「A 路径本来就与 v6 无关」。把第 3 条排除在外是有意的：今天的全局过滤器也只作用在 passthrough 路径上，A 查询的额外区段（例如 NS 的 AAAA glue）从未被剥过。让标记只改变它该改变的东西。

### 3.2 为什么在组内过滤，而不是在服务端

过滤器必须跑在竞速**之前**。否则一条被剥空的应答会以「有 CNAME、可交付」的姿态赢得组内竞速并取消对端，而客户端最终收到的是空应答——这正是旧 `survivesIPv6Filter` 谓词存在的原因：它试图预测「过滤器会不会把这个应答清空」。那个谓词与过滤器漂移过三次，每次修复都是给第二份实现打补丁。

过滤器前移之后，竞速与排序看到的就是客户端将收到的内容，预测器没有存在的必要，直接删除。

### 3.3 全组不合格时的应答

`queryPassthrough` 在没有可用应答时原本返回 SERVFAIL。新增一条：若至少一个组返回了 `ErrNoEligibleUpstream`，且没有任何组产出可用应答，则返回 NOERROR + 合成 SOA（NODATA）。

理由：所有上游都被标记为「不提供 v6」时，这个解析器确实没有 v6 数据源。NODATA 是配置陈述的事实，SERVFAIL 则暗示了一次可重试的故障，会诱使客户端反复重试。

`upstreamResult` 因此需要携带错误；目前 `startQueries` 用 `msg, _ = g.QueryWith(...)` 丢弃了它。

### 3.4 过滤的边界

`ipv6.Remove` 只做剥离，不做任何判断：

- Answer / Ns / Extra 三个区段都剥 AAAA
- SVCB/HTTPS 去掉 `ipv6hint`，并从 `mandatory` 列表里一并移除该键
- 覆盖被改写 RRset 的 RRSIG 一并移除

**是否补 SOA 由调用方决定**（见 §5.2 的 `filterMarkedReply`）。`Remove` 不知道查询是什么，也就无从判断「被剥掉的记录原本是否在回答这个问题」：一个不可能是答案的 AAAA 被剥掉之后，剩下的空 NOERROR 是垃圾，不是 NODATA。合成放在包里就会把垃圾提升成 NODATA，让它打开负缓存宽限窗口、取消握着真实答案的对端——这正是 §3.2 要杜绝的失败，只是提前了一层。

一个上游的应答在组内被原地过滤。每台上游本来就持有 `msg.Copy()` 的独立副本，所以原地改写是安全的。

## 4. 兼容性

全局 `drop-ipv6` 指令**移除**，不保留为默认值。

保留它会造出两个决定同一件事的地方：全局值作为默认，`server` 行作为覆盖。这个仓库在过去 24 轮对抗性检查里反复栽在「一个决定写在两处然后分叉」上——最近的例子是 `rrKey`、CNAME 链的类别判定、以及 nftset 的 claim 键。一个决定只有一处来源，比少改一行升级说明更重要。

代价是明确的：升级后含 `drop-ipv6` 行的配置会以 `unknown directive "drop-ipv6"` 启动失败。这是有意的失败——静默忽略会让运维以为 v6 已被丢弃，而实际上全部透传。

需要迁移的配置：`etc/gooddns.conf`、本机 `/opt/gooddns/etc/gooddns.conf`、以及 `2026-11-27-gooddns-design.md` 中的示例。

## 5. 代码结构

### 5.1 新包 `internal/ipv6`

`server` 与 `upstream` 都需要过滤器，且都不能依赖对方。过滤器只依赖 `github.com/miekg/dns`，下沉为叶子包：

```go
package ipv6

// Remove removes IPv6 endpoints from msg in place and reports whether any
// answer payload was changed. It does nothing else: whether the result is a
// NODATA is the caller's decision, because only the caller knows the question.
func Remove(msg *dns.Msg) (removed bool)

// MinimalSOA returns the SOA a caller synthesizes for a NODATA reply.
func MinimalSOA(qname string, qclass uint16) *dns.SOA
```

`Remove` 不接收 `qname`/`qclass`，因为它不再合成 SOA，也就不需要它们。`MinimalSOA` 保留导出：`server` 的全组不合格路径（§3.3）与 `upstream` 的 `filterMarkedReply` 都要用它。

从 `server` 迁出：`filterIPv6Records`、`ipv6Rewrites`、`usesIPv6Hint`、`withoutIPv6Hints`、`minimalSOA`、`rrKey`（仅过滤器使用的部分见 §5.4）。`noUsableAnswer` 随合成一起删除：判断「剩下的是不是 NODATA」由 `classify` 一处负责，删除的正是它的第二份实现。

### 5.2 `internal/upstream`

组的成员从地址字符串变成带标记的条目：

```go
type Member struct {
    Addr     string
    DropIPv6 bool
}

func NewGroup(addrs []string, timeout time.Duration) *Group       // 保持现状，全部未标记
func NewGroupWith(members []Member, timeout time.Duration) *Group // 新
```

`NewGroup` 委托给 `NewGroupWith`，这样 112 处既有调用点（其中绝大多数在测试里）无需改动。

`QueryWith` 的改动集中在两处：

- 构造待查询列表时跳过「查询是 AAAA 且成员标记了 drop-ipv6」的成员；列表为空则立即返回 `ErrNoEligibleUpstream`。
- 收到应答后，若该成员标记了 drop-ipv6 且查询不是类 IN 的 A 查询，先调用 `filterMarkedReply(r, msg)` 再交给 `classify`。

`filterMarkedReply` 是 §3.4 所说的合成决策所在：

```go
func filterMarkedReply(reply, request *dns.Msg) *dns.Msg {
	before := classify(reply, request)
	wasEmpty := len(reply.Answer) == 0
	// 垃圾留给服务端消毒器：它本来就会丢掉这些记录，并按垃圾排序。
	if before == kindGarbage {
		return reply
	}
	removed := ipv6.Remove(reply)
	if !removed && !wasEmpty {
		return reply
	}
	// 剩下的内容说了算：空答案或 CNAME 链是 NODATA；仍在的答案、NXDOMAIN、
	// 被截断的应答、错误应答都不是。
	if classify(reply, request) != kindNODATA {
		return reply
	}
	if hasSOA(reply) {
		return reply
	}
	reply.Ns = append(reply.Ns, ipv6.MinimalSOA(questionName(request), questionClass(request)))
	return reply
}
```

两条关键边界：

- **`kindGarbage` 原样放行，不只跳过合成。** 空 NOERROR 无论有没有 SOA 都被 `classify` 当作 NODATA，所以「剥空垃圾」这个动作本身就是提升。垃圾记录必须留给服务端消毒器：它丢掉这些记录，`sanitizedAway` 再把它排到 1 号位。
- **合成条件用剥离后的 `classify` 判定，而不是只凭 `kindDeliverable`。** CNAME 链下的 AAAA 被剥掉后剩一条链，对类型化查询而言这是真正的 NODATA，必须补 SOA；而对 ANY 查询，同一条链本身就是可交付答案，不能补。

`ErrNoEligibleUpstream` 是导出的哨兵错误，服务端据此区分「没人能答」与「都没答上来」。

### 5.3 `internal/server`

- `Options.DropIPv6` 删除。
- `survivesIPv6Filter`、`filterIPv6Response` 的调用点、以及 `queryPassthrough` 里构造 `decisive` 的分支全部删除。
- `passthroughRank` 的 `filterEmptied` 参数删除：IPv6 过滤已经在组内跑过，服务端拿到的应答不会再因为 IPv6 端点被清空。`sanitizedAway`（消毒器把黑名单外的记录全丢掉）**保留**，它与 IPv6 无关，仍是垃圾应答不得冒充 NODATA 的依据。排序表的 4 号位因此消失，其余名次不变。
- `!isA` 分支不再调用过滤器，只处理 §3.3 的 NODATA 合成。
- `startQueries` 的 `upstreamResult` 增加 `err error`。

### 5.4 保留在 `server` 的 `rrKey`

`rrKey` 同时被 `keepPairedRRSIGs` 和 authority 消毒器使用，只有过滤器那一份搬到新包。两处各自保留一份三字段结构体，比为了共用而抽一个包更省事；它们的语义也略有不同（一个是「这些 RRset 存在」，一个是「这些 RRset 被改写」）。

## 6. 测试

### 6.1 配置

- `server 8.8.8.8 -group foreign -drop-ipv6` 解析出 `DropIPv6 == true`
- 选项乱序（`-drop-ipv6` 在 `-group` 之前）解析一致
- `-drop-ipv6=yes` 报错
- 全局 `drop-ipv6 yes` 报错（迁移守卫）
- 未标记的服务器 `DropIPv6 == false`

### 6.2 上游

- 标记上游收到零个 AAAA 查询（用请求计数器断言）；未标记上游收到一个
- 全组标记时 `QueryWith` 返回 `ErrNoEligibleUpstream`，且没有任何上游收到请求，耗时远小于 `timeout`
- 标记上游给出的「只有 AAAA」应答不能赢得竞速，也不能阻止未标记对端交付真实应答
- 标记上游的 ANY 应答里的 `ipv6hint` 被剥离后才参与排序
- 类 IN 的 A 查询：标记上游的应答不被 v6 过滤（与今天一致）

### 6.3 服务端

- cn 组全部标记、foreign 未标记：AAAA 查询的应答来自 foreign，内容不变
- 两组全部标记：AAAA 返回 NOERROR + SOA，且不等待 `upstream-timeout`
- 一组全标记、另一组故障：返回 NODATA 而不是 SERVFAIL，并且 SOA 属于查询名
- ANY 应答中来自标记上游的 `ipv6hint` 不出现在客户端应答里
- 现有 9 个 `dropIPv6=true` 的用例改写为按上游标记构造

### 6.4 模糊测试

`FuzzSurvivesIPv6FilterMatchesTheFilter` 删除——预测器不再存在。替换为对过滤器本身的性质检查：

- 输出中任何区段都不含 AAAA
- 输出中任何 SVCB/HTTPS 都不含 `ipv6hint`，`mandatory` 不再列出该键
- 不残留覆盖已被移除 RRset 的 RRSIG
- 未被移除的记录顺序保持不变，内容不变
- 幂等：对输出再跑一次不产生任何变化

最后一条是新的、也是最有用的一条：旧谓词从不检查幂等性，而过滤器被调用两次是这次改造新引入的可能。

## 7. 取舍记录

**混合类型的 v6 提示会随「哪台上游先答」摇摆。** ANY 查询同时问到标记与未标记上游时，最终应答里有没有 `ipv6hint` 取决于谁赢得了竞速。这是每上游策略的必然结果，不是缺陷。需要确定性时，把标记打在全部上游上，行为就回到全局丢弃。HTTPS/SVCB 自 2026-12-02 起由 IPv4 路由决定优先组，不再跨组摇摆；但优先组内部同时存在标记与未标记成员时，仍由组内竞速决定。

**AAAA 查询的延迟下降。** 今天全局 `drop-ipv6 yes` 下，任何 AAAA 应答都会被过滤器清空，因此没有任何应答能让竞速提前结束，每个 AAAA 查询都等满预算（`2026-11-27-gooddns-design.md` §3.10 记录了这项实测：1 ms 上游 + 黑洞对端时客户端 RTT 1201 ms）。改造后，标记上游根本不参与，未标记上游的真实 AAAA 应答可以正常结束竞速。该段记录的延迟惩罚随之消失。

**已知限制：非 IN 透传场景下，一个组全部标记、另一个组故障时，会返回可缓存的 NODATA。** §3.3 的立论是「没有任何上游能提供这种数据时，NODATA 是配置陈述的事实」。但 `finishPassthrough` 判定的条件是「至少一个组报告了 `ErrNoEligibleUpstream` 且没有可用应答」，无法区分下面两种情形：另一组**根本没有未标记成员**（配置事实，应当 NODATA），与另一组**有未标记成员但此刻失败**（临时故障，不应声称名称无此数据）。（注：类 `IN` 的 `AAAA`/`HTTPS`/`SVCB` 自改为严格按 IPv4 路由单组查询、不回退后，已不再受此限制影响——例如未选中的 `cn` 全部标记而选中的未标记 `foreign` 故障时直接返回 `SERVFAIL`。）

实测（cn 组全部标记，foreign 组未标记但返回 REFUSED）：客户端得到 `NOERROR`、空 Answer、一条 60 秒 TTL 的合成 SOA，5 ms 返回。下游可能把「该名称无 AAAA」缓存 60 秒，即使故障早已恢复。

这是**有意接受**的限制，不是待修缺陷：要正确区分，`finishPassthrough` 必须知道「是否还存在未标记成员」，需要把每组的标记状态带到服务端，或引入第二个哨兵错误并要求两组都报告才合成。两种做法都会让 NODATA 的判定依赖跨包状态，而当前设计刻意让 `internal/upstream` 只回答「我这组能不能查」，由服务端汇总。在单组标记、另一组故障的部署里，缓解办法是等故障组恢复，或把标记打在全部上游上（此时 NODATA 是正确结论）。

**全标记时 CNAME 链丢失。** 「跳过不查询」的语义意味着 AAAA 查询不再问标记上游，因此它本可返回的 CNAME 链（`t.test. CNAME edge.test.`）也一并不再出现，客户端只得到裸 NODATA。旧的全局 `drop-ipv6 yes` 会查询后剥离，保留链。对 AAAA 查询而言客户端本来就拿不到可用地址，信息损失通常无害；这是换取延迟收益的代价，记录在此以免日后被当作回归。
