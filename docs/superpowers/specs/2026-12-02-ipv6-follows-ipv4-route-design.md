# IPv6 跟随 IPv4 选路设计规格

让 AAAA 查询（以及携带 IPv6 端点的 HTTPS/SVCB 查询）使用与同一域名 A 记录相同的 cn / foreign 分组，而不是由两组竞速决定。本规格补充 `2026-11-30-per-upstream-drop-ipv6-design.md`：每台上游的 `-drop-ipv6` 标记仍然有效，但 AAAA 发往哪个组由 IPv4 路由决定。

## 1. 目标与范围

### 1.1 目标

A 与 AAAA 分别竞速时，同一个域名可能拿到不同组的地址：A 被判定为中国站点而走 cn，AAAA 却因为 foreign 先应答而走境外；另一方面，若在已选中一组的情况下仍并发向另一组发包或允许回退，会导致境外域名的 AAAA 泄漏给国内 DNS 或拿到错误分组的 IPv6 地址。

改造后，**IPv6 端点严格跟随 IPv4 的路由结论，不回退、不向未选中组发包**：

- IPv4 选中 cn → IPv6 仅查询并使用 cn 组
- IPv4 选中 foreign（或没有可用的中国 IPv4 结论）→ IPv6 仅查询并使用 foreign 组
- 未选中组零发包，选中的组无此记录 / `-drop-ipv6` / 查询失败时绝不回退到另一组

### 1.2 范围

**包含：**

- AAAA、HTTPS、SVCB 三种类 IN 查询按 IPv4 路由选择唯一目标组
- 没有已缓存的 IPv4 结论时，先向 cn 组探测一次 A 记录来确定路由（等待上限 `min(upstream-timeout/2, 500ms)`）
- 路由结论按域名缓存，键包含中国网段表 generation 与 CD 位，TTL 受 `cache-max-ttl` 约束
- 目标组无该类型数据（NODATA）、NXDOMAIN 或查询失败时严格保留该组结论（失败返回 `SERVFAIL`），不回退到另一组
- 两组的所有上游或所选目标组的所有上游标记了 `-drop-ipv6` 时，AAAA 立即返回 NODATA（带合成 SOA），不发起 AAAA 查询

**不包含：**

- A 查询的选路逻辑（不变）
- 按客户端来源或按域名配置不同的路由
- 把 AAAA 应答写入 nftables set（仍然不写）
- 缓存 AAAA 应答（仍然不缓存）

## 2. 路由结论从哪里来

路由结论是一个布尔值：该域名的 A 记录是否**全部**属于中国 IPv4 网段。

### 2.1 A 查询命中时顺带记录

A 查询完成选择后，如果应答有正 TTL 且未被消毒器清空，同时记录（即使该应答因 8 KiB 上限没有进入答案缓存，路由结论仍然有效）：

```
isCN = 选中来源是 cn 且 cn 的 A 应答全部在中国网段
TTL  = 该 A 应答的缓存寿命（已按 cache-max-ttl 截断）
```

这样客户端常见的「先 A 后 AAAA」模式不需要额外探测。选择来源是 cn 但不是全中国地址（例如 foreign 故障时回退到 cn 的混合应答）时记为 foreign：IPv6 应跟地址归属走，而不是跟一次故障回退走。

### 2.2 没有结论时探测 cn 的 A 记录

客户端可能直接查询 AAAA（或同时发起 A 与 AAAA，AAAA 先到）。此时服务端：

1. 若 `cn` 和 `foreign` 两组的所有上游都标记了 `-drop-ipv6`，AAAA 查询直接在入口合成 NODATA（`NOERROR` + SOA），连 A 探测也不发起。
2. 否则向 **cn 组**发起一次 A 查询（等待上下文受限于 `min(upstream-timeout/2, 500ms)`），用与 A 路径相同的「全部是中国地址」规则判定目标组：
   - cn 返回全中国 A → 选 `cn`
   - cn 没有可用 A、返回非中国地址、失败、NXDOMAIN 或探测超时 → 选 `foreign`
3. 等待上限避免 `cn` 挂起耗尽整个 `upstream-timeout` 预算而饿死后续的 `foreign` 查询；单飞探测 goroutine 仍携带完整 `upstream-timeout` 在后台完成并写入缓存，下一条查询即可直接复用。
4. 探测结果按域名 + 网段表 generation + CD 位缓存；CD 会改变验证型上游是否返回未验证数据，A 应答可能不同（DO 只增加 RRSIG，不改变 A 记录，因此不参与键）。

探测只问 cn 组：cn 有全中国 A → cn；cn 没有可用 A、返回非中国地址、失败或 NXDOMAIN → foreign。这与 A 路径的选择规则一致，不需要为了判定再问 foreign。

同一域名的并发探测按 `(name, generation, CD)` 合并为一次飞行（single-flight），避免 AAAA 洪峰放大成 A 查询洪峰。探测只写入**没有现存结论**的键：A 查询产生的结论更新、更权威，晚到的探测不得覆盖它。

### 2.3 探测的缓存寿命

- cn 的 A 应答有 A 记录：取 Answer 区最小 TTL
- cn 的 A 应答是 NXDOMAIN/NODATA：取 SOA 的负缓存 TTL；若有 CNAME，再与 CNAME TTL 取较小值
- TTL 为 0、应答被截断、或应答被消毒器清空：不缓存结论，下次重新探测
- 上限为 `cache-max-ttl`
- 键包含中国网段表 generation 与 CD 位；网段表刷新后旧结论立即失效
- 写入采用「不存在才写」：探测在途期间若有 A 查询完成并写入结论，保留 A 查询的结论

路由结论依赖答案缓存的存在：`cache-size 0` 或 `cache-max-ttl 0` 时不做路由缓存，每条 AAAA 查询都会重新探测 A。这是有意的取舍——关闭缓存即不保留跨查询状态。

### 2.4 缓存不安全查询

携带 ECS、DAU、DHU、N3U 的查询会改变上游答案，本来就绕过答案缓存。它们的 A 探测：

- 转发客户端的 EDNS 选项（ECS 等），使探测结果对应该客户端子网
- **不写入**路由缓存，避免把一个子网的结论发给其他客户端

## 3. AAAA / HTTPS / SVCB 的严格单组选路规则

先确定唯一目标组（命中已缓存的路由结论，或未命中时通过 `probeCNRoute` 判定；未定默认 `foreign`），随后**仅向目标组查询**，未选中组不接收任何 `AAAA` / `HTTPS` / `SVCB` 请求：

1. **目标组（或两组）全部成员标记了 `-drop-ipv6`（且查询类型为 `IN AAAA`）** → 不发送任何 AAAA 查询，立即返回 `NOERROR` + 合成 SOA 的 NODATA。
2. **目标组给出有效应答、NODATA 或 NXDOMAIN** → 直接返回该应答（HTTPS/SVCB 即使不含 `ipv6hint` 也按目标组返回），**不回退**。
3. **目标组查询失败（超时、REFUSED 等）** → 直接返回 `SERVFAIL`，**不回退**到另一组。

### 3.1 为什么不并发查询另一组、也不回退

- 防止 DNS 泄漏：域名属于 `foreign`（例如 `time.apple.com`）而 `foreign` 上游标记了 `-drop-ipv6` 时，若仍查询 `cn` 或回退到 `cn`，会把境外域名泄漏给国内上游，并返回国内线路 IPv6 破坏分流。
- 路由一致性：若客户端流量按 IPv4 规则走代理或直连，IPv6 必须严格遵守同一分组决策；当目标组明确禁用了 IPv6（`-drop-ipv6`）时，应当返回无 IPv6（NODATA）让客户端走 IPv4，而不是拿另一组线路的地址凑数。

## 4. 测试

- 只有 A 记录、直接查询 AAAA：cn A 全中国 → 仅问 cn 拿 cn AAAA（foreign 0 次 AAAA）；cn A 非中国 → 仅问 foreign 拿 foreign AAAA（cn 0 次 AAAA）
- 先 A 后 AAAA：AAAA 不再重复探测 A，且未选中组 0 次查询
- 目标组（cn 或 foreign）AAAA NODATA → 直接保留 NODATA，不回退且另一组 0 次 AAAA
- 目标组（cn 或 foreign）全部标记 `-drop-ipv6` → 立即返回合成 NODATA，两组均 0 次 AAAA
- 目标组 AAAA REFUSED 或挂起超时 → 直接返回 SERVFAIL，另一组 0 次 AAAA
- 目标组 NXDOMAIN → 保留 NXDOMAIN，另一组 0 次 AAAA
- 两组全部标记 → 立即 NODATA，零上游查询
- HTTPS/SVCB 使用目标组记录；目标组 NODATA 时不回退且另一组 0 次查询
- ECS 查询的探测携带 ECS，且不写路由缓存
- 路由缓存按域名大小写归一、按 generation 与 CD 区分、按 TTL 过期
- `cn` A 探测挂起时等待上限为 `min(upstream-timeout/2, 500ms)`，超时后以 `foreign` 继续且剩余预算足以完成 `foreign` AAAA 查询（`cn` 收到 0 次 AAAA）
- 探测在途期间 A 查询写入的结论不会被晚到的探测覆盖

## 5. 取舍记录

**冷缓存下的首次 AAAA 查询先串联一次 `cn` A 探测。** 只有在命中路由缓存或跳过后才完全零探测；为了避免向未选中组泄漏 AAAA/HTTPS/SVCB 请求，冷缓存下必须先完成 `cn` A 探测（或达到等待上限 `min(upstream-timeout/2, 500ms)`）再发送目标组的 IPv6 查询。常见「先 A 后 AAAA」流量与缓存预热后不会触发该延迟；`cache-size 0` 或 `cache-max-ttl 0` 时每次都会重新探测。

**目标组禁 IPv6 或故障时返回 NODATA / SERVFAIL。** 例如 `foreign` 全员 `-drop-ipv6` 时，`foreign` 域名直接返回合成 NODATA（让系统平滑走 IPv4），不再回退到 `cn`；同理 `cn` 挂起或 REFUSED 时直接 `SERVFAIL`，确保零泄漏与路由一致。

**目标组的 HTTPS/SVCB 记录不含 `ipv6hint` 时仍原样使用。** 不以「是否含 IPv6 提示」去问另一组，避免与 IPv4 路由分裂并防止泄漏。

**AAAA 仍然不缓存。** 每个 AAAA 查询都要重新向目标组上游取应答；路由结论只决定问哪一组，不改变答案缓存覆盖范围。

**ANY 查询不在路由范围内。** ANY 的应答可能同时含 A 与 AAAA，按 IPv4 路由重组两组的记录会引入新的混合语义；本规格只处理 AAAA/HTTPS/SVCB 三种明确的地址类型。需要严格 IPv6 路由的客户端应查询这三种类型，而不是 ANY。
