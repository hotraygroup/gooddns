# 单文件混合域名分流列表设计（`domain-list mixed`）

## 1. 目标

现有 `domain-list <cn|foreign> <path|url>` 把一个列表整体绑定到一个上游组。需要支持在同一个自定义列表文件中逐行指定线路：

```
acb.com cn
bcd.com foreign
```

命中规则后，该域名严格只查询指定组，行为与现有 `domain-list` 一致：不回退、不向另一组发包、不触发 IPv4 路由探测；IPv4 结果仍按 APNIC 归属写入 nftables set。

## 2. 用户接口

新增现有指令的 `mixed` 分组形式：

```
domain-list mixed <path|url> [-file <cache-path>] [-refresh <duration>]
```

- 原有的 `domain-list cn ...` / `domain-list foreign ...` 完全不变。
- `mixed` 只允许用于 `domain-list`，不能作为上游分组。
- 本地文件与 HTTP(S) URL 均支持；`-file`、`-refresh` 的校验、默认值、缓存文件命名（`domain-list-mixed-<hash>.txt`，位于 `chnroute-file` 同目录）、ETag/Last-Modified、原子更新与刷新失败保留旧规则均沿用现有逻辑。
- 本地 mixed 文件可用 `-refresh` 周期重载；未配置 `-refresh` 时与现有本地列表一样需重启生效。

## 3. 文件格式

每个非空、非注释行：

```
<规则> <cn|foreign>
```

- 最后一段空白分隔的字段必须是 `cn` 或 `foreign`；它之前的部分是规则文本。
- 规则类型与现有 `domain-list` 完全一致：
  - 裸域名 / `domain:<host>`（可带 `*.`、前导点、末尾根点）：后缀匹配域名自身和所有子域名。
  - `full:<host>`：精确匹配（不接受 `*.` 或前导点）。
  - `keyword:<substr>`：子串匹配（不能含空白）。
  - `regexp:<pattern>`：Go RE2 正则（区分大小写大小写保持现有规则；对去尾点小写域名匹配）。`regexp:` 行允许 pattern 含空格，但最后的空白分隔字段总是组名，因此 pattern 不能以 `" cn"` / `" foreign"` 结尾。
- 支持 UTF-8 BOM、空行、`#` 整行注释；非 `regexp:` 行支持行内 `#` 注释（在组名之后也可）。
- `regexp:` 行不剥离 `#`（`#` 是 pattern 的一部分），与现有规则一致。因此 `#` 注释只能整行写，或在组名后不支持行内注释。
- 每条规则必须显式写组名；没有组名、未知组名、规则不合法都会返回带行号的错误，整份列表解析失败（本地启动失败；热重载保留旧规则；远程响应拒绝）。

## 4. 匹配与优先级

- 匹配优先级沿用现有：`full:` 精确 > 最长 `domain:`/裸域名后缀 > `keyword:` > `regexp:`；对 `regexp:` 不改动其既有大小写行为。
- 同优先级冲突时，**文件中靠后的行优先**；跨多条 `domain-list` 指令时，配置中靠后的指令优先（与现有文档一致）。
- 解析时按相同组的连续行归并为内部规则块，不改变最终匹配结果；重复规则由 `Matcher.Compile` 按后写覆盖处理。

## 5. 运行时行为

- 命中 mixed 规则后与现有 `domain-list` 相同：
  - 所有 qtype（A、AAAA、HTTPS、SVCB、TXT、ANY 等）严格只查询指定组。
  - 目标组失败时不回退、不向另一组泄漏；AAAA/HTTPS/SVCB 严格跟随 `rule:<group>`，不触发 IPv4 探测。
  - 目标组带 `-drop-ipv6` 且无可用 AAAA 时返回合成 NODATA。
  - 返回的 IPv4 地址仍单独按 APNIC 网段表写入 `nftset cn`/`foreign`。
  - 查询日志 `route=rule:cn` 或 `route=rule:foreign`。
- 热更新（本地重载或远程更新）后 matcher 指针原子替换，policy generation 递增，缓存与 IPv6 路由结论立即失效（复用现有机制）。

## 6. 非目标

- 不做按客户端来源的分流。
- 不做 IP/CIDR 规则（仍只有 APNIC 网段和 nftset 写入）。
- 不改变现有 `domain-list cn|foreign` 的文件格式或行为。

## 7. 验证

- 单元测试：解析 mixed 基本格式、所有规则前缀、注释/BOM、无效行与行号、同文件后写覆盖、与旧式列表组合优先级、`Compile`/`Match`。
- 配置测试：`domain-list mixed` 本地/URL、默认缓存路径、`-file`/`-refresh` 约束、禁止同时设置 `Group` 与 mixed。
- Manager 测试：mixed 本地加载、热重载/失败保留、远程拉取与缓存、ETag/304/去重、空远程列表拒绝。
- Server 集成测试：mixed 命中后 A/AAAA 只查询指定组、无回退、nftset 仍按 APNIC 分类。
- 文档：README、etc/gooddns.conf 示例、测试覆盖说明。
