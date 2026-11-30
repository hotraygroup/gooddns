# 本机分流部署实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用一个自愈式部署脚本把 gooddns 的国内 IP 判定接入 Linux 策略路由，使本机国内流量直连物理网卡、其余走 overlay 出口，并把客户端 DNS 上游重定向到 gooddns。

**Architecture:** nft `output` 链给 gooddns 的 cn 集合打 fwmark；`ip rule fwmark` 指向只有一条默认路由的分流表；`postrouting masquerade` 修正重路由后的源地址；独立 `nat output` 表把客户端上游 DNS DNAT 到 gooddns。所有对象由 `/usr/local/bin/gooddns-split` 的 `apply`/`refresh`/`drift`/`status`/`remove` 管理。

**Tech Stack:** Python 3（stdlib）、nftables、iproute2、systemd。

**Spec:** `docs/superpowers/specs/2026-11-30-local-split-deployment-design.md`

## Global Constraints

- 不修改 gooddns 的 Go 代码。
- 不修改 overlay 客户端的管理端配置。
- 所有环境相关值运行时发现，不硬编码（见 spec 附录 A）。
- 所有改状态的动作持 `flock -w 20 /run/gooddns-split/lock`。
- `apply` 不安装 DNAT；DNAT 只在 gooddns 可应答后由 `refresh` 安装。
- `drift` 在 JSON 字段缺失/为空/失败时不动作。
- 自环检查覆盖 cn 与 foreign 两个上游组。
- 失败不得导致 DNS 全面不可用。

## Review Focus

- 客户端状态 JSON 字段缺失或客户端断线时，脚本不得删除 DNAT。
- `/run` 被清空、`apply` 失败时，`refresh` 仍能凭持久配置自愈。
- 物理网关变化或 overlay fwmark 变化时，旧规则必须被替换而不是叠加。
- gooddns 集合/表被重建时，打标链与排除集必须能补建。
- 撤除动作后不得残留 fwmark 规则、分流表默认路由或 DNAT 表。

---

### Task 1: 脚本骨架、配置与状态

**Files:**
- Create: `deploy/gooddns-split`
- Create: `deploy/gooddns-split.conf.example`
- Test: `deploy/test_gooddns_split.py`

**Interfaces:**
- `load_config(path: str) -> dict`：返回 `{"split_fwmark": int, "split_table": int, "split_pref": int, "gooddns_conf": str}`。
- `load_state(path: str) -> dict` / `save_state(path: str, data: dict) -> None`：JSON 读写，目录不存在则创建。
- `main(argv: list[str]) -> int`。

- [ ] **Step 1: 写失败的测试**（`unittest`，覆盖配置解析、状态往返）

```python
class ConfigTest(unittest.TestCase):
    def test_parses_three_values(self):
        cfg = load_config(write_tmp("split_fwmark = 0x100\nsplit_table = 7125\nsplit_pref = 106\n"))
        self.assertEqual(cfg["split_fwmark"], 0x100)
        self.assertEqual(cfg["split_table"], 7125)
```

- [ ] **Step 2: 运行测试确认失败**
Run: `python3 -m unittest deploy.test_gooddns_split -v`
Expected: FAIL（模块不存在）

- [ ] **Step 3: 实现骨架**：argparse 子命令、配置/状态读写、`flock -w 20`、`logging` 到 stderr。

- [ ] **Step 4: 运行测试确认通过**
Run: `python3 -m unittest deploy.test_gooddns_split -v`
Expected: PASS

- [ ] **Step 5: 提交**
```bash
git add deploy/gooddns-split deploy/gooddns-split.conf.example deploy/test_gooddns_split.py
git commit -m "feat(deploy): add gooddns-split skeleton with config and state"
```

---

### Task 2: 系统探测

**Files:**
- Modify: `deploy/gooddns-split`
- Test: `deploy/test_gooddns_split.py`

**Interfaces:**
- `physical_default(routes: list[dict]) -> tuple[str, str]`：从 `ip -j route show default` 的结果里取 metric 最小的非 overlay 路由，返回 `(dev, gateway)`。
- `overlay_params(rules: list[dict], exclude_table: int) -> tuple[int, str]`：返回 `(table, fwmark)`。
- `overlay_dev(routes: list[dict]) -> str`：分流表里 `default` 路由的 `dev`。
- `client_status() -> dict`：`<overlay 客户端> status -j` 的解析结果。
- `dnat_targets(status: dict) -> list[str]`：`dnsServers[].servers`，过滤掉非 `IP:port`。
- `overlay_hosts(status: dict) -> list[str]`：`management.url` 与 `relays.details[].uri` 的主机名。
- `gooddns_targets(conf: str) -> tuple[str, str, str]`：`(table, cn_set, foreign_set)`。
- `gooddns_cn_servers(conf: str) -> list[str]`。

- [ ] **Step 1: 写失败测试**：用固定 JSON fixtures 覆盖"多默认路由取最小 metric"、"无 overlay 规则返回空"、"DNS 列表为空返回空"、"URI 提取主机名"。

- [ ] **Step 2: 运行确认失败**

- [ ] **Step 3: 实现探测函数**，全部接受已解析数据，I/O 只在薄封装里。

- [ ] **Step 4: 运行确认通过**

- [ ] **Step 5: 提交**

---

### Task 3: apply

**Files:**
- Modify: `deploy/gooddns-split`
- Test: `deploy/test_gooddns_split.py`

**Interfaces:**
- `render_mark_rule(cn_set: str, excl_set: str, fwmark: int) -> list[str]`：返回 nft 命令片段。
- `render_route_commands(dev: str, gw: str, table: int) -> list[str]`。
- `cmd_apply(cfg: dict, state: dict) -> int`。

- [ ] **Step 1: 写失败测试**：断言 `render_mark_rule` 含 `meta mark 0`、`ip daddr != @<excl>`、正确的 fwmark；断言 `render_route_commands` 用 `replace` 而不是 `flush`。

- [ ] **Step 2: 运行确认失败**

- [ ] **Step 3: 实现 apply**：就绪等待（物理默认路由、overlay 表默认路由、fwmark 规则，合计 60 秒）；建表/集合；播种 cn 组；构建 `overlay_v4`（明细路由 + 解析主机名 + `ss` 兜底）；装打标链；装分流表与规则；写 state（含 nameserver 目标）。

- [ ] **Step 4: 在主机上 dry-run**：`gooddns-split apply --dry-run` 打印将要执行的命令，人工核对后再真实执行。

- [ ] **Step 5: 提交**

---

### Task 4: refresh / drift / status / remove

**Files:**
- Modify: `deploy/gooddns-split`
- Test: `deploy/test_gooddns_split.py`

**Interfaces:**
- `dnat_fingerprint(targets: list[str]) -> str`：排序后哈希。
- `cmd_refresh(cfg: dict, state: dict) -> int`
- `cmd_drift(cfg: dict, state: dict) -> int`
- `cmd_status(cfg: dict, state: dict) -> int`
- `cmd_remove(cfg: dict, state: dict) -> int`

- [ ] **Step 1: 写失败测试**：`dnat_fingerprint` 对顺序不敏感；`drift` 在 `dnsServers=[]` 时返回 0 且不修改 state。

- [ ] **Step 2: 运行确认失败**

- [ ] **Step 3: 实现四个动作**：refresh 变更驱动、增量更新排除集、补建缺失对象、探测 gooddns 后装 DNAT；drift 只在有效列表变化时改；status 报告而非失败；remove 定向清理，保留 gooddns 集合与播种元素。

- [ ] **Step 4: 运行确认通过**

- [ ] **Step 5: 提交**

---

### Task 5: systemd 单元与安装

**Files:**
- Create: `deploy/systemd/gooddns-split.service`
- Create: `deploy/systemd/gooddns-split-refresh.service`
- Create: `deploy/systemd/gooddns-split-refresh.timer`
- Create: `deploy/systemd/gooddns-split-drift.service`
- Create: `deploy/systemd/gooddns-split-drift.timer`
- Create: `deploy/systemd/gooddns.service.d-split.conf`
- Create: `deploy/install.sh`

- [ ] **Step 1: 写单元文件**（顺序、依赖、ExecStart/ExecStop、计时器）。

- [ ] **Step 2: 安装到系统**
Run: `sudo deploy/install.sh`
Expected: 单元就位、`daemon-reload` 成功、`systemd-analyze verify` 无错误。

- [ ] **Step 3: 启用并启动**
Run: `sudo systemctl enable --now gooddns-split.service gooddns-split-refresh.timer gooddns-split-drift.timer`
Expected: 全部 active。

- [ ] **Step 4: 提交**

---

### Task 6: 端到端验证与回滚

- [ ] **Step 1: 查 gooddns 得到国内 IP**
Run: `python3 deploy/dnsq.py 127.0.0.1 1053 <国内域名>`
Expected: 国内 IP。

- [ ] **Step 2: 路由与计数器**
Run: `gooddns-split status`
Expected: 打标链存在、分流表命中、DNAT 计数器增长、自环/漂移/rp_filter 检查通过。

- [ ] **Step 3: 实连**
Run: `curl http://<国内 IP>/` 与 `curl https://<境外 echo>/`
Expected: 前者成功且走物理出口，后者走 overlay 出口。

- [ ] **Step 4: 内网域名**
Run: `resolvectl query <内网 FQDN>`
Expected: 正常解析。

- [ ] **Step 5: 回滚**
Run: 按 spec 5.8 的顺序执行
Expected: 规则、表、DNAT 全部消失，DNS 与 overlay 出口恢复正常。

- [ ] **Step 6: 重新应用**
Run: `sudo systemctl start gooddns-split.service; sudo systemctl start gooddns-split-refresh.service`
Expected: 分流恢复，无需重启。

- [ ] **Step 7: 提交**
