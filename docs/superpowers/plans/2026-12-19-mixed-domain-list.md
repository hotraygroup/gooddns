# 单文件混合域名列表 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:test-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Add `domain-list mixed <path|url>` so one custom list file can map each rule to `cn` or `foreign`.

**Architecture:** `internal/domainlist` gains mixed parsing that returns contiguous per-group `*RuleSet` blocks in line order, preserving existing `Matcher.Compile` precedence and later-wins semantics. `internal/config` accepts `mixed` and records `Mixed bool`. `cmd/gooddns` loads/refreshes mixed files and remote URLs into a flat ordered slice used by the existing matcher. Existing `domain-list cn|foreign` remains byte-for-byte compatible.

**Tech Stack:** Go 1.25+, existing `internal/domainlist`, `internal/config`, `cmd/gooddns`.

**Spec:** `docs/superpowers/specs/2026-12-19-mixed-domain-list-design.md`

## Global Constraints

- Existing `domain-list cn|foreign` behavior, file formats and error expectations must not regress.
- Mixed line format: `<rule> <cn|foreign>`; last whitespace-separated token is the group (`cn` or `foreign`).
- Existing rule prefixes `domain:`, `full:`, `keyword:`, `regexp:` apply unchanged; `regexp:` lines are not split on `#`; full-line `#` comments and BOM supported.
- Later lines within mixed file and later `domain-list` directives override earlier on same precedence.
- Local and remote lists share caching, refresh, ETag, atomic reload and generation invalidation behavior.
- Errors include the original file line number.
- TDD: write failing test, run it, implement minimal code, run tests.

## Review Focus

- Mixed lines containing invalid/missing group or invalid domain fail with correct line number.
- `regexp:` patterns containing spaces and `#` are preserved, with only trailing group token stripped.
- Last-wins precedence across mixed blocks versus legacy `domain-list` directives.
- Mixed local/remote reload failure keeps old rules; empty remote list rejected; defaults/`-file`/`-refresh` validation.
- End-to-end server forced routing for A, AAAA/HTTPS/SVCB and nftset classification.

---

### Task 1: `internal/domainlist` mixed parser and loader

**Files:**
- Modify: `internal/domainlist/domainlist.go`
- Test: `internal/domainlist/domainlist_test.go`

**Interfaces:**
- `func ParseMixed(r io.Reader) ([]*RuleSet, error)`
- `func LoadFileMixed(path string) ([]*RuleSet, [32]byte, error)`
- Existing `Parse`, `LoadFile`, `Compile`, `Match` semantics unchanged.

- [ ] Write failing tests for `ParseMixed`/`LoadFileMixed` in `internal/domainlist/domainlist_test.go`:
  - `acb.com cn` + `bcd.com foreign` matches itself/subdomains to respective groups.
  - `full:`, `domain:`, `keyword:`, `regexp:` (including a pattern with spaces and `#`) parse and match.
  - Invalid lines (missing group, unknown group, invalid domain, invalid regexp, empty rule) fail with line number; BOM/blank/comment/inline comment rules.
  - Later duplicate lines win (`a.com cn` then `a.com foreign`); later mixed block vs earlier/later legacy sets via `Compile`.
  - `LoadFileMixed` returns hash and same file-size/directory errors as `LoadFile`.
- [ ] Run `go test ./internal/domainlist`; expect failure because `ParseMixed`/`LoadFileMixed` are missing.
- [ ] Implement `ParseMixed`/`LoadFileMixed` by sharing rule-line validation with existing `Parse`, grouping contiguous same-group lines into `RuleSet` blocks while preserving order and file line numbers. Keep `Parse` behavior unchanged.
- [ ] Run `go test ./internal/domainlist`; expect PASS.

### Task 2: `internal/config` mixed directive and validation

**Files:**
- Modify: `internal/config/config.go`
- Test: `internal/config/config_test.go`

**Interfaces:**
- Add `Mixed bool` to `config.DomainList`.
- `domain-list mixed <path|url> [-file ...] [-refresh ...]` parses with `Mixed: true`, empty `Group`.
- Remote mixed URL defaults: `Refresh = 24h`, `CacheFile = <chnroute dir>/domain-list-mixed-<hash>.txt`.
- `Config.Validate` allows mixed with empty Group; rejects mixed with Group set and non-mixed with invalid Group.

- [ ] Write failing tests: parse local/remote `domain-list mixed`, reject missing target/invalid options, check defaults and `domain-list-mixed-` filename prefix; validation cases.
- [ ] Run `go test ./internal/config`; expect failure.
- [ ] Implement `Mixed` field, parseDomainList support and defaults; update error message to `<cn|foreign|mixed>`; update Validate and cache label.
- [ ] Run `go test ./internal/config`; expect PASS.

### Task 3: `cmd/gooddns` mixed loading, remote fetch and reload

**Files:**
- Modify: `cmd/gooddns/domainlist.go`
- Test: `cmd/gooddns/domainlist_test.go`

**Interfaces:**
- `domainListManager.sets` supports per-list slices of `*domainlist.RuleSet`; matcher compile flattens in list order.
- `loadDomainLists` uses `domainlist.LoadFileMixed` / `ParseMixed` when `dl.Mixed`.
- `fetchDomainList` returns `[]*domainlist.RuleSet`; remote mixed list rejects empty rule count.
- Local flagged `-refresh` and remote refresh path update flattened sets and atomically store new matcher.

- [ ] Write failing tests: mixed local load (`acb.com cn`, `bcd.com foreign`) matches both; mixed local reload updates/keeps old on bad reload; mixed remote download/cache/304/ETag parse; empty/invalid remote rejected.
- [ ] Run `go test ./cmd/gooddns`; expect failure.
- [ ] Implement helper for file/fetch parse dispatch, flattened sets compile, and refresh update; keep existing tests green.
- [ ] Run `go test ./cmd/gooddns`; expect PASS.

### Task 4: server end-to-end mixed routing test

**Files:**
- Test: `internal/server/domainlist_test.go`

- [ ] Add test that builds a mixed matcher (`ParseMixed`) with `acb.com cn` / `bcd.com foreign` and uses existing server test helpers to assert:
  - A for acb only hits cn; A for bcd only hits foreign.
  - AAAA/HTTPS/SVCB follow forced group without probing/leaking to other group.
  - nftset classification still uses APNIC IP list.
- [ ] Run `go test ./internal/server -run DomainList -count=1`; ensure tests pass (this task adds coverage using existing routing code; no new production code expected).

### Task 5: Documentation and example config

**Files:**
- Modify: `README.md`
- Modify: `etc/gooddns.conf`
- Modify: `docs/superpowers/specs/2026-11-27-gooddns-design.md` if needed
- Keep design spec & plan.

- [ ] Document `domain-list mixed` syntax, format sample (`acb.com cn`, `bcd.com foreign`), rule prefixes, precedence/later-wins, local/URL cache/refresh behavior.
- [ ] Add commented example to `etc/gooddns.conf`.
- [ ] Run `gofmt -l .`, `go vet ./...`, `go test ./... -count=1`, `go test -race ./... -count=1`, `go build ./...`; expect all clean.
- [ ] Commit changes with conventional commit message(s).
