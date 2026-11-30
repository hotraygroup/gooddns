# Per-Upstream drop-ipv6 Implementation Plan

> **Executed. This document is a historical record, not current documentation.**
>
> Every task below was implemented and reviewed; the code is the authority, and
> `docs/superpowers/specs/2026-11-30-per-upstream-drop-ipv6-design.md` is the
> spec it was built against. Two things here are deliberately superseded and
> must not be followed if this plan is ever re-run:
>
> - The filter was first designed as `ipv6.Strip(msg, qname, qclass)`, which
>   also synthesized the NODATA SOA. The final review found that synthesizing
>   inside the filter promotes junk from a marked upstream into a fabricated
>   NODATA that cancels a healthy peer. It is now `ipv6.Remove(msg)`, with the
>   synthesis decision in `upstream.filterMarkedReply`, which is the only place
>   that knows the question.
> - Task tests below assert several behaviours the reviews later strengthened
>   or narrowed; where the plan and the code disagree, the code wins.
>
> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `drop-ipv6` from a global directive into a `server`-line switch that skips AAAA queries to the marked upstream and strips IPv6 endpoints from that upstream's other replies before they enter the race.

**Architecture:** The IPv6 filter moves out of `internal/server` into a new leaf package `internal/ipv6`, so `internal/upstream` can run it on each reply *before* classifying it. Because the filter then runs before the race rather than after, the server no longer needs `survivesIPv6Filter` — the predicate that predicted what the filter would leave — and it is deleted. Configuration grows a `-drop-ipv6` flag per `server` line and loses the global directive.

**Tech Stack:** Go 1.25 (toolchain 1.27.3), `github.com/miekg/dns v1.1.73`, standard `testing` with `go test -race`.

**Spec:** `docs/superpowers/specs/2026-11-30-per-upstream-drop-ipv6-design.md`

## Global Constraints

- Go module path is `gooddns`; packages import as `gooddns/internal/...`.
- Every test run uses `-race`: `go test -race ./...`.
- Comments are written in English and explain *why*, matching the surrounding code. The spec and README are Chinese; code comments are English.
- A directive's parse error must name the directive: `fmt.Errorf("server: ...")`, not a bare message.
- No new third-party dependencies. The filter depends only on `github.com/miekg/dns`.
- The global `drop-ipv6` directive is removed outright; it must produce `unknown directive "drop-ipv6"` (§4 of the spec).
- `internal/ipv6` must not import `internal/server` or `internal/upstream` (it is a leaf package; both of them import it).
- AAAA means `qtype == dns.TypeAAAA && qclass == dns.ClassINET`. The A path is `qtype == dns.TypeA && qclass == dns.ClassINET`. Both already exist as `isA`/question checks in `internal/server/server.go`.

## Review Focus

The spec is a vision document; these are the input classes it implies but does not enumerate. Each is pinned by a test in the task named.

1. **Class-CHAOS and QCLASS=ANY records beside an AAAA.** The filter is keyed on `(owner, type, class)`; a rewrite at IN must not strip the CHAOS RRset's signature. Pinned in Task 2 by `TestStripDoesNotCrossClasses`.
2. **`mandatory=` naming `ipv6hint` with no `ipv6hint` present.** RFC 9460 says a mandatory key must be present, so an upstream can send the invalid shape; the rewrite must leave a self-consistent record either way. Pinned in Task 2 by `TestStripMandatoryWithoutHint`.
3. **A marked upstream that is the only member answering a non-AAAA, non-A query.** The reply is filtered; if the filter empties it the client must still get NODATA-with-SOA, not an empty answer with no SOA. Pinned in Task 3 by `TestMarkedUpstreamEmptiedReplyStillCarriesSOA` and `TestMarkedUpstreamLeavesUnrelatedTypesAlone`.
4. **A query whose every upstream is marked, with one group answering anyway** (a cached or synthesized reply). The NODATA synthesis must not override a real answer. Pinned in Task 4 by `TestNoEligibleUpstreamDoesNotOverrideARealAnswer`.
5. **An unrelated `-flag` typo on a `server` line.** A silently ignored unknown option would let `-drop-ip6` look accepted while v6 keeps flowing. Pinned in Task 1 by `TestParseServerRejectsUnknownOption`.

---

## File Structure

**Create:**

- `internal/ipv6/ipv6.go` — the filter: `Strip`, `MinimalSOA`, and their unexported helpers. One responsibility: remove IPv6 endpoints from a message.
- `internal/ipv6/ipv6_test.go` — unit tests for the filter, including the shapes moved out of `server_test.go`.
- `internal/ipv6/fuzz_test.go` — property-based tests: no AAAA survives, no `ipv6hint` survives, order preserved, idempotent.

**Modify, in this order:**

- `internal/config/config.go` — `Upstream.DropIPv6`, `parseServer` option loop, delete `Config.DropIPv6` and its directive case.
- `internal/config/config_test.go` — new parse cases; delete the global-directive assertions.
- `cmd/gooddns/main.go` — drop the one `DropIPv6:` field from `server.Options` so the tree keeps building; Task 5 does the real rewiring.
- `internal/upstream/group.go` — `Member`, `NewGroupWith`, `ErrNoEligibleUpstream`, `Addrs`, AAAA skipping, pre-classify filtering.
- `internal/upstream/group_test.go` — new tests.
- `internal/server/server.go` — delete `DropIPv6` option, `survivesIPv6Filter`, the filter functions, the filter call site in `Handle`, and the `filterEmptied` rank argument; carry errors out of `startQueries`; synthesize NODATA when no upstream was eligible.
- `internal/server/server_test.go` — delete predicate tests, adjust `passthroughRank` calls, rewrite the 9 `dropIPv6=true` cases as per-upstream marks.
- `internal/server/fuzz_test.go` — delete `FuzzSurvivesIPv6FilterMatchesTheFilter`.
- `cmd/gooddns/main.go` — build groups with `NewGroupWith` from `cfg.Upstreams`.
- `etc/gooddns.conf`, `README.md`, `docs/superpowers/specs/2026-11-27-gooddns-design.md` — documentation.

---

### Task 1: Configuration — `-drop-ipv6` per server, global directive removed

**Files:**
- Modify: `internal/config/config.go:39-43` (`Upstream`), `:47-61` (`Config`), `:356-384` (`parseServer`), `:304-316` (delete `drop-ipv6` case)
- Test: `internal/config/config_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `type Upstream struct { Addr string; Group Group; DropIPv6 bool }`
  - `func (p *parser) parseServer(fields []string) error` accepting `-group <cn|foreign>` and `-drop-ipv6` in any order.
  - `Config.DropIPv6` no longer exists — later tasks must not reference it.

- [ ] **Step 1: Write the failing tests**

Append to `internal/config/config_test.go`:

```go
func TestParseServerDropIPv6(t *testing.T) {
	c, err := Parse(strings.NewReader(`
server 223.5.5.5 -group cn
server 8.8.8.8 -group foreign -drop-ipv6
server 1.1.1.1 -drop-ipv6 -group foreign
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []struct {
		addr string
		drop bool
	}{{"223.5.5.5", false}, {"8.8.8.8", true}, {"1.1.1.1", true}}
	if len(c.Upstreams) != len(want) {
		t.Fatalf("Upstreams = %d, want %d", len(c.Upstreams), len(want))
	}
	for i, w := range want {
		if c.Upstreams[i].Addr != w.addr || c.Upstreams[i].DropIPv6 != w.drop {
			t.Errorf("Upstreams[%d] = %+v, want addr %q drop %v", i, c.Upstreams[i], w.addr, w.drop)
		}
	}
}

func TestParseServerRejectsUnknownOption(t *testing.T) {
	for _, in := range []string{
		"server 8.8.8.8 -drop-ip6\n",          // typo: must not be silently ignored
		"server 8.8.8.8 -drop-ipv6=yes\n",     // the flag is a bare switch
		"server 8.8.8.8 -drop-ipv6 maybe\n",   // a stray value after the switch
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) expected an error, got nil", in)
		}
	}
}

func TestParseRejectsTheRemovedGlobalDropIPv6Directive(t *testing.T) {
	// The directive is gone, not deprecated. Ignoring it would leave an
	// operator believing IPv6 is dropped while every AAAA is passed through.
	_, err := Parse(strings.NewReader("drop-ipv6 yes\n"))
	if err == nil {
		t.Fatal("the removed global drop-ipv6 directive was accepted")
	}
	if !strings.Contains(err.Error(), "unknown directive") {
		t.Fatalf("error = %v, want it to name the directive as unknown", err)
	}
}
```

Delete from `TestParseFullConfig` the line `drop-ipv6 yes` and the two assertions on `c.DropIPv6`; delete `"drop-ipv6 maybe\n"` from the invalid-input table.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test -race ./internal/config/ -run 'TestParseServerDropIPv6|TestParseServerRejectsUnknownOption|TestParseRejectsTheRemovedGlobalDropIPv6Directive' -v`
Expected: FAIL — `c.Upstreams[1].DropIPv6` undefined, and `drop-ipv6 yes` parses without error.

- [ ] **Step 3: Add the field and rewrite the option loop**

In `internal/config/config.go`, change `Upstream` to carry the mark:

```go
// Upstream is one upstream DNS server, the group it belongs to, and whether it
// is allowed to provide IPv6 endpoints. A marked server is not asked AAAA
// questions at all, and its other replies are filtered before they are used.
type Upstream struct {
	Addr     string // "1.2.3.4" or "1.2.3.4:53"
	Group    Group
	DropIPv6 bool
}
```

Replace the body of `parseServer` from `group := GroupForeign` through the append with:

```go
	group := GroupForeign
	dropIPv6 := false
	rest := fields[2:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "-group":
			if i+1 >= len(rest) {
				return errors.New("server: -group requires a value")
			}
			g, err := parseGroup(rest[i+1])
			if err != nil {
				return fmt.Errorf("server: %w", err)
			}
			group = g
			i++
		case "-drop-ipv6":
			dropIPv6 = true
		default:
			return fmt.Errorf("server: unexpected argument %q", rest[i])
		}
	}

	p.cfg.Upstreams = append(p.cfg.Upstreams, Upstream{Addr: addr, Group: group, DropIPv6: dropIPv6})
	return nil
```

Delete `DropIPv6 bool` from `Config`, delete the `case "drop-ipv6":` arm in `parseLine`, and delete the comment in `applyDefaults` that mentions it.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test -race ./internal/config/ -v`
Expected: PASS.

- [ ] **Step 5: Keep the build green by dropping the one `main.go` reference**

`cmd/gooddns/main.go:113` still passes `DropIPv6: cfg.DropIPv6` into `server.Options`. Delete just that one field from the literal — the `Options` field itself survives until Task 4, so this is a clean one-line removal that leaves the tree building. Wiring `NewGroupWith` from `cfg.Upstreams` is Task 5's job; `main.go` still uses `cnAddrs`/`foreignAddrs` at this point and keeps compiling.

Run: `go build ./... && go test -race ./internal/config/`
Expected: both clean.

- [ ] **Step 6: Commit**

```bash
git add internal/config/config.go internal/config/config_test.go cmd/gooddns/main.go
git commit -m "feat(config): mark drop-ipv6 per server and remove the global directive"
```

---

### Task 2: New package `internal/ipv6` holding the filter

**Files:**
- Create: `internal/ipv6/ipv6.go`
- Create: `internal/ipv6/ipv6_test.go`
- Copy from `internal/server/server.go:1488-1665`: `filterIPv6Response`, `filterIPv6Records`, `ipv6Rewrites`, `usesIPv6Hint`, `withoutIPv6Hints`, `noUsableAnswer`, `minimalSOA`.
  **Copy, do not move.** The originals stay in `internal/server` until Task 4 deletes them; nothing else changes in that package here, so every commit in between still builds and passes.

**Interfaces:**
- Consumes: nothing but `github.com/miekg/dns`.
- Produces:
  - `func Strip(msg *dns.Msg, qname string, qclass uint16) (modified bool)` — removes AAAA records and SVCB/HTTPS `ipv6hint` from Answer, Ns and Extra in place; removes RRSIGs covering a rewritten RRset; appends a synthesized SOA when the result is a NODATA that the removal or an already-empty answer produced. `modified` reports whether an answer payload changed.
  - `func MinimalSOA(qname string, qclass uint16) *dns.SOA` — the SOA `Strip` synthesizes.
  - unexported `filterRecords(records []dns.RR) ([]dns.RR, bool)` — the per-section rewrite, tested in-package.

- [ ] **Step 1: Write the failing unit tests**

Create `internal/ipv6/ipv6_test.go`. Port the shapes currently covered in `server_test.go` by `TestDropIPv6FiltersAllSectionsAndSynthesizesSOA`, `TestDropIPv6StripsANYAndSVCBHints`, `TestDropIPv6HTTPSKeepsMandatoryConsistent`, `TestDropIPv6DropsRRSIGForRemovedAAAA`, `TestDropIPv6SOAOnlyOnNegativeAnswers`, `TestDropIPv6KeepsRRSIGOfUnmodifiedHTTPS`, `TestDropIPv6LeavesIPv4OnlyAnswersAlone`; each becomes a `Strip` test on a hand-built `*dns.Msg`. Plus the two Review Focus tests:

```go
func TestStripDoesNotCrossClasses(t *testing.T) {
	// An IN AAAA is removed; the CHAOS RRSIG covering a CHAOS AAAA RRset of the
	// same owner must survive. Keying the rewrite on (owner, type) alone let an
	// IN rewrite strip a CH signature, which then reached the client orphaned.
	msg := new(dns.Msg)
	msg.SetQuestion("test.com.", dns.TypeAAAA)
	msg.Response = true
	msg.Answer = []dns.RR{
		&dns.AAAA{Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}},
		&dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassCHAOS, Ttl: 300},
			TypeCovered: dns.TypeAAAA, Algorithm: dns.RSASHA256, Labels: 2, OrigTtl: 300, KeyTag: 1,
			SignerName: "test.com.", Signature: "AAAA",
		},
	}
	Strip(msg, "test.com.", dns.ClassINET)
	var sigs int
	for _, rr := range msg.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			sigs++
		}
	}
	if sigs != 1 {
		t.Fatalf("kept %d CHAOS signatures, want 1: %v", sigs, msg.Answer)
	}
}

func TestStripMandatoryWithoutHint(t *testing.T) {
	// RFC 9460 forbids naming a key in mandatory that is absent, but an upstream
	// can send it. The rewrite must produce a record that is valid either way:
	// the stale mandatory entry is removed even when there is no ipv6hint value
	// to remove beside it.
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeHTTPS)
	msg.Response = true
	rr, err := dns.NewRR("t.test. 60 IN HTTPS 1 . mandatory=ipv6hint,ipv4hint ipv4hint=1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	msg.Answer = []dns.RR{rr}
	Strip(msg, "t.test.", dns.ClassINET)
	https, ok := msg.Answer[0].(*dns.HTTPS)
	if !ok {
		t.Fatalf("the HTTPS record was removed: %v", msg.Answer)
	}
	for _, value := range https.Value {
		if value.Key() == dns.SVCB_IPV6HINT {
			t.Fatalf("ipv6hint survived: %v", value)
		}
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test -race ./internal/ipv6/ -v`
Expected: FAIL — no Go files in `internal/ipv6` / `undefined: Strip`.

- [ ] **Step 3: Copy the filter into the new package**

Create `internal/ipv6/ipv6.go` with `package ipv6`. Copy the seven functions from `server.go` verbatim, renaming `filterIPv6Response` to `Strip` (same parameters, plus the `modified` return) and `filterIPv6Records` to `filterRecords`. Keep every comment with its function — they record which defects each rule exists to prevent. The `internal/server` originals stay untouched in this task.

Changes to make during the move, and only these:

- `Strip`'s doc comment becomes:

```go
// Strip removes IPv6 endpoints from msg in place: AAAA records and SVCB/HTTPS
// ipv6hint values, plus the signatures covering the RRsets it rewrote. It
// appends a synthesized SOA when the answer is left empty by the removal, so a
// filtered reply states "the name exists, this type does not" rather than
// arriving as an empty NOERROR the client cannot cache.
//
// modified reports whether an answer payload changed. Callers use it to tell a
// reply the filter emptied from one that was already negative.
```

- `rrKey` is declared in this package (the server keeps its own copy for `keepPairedRRSIGs` and the authority sanitizer; the two have different meanings, see spec §5.4).
- `noUsableAnswer` is copied unchanged as unexported; `minimalSOA` is copied as the exported `MinimalSOA` with a one-line doc comment saying it is the SOA `Strip` synthesizes for a NODATA reply.

- [ ] **Step 4: Run the package tests to verify they pass**

Run: `go test -race ./internal/ipv6/ -v`
Expected: PASS.

- [ ] **Step 5: Add the property tests**

Create `internal/ipv6/fuzz_test.go` with `FuzzStripLeavesNoIPv6Endpoint`:

```go
func FuzzStripLeavesNoIPv6Endpoint(f *testing.F) {
	seeds := [][]string{
		{"t.test. 60 IN AAAA 2001:db8::1"},
		{"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN AAAA 2001:db8::1"},
		{`t.test. 60 IN HTTPS 1 . ipv6hint="2001:db8::1"`},
		{`t.test. 60 IN HTTPS 1 . mandatory=ipv6hint ipv6hint="2001:db8::1"`},
		{"t.test. 60 IN RRSIG AAAA 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"},
		{"t.test. 60 IN CNAME a.test."},
		{"t.test. 60 IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 t.test. AAAA"},
	}
	for _, s := range seeds {
		f.Add(s[0], "", "", uint16(dns.ClassINET))
	}
	f.Fuzz(func(t *testing.T, rr1, rr2, rr3 string, qclass uint16) {
		if qclass != dns.ClassINET && qclass != dns.ClassANY && qclass != dns.ClassCHAOS {
			return
		}
		build := func() *dns.Msg {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", dns.TypeANY)
			msg.Question[0].Qclass = qclass
			msg.Response = true
			for _, text := range []string{rr1, rr2, rr3} {
				if text == "" {
					continue
				}
				rr, err := dns.NewRR(text)
				if err != nil || rr == nil {
					continue
				}
				msg.Answer = append(msg.Answer, rr)
			}
			return msg
		}
		before := build()
		msg := build()
		Strip(msg, "t.test.", qclass)

		// 1. No IPv6 endpoint survives, in any section.
		for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
			for _, rr := range section {
				if rr.Header().Rrtype == dns.TypeAAAA {
					t.Fatalf("an AAAA survived: %v", rr)
				}
				if https, ok := rr.(*dns.HTTPS); ok && carriesIPv6Hint(https.Value) {
					t.Fatalf("an ipv6hint survived: %v", rr)
				}
				if svcb, ok := rr.(*dns.SVCB); ok && carriesIPv6Hint(svcb.Value) {
					t.Fatalf("an ipv6hint survived: %v", rr)
				}
			}
		}
		// 2. Order and content of the records that were not removed.
		if !subsequenceOf(before.Answer, msg.Answer) {
			t.Fatalf("surviving records are not in their original order: %v -> %v", before.Answer, msg.Answer)
		}
		// 3. Idempotent: a second pass changes nothing.
		again := build()
		Strip(again, "t.test.", qclass)
		twice := again.Copy()
		Strip(twice, "t.test.", qclass)
		if len(twice.Answer) != len(again.Answer) || len(twice.Ns) != len(again.Ns) {
			t.Fatalf("not idempotent: %d/%d then %d/%d", len(again.Answer), len(again.Ns), len(twice.Answer), len(twice.Ns))
		}
	})
}
```

Write the two helpers it needs in the same file:

```go
func carriesIPv6Hint(values []dns.SVCBKeyValue) bool
func subsequenceOf(before, after []dns.RR) bool
```

`carriesIPv6Hint` reports an `ipv6hint` value or a `mandatory` entry naming it. `subsequenceOf` reports whether every record in `after` appears in `before` in the same relative order.

- [ ] **Step 6: Run the fuzz target briefly**

Run: `go test -race ./internal/ipv6/ -run FuzzStripLeavesNoIPv6Endpoint`
Run: `go test -race ./internal/ipv6/ -run XXX -fuzz FuzzStripLeavesNoIPv6Endpoint -fuzztime 20s`
Expected: PASS, and the fuzzer finds no counterexample in 20 s.

- [ ] **Step 7: Commit**

```bash
git add internal/ipv6/
git commit -m "refactor(ipv6): lift the address filter into its own package"
```

---

### Task 3: Upstream group — members, AAAA skipping, pre-race filtering

**Files:**
- Modify: `internal/upstream/group.go:14-62` (`Group`, `NewGroup`), `:64-192` (`QueryWith`), `:730-766` (`queryOne` unchanged)
- Test: `internal/upstream/group_test.go`

**Interfaces:**
- Consumes: `ipv6.Strip(msg *dns.Msg, qname string, qclass uint16) bool` from Task 2.
- Produces:
  - `type Member struct { Addr string; DropIPv6 bool }`
  - `func NewGroupWith(members []Member, timeout time.Duration) *Group`
  - `func NewGroup(addrs []string, timeout time.Duration) *Group` — unchanged signature, delegates with `DropIPv6: false`
  - `var ErrNoEligibleUpstream = errors.New("no upstream is eligible for this query")`
  - `QueryWith` returns `ErrNoEligibleUpstream` (wrapped, so `errors.Is` works) when every member was skipped.

- [ ] **Step 1: Write the failing tests**

Append to `internal/upstream/group_test.go`:

```go
func TestMarkedUpstreamIsNeverAskedAaaa(t *testing.T) {
	var markedHits, plainHits atomic.Int32
	marked := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		markedHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
	})
	plain := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		plainHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{
		{Addr: marked, DropIPv6: true},
		{Addr: plain},
	}, time.Second)

	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeAAAA)
	if _, err := g.Query(context.Background(), msg); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if got := markedHits.Load(); got != 0 {
		t.Fatalf("the marked upstream received %d AAAA queries, want 0", got)
	}
	if got := plainHits.Load(); got != 1 {
		t.Fatalf("the plain upstream received %d AAAA queries, want 1", got)
	}
}

func TestAllMarkedIsImmediate(t *testing.T) {
	var hits atomic.Int32
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, 5*time.Second)
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeAAAA)
	start := time.Now()
	_, err := g.Query(context.Background(), msg)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrNoEligibleUpstream) {
		t.Fatalf("err = %v, want ErrNoEligibleUpstream", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("a skipped group still queried its upstream %d times", got)
	}
	if elapsed > time.Second {
		t.Fatalf("returning took %v; the group must not wait out its timeout", elapsed)
	}
}

func TestMarkedUpstreamReplyIsFilteredBeforeTheRace(t *testing.T) {
	// The marked upstream answers instantly with AAAA only, which the filter
	// empties. The plain one answers 50ms later with an A record. If the filter
	// ran after the race, the instant AAAA reply would win it and the client
	// would get an empty answer.
	marked := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::dead")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	plain := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(50 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: marked, DropIPv6: true}, {Addr: plain}}, 2*time.Second)
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeANY)
	got, err := g.Query(context.Background(), msg)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	// Assert the plain peer won, not merely that no AAAA came back. A weaker
	// check passes even if the filter moves to the settle point after the race:
	// the instant AAAA reply would win, cancel the peer, and be emptied on
	// return — the empty answer contains no AAAA either way.
	if len(got.Answer) != 1 || got.Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatalf("answer = %v, want the plain peer's A record to win", got.Answer)
	}
	if a, ok := got.Answer[0].(*dns.A); !ok || a.A.String() != "1.1.1.1" {
		t.Fatalf("answer = %v, want 1.1.1.1 from the plain peer", got.Answer)
	}
}
```

Add `"errors"` to the file's imports if absent.

Then add three more tests pinning constraints no other test covers:

```go
func TestMarkedUpstreamStillReceivesAChaosAaaa(t *testing.T) {
	// The mark is about IPv6 endpoints in the IN class. A CHAOS AAAA asks for
	// something else entirely, and skipping it would make the policy apply to a
	// class it never described.
	var hits atomic.Int32
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, time.Second)
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeAAAA)
	msg.Question[0].Qclass = dns.ClassCHAOS
	if _, err := g.Query(context.Background(), msg); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("a CHAOS AAAA reached the marked upstream %d times, want 1", got)
	}
}

func TestMarkedUpstreamDoesNotFilterAQueries(t *testing.T) {
	// The A path carries no IPv6 endpoint, so the mark must leave it untouched.
	// The reply deliberately contains an AAAA beside the A: if the exemption
	// were dropped, the AAAA would disappear and this test would catch it.
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, text := range []string{"t.test. 60 IN A 1.1.1.1", "t.test. 60 IN AAAA 2001:db8::1"} {
			if rr, err := dns.NewRR(text); err == nil {
				m.Answer = append(m.Answer, rr)
			}
		}
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, time.Second)
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeA)
	got, err := g.Query(context.Background(), msg)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	var sawAAAA bool
	for _, rr := range got.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			sawAAAA = true
		}
	}
	if !sawAAAA {
		t.Fatalf("an A query was filtered: %v", got.Answer)
	}
}

func TestNewGroupWithKeepsTheMarkThroughNormalization(t *testing.T) {
	// Config addresses are bare hosts ("server 8.8.8.8"), so NewGroupWith runs
	// JoinHostPort on every real member. A constructor that rebuilt the member
	// from only the normalized address would silently unmark every server.
	//
	// This is an in-package test, so assert on the group's own state rather than
	// on network behaviour: dialing 127.0.0.1:53 would depend on whatever
	// happens to listen on this machine.
	g := NewGroupWith([]Member{{Addr: "127.0.0.1", DropIPv6: true}}, time.Second)
	if len(g.members) != 1 {
		t.Fatalf("members = %d, want 1", len(g.members))
	}
	if g.members[0].Addr != "127.0.0.1:53" {
		t.Fatalf("addr = %q, want it normalized to 127.0.0.1:53", g.members[0].Addr)
	}
	if !g.members[0].DropIPv6 {
		t.Fatal("the mark was lost when the address was normalized")
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test -race ./internal/upstream/ -run 'TestMarkedUpstream|TestAllMarked' -v`
Expected: FAIL — `undefined: NewGroupWith`, `undefined: Member`, `undefined: ErrNoEligibleUpstream`.

- [ ] **Step 3: Add members and the skip/filter logic**

In `internal/upstream/group.go`, change the struct and constructors:

```go
// Member is one upstream server and the policy applied to its replies.
type Member struct {
	Addr     string
	// DropIPv6 marks a server that must not provide IPv6 endpoints: it is not
	// asked AAAA questions at all, and its other replies have their AAAA records
	// and SVCB/HTTPS ipv6hint values removed before they enter the race.
	DropIPv6 bool
}

type Group struct {
	members  []Member
	timeout  time.Duration
	udp, tcp dns.Client
	decisive func(*dns.Msg) bool
}

// ErrNoEligibleUpstream reports that every member of this group was skipped for
// this query. Hitting it means the configuration says "no server here provides
// this data", which is a statement about the deployment, not a failure to reach
// an answer — callers translate it into NODATA rather than SERVFAIL.
var ErrNoEligibleUpstream = errors.New("no upstream is eligible for this query")

func NewGroup(addrs []string, timeout time.Duration) *Group {
	members := make([]Member, len(addrs))
	for i, a := range addrs {
		members[i] = Member{Addr: a}
	}
	return NewGroupWith(members, timeout)
}

func NewGroupWith(members []Member, timeout time.Duration) *Group {
	// Normalize each address exactly as the old constructor did (default port 53
	// when SplitHostPort fails), preserving DropIPv6 per member.
}
```

In `QueryWith`, replace the empty-group check and the spawn loop:

```go
	if len(g.members) == 0 {
		return nil, errors.New("no upstreams configured")
	}
	// An AAAA question is not sent to a server marked as not providing IPv6.
	// Skipping it here rather than filtering its answer later is what keeps the
	// race honest: a reply the filter would empty must never win against a peer
	// that has a real one.
	eligible := make([]Member, 0, len(g.members))
	for _, m := range g.members {
		if m.DropIPv6 && questionIsAAAA(msg) {
			continue
		}
		eligible = append(eligible, m)
	}
	if len(eligible) == 0 {
		return nil, ErrNoEligibleUpstream
	}
```

and the loop head becomes `for _, member := range eligible {` with `member.Addr` used for dialing, and after `queryOne` returns:

```go
			r, e = g.queryOne(ctx, member.Addr, m)
			if e == nil && member.DropIPv6 && !questionIsA(msg) {
				ipv6.Strip(r, questionName(msg), questionClass(msg))
			}
```

Also change the remaining `for range g.addrs` in the result loop and `len(g.addrs)` in the error capacity to `len(eligible)`.

Add four small helpers at the end of the file. `questionIsAAAA` and `questionIsA` are each `len(msg.Question) == 1 && msg.Question[0].Qtype == dns.TypeAAAA|A && msg.Question[0].Qclass == dns.ClassINET`, with a comment on each saying why the class is part of the test: a CHAOS AAAA is not a v6 endpoint the policy is about, and the server's own `isA` uses the same definition. `questionName` and `questionClass` return the single question's name and class, guarding on `len(msg.Question) != 1` (returning `""` and `dns.ClassINET` respectively).

Guard both accessors rather than only `questionName`: a reply with no question never reaches here because `validateResponse` rejects it first, but the helpers are also called on the query, and an index panic on the query path would take down the process.

- [ ] **Step 4: Run the upstream tests to verify they pass**

Run: `go test -race ./internal/upstream/ -v`
Expected: PASS, all 71 pre-existing tests included.

- [ ] **Step 5: Add the SOA-shape test from Review Focus**

Append to `internal/upstream/group_test.go`:

```go
func TestMarkedUpstreamLeavesUnrelatedTypesAlone(t *testing.T) {
	// A TXT query to a marked upstream: the filter removes nothing (there is no
	// AAAA), so the reply must arrive intact. This pins the boundary — the
	// filter is not applied destructively to unrelated types just because the
	// server is marked.
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		txt, _ := dns.NewRR(`t.test. 60 IN TXT "value"`)
		m.Answer = append(m.Answer, txt)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, time.Second)
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeTXT)
	got, err := g.Query(context.Background(), msg)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got.Answer) != 1 {
		t.Fatalf("answer = %v, want the TXT record untouched", got.Answer)
	}
}

func TestMarkedUpstreamEmptiedReplyStillCarriesSOA(t *testing.T) {
	// The only upstream is marked, and it answers an HTTPS query with an
	// ipv6hint and nothing else. The filter removes the hint, leaving the HTTPS
	// record itself — so the reply is not emptied. The next shape is the one
	// that is: an ANY query answered with nothing but an AAAA. The filter removes
	// it, and the client must receive a NODATA carrying a synthesized SOA, not an
	// empty NOERROR with no authority.
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		aaaa, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		m.Answer = append(m.Answer, aaaa)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, time.Second)
	msg := new(dns.Msg)
	msg.SetQuestion("t.test.", dns.TypeANY)
	got, err := g.Query(context.Background(), msg)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got.Answer) != 0 {
		t.Fatalf("answer = %v, want the AAAA removed", got.Answer)
	}
	var found bool
	for _, rr := range got.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			found = true
			if soa.Hdr.Name != "t.test." {
				t.Fatalf("SOA owner = %q, want the queried name", soa.Hdr.Name)
			}
		}
	}
	if !found {
		t.Fatalf("authority = %v, want a synthesized SOA: an emptied reply must state NODATA", got.Ns)
	}
}
```

- [ ] **Step 6: Run the tests**

Run: `go test -race ./internal/upstream/ -run 'TestMarkedUpstreamLeavesUnrelatedTypesAlone|TestMarkedUpstreamEmptiedReplyStillCarriesSOA' -v`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add internal/upstream/group.go internal/upstream/group_test.go
git commit -m "feat(upstream): skip AAAA to marked servers and filter their replies before the race"
```

---

### Task 4: Server — delete the predictor and the post-race filter, answer NODATA

**Files:**
- Modify: `internal/server/server.go:51-58` (`Options`), `:138-141` (`upstreamResult`), `:184-260` (`survivesIPv6Filter` — delete), `:366-387` (`startQueries`), `:419-509` (`queryPassthrough`), `:539-559` (`passthroughRank`), `:1039-1052` (`Handle`), `:1488-1665` (filter functions — delete)
- Modify: `internal/server/server_test.go` — delete predicate tests, adjust rank calls, rewrite the nine endpoint tests
- Modify: `internal/server/fuzz_test.go` — delete `FuzzSurvivesIPv6FilterMatchesTheFilter`
- Modify: `internal/upstream/group.go` — add `Addrs`

**Interfaces:**
- Consumes: `ipv6.MinimalSOA(qname string, qclass uint16) *dns.SOA` from Task 2; `upstream.ErrNoEligibleUpstream` from Task 3.
- Produces:
  - `Options` without `DropIPv6`.
  - `func (s *Server) finishPassthrough(req *dns.Msg, question dns.Question, best *dns.Msg, ineligible bool) *dns.Msg`
  - `passthroughRank(msg *dns.Msg, score int, sanitizedAway bool) int` — three arguments, no `filterEmptied`.
  - `upstreamResult` with an `err error` field.
  - `func (g *Group) Addrs() []string` in `internal/upstream`.
  - `testServer(t *testing.T, cn, foreign *upstream.Group) *Server`, `withDrop(t *testing.T, g *upstream.Group) *upstream.Group` and `groupAddr(t *testing.T, g *upstream.Group) string` in `server_test.go`.

Deleting the server-side filter and rewriting the tests that depended on it are **one task**, not two. The AAAA tests must assert the synthesized NODATA the moment the filter stops running server-side; splitting them would leave a commit whose test suite is red.

- [ ] **Step 1: Delete the tests the change invalidates**

Delete from `internal/server/server_test.go`:
- `TestSurvivesIPv6FilterMirrorsTheFilter`
- `TestSurvivesIPv6FilterAcrossQtypes`
- `TestDropIPv6DoesNotLetAnEmptiedReplyWin`
- the `survivesIPv6Filter equals what filterIPv6Response keeps` subtest inside `TestPredictionHelpersMatchTheirTargets`, and its comment block
- the `filterIPv6Records` subtest inside `TestNamesAtTheirEdgeCases` at `:2786-2801`, moving its shape into `internal/ipv6/ipv6_test.go` (already covered by `TestStripDoesNotCrossClasses`)

Delete from `internal/server/fuzz_test.go`: `FuzzSurvivesIPv6FilterMatchesTheFilter` and its comment.

Delete from `internal/server/server.go`: `survivesIPv6Filter`, `filterIPv6Response`, `filterIPv6Records`, `ipv6Rewrites`, `usesIPv6Hint`, `withoutIPv6Hints`, `noUsableAnswer`, `minimalSOA`.

- [ ] **Step 2: Run the build to see what breaks**

Run: `go build ./internal/server/ && go vet ./internal/server/`
Expected: errors naming every remaining reference — the `Options.DropIPv6` field, the `queryPassthrough` call, the `filterEmptied` argument, and the `Handle` filter call. This list is the work list for steps 3 and 4.

- [ ] **Step 3: Remove the option and the decisive predicate**

Delete `DropIPv6 bool` from `Options`.

In `queryPassthrough`, delete the whole `var decisive func(*dns.Msg) bool` block and change the start call to:

```go
	ch, cancel := s.startQueries(ctx, req, nil, nil)
```

In `consider`, delete the `filterEmptied := ...` line and change the rank call to:

```go
		r := passthroughRank(msg, score, sanitizedAway)
```

Change `passthroughRank`'s signature to `func passthroughRank(msg *dns.Msg, score int, sanitizedAway bool) int` and delete the `if filterEmptied { return 4 }` arm at its top. In its doc comment, delete the `4` row and the paragraph that explains it, and add:

```go
// The rank no longer has a branch for "the IPv6 filter will empty this": the
// filter now runs in the upstream group, before the race, so a reply that
// reaches here has already been filtered. A reply it emptied is ranked as the
// NODATA it now is, by the ordinary score.
```

The remaining number-to-rank mapping is unchanged: 6 for a complete answer, 5 for a NODATA or CNAME-only reply, 3 for NXDOMAIN, 2 for truncated, 1 for junk the sanitizer stripped, 0 for a protocol failure.

Update the two direct callers in `server_test.go:5961` and `:6005` to the three-argument form, and delete the `emptiedRank` block and its assertions at `:6005-6025` — that rule no longer exists.

- [ ] **Step 4: Stop filtering in `Handle`, keep the NODATA shape**

In `Handle`, replace the `!isA` branch with:

```go
	if !isA {
		resp := s.queryPassthrough(ctx, req, question)
		if resp == nil {
			return errorResponse(req, dns.RcodeServerFailure)
		}
		return buildResponse(req, resp, limit, s.opts.CacheMaxTTL)
	}
```

No filter call: each upstream group already filtered its own replies.

- [ ] **Step 5: Carry the ineligible error out of the group query**

Add to `upstreamResult`:

```go
type upstreamResult struct {
	group int
	msg   *dns.Msg
	err   error
}
```

Add `Addrs` to `internal/upstream/group.go` — the test helper in step 6 needs it:

```go
// Addrs returns the group's upstream addresses in configuration order. It is
// read-only and exists so a caller can rebuild an equivalent group with
// different per-member policy.
func (g *Group) Addrs() []string {
	addrs := make([]string, len(g.members))
	for i, m := range g.members {
		addrs[i] = m.Addr
	}
	return addrs
}
```

In `startQueries`'s `queryGroup`, declare `var err error` beside `var msg *dns.Msg`, replace the discard `msg, _ = g.QueryWith(ctx, out, decisive)` with `msg, err = g.QueryWith(ctx, out, decisive)`, and send it:

```go
			ch <- upstreamResult{group: group, msg: msg, err: err}
```

`queryBoth` keeps using the msg only. `queryPassthrough` watches the error in step 7.

- [ ] **Step 6: Rewrite the nine endpoint tests**

Deleting the server-side filter breaks nine `testServer(t, cn, foreign, true)` cases: their setup asked for a behaviour the server no longer performs. Fix them here — this task owns the deletion, so it owns the compensating test edit — and leave the tree green.

Deleting the server-side filter breaks nine `testServer(t, cn, foreign, true)` cases: their setup asked for a behaviour the server no longer performs. Fix them here — this task owns the deletion, so it owns the compensating test edit — and leave the tree green.

Replace `testServer` with:

```go
func testServer(t *testing.T, cn, foreign *upstream.Group) *Server {
	t.Helper()
	china := chinaSet(t)
	return New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return china }, cache.New(32, time.Minute), nftset.NewWriter(nil, nil))
}

// withDrop rebuilds a fake group with every member marked as not providing IPv6
// endpoints. This is what the old dropIPv6=true argument to testServer meant.
func withDrop(t *testing.T, g *upstream.Group) *upstream.Group {
	t.Helper()
	members := make([]upstream.Member, 0, len(g.Addrs()))
	for _, addr := range g.Addrs() {
		members = append(members, upstream.Member{Addr: addr, DropIPv6: true})
	}
	return upstream.NewGroupWith(members, time.Second)
}
```

The nine call sites live in eight test functions, verified against the current file:

| Test | Call site | Query | What to assert after the rewrite |
|---|---|---|---|
| `TestHandlePassesThroughAAAAAndDropIPv6PreservesCNAME` | `:344` and `:368` | AAAA | split into unmarked-passthrough and marked-NODATA |
| `TestDropIPv6FiltersAllSectionsAndSynthesizesSOA` | `:368` | AAAA | NODATA with SOA, no query sent |
| `TestDropIPv6LeavesIPv4OnlyAnswersAlone` | `:1104` | NS | unchanged records; NS untouched |
| `TestDropIPv6StripsANYAndSVCBHints` | `:1136` | ANY | within the marked group, AAAA and `ipv6hint` gone |
| `TestDropIPv6HTTPSKeepsMandatoryConsistent` | `:1184` | HTTPS | `mandatory` no longer lists `ipv6hint` |
| `TestDropIPv6DropsRRSIGForRemovedAAAA` | `:1243` | ANY | the RRSIG over the removed AAAA is gone; others stay |
| `TestDropIPv6SOAOnlyOnNegativeAnswers` | `:1302` | AAAA | every case is NODATA-with-SOA once marked |
| `TestDropIPv6RewritesHintlessMandatoryConsistently` | `:1336` | ANY | `mandatory` stays self-consistent |
| `TestDropIPv6SynthesizedSOAFitsWireLimit` | `:1373` | AAAA | the synthesized SOA is packable |

Two of these change shape, the rest change only setup:

- **`TestHandlePassesThroughAAAAAndDropIPv6PreservesCNAME`** splits in two — one with both groups unmarked asserting the AAAA passes through (this is the only test still pinning the unmarked path), one with both marked asserting NOERROR, no Answer, and one SOA in Ns owned by `test.com.`.
- **`TestDropIPv6SOAOnlyOnNegativeAnswers`** is an AAAA query, so a marked group answers every case NODATA regardless of the upstream's rcode. Its table becomes meaningless. Reduce it to the single negative case — a REFUSED upstream still yields NOERROR + SOA — and delete the other rows; `internal/ipv6`'s `Strip` tests already cover which rcodes get a synthesized SOA.

`TestDropIPv6FiltersAllSectionsAndSynthesizesSOA` and `TestDropIPv6SynthesizedSOAFitsWireLimit` keep their SOA assertions and change only setup and name. Their per-section AAAA loops become vacuous because nothing is queried — delete those loops and rely on `internal/ipv6`'s property test for section coverage.

Rename every surviving `TestDropIPv6*` that keeps a server-level meaning to `TestMarkedUpstream*`; the global option no longer exists, so the old names mislead.

- [ ] **Step 7: Write the failing tests for the NODATA path**

Append to `internal/server/server_test.go`:

```go
func TestAllGroupsMarkedAnswersNodataWithoutWaiting(t *testing.T) {
	var hits atomic.Int32
	marked := func(req *dns.Msg) *dns.Msg {
		hits.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(req)
		return msg
	}
	cn, _ := fakeGroupHandler(t, marked)
	foreign, _ := fakeGroupHandler(t, marked)
	s := New(Options{UpstreamTimeout: 5 * time.Second, CacheMaxTTL: time.Minute},
		upstream.NewGroupWith([]upstream.Member{{Addr: groupAddr(cn), DropIPv6: true}}, 5*time.Second),
		upstream.NewGroupWith([]upstream.Member{{Addr: groupAddr(foreign), DropIPv6: true}}, 5*time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

	start := time.Now()
	resp := s.Handle(requestForName("t.test.", dns.TypeAAAA))
	elapsed := time.Since(start)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR: %v", dns.RcodeToString[resp.Rcode], resp)
	}
	if len(resp.Answer) != 0 {
		t.Fatalf("answer = %v, want none", resp.Answer)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority = %v, want a synthesized SOA", resp.Ns)
	}
	if resp.Ns[0].Header().Name != "t.test." {
		t.Fatalf("SOA owner = %q, want the queried name", resp.Ns[0].Header().Name)
	}
	if elapsed > time.Second {
		t.Fatalf("answering took %v; a group with no eligible upstream must not wait out the budget", elapsed)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("a skipped group queried its upstream %d times", got)
	}
}

func TestNoEligibleUpstreamDoesNotOverrideARealAnswer(t *testing.T) {
	// cn is entirely marked, foreign answers AAAA for real. The NODATA synthesis
	// must not fire: a real answer exists and wins.
	cnMarked := fakeGroupHandler(t, func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		return msg
	})
	foreignAnswer := func(req *dns.Msg) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		msg.Answer = []dns.RR{rr}
		return msg
	}
	foreignAns, _ := fakeGroupHandler(t, foreignAnswer)
	_ = cnMarked
	s := New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute},
		upstream.NewGroupWith([]upstream.Member{{Addr: groupAddr(cnMarked), DropIPv6: true}}, time.Second),
		upstream.NewGroup([]string{groupAddr(foreignAns)}, time.Second),
		func() *chnroute.Set { return chinaSet(t) }, cache.New(8, time.Minute), nftset.NewWriter(nil, nil))

	resp := s.Handle(requestForName("t.test.", dns.TypeAAAA))
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeAAAA {
		t.Fatalf("answer = %v, want the foreign AAAA", resp.Answer)
	}
}
```

Add `groupAddr` beside `fakeGroupHandler` in the same file:

```go
// groupAddr reports the single address a fake group dials, so a test can build
// a group with per-member policy against the same fake upstream.
func groupAddr(t *testing.T, g *upstream.Group) string {
	t.Helper()
	if g == nil {
		t.Fatal("nil group")
	}
	addrs := g.Addrs()
	if len(addrs) != 1 {
		t.Fatalf("fake group has %d addresses, want 1", len(addrs))
	}
	return addrs[0]
}
```

- [ ] **Step 8: Run the new tests to verify they fail**

Run: `go test -race ./internal/server/ -run 'TestAllGroupsMarked|TestNoEligibleUpstreamDoesNotOverride' -v`
Expected: FAIL — `TestAllGroupsMarkedAnswersNodataWithoutWaiting` gets SERVFAIL, because `upstreamResult.err` is not yet read. `TestNoEligibleUpstreamDoesNotOverrideARealAnswer` may already pass; keep it as the guard against over-firing the synthesis.

- [ ] **Step 9: Synthesize NODATA when no group was eligible**

In `queryPassthrough`, add before the loop:

```go
	ineligible := false
```

In the `case result := <-ch:` arm (and the deadline arm's non-blocking receive), record it:

```go
			if errors.Is(result.err, upstream.ErrNoEligibleUpstream) {
				ineligible = true
			}
```

At all three `return best` sites (`:498`, `:504`, `:508` in the current file), before returning:

```go
		return s.finishPassthrough(req, question, best, ineligible)
```

Also drop the stale half of the comment above the `case result := <-ch:` arm — it still says "or one the filter empties", which no longer happens here:

```go
		case result := <-ch:
			// Only a complete answer the client can actually use ends the race
			// early; a negative or a truncated reply still lets the other group
			// finish.
```

and add:

```go
// finishPassthrough turns the race's outcome into the reply. When no group had
// an eligible upstream and nothing usable came back, the configuration itself
// says this resolver has no source for the requested type — that is NODATA, a
// statement about the name, not SERVFAIL, which would invite the client to
// retry a query no upstream will ever answer.
func (s *Server) finishPassthrough(req *dns.Msg, question dns.Question, best *dns.Msg, ineligible bool) *dns.Msg {
	// best != nil → return it. !ineligible → return nil (the caller turns that
	// into SERVFAIL). Otherwise build a response message: the question echoed
	// with its class, QR set, Rcode NOERROR, an empty Answer, and
	// ipv6.MinimalSOA(question.Name, question.Qclass) as the sole Ns record.
}
```

`queryPassthrough`'s signature stays `(ctx, req, question)`; `req` is already in scope. Note the returned message has no EDNS — `buildResponse` adds OPT and echoes the DO bit, so nothing downstream depends on it.

- [ ] **Step 10: Run the whole server package**

Run: `go test -race ./internal/server/ -v`
Expected: PASS — the rewritten endpoint tests, the new NODATA tests, and every untouched test.

- [ ] **Step 11: Commit**

```bash
git add internal/server/server.go internal/server/server_test.go internal/server/fuzz_test.go internal/upstream/group.go
git commit -m "refactor(server): filter IPv6 in the group and answer NODATA when no upstream is eligible"
```

---

### Task 5: Wire the configuration through `main`

**Files:**
- Modify: `cmd/gooddns/main.go:99-121`
- Test: none directly — `cmd/gooddns/main_test.go` covers only the China-table helpers, and the wiring is exercised end to end by Task 6's smoke check.

**Interfaces:**
- Consumes: `config.Upstream.DropIPv6` from Task 1, `upstream.Member` and `upstream.NewGroupWith` from Task 3.
- Produces: nothing later tasks import. This is the last code change.

- [ ] **Step 1: Replace the address split**

In `cmd/gooddns/main.go`, replace the address split and group construction:

```go
	var cnMembers, foreignMembers []upstream.Member
	for _, item := range cfg.Upstreams {
		member := upstream.Member{Addr: item.Addr, DropIPv6: item.DropIPv6}
		if item.Group == config.GroupCN {
			cnMembers = append(cnMembers, member)
		} else {
			foreignMembers = append(foreignMembers, member)
		}
	}
	cnGroup := upstream.NewGroupWith(cnMembers, cfg.UpstreamTimeout)
	foreignGroup := upstream.NewGroupWith(foreignMembers, cfg.UpstreamTimeout)
```

Delete `DropIPv6: cfg.DropIPv6,` from the `server.Options` literal, and change the startup log to report the marks:

```go
	slog.Info("starting DNS server", "udp_binds", cfg.UDPBinds, "tcp_binds", cfg.TCPBinds,
		"cn_upstreams", len(cnMembers), "foreign_upstreams", len(foreignMembers),
		"drop_ipv6_upstreams", countDropIPv6(cnMembers)+countDropIPv6(foreignMembers),
		"nftsets_enabled", nftWriter.Enabled())
```

with a helper `func countDropIPv6(members []upstream.Member) int` that counts members whose `DropIPv6` is set, documented as: "reports how many upstreams decline to provide IPv6 endpoints, so an operator can see the policy in the startup line."

- [ ] **Step 2: Build everything**

Run: `go build ./... && go vet ./... && go test -race ./...`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add cmd/gooddns/main.go
git commit -m "feat(main): build upstream groups from the per-server configuration"
```

---

### Task 6: Full suite, documentation, and the migration

**Files:**
- Modify: `etc/gooddns.conf`, `README.md`, `docs/superpowers/specs/2026-11-27-gooddns-design.md`
- Verify: whole repository

**Interfaces:**
- Consumes: everything above.
- Produces: no code.

- [ ] **Step 1: Run the whole suite**

Run: `go test -race ./...`
Expected: PASS, every package.

- [ ] **Step 2: Run the fuzz targets for a short window each**

Run: `go test -race ./internal/ipv6/ -run XXX -fuzz FuzzStripLeavesNoIPv6Endpoint -fuzztime 30s`
Run: `go test -race ./internal/server/ -run XXX -fuzz FuzzAuthoritySectionStaysWithinNamedZones -fuzztime 30s`
Run: `go test -race ./internal/server/ -run XXX -fuzz FuzzCNAMEChainClassHandling -fuzztime 30s`
Expected: PASS for all three, no counterexample.

- [ ] **Step 3: Confirm the removed directive really fails**

Run, in a scratch directory under `~/.cache/ai-scratch/build/`:

```bash
printf 'bind 127.0.0.1:15353\nserver 223.5.5.5 -group cn\nserver 8.8.8.8 -group foreign\ndrop-ipv6 yes\n' > old.conf
go run ./cmd/gooddns -c old.conf
```

Expected: exit status 1 with `unknown directive "drop-ipv6"`. Delete `old.conf` afterwards.

- [ ] **Step 4: Update the sample configuration**

In `etc/gooddns.conf`, delete `drop-ipv6 no` and add a commented example above the two foreign servers:

```conf
server 223.5.5.5 -group cn
server 119.29.29.29 -group cn
server 8.8.8.8 -group foreign
# 标记的上游不接收 AAAA 查询，其应答中的 AAAA 与 ipv6hint 也会被剥离。
# server 1.1.1.1 -group foreign -drop-ipv6
```

- [ ] **Step 5: Update the README**

Replace the `drop-ipv6` row in the directive table with nothing (the directive is gone), change the `server` row's description to mention the flag:

```markdown
| `server <ip[:port]> [-group cn\|foreign] [-drop-ipv6]` | 上游 DNS，可重复；未指定组时默认为 `foreign`；`cn` 与 `foreign` 都至少需要一个上游。`-drop-ipv6` 标记该上游不提供 IPv6 端点：AAAA 查询不会发给它，其应答中的 AAAA 记录与 HTTPS/SVCB 的 `ipv6hint` 也会被剥离 |
```

Update the feature bullet about AAAA:

```markdown
- AAAA 默认透传。用 `-drop-ipv6` 标记的上游不接收 AAAA 查询，其应答中的 AAAA 与 `ipv6hint` 会被剥离；标记全部上游即等价于全局丢弃，此时 AAAA 查询立即返回 NODATA（带 SOA）而不是等满超时。
```

Remove `drop-ipv6 no` from the example config in the README, and add a one-line note in the migration section that the directive was removed and configurations carrying it fail at startup.

- [ ] **Step 6: Amend the original design doc**

In `docs/superpowers/specs/2026-11-27-gooddns-design.md`, update the three places that describe a global directive — §1.2 (the "不包含" bullet on IPv6 业务逻辑), §2.3's flow diagram branch, and §3.1's example plus the directive table row — to point at the new spec instead of restating the old semantics:

```markdown
- IPv6 业务逻辑（AAAA 不参与选择、不写 set；是否提供 v6 端点由每台上游的 `-drop-ipv6` 决定，见 `2026-11-30-per-upstream-drop-ipv6-design.md`）
```

- [ ] **Step 7: Verify the docs match the code**

Run: `grep -rn "drop-ipv6" README.md etc/ docs/superpowers/specs/2026-11-27-gooddns-design.md`
Expected: every hit either describes the per-server flag or points at the new spec. No line tells an operator to write a global `drop-ipv6` directive.

- [ ] **Step 8: Commit**

```bash
git add etc/gooddns.conf README.md docs/superpowers/specs/2026-11-27-gooddns-design.md
git commit -m "docs: document per-upstream -drop-ipv6 and the removed global directive"
```
