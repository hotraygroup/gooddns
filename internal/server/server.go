package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/ipv6"
	"gooddns/internal/nftset"
	"gooddns/internal/querylog"
	"gooddns/internal/selector"

	"gooddns/internal/upstream"
)

const (
	defaultUpstreamTimeout = 2 * time.Second
	defaultMaxInflight     = 256

	// ednsUDPSize is both the receive buffer of the UDP listener and the
	// payload size advertised to clients. Reading less than we advertise
	// would answer large EDNS0 queries with FORMERR.
	ednsUDPSize = 4096

	// nftLogInterval rate-limits nftables failure logs so one misconfigured
	// set cannot emit a warning for every DNS answer.
	nftLogInterval = 30 * time.Second

	// maxTCPConnections bounds accepted TCP connections per listener. The DNS
	// library already bounds reads, idle time and queries per connection, but
	// not how many connections exist; without this a remote client can hold
	// enough idle sockets to exhaust the process's file descriptors and stop
	// TCP service. The cap is generous — a resolver needs far fewer — and a
	// connection past it waits in the accept backlog rather than failing.
	maxTCPConnections = 1024

	routeCacheMaxEntries    = 8192
	routeCacheSweepInterval = time.Minute

	// routeProbeGrace bounds how long an undecided IPv6 query waits for the A
	// probe once both groups have already replied. It gives a normally-fast
	// probe time to win the route while keeping a hung A server from adding
	// the whole upstream timeout to the client's latency.
	routeProbeGrace = 50 * time.Millisecond
)

type routeKey struct {
	name string
	gen  uint64
	// cd separates decisions observed with and without Checking Disabled: a
	// validating upstream may hand back data in one mode that it refuses in the
	// other, so the A answer behind the decision can differ.
	cd bool
}

type routeEntry struct {
	isCN      bool
	expiresAt time.Time
}

type routeFlight struct {
	done chan struct{}
	isCN bool
}

type Options struct {
	UDPBinds        []string
	TCPBinds        []string
	UpstreamTimeout time.Duration
	CacheMaxTTL     time.Duration
	MaxInflight     int
}

type Server struct {
	opts     Options
	cn       *upstream.Group
	foreign  *upstream.Group
	china    func() *chnroute.Set
	cache    *cache.Cache
	nft      *nftset.Writer
	inflight chan struct{}
	// queryLog receives one line per answered query. A nil writer disables it;
	// querylog.Writer tolerates being nil so no call site needs a check.
	queryLog *querylog.Writer

	nftLogMu sync.Mutex
	nftLogAt time.Time

	nftMu    sync.Mutex
	nftSeen  map[[32]byte]time.Time
	nftSwept time.Time

	routeMu      sync.Mutex
	routeSeen    map[routeKey]routeEntry
	routeSwept   time.Time
	routeFlights map[routeKey]*routeFlight

	// chinaGen is bumped whenever the route table changes identity, and it is
	// part of the cache key. A cached answer was selected against the table of
	// its own generation; serving it after a refresh would apply the old
	// policy to a new table, which is the one promise the cache must not
	// break.
	chinaGenMu sync.Mutex
	chinaLast  *chnroute.Set
	chinaGen   uint64
}

// currentChinaGeneration returns the generation of the current route table
// without holding on to the table itself.
func (s *Server) currentChinaGeneration() uint64 {
	_, gen := s.chinaSnapshot()
	return gen
}

// chinaSnapshot returns the current route table together with its generation.
// The generation changes when the table pointer changes, so callers can key
// work on which policy produced it.
func (s *Server) chinaSnapshot() (*chnroute.Set, uint64) {
	set := s.china()
	s.chinaGenMu.Lock()
	defer s.chinaGenMu.Unlock()
	if s.chinaLast != set {
		s.chinaLast = set
		s.chinaGen++
	}
	return set, s.chinaGen
}

// New builds a Server. chinaFunc must return the *same pointer* for as long as
// the route table is unchanged: chinaSnapshot compares pointers to decide
// whether a refresh happened, and a caller that builds a fresh Set per call
// bumps the generation on every query — which invalidates the whole cache entry
// by entry and leaves the cache permanently empty. `cmd/gooddns` holds one
// atomic.Pointer and swaps it on refresh, which is the intended shape.
func New(opts Options, cn, foreign *upstream.Group, chinaFunc func() *chnroute.Set, answerCache *cache.Cache, nft *nftset.Writer) *Server {
	if opts.UpstreamTimeout <= 0 {
		opts.UpstreamTimeout = defaultUpstreamTimeout
	}
	if opts.MaxInflight <= 0 {
		opts.MaxInflight = defaultMaxInflight
	}
	if chinaFunc == nil {
		chinaFunc = func() *chnroute.Set { return nil }
	}
	if answerCache == nil {
		answerCache = cache.New(0, 0)
	}
	// The cn group's decisive predicate is installed per query by queryBoth,
	// so it can classify with the same route-table snapshot the selection and
	// the nft write use. Installing a fixed predicate here would read the live
	// table and could disagree with them after a refresh.
	return &Server{
		opts: opts, cn: cn, foreign: foreign, china: chinaFunc, cache: answerCache, nft: nft,
		inflight: make(chan struct{}, opts.MaxInflight),
	}
}

func (s *Server) cacheLen() int { return s.cache.Len() }

// SetQueryLog installs the pipe that receives one line per answered query. It
// must be called before Serve; the field is read without a lock on the query
// path, which is safe under "construct, then start serving" but not if it
// changes while queries run.
func (s *Server) SetQueryLog(w *querylog.Writer) { s.queryLog = w }

type upstreamResult struct {
	group int
	msg   *dns.Msg
	err   error
}

// answerIsAllChina reports whether an A/IN answer carries at least one usable
// address and every usable address is Chinese. An unspecified address (0.0.0.0)
// is skipped rather than disqualifying: selector.ARecords filters it out of the
// policy check, so treating its presence as a veto would make the two disagree
// - which flips the chosen answer when a China address sits beside it.
//
// Both the group's decisive predicate and the race's early-exit check use this
// one function; they are the same policy, and keeping two copies is how they
// drifted apart before. The predicate is only consulted after `answered`, which
// already requires a successful, untruncated reply, but the check is repeated
// here so the function is safe to call on any reply.
func answerIsAllChina(msg *dns.Msg, china *chnroute.Set) bool {
	if msg == nil || china == nil || len(msg.Question) != 1 {
		return false
	}
	if msg.Rcode != dns.RcodeSuccess || msg.Truncated {
		return false
	}
	usable := 0
	for _, ip := range sanitisableARecords(msg, msg.Question[0]) {
		if ip.IsUnspecified() {
			continue
		}
		usable++
		if !china.IsChina(ip) {
			return false
		}
	}
	return usable > 0
}

// sanitisableARecords returns the addresses an A/IN answer would deliver after
// sanitizing: A records of the question class whose owner is the qname or a name
// on its CNAME chain, and not a CNAME owner itself. The decisive predicate must
// judge exactly this set — judging the raw Answer would let a record the
// sanitizer is about to drop veto the race and delay a correct answer.
func sanitisableARecords(msg *dns.Msg, question dns.Question) []net.IP {
	if msg == nil || msg.Rcode != dns.RcodeSuccess {
		// sanitizeAResponse drops every A record unless the RCODE is success,
		// so a non-success reply contributes none. Both callers already gate on
		// success via answered() or an explicit check; enforcing it here keeps
		// this function's contract identical to the sanitizer's.
		return nil
	}
	qname := strings.ToLower(dns.Fqdn(question.Name))
	chain, cnameOwners, chainClass, ok := cnameChain(msg.Answer, qname, question.Qclass)
	if !ok {
		// A malformed chain is discarded whole, so nothing survives.
		return nil
	}
	allowed := allowedNames(qname, chain)
	var ips []net.IP
	for _, rr := range msg.Answer {
		a, isA := rr.(*dns.A)
		// Must be classMatches, not equality: the sanitizer admits any class
		// under QCLASS=ANY, and a stricter prediction here reported "no
		// deliverable address" for an answer the sanitizer wholesaled to the
		// client. TestPredictionHelpersMatchTheirTargets caught the drift.
		if !isA || !classMatches(a.Hdr.Class, question.Qclass) {
			continue
		}
		owner := strings.ToLower(a.Hdr.Name)
		if _, hasCNAME := cnameOwners[owner]; hasCNAME {
			continue
		}
		if _, ok := allowed[owner]; !ok {
			continue
		}
		// A record reached through the chain must share its class. Otherwise a
		// CHAOS alias at the qname pulls an IN A into the client's answer, and
		// the prediction would count an address the sanitizer drops.
		if chainClass != 0 && a.Hdr.Class != chainClass {
			continue
		}
		ips = append(ips, a.A)
	}
	return ips
}

// hasAnyARecord reports whether msg carries an A record at all, including one
// with TTL 0 or the unspecified address. selector.ARecords filters both of
// those out because they are useless for selection, but for cacheability the
// distinction matters: an answer whose only A records are unusable is still a
// positive answer, and must not be cached under a negative answer's lifetime.
func hasAnyARecord(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, rr := range msg.Answer {
		if _, ok := rr.(*dns.A); ok {
			return true
		}
	}
	return false
}

// countOPT reports how many OPT records a section holds.
func countOPT(records []dns.RR) int {
	var n int
	for _, rr := range records {
		if rr.Header().Rrtype == dns.TypeOPT {
			n++
		}
	}
	return n
}

// upstreamRequest builds the message sent to an upstream. The client's EDNS0
// advertisement describes what the client can receive, not what this process
// can: forwarding it verbatim lets a 50-byte query make every upstream allocate
// and send up to 64 KiB, which gooddns then truncates to ednsUDPSize. Advertise
// our own receive size instead and keep everything that changes the answer (DO
// bit, ECS). A request without EDNS0 stays without one.
func upstreamRequest(req *dns.Msg) *dns.Msg {
	out := req.Copy()
	// gooddns is a recursive forwarder: it advertises RA and answers from
	// upstream recursion. A client's RD=0 would ask the upstream for a
	// referral, and the sanitizer keeps only SOA/NSEC in Authority, so the
	// delegation would be discarded and the client would receive an empty
	// NOERROR it cannot act on.
	out.RecursionDesired = true
	if opt := out.IsEdns0(); opt != nil {
		// Only the advertised buffer size changes. Everything else in the OPT
		// — DO bit, ECS, DAU/DHU/N3U — is left exactly as the client sent it,
		// because each can change the upstream's answer. Msg.Copy deep-copies
		// the OPT and every EDNS0 option in it, so the two concurrent group
		// queries share nothing.
		opt.SetUDPSize(ednsUDPSize)
		// COOKIE is the exception: this daemon issues no server cookie, so a
		// forwarded client cookie can only make the upstream answer BADCOOKIE
		// with a replacement the client never receives. Dropping it lets the
		// upstream answer normally.
		kept := opt.Option[:0]
		for _, option := range opt.Option {
			if option.Option() != dns.EDNS0COOKIE {
				kept = append(kept, option)
			}
		}
		opt.Option = kept
	}
	return out
}

func (s *Server) startQueries(ctx context.Context, req *dns.Msg, cnDecisive, foreignDecisive func(*dns.Msg) bool) (<-chan upstreamResult, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	out := upstreamRequest(req)
	ch := make(chan upstreamResult, 2)
	// Each query runs in its own goroutine, outside the caller's recover. A
	// panic here (a nil dereference in the upstream or selector code, or a
	// crypto/rand failure inside dns.Id) would otherwise kill the process
	// while the handler-level guard sits in a different goroutine. Report the
	// group as failed instead.
	queryGroup := func(group int, g *upstream.Group, decisive func(*dns.Msg) bool) {
		var msg *dns.Msg
		var err error
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic in upstream query",
					"group", group, "panic", r, "stack", string(debug.Stack()))
				msg = nil
			}
			ch <- upstreamResult{group: group, msg: msg, err: err}
		}()
		if g != nil {
			msg, err = g.QueryWith(ctx, out, decisive)
		}
	}
	// Only the cn group is subject to the China policy; the foreign reply has
	// no address test.
	go queryGroup(0, s.cn, cnDecisive)
	go queryGroup(1, s.foreign, foreignDecisive)
	return ch, cancel
}

// queryBoth returns both groups' replies. It stops early when cn delivers an
// answer the China/foreign policy will certainly select: nothing downstream
// then depends on the foreign group, so waiting for a slow one only adds its
// latency to every such lookup.
func (s *Server) queryBoth(ctx context.Context, req *dns.Msg, cnDecisive func(*dns.Msg) bool) (*dns.Msg, *dns.Msg) {
	ch, cancel := s.startQueries(ctx, req, cnDecisive, nil)
	defer cancel()

	var cn, foreign *dns.Msg
	for range 2 {
		result := <-ch
		if result.group == 0 {
			cn = result.msg
			if cnDecisive != nil && cn != nil && cnDecisive(cn) {
				// The foreign reply cannot change the outcome. Stop here; the
				// deferred cancel aborts the outstanding query.
				return cn, nil
			}
			continue
		}
		foreign = result.msg
	}
	return cn, foreign
}

// queryPassthrough handles queries that do not use China/foreign selection.
// It returns as soon as one group supplies an actual answer, so a slow or
// broken group cannot delay a usable response, and otherwise picks the most
// useful response (an answer beats NODATA/NXDOMAIN/REFUSED).
func (s *Server) queryPassthrough(ctx context.Context, req *dns.Msg, question dns.Question) *dns.Msg {
	// Passthrough answers are not subject to the China/foreign policy. The
	// IPv6 filter is not applied here either: each upstream group already ran
	// it over its own replies, before its intra-group race, so what arrives
	// from a group has been filtered exactly once.
	ch, cancel := s.startQueries(ctx, req, nil, nil)
	defer cancel()

	var best *dns.Msg
	bestRank := -1
	// A group whose every member declined this query reports that in its error
	// rather than in a message. Tracking it lets the final reply say "no source
	// for this type here" instead of SERVFAIL.
	ineligible := false
	// consider folds one result into the running best and reports the rank it
	// was given, or -1 when it is not selectable. Both select arms below use it:
	// they must judge a reply identically, and the previous version carried two
	// copies of this logic that differed — the deadline arm had no tie-break and
	// no sanitized-away test.
	consider := func(result upstreamResult) int {
		if errors.Is(result.err, upstream.ErrNoEligibleUpstream) {
			ineligible = true
		}
		// The sanitizer rewrites its argument in place, so the raw answer
		// length has to be captured first.
		rawAnswerLen := 0
		if result.msg != nil {
			rawAnswerLen = len(result.msg.Answer)
		}
		// Sanitize before ranking so unrelated records can neither win the
		// race nor reach the client.
		msg := sanitizePassthroughAnswer(result.msg, question)
		if msg == nil {
			return -1
		}
		score := passthroughScore(msg, question)
		if score < 0 {
			// Not selectable: a protocol failure is not a statement about the
			// name, so it cannot become the answer even as a fallback.
			return -1
		}
		// A NOERROR the sanitizer emptied of records it never asked for is not
		// a NODATA: the upstream answered with junk. Scoring it as one let a
		// hostile cn upstream turn a peer's genuine NXDOMAIN into a "name
		// exists, no data" and strip the SOA with it.
		sanitizedAway := msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0 && rawAnswerLen > 0
		r := passthroughRank(msg, score, sanitizedAway)
		switch {
		case r > bestRank:
			best, bestRank = msg, r
		case r == bestRank && result.group == 0:
			// Equal statements: the cn group keeps its tie advantage.
			best = msg
		}
		return r
	}
	for range 2 {
		select {
		case <-ctx.Done():
			// A result that arrived together with the deadline still counts: the
			// group sends before the caller sees the cancelled context, so give
			// the channel one non-blocking chance before settling for `best`.
			// Without this, a reply ready at the deadline lost to SERVFAIL.
			select {
			case result := <-ch:
				consider(result)
			default:
			}
			return s.finishPassthrough(req, question, best, ineligible)
		case result := <-ch:
			// Only a complete answer the client can actually use ends the race
			// early; a negative or a truncated reply still lets the other group
			// finish.
			if consider(result) == 6 {
				return s.finishPassthrough(req, question, best, ineligible)
			}
		}
	}
	return s.finishPassthrough(req, question, best, ineligible)
}

// finishPassthrough turns the race's outcome into the reply. When no group had
// an eligible upstream and nothing usable came back, the configuration itself
// says this resolver has no source for the requested type — that is NODATA, a
// statement about the name, not SERVFAIL, which would invite the client to
// retry a query no upstream will ever answer.
func (s *Server) finishPassthrough(req *dns.Msg, question dns.Question, best *dns.Msg, ineligible bool) *dns.Msg {
	if best != nil {
		return best
	}
	// No message to deliver. Returning nil hands SERVFAIL to the caller, which
	// is right when the groups were reachable but failed; it is wrong when the
	// configuration left them no member to ask.
	if !ineligible {
		return nil
	}
	return syntheticNODATA(req, question)
}

func syntheticNODATA(req *dns.Msg, question dns.Question) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = dns.RcodeSuccess
	// The SOA is owned by the queried name and answers in the queried class, so
	// a downstream resolver can negative-cache the NODATA against this name.
	resp.Ns = []dns.RR{ipv6.MinimalSOA(question.Name, question.Qclass)}
	// No EDNS here on purpose: buildResponse adds OPT and echoes the DO bit, so
	// nothing downstream depends on this message carrying its own.
	return resp
}

func followsIPv4Route(q dns.Question) bool {
	if q.Qclass != dns.ClassINET {
		return false
	}
	switch q.Qtype {
	case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
		return true
	default:
		return false
	}
}

func minAnswerTTL(msg *dns.Msg) time.Duration {
	if msg == nil || len(msg.Answer) == 0 {
		return 0
	}
	lowest := msg.Answer[0].Header().Ttl
	for _, rr := range msg.Answer[1:] {
		if rr.Header().Ttl < lowest {
			lowest = rr.Header().Ttl
		}
	}
	return time.Duration(lowest) * time.Second
}

type evaluatedResult struct {
	msg        *dns.Msg
	rank       int
	ineligible bool
}

// complete reports whether this group has an answer that settles the route.
// NXDOMAIN is definitive. A NOERROR reply without a record of the requested
// type is NODATA: the route group has no address family to offer, so the other
// group is allowed to answer. This is what makes an IPv4-China name whose cn
// resolver has no AAAA fall back to the foreign AAAA instead of reporting
// "no IPv6".
func (r evaluatedResult) complete(question dns.Question) bool {
	if r.msg == nil || r.rank < 3 {
		return false
	}
	if r.msg.Rcode == dns.RcodeNameError {
		return true
	}
	for _, rr := range r.msg.Answer {
		if !classMatches(rr.Header().Class, question.Qclass) {
			continue
		}
		if question.Qtype == dns.TypeANY || rr.Header().Rrtype == question.Qtype {
			return true
		}
	}
	return false
}

func evalGroupResult(result upstreamResult, question dns.Question) evaluatedResult {
	ineligible := errors.Is(result.err, upstream.ErrNoEligibleUpstream)
	rawAnswerLen := 0
	if result.msg != nil {
		rawAnswerLen = len(result.msg.Answer)
	}
	msg := sanitizePassthroughAnswer(result.msg, question)
	if msg == nil {
		return evaluatedResult{rank: -1, ineligible: ineligible}
	}
	score := passthroughScore(msg, question)
	if score < 0 {
		return evaluatedResult{rank: -1, ineligible: ineligible}
	}
	sanitizedAway := msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0 && rawAnswerLen > 0
	return evaluatedResult{
		msg:        msg,
		rank:       passthroughRank(msg, score, sanitizedAway),
		ineligible: ineligible,
	}
}

func selectByRoute(req *dns.Msg, question dns.Question, primary, fallback evaluatedResult) *dns.Msg {
	if primary.complete(question) {
		return primary.msg
	}
	if fallback.msg != nil && fallback.rank > primary.rank {
		return fallback.msg
	}
	if primary.msg != nil {
		return primary.msg
	}
	// Nothing usable came back. When either group says the deployment has no
	// upstream for this query, the result is the deployment stating "no data
	// here", not a transient failure: SERVFAIL would make clients retry a
	// query no configured server will ever answer. This mirrors the
	// passthrough path's finishPassthrough.
	if primary.ineligible || fallback.ineligible {
		return syntheticNODATA(req, question)
	}
	return nil
}

func (s *Server) getRouteDecision(name string, gen uint64, cd bool) (isCN bool, ok bool) {
	if !s.cache.Enabled() {
		return false, false
	}
	key := routeKey{name: strings.ToLower(dns.Fqdn(name)), gen: gen, cd: cd}
	now := time.Now()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.routeSeen == nil {
		return false, false
	}
	entry, found := s.routeSeen[key]
	if !found {
		return false, false
	}
	if !now.Before(entry.expiresAt) {
		delete(s.routeSeen, key)
		return false, false
	}
	return entry.isCN, true
}

func (s *Server) setRouteDecision(name string, gen uint64, cd, isCN bool, ttl time.Duration) {
	s.storeRouteDecision(name, gen, cd, isCN, ttl, true)
}

// setRouteDecisionIfAbsent stores a probe observation only when no live
// decision exists. The A path is authoritative: a probe that started before an
// A query completed must not overwrite that newer selection with its older
// observation.
func (s *Server) setRouteDecisionIfAbsent(name string, gen uint64, cd, isCN bool, ttl time.Duration) {
	s.storeRouteDecision(name, gen, cd, isCN, ttl, false)
}

func (s *Server) storeRouteDecision(name string, gen uint64, cd, isCN bool, ttl time.Duration, overwrite bool) {
	if !s.cache.Enabled() || ttl <= 0 {
		return
	}
	if maxTTL := s.cache.MaxTTL(); maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	if s.opts.CacheMaxTTL > 0 && ttl > s.opts.CacheMaxTTL {
		ttl = s.opts.CacheMaxTTL
	}
	if ttl <= 0 {
		return
	}
	key := routeKey{name: strings.ToLower(dns.Fqdn(name)), gen: gen, cd: cd}
	now := time.Now()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.routeSeen == nil {
		s.routeSeen = make(map[routeKey]routeEntry)
	}
	if entry, found := s.routeSeen[key]; found && now.Before(entry.expiresAt) && !overwrite {
		return
	}
	if now.Sub(s.routeSwept) >= routeCacheSweepInterval {
		for k, entry := range s.routeSeen {
			if !now.Before(entry.expiresAt) {
				delete(s.routeSeen, k)
			}
		}
		s.routeSwept = now
	}
	if len(s.routeSeen) >= routeCacheMaxEntries {
		clear(s.routeSeen)
	}
	s.routeSeen[key] = routeEntry{isCN: isCN, expiresAt: now.Add(ttl)}
}

func (s *Server) probeCNRoute(ctx context.Context, origReq *dns.Msg, qname string, china *chnroute.Set, gen uint64, cacheSafe bool) bool {
	fqdn := dns.Fqdn(qname)
	cd := origReq != nil && origReq.CheckingDisabled
	aQuestion := dns.Question{Name: fqdn, Qtype: dns.TypeA, Qclass: dns.ClassINET}

	aReq := new(dns.Msg)
	aReq.SetQuestion(fqdn, dns.TypeA)
	aReq.RecursionDesired = true
	aReq.CheckingDisabled = cd
	if origReq != nil && !cacheSafe {
		if origOpt := origReq.IsEdns0(); origOpt != nil {
			aReq.Extra = append(aReq.Extra, dns.Copy(origOpt))
		}
	}
	out := upstreamRequest(aReq)

	runProbe := func(probeCtx context.Context) (isCN bool) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic in route probe",
					"qname", fqdn, "panic", r, "stack", string(debug.Stack()))
				isCN = false
			}
		}()
		if s.cn == nil {
			return false
		}
		decisive := func(msg *dns.Msg) bool {
			return answerIsAllChina(msg, china)
		}
		cnResp, _ := s.cn.QueryWith(probeCtx, out, decisive)
		wasNonEmpty := strippedToNothing(cnResp)
		cnResp = sanitizeAResponse(cnResp, aQuestion)
		stripped := wasNonEmpty && emptySuccess(cnResp)
		isCN = answerIsAllChina(cnResp, china)

		if cacheSafe && cnResp != nil && !cnResp.Truncated && !stripped &&
			(cnResp.Rcode == dns.RcodeSuccess || cnResp.Rcode == dns.RcodeNameError) {
			var ttl time.Duration
			if hasAnyARecord(cnResp) {
				ttl = minAnswerTTL(cnResp)
			} else {
				ttl = selector.NegativeTTL(cnResp)
				if ttl > 0 && len(cnResp.Answer) > 0 {
					ttl = min(ttl, minAnswerTTL(cnResp))
				}
			}
			if ttl > 0 {
				s.setRouteDecisionIfAbsent(fqdn, gen, cd, isCN, ttl)
			}
		}
		return isCN
	}

	if !cacheSafe {
		return runProbe(ctx)
	}

	key := routeKey{name: strings.ToLower(fqdn), gen: gen, cd: cd}
	s.routeMu.Lock()
	// Re-check under the same lock: a probe that finished between the caller's
	// lookup and this point has already stored the decision, and creating a
	// second flight would query the A record again for no reason.
	if entry, found := s.routeSeen[key]; found {
		if time.Now().Before(entry.expiresAt) {
			s.routeMu.Unlock()
			return entry.isCN
		}
		delete(s.routeSeen, key)
	}
	if s.routeFlights == nil {
		s.routeFlights = make(map[routeKey]*routeFlight)
	}
	flight, exists := s.routeFlights[key]
	if !exists {
		flight = &routeFlight{done: make(chan struct{})}
		s.routeFlights[key] = flight
		s.routeMu.Unlock()
		go func() {
			probeCtx, cancel := context.WithTimeout(context.Background(), s.opts.UpstreamTimeout)
			defer func() {
				cancel()
				s.routeMu.Lock()
				delete(s.routeFlights, key)
				s.routeMu.Unlock()
				close(flight.done)
			}()
			flight.isCN = runProbe(probeCtx)
		}()
	} else {
		s.routeMu.Unlock()
	}

	select {
	case <-flight.done:
		return flight.isCN
	case <-ctx.Done():
		return false
	}
}

func (s *Server) queryByIPv4Route(ctx context.Context, req *dns.Msg, question dns.Question, china *chnroute.Set, gen uint64, cacheSafe bool) *dns.Msg {
	// If every configured upstream on both sides is marked as not providing
	// IPv6 endpoints, no query can carry an AAAA answer. Answer NODATA without
	// a pointless probe and without waiting out the budget.
	if question.Qtype == dns.TypeAAAA && s.cn.DropsAllAAAA() && s.foreign.DropsAllAAAA() {
		return syntheticNODATA(req, question)
	}

	routeCN := false
	decided := false
	cd := req != nil && req.CheckingDisabled
	if cacheSafe {
		routeCN, decided = s.getRouteDecision(question.Name, gen, cd)
	}

	// Query both groups even when the route is known: the route group's reply
	// decides, but starting the other group now is what makes "no IPv6 there,
	// use the foreign answer" possible within one timeout. The fallback is
	// cancelled as soon as the route group settles the query, so its reply is
	// only used when the route group has none.
	groupCh, cancel := s.startQueries(ctx, req, nil, nil)
	defer cancel()

	var probeCh chan bool
	if !decided {
		probeCh = make(chan bool, 1)
		go func() {
			// This goroutine is outside both the handler's and the group's
			// recover. A panic in the probe setup must not take down the
			// process, and the waiter still needs an answer.
			defer func() {
				if r := recover(); r != nil {
					slog.Error("recovered from panic in route probe setup",
						"qname", question.Name, "panic", r, "stack", string(debug.Stack()))
					probeCh <- false
				}
			}()
			probeCh <- s.probeCNRoute(ctx, req, question.Name, china, gen, cacheSafe)
		}()
	}

	var cnDone, foreignDone bool
	cnRes := evaluatedResult{rank: -1}
	foreignRes := evaluatedResult{rank: -1}
	var probeTimer *time.Timer
	var probeGrace <-chan time.Time

	tryFinish := func() (*dns.Msg, bool) {
		if !decided {
			if !cnDone || !foreignDone || probeCh == nil {
				return nil, false
			}
			// Both groups already answered and only the A probe is still
			// outstanding. Give a normally-fast probe a short grace window;
			// if it misses that too, settle with the documented undecided
			// default (foreign) and let the flight warm the route cache. This
			// keeps a hung A server from adding the whole upstream timeout.
			if probeTimer == nil {
				probeTimer = time.NewTimer(routeProbeGrace)
				probeGrace = probeTimer.C
				return nil, false
			}
			routeCN = false
			decided = true
		}
		primaryDone, primaryRes := foreignDone, foreignRes
		fallbackDone, fallbackRes := cnDone, cnRes
		if routeCN {
			primaryDone, primaryRes = cnDone, cnRes
			fallbackDone, fallbackRes = foreignDone, foreignRes
		}
		if primaryDone && primaryRes.complete(question) {
			return primaryRes.msg, true
		}
		if primaryDone && fallbackDone {
			return selectByRoute(req, question, primaryRes, fallbackRes), true
		}
		return nil, false
	}

	applyGroupResult := func(result upstreamResult) {
		if result.group == 0 {
			cnRes = evalGroupResult(result, question)
			cnDone = true
		} else {
			foreignRes = evalGroupResult(result, question)
			foreignDone = true
		}
	}

	// settle picks a side when the deadline arrives or the loop cannot make
	// further progress. A probe result that is already available still counts.
	settle := func() *dns.Msg {
		if !decided {
			select {
			case routeCN = <-probeCh:
				decided = true
			default:
			}
		}
		for range 2 {
			if groupCh == nil {
				break
			}
			select {
			case result := <-groupCh:
				applyGroupResult(result)
			default:
			}
		}
		if !decided {
			routeCN = false
		}
		if routeCN {
			return selectByRoute(req, question, cnRes, foreignRes)
		}
		return selectByRoute(req, question, foreignRes, cnRes)
	}

	for !decided || !cnDone || !foreignDone {
		select {
		case <-ctx.Done():
			return settle()
		case <-probeGrace:
			// The probe missed its grace window; use the undecided default.
			probeGrace = nil
			routeCN = false
			decided = true
			if msg, ok := tryFinish(); ok {
				return msg
			}
		case routeCN = <-probeCh:
			decided = true
			probeCh = nil
			if probeTimer != nil {
				probeTimer.Stop()
			}
			if msg, ok := tryFinish(); ok {
				return msg
			}
		case result := <-groupCh:
			applyGroupResult(result)
			if cnDone && foreignDone {
				groupCh = nil
			}
			if msg, ok := tryFinish(); ok {
				return msg
			}
		}
	}

	if msg, ok := tryFinish(); ok {
		return msg
	}
	return settle()
}

// passthroughRank refines passthroughScore into the order the race uses. The
// score puts three different statements in one bucket (2) and they are not
// interchangeable; the rank splits them. Best first:
//
//	6  a complete answer carrying the requested type
//	5  a reply with something to act on or cache — a CNAME chain, a NODATA
//	   with its SOA
//	3  an NXDOMAIN — the name does not exist
//	2  a truncated reply
//	1  junk the sanitizer stripped — the upstream sent records it had no
//	   business sending, and the client would get an empty answer with no SOA
//	0  a protocol failure
//
// Serving an NXDOMAIN when the name demonstrably exists tells the client it is
// gone, and a downstream cache keeps that for the SOA's lifetime; serving an
// emptied reply when a CNAME chain was available loses an answer the client
// could have followed. The earlier code collapsed the middle three into one
// rank and broke ties by group number, which is how a foreign-only AAAA became
// SERVFAIL and a cn NODATA beat a real answer.
//
// The rank no longer has a branch for "the IPv6 filter will empty this": the
// filter now runs in the upstream group, before the race, so a reply that
// reaches here has already been filtered. A reply it emptied is ranked as the
// NODATA it now is, by the ordinary score.
func passthroughRank(msg *dns.Msg, score int, sanitizedAway bool) int {
	if score == 3 {
		return 6
	}
	if score != 2 {
		return 2 * score // truncated 1 -> 2, failure 0 -> 0
	}
	switch {
	case sanitizedAway:
		return 1
	case msg.Rcode == dns.RcodeNameError:
		return 3
	default:
		return 5
	}
}

// passthroughScore ranks a passthrough answer. Higher is better:
//
//	3  a complete answer carrying the requested type
//	2  a complete negative (NODATA/NXDOMAIN) or a CNAME-only answer
//	1  a truncated answer
//	0  a protocol failure
//
// A truncated answer sits below a complete negative because truncation may have
// cut the very records the client asked for, while a NODATA or NXDOMAIN is a
// definite statement about the name. It still beats a protocol failure: if
// every upstream is truncated, forwarding TC lets the client retry over TCP.
func passthroughScore(msg *dns.Msg, question dns.Question) int {
	if msg == nil {
		return -1
	}
	// Only NOERROR and NXDOMAIN are statements about the name. Any other rcode
	// describes a problem reaching an answer, so it is not selectable: when
	// every upstream fails the client must see SERVFAIL, not an upstream's
	// refusal presented as the name's status.
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		// handled below
	default:
		return -1
	}
	if msg.Truncated {
		return 1
	}
	if msg.Rcode == dns.RcodeNameError || len(msg.Answer) == 0 {
		return 2
	}
	// Scan the whole section before deciding. Returning on the first CNAME made
	// the score depend on record order: `CNAME, AAAA` scored 2 while
	// `AAAA, CNAME` scored 3, so a reply that merely carried the requested type
	// could outrank a chain ending in data the client can actually use.
	for _, rr := range msg.Answer {
		if !classMatches(rr.Header().Class, question.Qclass) {
			continue
		}
		if question.Qtype == dns.TypeANY || rr.Header().Rrtype == question.Qtype {
			return 3
		}
	}
	return 2
}

// sanitizePassthroughAnswer removes Answer records that cannot belong to the
// query. A matching question does not make the rest of the reply trustworthy:
// a compromised upstream could attach records for another owner or type. Only
// the CNAME chain from qname and records of the requested type survive.
func sanitizePassthroughAnswer(msg *dns.Msg, question dns.Question) *dns.Msg {
	if msg == nil {
		return nil
	}
	qname := strings.ToLower(dns.Fqdn(question.Name))
	chain, cnameOwners, chainClass, ok := cnameChain(msg.Answer, qname, question.Qclass)
	if !ok {
		return nil
	}
	allowed := allowedNames(qname, chain)
	// A DNAME for an ancestor of the qname cannot be verified: RFC 6672 puts
	// it in the zone that owns the ancestor name, and this process has no
	// bailiwick information for anything above the qname's own zone. A forged
	// `com. DNAME attacker.example.` would install a redirect for every .com
	// name in any downstream cache, so DNAME is answered only when it is the
	// record the client asked for.
	keepDNAME := question.Qtype == dns.TypeDNAME || question.Qtype == dns.TypeANY
	// For a DNAME or ANY query the client asked for the DNAME itself, so the
	// ancestor that synthesised the CNAME is the requested record rather than
	// an unverifiable redirect. Keep it when it sits on the qname's ancestry.
	answerDNAME := make(map[string]struct{})
	if keepDNAME {
		for _, name := range ancestorOf(qname) {
			answerDNAME[name] = struct{}{}
		}
	}

	filtered := make([]dns.RR, 0, len(msg.Answer))
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Rrtype == dns.TypeOPT {
			// An OPT belongs in Additional. In Answer it would reach the client
			// as a second OPT, which RFC 6891 forbids.
			continue
		}
		if !classMatches(hdr.Class, question.Qclass) {
			continue
		}
		// A record reached through the chain shares the chain's class. Without
		// this a CHAOS alias at the qname would pull an IN A record into the
		// answer, splicing two classes into one unverifiable chain.
		if chainClass != 0 && hdr.Class != chainClass {
			continue
		}
		owner := strings.ToLower(hdr.Name)
		if _, isDNAME := rr.(*dns.DNAME); isDNAME {
			if _, ok := answerDNAME[owner]; ok {
				filtered = append(filtered, rr)
			}
			continue
		}
		if _, ok := allowed[owner]; !ok {
			continue
		}
		switch rr.(type) {
		case *dns.CNAME:
			// A CNAME leads toward an answer. On REFUSED/SERVFAIL there is no
			// answer, so the CNAME is smuggled data.
			if msg.Rcode == dns.RcodeSuccess || msg.Rcode == dns.RcodeNameError {
				filtered = append(filtered, rr)
			}
			continue
		case *dns.RRSIG:
			// Admitted in the second pass, where the RRsets that survived are
			// known. Keeping them here would let a signature outlive the data
			// it covers. The exception is a query that asked for RRSIGs: then
			// the signature is the requested data and pass one keeps it — but
			// only on a successful RCODE, like every other answer record.
			if question.Qtype == dns.TypeRRSIG && msg.Rcode == dns.RcodeSuccess {
				filtered = append(filtered, rr)
			}
			continue
		}
		if msg.Rcode != dns.RcodeSuccess {
			// A negative reply may carry the CNAME chain, but data of the
			// requested type is bogus (NXDOMAIN cannot have an answer).
			continue
		}
		if _, hasCNAME := cnameOwners[owner]; hasCNAME {
			continue
		}
		if question.Qtype == dns.TypeANY || hdr.Rrtype == question.Qtype {
			filtered = append(filtered, rr)
		}
	}
	allowedTypes := map[uint16]struct{}{dns.TypeCNAME: {}, dns.TypeDNAME: {}}
	if question.Qtype == dns.TypeANY {
		for _, rr := range msg.Answer {
			allowedTypes[rr.Header().Rrtype] = struct{}{}
		}
	} else {
		allowedTypes[question.Qtype] = struct{}{}
	}
	filtered = keepPairedRRSIGs(msg.Answer, filtered, question.Qclass, question.Qtype, allowedTypes)
	msg.Answer = filtered
	sanitizeExtraSections(msg, question.Qclass, qname, chain)
	return msg
}

// keepPairedRRSIGs appends the signatures in answer whose covered RRset
// survived filtering, and drops the rest. A signature without its RRset is
// worse than no signature: a validating client resolves the answer as bogus
// instead of accepting the records that are still there.
//
// The check is deliberately structural — (owner, type) must be present in kept —
// rather than a per-condition rule. Every earlier attempt to special-case the
// reasons an RRset can disappear leaked an orphan for the reason nobody thought
// of: a missing RRset, a class mismatch, a CNAME owner, a non-success RCODE.
//

// allowedTypes bounds what a signature may cover here; DNSKEY/DS signatures
// belong in the authority section, which sanitizeExtraSections handles.
//
// qtype matters for one case: when the client asked for RRSIG records, the
// signature RRset *is* the answer. Pairing it against a covered RRset that was
// never requested would drop the whole answer, so those signatures are admitted
// on their own.
func keepPairedRRSIGs(answer, kept []dns.RR, qclass, qtype uint16, allowedTypes map[uint16]struct{}) []dns.RR {
	present := make(map[rrKey]struct{}, len(kept))
	for _, rr := range kept {
		present[rrKey{strings.ToLower(rr.Header().Name), rr.Header().Rrtype, rr.Header().Class}] = struct{}{}
	}
	for _, rr := range answer {
		sig, isSig := rr.(*dns.RRSIG)
		if !isSig || !classMatches(sig.Hdr.Class, qclass) {
			continue
		}
		owner := strings.ToLower(sig.Hdr.Name)
		if qtype == dns.TypeRRSIG {
			// Pass one already kept the requested signature RRset; adding it
			// again here would duplicate every record.
			continue
		}
		if _, ok := allowedTypes[sig.TypeCovered]; !ok {
			continue
		}
		if _, covered := present[rrKey{owner, sig.TypeCovered, sig.Hdr.Class}]; covered {
			kept = append(kept, rr)
		}
	}
	return kept
}

// classMatches reports whether a record's class answers a query in qclass.
// QCLASS=ANY (RFC 1035 §3.2.5) is a wildcard: an upstream answers it with
// ordinary IN records, so strict equality would discard a working answer.
func classMatches(recordClass, qclass uint16) bool {
	return recordClass == qclass || qclass == dns.ClassANY
}

// cnameChain follows the CNAME records in answer from qname. ok is false when
// the chain loops or when one owner declares conflicting targets.
//
// A chain lives in one class. Under QCLASS=ANY classMatches admits CNAMEs of
// any class, so the chain records the class of the link that reached each name
// and refuses a link in another class: a CHAOS CNAME at the qname must not pull
// an IN A record into the client's answer, and a chain that changes class
// mid-way is not a chain any resolver may follow.
// The returned chainClass is the class every record on the chain shares, or 0
// when the answer carries no followable link. Callers that serve the chain's
// records use it so a chain and the data it reaches cannot come from different
// classes.
func cnameChain(answer []dns.RR, qname string, qclass uint16) (chain []string, owners map[string]string, chainClass uint16, ok bool) {
	owners = make(map[string]string, len(answer))
	// A conflicting target only invalidates the answer when the question
	// reaches that owner. A CNAME for an unrelated name is discarded like any
	// other unsolicited record; letting it fail the whole reply turned a valid
	// A record into SERVFAIL.
	conflicts := make(map[string]struct{})
	classes := make(map[string]uint16, len(answer))
	for _, rr := range answer {
		cname, isCNAME := rr.(*dns.CNAME)
		if !isCNAME || !classMatches(cname.Hdr.Class, qclass) {
			continue
		}
		owner, target := strings.ToLower(cname.Hdr.Name), strings.ToLower(cname.Target)
		if previous, exists := owners[owner]; exists {
			if previous != target || classes[owner] != cname.Hdr.Class {
				conflicts[owner] = struct{}{}
			}
			continue
		}
		owners[owner] = target
		classes[owner] = cname.Hdr.Class
	}
	seen := map[string]struct{}{qname: {}}
	// The first link fixes the chain's class; every later link must match it.
	// A chain that switches class midway is not followable, and accepting the
	// records past the switch would serve data from another class alongside the
	// alias that led to it.
	for name := qname; ; {
		target, exists := owners[name]
		if !exists {
			break
		}
		if _, ambiguous := conflicts[name]; ambiguous {
			return nil, nil, 0, false
		}
		if chainClass == 0 {
			chainClass = classes[name]
		} else if classes[name] != chainClass {
			return nil, nil, 0, false
		}
		if _, duplicate := seen[target]; duplicate {
			// Also stops CNAME loops.
			return nil, nil, 0, false
		}
		seen[target] = struct{}{}
		chain = append(chain, target)
		name = target
	}
	return chain, owners, chainClass, true
}

func allowedNames(qname string, chain []string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(chain)+1)
	allowed[qname] = struct{}{}
	for _, name := range chain {
		allowed[name] = struct{}{}
	}
	return allowed
}

func buildResponse(req, upstreamMsg *dns.Msg, limit int, maxTTL time.Duration) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	// gooddns is a recursive forwarder.
	resp.RecursionAvailable = true
	if upstreamMsg != nil {
		resp.Rcode = upstreamMsg.Rcode
		resp.Truncated = upstreamMsg.Truncated
		// Do not copy AD: this process neither validates DNSSEC nor preserves
		// every record (the marked-upstream filter synthesizes an SOA), so
		// asserting AD would claim validation it cannot guarantee.
		resp.Answer = cloneRRs(upstreamMsg.Answer)
		resp.Ns = cloneRRs(upstreamMsg.Ns)
		for _, rr := range upstreamMsg.Extra {
			switch rr.Header().Rrtype {
			case dns.TypeOPT, dns.TypeTSIG:
				// OPT is rebuilt below. A TSIG signature cannot survive the
				// header/EDNS rewrite, and leaving it in place would also
				// disable Msg.Truncate.
			default:
				resp.Extra = append(resp.Extra, dns.Copy(rr))
			}
		}
		capTTLs(resp, maxTTL)
	}
	// The client-facing OPT advertises a large receive buffer, regardless of
	// whether the request itself used EDNS0. RFC 3225 requires echoing the
	// request's DO bit so a DNSSEC-aware client keeps the signatures we pass
	// through.
	resp.SetEdns0(ednsUDPSize, requestDO(req))

	if limit <= 0 {
		limit = dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > limit {
			limit = int(opt.UDPSize())
		}
		// Never send more than we advertise. Honouring a client's 65535-byte
		// advertisement would let a tiny query produce a ~64 KiB fragmented
		// UDP reply, turning the resolver into a reflector.
		if limit > ednsUDPSize {
			limit = ednsUDPSize
		}
	}

	// Truncate accounts for the OPT record it pops and restores, so let it
	// include our OPT in the size budget instead of adding it back after.
	resp.Truncate(limit)
	for {
		packed, err := resp.Pack()
		if err != nil || len(packed) <= limit || len(resp.Answer) == 0 {
			break
		}
		resp.Answer = resp.Answer[:len(resp.Answer)-1]
		resp.Truncated = true
	}
	return resp
}

// capTTLs bounds every record's TTL by cache-max-ttl. Without it the cap only
// shortens how long an entry lives in our cache while the records inside keep
// their upstream TTL, so the client is told to cache an answer for longer than
// the policy allows and the value it sees depends on whether it happened to hit
// our cache. A non-positive maxTTL leaves TTLs untouched: 0 disables the cache
// rather than asserting that every answer expires immediately.
func capTTLs(msg *dns.Msg, maxTTL time.Duration) {
	if msg == nil || maxTTL <= 0 {
		return
	}
	seconds := uint32(min(maxTTL/time.Second, math.MaxUint32))
	// A positive cap below one second truncates to zero, which would advertise
	// every record as already expired. Round up to the smallest TTL the wire
	// format can express instead. This knowingly overshoots the configured cap
	// (a 500ms cap yields a 1s TTL), because expiring every answer immediately
	// is the worse failure. cache-max-ttl is parsed as whole seconds, so only a
	// caller setting Options directly can reach this branch.
	if seconds == 0 {
		seconds = 1
	}
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			// OPT carries flags in its TTL field.
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if rr.Header().Ttl > seconds {
				rr.Header().Ttl = seconds
			}
			// RFC 2308 derives the negative-caching TTL from the smaller of
			// the SOA record's TTL and its MINIMUM field, and BIND/Unbound
			// read MINIMUM. Leaving it uncapped would let an NXDOMAIN whose
			// header says 60 stay cached for the zone's original MINIMUM.
			if soa, isSOA := rr.(*dns.SOA); isSOA && soa.Minttl > seconds {
				soa.Minttl = seconds
			}
		}
	}
}

func cloneRRs(records []dns.RR) []dns.RR {
	if len(records) == 0 {
		return nil
	}
	cloned := make([]dns.RR, len(records))
	for i, rr := range records {
		cloned[i] = dns.Copy(rr)
	}
	return cloned
}

func (s *Server) Handle(req *dns.Msg) *dns.Msg {
	return s.handle(req, 0, nil)
}

// queryStats carries the facts about a query that are only visible inside
// handle and that the query log reports. A nil pointer means "not collecting",
// which is the path every non-logging caller takes.
type queryStats struct {
	cacheHit bool
}

// handle builds a response for one request. limit is the maximum packed size;
// zero derives it from the request as a UDP query, while TCP callers pass
// dns.MaxMsgSize so a large answer is not truncated on the wire. stats, when
// non-nil, is filled in as the query is served.
func (s *Server) handle(req *dns.Msg, limit int, stats *queryStats) *dns.Msg {
	if req == nil || len(req.Question) == 0 {
		return errorResponse(req, dns.RcodeFormatError)
	}
	if len(req.Question) != 1 {
		return errorResponse(req, dns.RcodeFormatError)
	}
	if req.Response {
		return errorResponse(req, dns.RcodeFormatError)
	}
	if req.Opcode != dns.OpcodeQuery {
		return errorResponse(req, dns.RcodeNotImplemented)
	}
	// A query carries no answer data: RFC 1035 defines Answer and Authority as
	// empty in a request, and Additional holds at most one OPT. Accepting more
	// would forward client-chosen records to every upstream, and an OPT hidden
	// in Answer would carry ECS past the cache guard while still reaching the
	// upstream — a subnet-specific answer cached under a non-ECS key.
	if len(req.Answer) != 0 || len(req.Ns) != 0 {
		return errorResponse(req, dns.RcodeFormatError)
	}
	// RFC 6891 §6.1.1: more than one OPT is a format error, and answering it
	// is mandatory. countOPT is checked on every section so an OPT cannot be
	// smuggled past by placing it outside Additional.
	if countOPT(req.Extra)+countOPT(req.Answer)+countOPT(req.Ns) > 1 {
		return errorResponse(req, dns.RcodeFormatError)
	}
	// gooddns rewrites the response header and EDNS section, so it cannot
	// preserve a transaction signature. Reject rather than return an unsigned
	// reply to a client that asked for one: TSIG and SIG(0) are both affected.
	if req.IsTsig() != nil {
		return errorResponse(req, dns.RcodeNotImplemented)
	}
	for _, rr := range req.Extra {
		switch rr.Header().Rrtype {
		case dns.TypeOPT:
			continue
		case dns.TypeSIG:
			return errorResponse(req, dns.RcodeNotImplemented)
		default:
			// A query carries no data in Additional. Forwarding a client-chosen
			// record would multiply it across every upstream in both groups.
			return errorResponse(req, dns.RcodeFormatError)
		}
	}
	// RFC 6891 §6.1.3: an unsupported EDNS version must be answered with
	// BADVERS. This daemon speaks version 0; answering a version-1 query from
	// the version-0 cache would tell the client its extension was understood.
	if opt := req.IsEdns0(); opt != nil && opt.Version() != 0 {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Rcode = dns.RcodeBadVers
		resp.RecursionAvailable = true
		resp.SetEdns0(ednsUDPSize, requestDO(req))
		resp.IsEdns0().SetVersion(0)
		return resp
	}

	question := req.Question[0]
	inClass := question.Qclass == dns.ClassINET
	isA := question.Qtype == dns.TypeA && inClass
	do, cacheSafe := ednsFlags(req)
	cd := req.CheckingDisabled
	// A cached answer must not be replayed for a request whose EDNS inputs
	// would have produced a different one. ECS is per-client and fine-grained,
	// and DAU/DHU/N3U constrain which DNSSEC algorithms an upstream may use, so
	// each makes the answer client-specific. Keying on them would let a client
	// flood the cache with tailored entries; bypass it instead.
	// Take the route table and its generation together, once. Reading the
	// generation and then the table separately would let a refresh land between
	// them: the key would name the old policy while the nft split used the new
	// table, and the A path below has the same requirement.
	china, gen := s.chinaSnapshot()
	cacheAllowed := isA && cacheSafe
	if cacheAllowed {
		key := cache.Key(question.Name, question.Qtype, question.Qclass, do, cd, gen)
		if cached, ok := s.cache.Get(key); ok {
			if stats != nil {
				stats.cacheHit = true
			}
			return s.respond(req, cached, limit, s.opts.CacheMaxTTL, china)
		}
	}

	if !s.acquireInflight() {
		return errorResponse(req, dns.RcodeServerFailure)
	}
	defer s.releaseInflight()

	ctx, cancel := context.WithTimeout(context.Background(), s.opts.UpstreamTimeout)
	defer cancel()

	if !isA {
		// No IPv6 filter call here: each upstream group already stripped IPv6
		// endpoints from its marked members' replies. A reply that lost a
		// legitimate answer carries the group's synthesized NODATA SOA; a junk
		// reply is passed through for the sanitizer to drop.
		var resp *dns.Msg
		if followsIPv4Route(question) {
			resp = s.queryByIPv4Route(ctx, req, question, china, gen, cacheSafe)
		} else {
			resp = s.queryPassthrough(ctx, req, question)
		}
		if resp == nil {
			return errorResponse(req, dns.RcodeServerFailure)
		}
		return buildResponse(req, resp, limit, s.opts.CacheMaxTTL)
	}

	// The snapshot taken above serves the whole query: the early-exit decision,
	// the selection and the nftables write all classify with it.
	// One predicate serves both jobs in the cn group: it decides whether a
	// reply settles the intra-group race, and whether the raffle can end
	// without the foreign group. Both must use this query's snapshot — reading
	// the live table would let a refresh between decisions make them disagree.
	cnDecisive := func(msg *dns.Msg) bool {
		if len(msg.Question) != 1 {
			return true
		}
		if msg.Question[0].Qtype != dns.TypeA || msg.Question[0].Qclass != dns.ClassINET {
			// Not subject to the policy: settle immediately.
			return true
		}
		return answerIsAllChina(msg, china)
	}
	cnResp, foreignResp := s.queryBoth(ctx, req, cnDecisive)
	// Capture the raw answer sizes before sanitizing: a reply whose whole answer
	// the sanitizer strips is not a NODATA, and Select needs to tell them apart.
	// The sanitizers rewrite their arguments in place.
	sanitizedAway := selector.Stripped{
		CN:      strippedToNothing(cnResp),
		Foreign: strippedToNothing(foreignResp),
	}
	cnResp = sanitizeAResponse(cnResp, question)
	foreignResp = sanitizeAResponse(foreignResp, question)
	// A reply is "stripped" only if it is still a success with an empty answer
	// after sanitizing. strippedToNothing measured the raw side; complete the
	// pair here, where both halves are visible.
	sanitizedAway.CN = sanitizedAway.CN && emptySuccess(cnResp)
	sanitizedAway.Foreign = sanitizedAway.Foreign && emptySuccess(foreignResp)

	choice := selector.Select(cnResp, foreignResp, china, sanitizedAway)
	if choice.Response == nil {
		return errorResponse(req, dns.RcodeServerFailure)
	}
	// A stripped reply is selectable as a last resort — junk beats SERVFAIL —
	// but it must never be cached. It carries an SOA it did not earn, so the
	// negative lifetime derived from that SOA would install "this name has no
	// data" for minutes, and every repeat query would skip upstreams that might
	// answer correctly. Both groups returning junk is the shape that reaches
	// here: with one genuine candidate beside it, Select picks that instead.
	strippedChoice := sanitizedAway.CN && choice.Response == cnResp ||
		sanitizedAway.Foreign && choice.Response == foreignResp
	if cacheAllowed && !choice.Response.Truncated && !strippedChoice {
		// choice.TTL covers answers with A records. A negative or CNAME-only
		// answer has none, so derive its lifetime from the authority SOA;
		// without that every NXDOMAIN would be re-queried upstream forever.
		// The distinction matters: an answer whose only A records have TTL 0
		// also yields choice.TTL == 0, but it must not be cached under the
		// SOA's lifetime.
		ttl := choice.TTL
		if ttl <= 0 && !hasAnyARecord(choice.Response) {
			ttl = selector.NegativeTTL(choice.Response)
			if ttl > 0 && len(choice.Response.Answer) > 0 {
				ttl = min(ttl, minAnswerTTL(choice.Response))
			}
		}
		if ttl > 0 {
			cappedTTL := min(ttl, s.opts.CacheMaxTTL)
			s.cache.Set(cache.Key(question.Name, question.Qtype, question.Qclass, do, cd, gen), choice.Response, cappedTTL)
			isCN := choice.Source == selector.SourceCN && answerIsAllChina(cnResp, china)
			s.setRouteDecision(question.Name, gen, cd, isCN, cappedTTL)
		}
	}
	return s.respond(req, choice.Response, limit, s.opts.CacheMaxTTL, china)
}

// respond builds the client-facing reply and classifies the addresses that
// actually reach the client. Truncation happens inside buildResponse, so the
// nftables sets must be filled from its result: an address the client never
// received has no business in a permanent routing set. Classification is done
// with the same china snapshot the selection used.
func (s *Server) respond(req, answer *dns.Msg, limit int, maxTTL time.Duration, china *chnroute.Set) *dns.Msg {
	resp := buildResponse(req, answer, limit, maxTTL)
	s.writeNFT(resp, china)
	return resp
}

// ednsFlags reports whether the request sets the DNSSEC-OK bit and whether it
// carries an EDNS Client Subnet option. Both can change the upstream answer;
// the DO bit is part of the cache key, while ECS requests bypass the cache so
// an attacker cannot fill it with arbitrary subnet-specific entries.
// ednsFlags reports the DO bit and whether the request is safe to cache. It is
// not safe when any EDNS option can change the answer: ECS scopes it to a
// client subnet, and DAU/DHU/N3U constrain which DNSSEC algorithms, DS hashes
// and NSEC3 hashes the upstream may use. Each of those makes the reply specific
// to the client that asked, so caching it under a key that does not include the
// option would hand one client's answer to another.
func ednsFlags(req *dns.Msg) (do, cacheSafe bool) {
	opt := req.IsEdns0()
	if opt == nil {
		return false, true
	}
	cacheSafe = true
	for _, option := range opt.Option {
		switch option.Option() {
		case dns.EDNS0SUBNET, dns.EDNS0DAU, dns.EDNS0DHU, dns.EDNS0N3U:
			cacheSafe = false
		}
	}
	return opt.Do(), cacheSafe
}

func (s *Server) acquireInflight() bool {
	select {
	case s.inflight <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) releaseInflight() { <-s.inflight }

// sanitizeAResponse removes A and CNAME records that cannot belong to the
// requested question (wrong owner or class). A compromised upstream can echo
// the correct question while smuggling an unrelated A record, which would
// otherwise be selected and cached for the client's name.
func sanitizeAResponse(msg *dns.Msg, question dns.Question) *dns.Msg {
	if msg == nil {
		return nil
	}
	qname := strings.ToLower(dns.Fqdn(question.Name))
	chain, cnameOwners, chainClass, ok := cnameChain(msg.Answer, qname, question.Qclass)
	if !ok {
		// A looping or self-contradictory chain is malformed; discard the
		// whole answer rather than trusting any part of it.
		return nil
	}
	allowed := allowedNames(qname, chain)

	filtered := make([]dns.RR, 0, len(msg.Answer))
	for _, rr := range msg.Answer {
		switch record := rr.(type) {
		case *dns.A:
			if msg.Rcode != dns.RcodeSuccess || !classMatches(record.Hdr.Class, question.Qclass) {
				continue
			}
			// Same rule as the passthrough sanitizer: an address reached through
			// the chain must share the chain's class.
			if chainClass != 0 && record.Hdr.Class != chainClass {
				continue
			}
			owner := strings.ToLower(record.Hdr.Name)
			if _, hasCNAME := cnameOwners[owner]; hasCNAME {
				continue
			}
			if _, ok := allowed[owner]; ok {
				filtered = append(filtered, rr)
			}
		case *dns.CNAME:
			// See sanitizePassthroughAnswer: a failure RCODE has no answer for
			// a CNAME to lead to.
			if !classMatches(record.Hdr.Class, question.Qclass) {
				continue
			}
			if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
				continue
			}
			if _, ok := allowed[strings.ToLower(record.Hdr.Name)]; ok {
				filtered = append(filtered, rr)
			}
		}
	}
	// Signatures live only where their RRset does, at every RCODE: an NXDOMAIN
	// answer still carries the signed CNAME chain that proves the name was
	// rewritten before it was found missing.
	filtered = keepPairedRRSIGs(msg.Answer, filtered, question.Qclass, question.Qtype,
		map[uint16]struct{}{dns.TypeA: {}, dns.TypeCNAME: {}})
	msg.Answer = filtered
	sanitizeExtraSections(msg, question.Qclass, qname, chain)
	return msg
}

// zoneKey identifies a DNS zone by apex name and class. A zone's authority is
// only ever valid within one class.
type zoneKey struct {
	name  string
	class uint16
}

// rrKey identifies an RRset by owner, type and class. Both sanitizers use it to
// decide whether an RRSIG has an RRset left to cover.
//
// The class is part of the identity, not an afterthought. An RRSIG covers an
// RRset of its own class (RFC 4034 §3), and classMatches admits records of
// several classes under QCLASS=ANY. Keying on (owner, type) alone let an IN A
// RRset vouch for a CH signature, which then reached the client as an orphan.
type rrKey struct {
	owner   string
	rrtype  uint16
	rrclass uint16
}

// sanitizeExtraSections bounds the Authority section and discards Additional.
// Address records belong only in the Answer section: a hostile upstream could
// otherwise place an A record for an unrelated name in Extra, where the client
// (and our cache) would treat it as validated additional data. Authority
// records must be owned by an ancestor of the question (or of its CNAME chain),
// with NSEC proofs confined to the zone that answered.
func sanitizeExtraSections(msg *dns.Msg, qclass uint16, qname string, chain []string) {
	ancestors := ancestorNames(append([]string{qname}, chain...))

	// The zone apex is the deepest ancestor that owns an SOA. It anchors the
	// only authority data a recursive answer needs: the negative SOA and any
	// NSEC/NSEC3 denial-of-existence proof.
	//
	// The zone carries its class. The name alone is not a zone identity: under
	// QCLASS=ANY an IN SOA at t.test. would otherwise vouch for a CHAOS NSEC at
	// zz.t.test., admitting a proof from a different class into the answer.
	// That is the same defect the RRSIG pairing had, in the same section.
	//
	// The zone is a set, not one name. A CNAME chain may cross zones — a long
	// corporate name aliased into a shorter CDN zone is the everyday case — and
	// the wildcard proof then belongs to the *terminal* zone, whose name is
	// shorter than the source zone's. Keeping only the longest signer dropped
	// the proof and a validating client resolved a legitimate answer as bogus.
	//
	// Each candidate is still bounded by `ancestors`: a zone must be the qname's
	// ancestor or one the Answer's own signatures name.
	zones := make(map[zoneKey]struct{}, 2)
	// soaZones are the zones that proved themselves by owning an SOA; a SOA in
	// Authority must sit exactly at one of them.
	soaZones := make(map[zoneKey]struct{}, 1)
	for _, rr := range msg.Ns {
		hdr := rr.Header()
		if !classMatches(hdr.Class, qclass) || hdr.Rrtype != dns.TypeSOA {
			continue
		}
		if owner := strings.ToLower(hdr.Name); withinAncestors(ancestors, owner) {
			key := zoneKey{owner, hdr.Class}
			zones[key] = struct{}{}
			soaZones[key] = struct{}{}
		}
	}

	// The signer of an Answer signature names the zone that actually answered,
	// and RFC 4035 puts the proof inside that zone. A deep wildcard expansion
	// (`a.b.example.com` under `*.example.com`) has its proof at the wildcard
	// owner, which is not under the qname's direct parent, so a parent-based
	// guess cannot express the RFC's own shape.
	//
	// These are the only zones a proof may live in when the answer is signed.
	// An SOA in Authority is not a substitute: any ancestor may put one there,
	// and accepting it as a zone would let `com. SOA` admit a proof for
	// `evil.com.` beside an answer from `test.com.` — a name with no
	// relationship to the question at all.
	//
	// When the answer carries no signature, fall back to the SOA zones derived
	// above: an unsigned reply has no better anchor, and the SOA at least names
	// a zone the qname sits in.
	signerZones := make(map[zoneKey]struct{}, 2)
	for _, rr := range msg.Answer {
		sig, isSig := rr.(*dns.RRSIG)
		if !isSig || !classMatches(sig.Hdr.Class, qclass) {
			continue
		}
		signer := strings.ToLower(dns.Fqdn(sig.SignerName))
		if withinAncestors(ancestors, signer) {
			signerZones[zoneKey{signer, sig.Hdr.Class}] = struct{}{}
		}
	}
	// A CNAME may cross into a zone whose apex no Answer signature names: the
	// proof for a wildcard expansion there sits under that zone's own SOA. Admit
	// an SOA zone only when the chain's *terminal* name lies inside it, which is
	// the name that zone answered for.
	//
	// Testing every chain member would reopen the hole 2e4ee01 closed: `com.` is
	// an ancestor of `www.corp.example.`, so `com. SOA` would vouch for a proof
	// about a sibling of the question. The terminal name is the one the reply
	// actually made a statement about.
	if terminal := terminalName(qname, chain); terminal != "" {
		// Only the deepest SOA zone containing the terminal name can have
		// answered it. A shallower one — `com.` for `foo.test.com.` — is an
		// ancestor that proves nothing about this name.
		//
		// The SOA zone is suppressed only when a signer zone covers the terminal
		// *and is at least as deep*. A deeper signer answered for the name itself,
		// so an ancestor's SOA proves nothing — that is what closed the
		// `com. SOA` beside a `test.com.` signer hole. A shallower signer only
		// proves the alias: a chain from example.com. into a delegated
		// sub.example.com. arrives signed by example.com., and the child's own SOA
		// is still the statement about the terminal. Suppressing it there lost the
		// negative-caching lifetime for a name the child had answered.
		//
		// The deepest SOA zone containing the terminal is the only candidate; a
		// shallower one — `com.` for `foo.test.com.` — is an ancestor that proves
		// nothing about this name.
		var deepest zoneKey
		for key := range soaZones {
			if key.name == "." || !withinZone(terminal, key.name) {
				continue
			}
			if len(key.name) > len(deepest.name) {
				deepest = key
			}
		}
		if deepest.name != "" && !signerAtLeastAsDeep(signerZones, terminal, deepest.name) {
			signerZones[deepest] = struct{}{}
		}
	}
	if len(signerZones) > 0 {
		zones = signerZones
	}
	// There is no third fallback. An answer that is neither signed nor accompanied
	// by an SOA has no evidence of which zone produced it, so any proof in it is
	// unsolicited: the old parent-guess fallback admitted a sibling's NSEC
	// (`bar.test.com.` beside a question about `foo.test.com.`) and a proof deeper
	// than the parent was dropped anyway. A genuine wildcard expansion always
	// carries an Answer RRSIG naming the signing zone, which the branch above
	// handles, so dropping this costs no legitimate reply.

	selected := make([]dns.RR, 0, len(msg.Ns))
	present := make(map[rrKey]struct{}, len(msg.Ns))
	for _, rr := range msg.Ns {
		hdr := rr.Header()
		if !classMatches(hdr.Class, qclass) {
			continue
		}
		owner := strings.ToLower(hdr.Name)
		key := zoneKey{owner, hdr.Class}
		switch hdr.Rrtype {
		case dns.TypeSOA:
			// A SOA names a zone apex, so it must sit exactly at one — and at
			// one of the zones this answer came from, not merely anywhere in the
			// qname's ancestry. `com. SOA` beside an answer signed by `test.com.`
			// is the negative SOA of a different zone.
			if _, ok := soaZones[key]; !ok {
				continue
			}
			if _, ok := zones[key]; !ok {
				continue
			}
		case dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
			// A proof must sit inside some zone that produced this answer, in
			// that zone's class.
			admitted := false
			for z := range zones {
				if hdr.Class == z.class && withinZone(owner, z.name) {
					admitted = true
					break
				}
			}
			if !admitted {
				continue
			}
		default:
			// RRSIGs are admitted in the second pass, only for data kept here.
			continue
		}
		selected = append(selected, rr)
		present[rrKey{owner, hdr.Rrtype, hdr.Class}] = struct{}{}
	}
	for _, rr := range msg.Ns {
		sig, isSig := rr.(*dns.RRSIG)
		if !isSig || !classMatches(sig.Hdr.Class, qclass) {
			continue
		}
		if _, ok := present[rrKey{strings.ToLower(sig.Hdr.Name), sig.TypeCovered, sig.Hdr.Class}]; ok {
			selected = append(selected, rr)
		}
	}
	msg.Ns = selected

	// A recursive answer needs nothing from Additional; buildResponse adds
	// its own OPT record.
	msg.Extra = nil
}

// ancestorOf returns name and every suffix of it, ending at the root. dns.Split
// is escape-aware, so an escaped dot inside a label is not a separator.
func ancestorOf(name string) []string {
	current := strings.ToLower(dns.Fqdn(name))
	out := []string{current}
	for current != "." {
		offsets := dns.Split(current)
		if len(offsets) < 2 {
			break
		}
		current = strings.ToLower(current[offsets[1]:])
		out = append(out, current)
	}
	return out
}

// withinAncestors reports whether name is in the ancestor set.
func withinAncestors(ancestors map[string]struct{}, name string) bool {
	_, ok := ancestors[name]
	return ok
}

func ancestorNames(names []string) map[string]struct{} {
	ancestors := make(map[string]struct{}, len(names)*3)
	for _, name := range names {
		current := strings.ToLower(dns.Fqdn(name))
		for {
			ancestors[current] = struct{}{}
			if current == "." {
				break
			}
			// Drop one label at a time. dns.Split is escape-aware, so an
			// escaped dot inside a label is not mistaken for a separator.
			offsets := dns.Split(current)
			if len(offsets) < 2 {
				current = "."
				continue
			}
			current = current[offsets[1]:]
		}
	}
	return ancestors
}

// withinZone reports whether name is zone or a subdomain of it. Both arguments
// are lower-case FQDNs. dns.IsSubDomain compares whole labels, so escaped dots
// and look-alike suffixes such as "nottest.com." are handled correctly.
func withinZone(name, zone string) bool {
	return dns.IsSubDomain(zone, name)
}

func errorResponse(req *dns.Msg, rcode int) *dns.Msg {
	resp := new(dns.Msg)
	if req != nil {
		resp.SetReply(req)
	}
	resp.Rcode = rcode
	resp.RecursionAvailable = true
	resp.SetEdns0(ednsUDPSize, requestDO(req))
	return resp
}

func requestDO(req *dns.Msg) bool {
	if req == nil {
		return false
	}
	opt := req.IsEdns0()
	return opt != nil && opt.Do()
}

// splitByChina classifies the A records of a message. Callers pass the reply
// that was actually delivered to the client, so a truncated message is fine:
// its records are the ones the client received. An upstream reply is only
// classified after selection, and only its records are written.
func splitByChina(msg *dns.Msg, china *chnroute.Set) (cn, foreign []net.IP) {
	if msg == nil || msg.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	for _, rr := range msg.Answer {
		if record, ok := rr.(*dns.A); ok && !record.A.IsUnspecified() {
			// 0.0.0.0 is not a destination: blocking resolvers use it to mean
			// "no address". selector.ARecords skips it for the same reason;
			// writing it into an nftables set would make routing rules match
			// it as a real foreign address.
			if china != nil && china.IsChina(record.A) {
				cn = append(cn, append(net.IP(nil), record.A...))
			} else {
				foreign = append(foreign, append(net.IP(nil), record.A...))
			}
		}
	}
	return cn, foreign
}

func (s *Server) writeNFT(msg *dns.Msg, china *chnroute.Set) {
	if s.nft == nil || !s.nft.Enabled() {
		return
	}
	cn, foreign := splitByChina(msg, china)
	// The claim key must only cover sides that can actually be written,
	// otherwise a deployment with one configured set grows the map for
	// answers that will never produce a netlink write.
	if !s.nft.Configured(true) {
		cn = nil
	}
	if !s.nft.Configured(false) {
		foreign = nil
	}
	key, claimedAt, ok := s.nftWriteClaim(cn, foreign)
	if !ok {
		return
	}
	if err := s.nft.AddIPs(cn, foreign); err != nil {
		// Release the claim: a failed write (missing table/set, transient
		// permission error) must be retried by the next answer, not hidden for
		// the whole dedup window.
		s.nftWriteRelease(key, claimedAt)
		s.nftLogMu.Lock()
		shouldLog := time.Since(s.nftLogAt) >= nftLogInterval
		if shouldLog {
			s.nftLogAt = time.Now()
		}
		s.nftLogMu.Unlock()
		if shouldLog {
			slog.Warn("failed to write nftables DNS address sets", "error", err)
		}
	}
}

// nftDedupInterval suppresses repeated nftables writes of the same IP set.
// Elements are permanent, so re-adding them on every cache hit only burns
// netlink sockets and lets a client flood the resolver with writes.
//
// nftDedupMaxEntries bounds the bookkeeping map. Reaching it clears the map
// instead of doing extra work: the only cost is one redundant write per set.
const (
	nftDedupInterval   = time.Minute
	nftDedupMaxEntries = 8192
)

// hashIPs feeds a canonical form of ips into w: record order and duplicates
// must not change the dedup key, otherwise an upstream rotating the same
// addresses through permutations defeats the dedup window.
func hashIPs(w io.Writer, ips []net.IP, marker byte) {
	addr := make([][]byte, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			addr = append(addr, v4)
		}
	}
	sort.Slice(addr, func(i, j int) bool { return bytes.Compare(addr[i], addr[j]) < 0 })
	for i, v4 := range addr {
		if i > 0 && bytes.Equal(addr[i-1], v4) {
			continue
		}
		_, _ = w.Write(v4)
		_, _ = w.Write([]byte{marker})
	}
}

// nftWriteClaim records an attempt to write the given IP set and reports
// whether the write should proceed. Callers must nftWriteRelease on failure so
// the next answer retries.
func (s *Server) nftWriteClaim(cn, foreign []net.IP) ([32]byte, time.Time, bool) {
	if len(cn) == 0 && len(foreign) == 0 {
		return [32]byte{}, time.Time{}, false
	}
	h := sha256.New()
	hashIPs(h, cn, 'c')
	hashIPs(h, foreign, 'f')
	var key [32]byte
	copy(key[:], h.Sum(nil))

	now := time.Now()
	s.nftMu.Lock()
	defer s.nftMu.Unlock()
	if s.nftSeen == nil {
		s.nftSeen = make(map[[32]byte]time.Time)
	}
	// Sweep at most once per interval, so insertion stays O(1) on the hot path
	// instead of scanning the map for every answer.
	if now.Sub(s.nftSwept) >= nftDedupInterval {
		for seen, at := range s.nftSeen {
			if now.Sub(at) >= nftDedupInterval {
				delete(s.nftSeen, seen)
			}
		}
		s.nftSwept = now
	}
	if _, ok := s.nftSeen[key]; ok {
		return key, time.Time{}, false
	}
	if len(s.nftSeen) >= nftDedupMaxEntries {
		clear(s.nftSeen)
	}
	// The stamp identifies *this* claim. A release that carries an older stamp
	// must not delete a newer claim for the same key: the map is cleared when it
	// fills, so a write can still be in flight while another request claims the
	// same key, and a key-only delete would silently drop that claim and let a
	// third request start a duplicate write.
	s.nftSeen[key] = now
	return key, now, true
}

// nftWriteRelease drops a claim so the next answer retries the write. It only
// removes the claim this caller made: if the map was cleared and re-claimed
// while the write was in flight, the newer claim stays.
func (s *Server) nftWriteRelease(key [32]byte, claimedAt time.Time) {
	s.nftMu.Lock()
	if at, ok := s.nftSeen[key]; ok && at.Equal(claimedAt) {
		delete(s.nftSeen, key)
	}
	s.nftMu.Unlock()
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	// miekg/dns calls ServeDNS without a recover of its own, so an
	// unrecovered panic here would terminate the whole daemon and every
	// in-flight query. Bound the damage to the one request that caused it and
	// tell that client the truth instead of letting it time out. The guard is
	// registered before anything else runs: even the transport check below
	// calls into the writer, and a panic there must not escape either.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("recovered from panic while handling DNS request",
				"panic", r, "remote", remoteString(w), "stack", string(debug.Stack()))
			writeServerFailure(w, req)
		}
	}()

	limit := 0
	transport := "UDP"
	if _, tcp := w.RemoteAddr().(*net.TCPAddr); tcp {
		limit = dns.MaxMsgSize
		transport = "TCP"
	}
	started := time.Now()
	var stats queryStats
	if resp := s.handle(req, limit, &stats); resp != nil {
		// Log before writing: a WriteMsg that fails still produced an answer,
		// and the operator watching the pipe wants to see the query either way.
		s.logQuery(req, resp, transport, remoteString(w), time.Since(started), stats.cacheHit)
		if err := w.WriteMsg(resp); err != nil {
			slog.Warn("failed to write DNS response", "error", err)
		}
	}
}

// logQuery writes one line to the query pipe. Every field is chosen so a
// single line answers "who asked what, and what did they get": the peer, the
// transport, the question, the rcode, the latency, the answer count, and
// whether the cache served it.
func (s *Server) logQuery(req, resp *dns.Msg, transport, remote string, elapsed time.Duration, cacheHit bool) {
	if s.queryLog == nil || req == nil || len(req.Question) == 0 {
		return
	}
	question := req.Question[0]
	rcode := "-"
	answers := 0
	if resp != nil {
		rcode = dns.RcodeToString[resp.Rcode]
		answers = len(resp.Answer)
	}
	cache := "miss"
	if cacheHit {
		cache = "hit"
	}
	// A single WriteString: the pipe is shared by concurrent queries, and two
	// writes for one line could interleave with another query's line.
	s.queryLog.Write(fmt.Sprintf("%s %s %s %s %s %s %s %dans cache=%s\n",
		time.Now().Format(time.RFC3339Nano), transport, remote,
		dns.Fqdn(question.Name), dns.TypeToString[question.Qtype],
		rcode, elapsed.Round(time.Millisecond), answers, cache))
}

// writeServerFailure answers req with SERVFAIL, swallowing any error and,
// crucially, any second panic. The recovery path must not be able to fail: a
// panicking ResponseWriter (or a writer that fails only because the
// connection is already gone) would otherwise re-panic out of the deferred
// recover, which is fatal to the process — exactly what the recovery exists to
// prevent.
func writeServerFailure(w dns.ResponseWriter, req *dns.Msg) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("failed to send SERVFAIL after panic", "panic", r)
		}
	}()
	if err := w.WriteMsg(errorResponse(req, dns.RcodeServerFailure)); err != nil {
		slog.Warn("failed to send SERVFAIL after panic", "error", err)
	}
}

// remoteString renders a writer's peer address for the panic log. It runs
// inside a deferred recover, so it must not itself panic: a ResponseWriter
// whose RemoteAddr panics is exactly the writer most likely to land here, and
// a second panic escaping the recover would be fatal.
func remoteString(w dns.ResponseWriter) (addr string) {
	if w == nil {
		return "unknown"
	}
	defer func() {
		if recover() != nil {
			addr = "unknown"
		}
	}()
	if remote := w.RemoteAddr(); remote != nil {
		return remote.String()
	}
	return "unknown"
}

func (s *Server) Serve(ctx context.Context) error {
	if len(s.opts.UDPBinds)+len(s.opts.TCPBinds) == 0 {
		return errors.New("no DNS listen addresses configured")
	}
	var servers []*dns.Server
	for _, addr := range s.opts.UDPBinds {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			closeServers(servers)
			return fmt.Errorf("listen UDP %s: %w", addr, err)
		}
		servers = append(servers, newUDPServer(pc, dns.HandlerFunc(s.serve)))
	}
	for _, addr := range s.opts.TCPBinds {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			closeServers(servers)
			return fmt.Errorf("listen TCP %s: %w", addr, err)
		}
		// Cap concurrent TCP connections. The library bounds reads, idle time
		// and queries per connection, but not how many connections exist: each
		// idle one holds an fd and a goroutine until it times out, so a remote
		// client can exhaust the fd limit and stop TCP service entirely. A
		// listener that blocks in Accept past the cap sheds the excess instead.
		servers = append(servers, &dns.Server{
			Listener: netutil.LimitListener(listener, maxTCPConnections),
			Handler:  dns.HandlerFunc(s.serve),
		})
	}

	errCh := make(chan error, len(servers))
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func(srv *dns.Server) {
			defer wg.Done()
			if err := srv.ActivateAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
				errCh <- err
			}
		}(srv)
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
	}
	closeServers(servers)
	wg.Wait()
	if serveErr != nil {
		return fmt.Errorf("DNS server stopped: %w", serveErr)
	}
	return nil
}

// newUDPServer sizes the read buffer to the same payload size advertised to
// clients. The miekg/dns default is 512 bytes, which silently truncates larger
// EDNS0 queries and answers them with FORMERR.
func newUDPServer(pc net.PacketConn, handler dns.Handler) *dns.Server {
	return &dns.Server{PacketConn: pc, Handler: handler, UDPSize: ednsUDPSize}
}

func closeServers(servers []*dns.Server) {
	for _, srv := range servers {
		// Shutdown first, and only force-close what it did not handle. It waits
		// for in-flight handlers and then closes the socket, so a computed
		// answer still reaches its client. Closing the socket first — which this
		// did — throws away every reply in flight: at SIGTERM a UDP handler
		// logged "use of closed network connection" and the client received
		// nothing, while the identical TCP query got its reply because closing a
		// Listener does not close accepted connections.
		//
		// Shutdown reports "server not started" for a listener that never
		// activated, including one cancelled during startup; that is what the
		// force-close covers.
		if err := srv.Shutdown(); err == nil {
			continue
		}
		if srv.PacketConn != nil {
			_ = srv.PacketConn.Close()
		}
		if srv.Listener != nil {
			_ = srv.Listener.Close()
		}
	}
}

// strippedToNothing reports whether msg carried answer records before the
// sanitizer ran. Combined with emptySuccess it marks a reply whose every record
// the sanitizer removed — junk the upstream should not have sent, not a NODATA.
func strippedToNothing(msg *dns.Msg) bool {
	return msg != nil && len(msg.Answer) > 0
}

// emptySuccess reports whether msg is a NOERROR with no records left.
func emptySuccess(msg *dns.Msg) bool {
	return msg != nil && msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0
}

// terminalName returns the last name a CNAME chain reaches, or qname when the
// chain is empty. It is the name the reply made a statement about.
func terminalName(qname string, chain []string) string {
	if len(chain) == 0 {
		return qname
	}
	return chain[len(chain)-1]
}

// signerAtLeastAsDeep reports whether a signer zone covers name *and* is at
// least as deep as soaZone.
//
// Depth is what distinguishes the two cases the rule has to tell apart. A signer
// deeper than the SOA zone answered for the name itself, so the SOA is an
// ancestor's and proves nothing. A signer shallower than it only proves the
// alias — a chain crossing into a delegated child arrives signed by the parent —
// and the child's SOA is still the statement about the terminal.
func signerAtLeastAsDeep(zones map[zoneKey]struct{}, name, soaZone string) bool {
	for key := range zones {
		if withinZone(name, key.name) && len(key.name) >= len(soaZone) {
			return true
		}
	}
	return false
}
