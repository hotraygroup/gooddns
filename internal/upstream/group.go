package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Group struct {
	addrs    []string
	timeout  time.Duration
	udp, tcp dns.Client

	// decisive, when set, must additionally accept a reply before it settles
	// the intra-group race. The default check knows only DNS structure; a
	// caller with an answer-selection policy needs more. Without it, one
	// configured upstream that returns an answer the policy will reject can
	// cancel a peer holding the answer the policy wants, and the client ends
	// up with the other group's result.
	decisive func(*dns.Msg) bool
}

// SetDecisive installs a predicate that must accept a reply before it ends the
// intra-group race. A nil or non-accepting verdict only keeps the reply as a
// candidate; it never discards it.
//
// Call this during construction, before any Query. The field is read without a
// lock on the query path, which is safe under the happens-before edge of
// "construct, then start serving" but not if it is changed while queries run.
//
// The predicate sees the raw reply, before the server sanitizes it. That is
// sound for an address predicate because sanitizing only removes records: if
// every address in the raw reply is acceptable, every address that survives is
// too. A predicate must therefore never rely on a record being removed.
func (g *Group) SetDecisive(fn func(*dns.Msg) bool) { g.decisive = fn }

func NewGroup(addrs []string, timeout time.Duration) *Group {
	normalized := make([]string, len(addrs))
	for i, a := range addrs {
		if _, _, e := net.SplitHostPort(a); e != nil {
			a = net.JoinHostPort(a, "53")
		}
		normalized[i] = a
	}
	return &Group{addrs: normalized, timeout: timeout, udp: dns.Client{Net: "udp", Timeout: timeout}, tcp: dns.Client{Net: "tcp", Timeout: timeout}}
}

type result struct {
	msg *dns.Msg
	err error
}

func (g *Group) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	return g.QueryWith(ctx, msg, nil)
}

// QueryWith is Query with a per-call decisive predicate. It overrides the one
// installed by SetDecisive, which lets a caller classify each reply with state
// that changes per query — the route-table snapshot, for instance — instead of
// whatever was current when the group was built.
func (g *Group) QueryWith(ctx context.Context, msg *dns.Msg, decisive func(*dns.Msg) bool) (*dns.Msg, error) {
	if len(g.addrs) == 0 {
		return nil, errors.New("no upstreams configured")
	}
	accepts := g.acceptable
	if decisive != nil {
		accepts = decisive
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result, len(g.addrs))
	for _, addr := range g.addrs {
		go func(a string) {
			// A panic here must not terminate the process: it runs on a
			// goroutine no caller can recover. Report it as this upstream's
			// failure instead. The send must happen on every path — Query
			// receives len(g.addrs) results, so a goroutine that returns
			// without sending would hang the caller.
			//
			// No test covers the panic branch: the reachable panic sites are
			// inside dns.Client and crypto/rand, which a test cannot inject.
			// TestQueryNeverHangsOnCancelledContext covers the send path.
			var r *dns.Msg
			var e error
			defer func() {
				if panicValue := recover(); panicValue != nil {
					e = fmt.Errorf("upstream %s panicked: %v", a, panicValue)
					r = nil
				}
				if ctx.Err() != nil {
					return
				}
				select {
				case ch <- result{msg: r, err: e}:
				case <-ctx.Done():
				}
			}()
			m := msg.Copy()
			// Do not forward the client's transaction ID: doing so would leave
			// only the ephemeral source port to defend against off-path
			// forged replies. validateResponse checks the random ID.
			m.Id = dns.Id()
			r, e = g.queryOne(ctx, a, m)
		}(addr)
	}
	errs := make([]error, 0, len(g.addrs))
	var fallback *dns.Msg
	// graceCh bounds how long a negative reply waits for a peer that might
	// still deliver records. Without it every NXDOMAIN and NODATA would wait
	// out the whole per-upstream budget; without any wait, a fast negative
	// would cancel a peer that is a few milliseconds behind. Start the timer
	// when the first non-settling reply arrives, so a slow group is not given
	// a budget it never used.
	var graceCh <-chan time.Time
	for range g.addrs {
		select {
		case <-ctx.Done():
			if fallback != nil {
				return fallback, nil
			}
			return nil, ctx.Err()
		case <-graceCh:
			// The grace period expired: keep the best reply seen so far.
			return fallback, nil
		case r := <-ch:
			if r.err != nil {
				errs = append(errs, r.err)
				continue
			}
			// A reply carrying an answer settles the race: no peer can do
			// better, so cancel the rest and return without waiting at all.
			if answered(r.msg, msg) && accepts(r.msg) {
				cancel()
				return r.msg, nil
			}
			// A negative or empty reply is a valid result but not the best one.
			// Keep it and give the other addresses a short window: one stale
			// negative cache entry, or one empty NOERROR, must not override a
			// peer that is about to deliver the real answer. Ranking so a
			// better negative replaces a worse one (NOERROR/NXDOMAIN over
			// REFUSED over SERVFAIL) decides what is returned.
			//
			// A reply that answered the question but failed the caller's
			// policy (a mixed China/foreign answer, say) is not a negative: it
			// carries records, and the peer that may satisfy the policy is
			// worth the full budget. Only a genuinely negative reply takes the
			// short window.
			if answered(r.msg, msg) && !accepts(r.msg) {
				// Policy-rejected, not negative: keep it as a candidate but do
				// not start the short window. The peer that could satisfy the
				// policy deserves the full budget, so a window a preceding
				// negative opened is closed here too.
				if replyRank(r.msg, msg) > replyRank(fallback, msg) {
					fallback = r.msg
				}
				graceCh = nil
				continue
			}
			// Any other deliverable record closes the window as well: the peer
			// that could still satisfy the policy must not be cut short just
			// because an earlier negative started the timer.
			if deliverableRecord(r.msg, msg) && graceCh != nil {
				graceCh = nil
			}
			if replyRank(r.msg, msg) > replyRank(fallback, msg) {
				fallback = r.msg
			}
			// Only a reply that says something about the name starts the short
			// window, and never while a record-bearing answer is already in
			// hand: that answer may be the one the policy wants, so a negative
			// arriving after it must not cut the peer short.
			// The window is for negative answers. A reply the ranking treats as
			// garbage says nothing about the name, so it must not start it —
			// otherwise the timer hands that reply the win over a peer that is
			// about to deliver a real address.
			if graceCh == nil && usableResponse(r.msg) && structurallyValid(r.msg, msg) &&
				replyRank(r.msg, msg) > 0 && !deliverableRecord(fallback, msg) {
				graceCh = time.After(negativeGrace(g.timeout))
			}
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.Join(errs...)
}

// negativeGrace bounds how long a negative reply waits for a peer that might
// still deliver records. It trades latency against correctness: a fixed cutoff
// that is too short discards a healthy upstream that is merely slow, and one
// that is too long makes every NXDOMAIN wait.
//
// Half the per-upstream budget is the split point: a peer that has not replied
// in that time is as likely to be broken as slow, while a peer answering inside
// it — including a congested international upstream or one recovering from a
// lost UDP packet — still wins. The ceiling keeps a generous upstream-timeout
// from turning a missing name into a multi-second wait.
const (
	negativeGraceCeiling = time.Second
	negativeGraceDivisor = 2
)

func negativeGrace(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return negativeGraceCeiling
	}
	grace := timeout / negativeGraceDivisor
	if grace > negativeGraceCeiling {
		grace = negativeGraceCeiling
	}
	return grace
}

// acceptable applies the caller's policy predicate when one is installed.
func (g *Group) acceptable(msg *dns.Msg) bool {
	return g.decisive == nil || g.decisive(msg)
}

// answered reports whether msg settles the race: a successful, untruncated
// response carrying at least one record that actually answers the question.
//
// Counting any record is not enough. A broken or hostile upstream can attach a
// single record — for another owner, in another class, of a type nobody asked
// for, or an orphaned signature — and win the race against a peer that is about
// to deliver the real answer. That is the exact failure the race logic exists to
// prevent, so the check is per-record: the owner must be the qname or a name
// reachable through its CNAME chain, the class must match, and the type must be
// the one requested (CNAME always counts, ANY accepts any type, and RRSIG is
// data only for an RRSIG query).
//
// The RCODE check matters as much as the records. An NXDOMAIN may legally carry
// a CNAME chain in its Answer (RFC 2308 §2.1), so records alone would let a
// negative settle the race against a peer holding the name's real address.
func answered(msg, req *dns.Msg) bool {
	if !usableResponse(msg) || msg.Rcode != dns.RcodeSuccess || msg.Truncated {
		return false
	}
	if len(msg.Answer) == 0 || len(req.Question) != 1 {
		return false
	}
	question := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(question.Name))
	// A structurally invalid chain is discarded by the server's sanitizer
	// whatever it contains, so settling on it would cancel the peer that has a
	// usable answer and leave the client with SERVFAIL or a bare CNAME.
	if !discardableCNAMEChain(msg, qname, question.Qclass) {
		// Only the conditions that make the sanitizer discard the whole answer
		// disqualify a reply from settling. A CNAME owner carrying other data
		// has that one record dropped and the chain kept, so the reply is still
		// a usable answer.
		return false
	}
	owners := answeringOwners(msg, qname, question.Qclass)
	cnameOwners := cnameOwnerSet(msg, question.Qclass)
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Class != question.Qclass && question.Qclass != dns.ClassANY {
			// QCLASS=ANY is a wildcard (RFC 1035 §3.2.5): an upstream answers
			// it with ordinary IN records.
			continue
		}
		if _, ok := owners[strings.ToLower(hdr.Name)]; !ok {
			continue
		}
		// A CNAME owner cannot carry other data (RFC 1034 §3.6.2), and the
		// sanitizer drops it. Settling on such a reply would leave the client
		// with a CNAME and no address.
		if _, hasCNAME := cnameOwners[strings.ToLower(hdr.Name)]; hasCNAME {
			// The signature RRset is the answer to an RRSIG query, and the
			// sanitizer keeps it even at a CNAME owner. Nothing else does.
			if _, isCNAME := rr.(*dns.CNAME); !isCNAME && question.Qtype != dns.TypeRRSIG {
				continue
			}
		}
		if _, isCNAME := rr.(*dns.CNAME); isCNAME {
			// A CNAME is an answer only when the client asked for one. For an
			// address query it is the same empty result as NODATA at that
			// type, and the rest of the pipeline rates it that way: settling
			// on it would cancel a peer that is about to deliver the address.
			if question.Qtype == dns.TypeCNAME || question.Qtype == dns.TypeANY {
				return true
			}
			continue
		}
		switch {
		case question.Qtype == dns.TypeANY:
			// ANY asked for whatever is here; a signature alone is not an answer.
			if _, isSig := rr.(*dns.RRSIG); !isSig {
				return true
			}
		case question.Qtype == dns.TypeRRSIG:
			// The signature RRset is the requested data.
			if _, isSig := rr.(*dns.RRSIG); isSig {
				return true
			}
		case hdr.Rrtype == question.Qtype:
			// An unspecified address is not an answer: the policy filters it
			// out of the address set, so a reply carrying only 0.0.0.0 must not
			// settle a race against a peer that has a real address.
			if a, isA := rr.(*dns.A); isA && a.A.IsUnspecified() {
				continue
			}
			return true
		}
	}
	return false
}

// cnameOwnerSet returns the owners that hold a CNAME of this class. A CNAME
// owner cannot carry other data, and the sanitizer drops it, so any record at
// one of these names must not count as an answer.
func cnameOwnerSet(msg *dns.Msg, qclass uint16) map[string]struct{} {
	owners := make(map[string]struct{})
	for _, rr := range msg.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok || (cname.Hdr.Class != qclass && qclass != dns.ClassANY) {
			continue
		}
		owners[strings.ToLower(cname.Hdr.Name)] = struct{}{}
	}
	return owners
}

// deliverableRecord reports whether msg delivers a record the client asked
// for: one the sanitizer keeps and the selector can use. It is stricter than a
// record count — a CNAME-only or 0.0.0.0 answer for an A query delivers no
// address — and looser than `answered`, which also refuses to settle on a
// CNAME owner that carries other data even though the sanitizer keeps the rest
// of that chain.
func deliverableRecord(msg, req *dns.Msg) bool {
	if msg == nil || msg.Rcode != dns.RcodeSuccess || msg.Truncated {
		return false
	}
	if len(msg.Answer) == 0 || len(req.Question) != 1 {
		return false
	}
	question := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(question.Name))
	if !discardableCNAMEChain(msg, qname, question.Qclass) {
		return false
	}
	owners := answeringOwners(msg, qname, question.Qclass)
	cnameOwners := cnameOwnerSet(msg, question.Qclass)
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Class != question.Qclass && question.Qclass != dns.ClassANY {
			continue
		}
		if _, ok := owners[strings.ToLower(hdr.Name)]; !ok {
			continue
		}
		// A CNAME owner cannot carry other data, and the sanitizer drops it —
		// except for the requested type, which for an RRSIG query is the
		// signature RRset the sanitizer keeps even at a CNAME owner.
		if _, hasCNAME := cnameOwners[strings.ToLower(hdr.Name)]; hasCNAME {
			// The signature RRset is the answer to an RRSIG query, and the
			// sanitizer keeps it even at a CNAME owner. Nothing else does.
			if _, isCNAME := rr.(*dns.CNAME); !isCNAME && question.Qtype != dns.TypeRRSIG {
				continue
			}
		}
		// The record must be of the type the client asked for. A CNAME leads
		// to the answer, so it counts only when a CNAME was requested (or ANY);
		// an unspecified address is not a destination. Everything else is
		// compared to the question, which keeps this correct for every qtype
		// without enumerating them.
		if _, isCNAME := rr.(*dns.CNAME); isCNAME {
			if question.Qtype == dns.TypeCNAME || question.Qtype == dns.TypeANY {
				return true
			}
			continue
		}
		if _, isSig := rr.(*dns.RRSIG); isSig {
			// A signature is the requested data only for an RRSIG query. For
			// ANY it is one of the things present, but a reply carrying nothing
			// else is not an answer — the same rule `answered` applies.
			if question.Qtype == dns.TypeRRSIG {
				return true
			}
			continue
		}
		if a, isA := rr.(*dns.A); isA && a.A.IsUnspecified() {
			continue
		}
		if question.Qtype == dns.TypeANY || hdr.Rrtype == question.Qtype {
			return true
		}
	}
	return false
}

// structurallyValid reports whether msg is a reply the server can use at all:
// it must be a response to this question whose CNAME structure survives
// sanitizing. This is the same test `answered` applies before letting a reply
// settle, reused for the fallback ranking.
func structurallyValid(msg, req *dns.Msg) bool {
	if msg == nil || !msg.Response || len(req.Question) != 1 {
		return false
	}
	question := req.Question[0]
	return discardableCNAMEChain(msg, strings.ToLower(dns.Fqdn(question.Name)), question.Qclass)
}

// discardableCNAMEChain reports only the conditions under which the server
// throws the whole answer away: an owner claiming two targets, or a loop. The
// stricter rule — a CNAME owner carrying other data — makes sanitizeAResponse
// drop that one record and keep the rest of the chain, so a reply like that is
// still usable and must not be ranked alongside a protocol failure.
func discardableCNAMEChain(msg *dns.Msg, qname string, qclass uint16) bool {
	targets := make(map[string]string)
	for _, rr := range msg.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok || (cname.Hdr.Class != qclass && qclass != dns.ClassANY) {
			continue
		}
		owner := strings.ToLower(cname.Hdr.Name)
		if previous, exists := targets[owner]; exists && previous != target2(cname) {
			return false
		}
		targets[owner] = target2(cname)
	}
	seen := map[string]struct{}{qname: {}}
	for name := qname; ; {
		target, ok := targets[name]
		if !ok {
			return true
		}
		if _, duplicate := seen[target]; duplicate {
			return false
		}
		seen[target] = struct{}{}
		name = target
	}
}

func target2(cname *dns.CNAME) string { return strings.ToLower(cname.Target) }

// validCNAMEChain reports whether the answer's CNAME structure is one the
// server's sanitizer would keep: no owner claims two different targets, no
// loop, and no other record at a CNAME owner (RFC 1034 §3.6.2 — a CNAME owner
// cannot carry other data). The sanitizer drops an entire answer on a
// conflicting or looping chain, so a peer settling on one would win the race
// only to have its answer discarded.
func validCNAMEChain(msg *dns.Msg, qname string, qclass uint16) bool {
	targets := make(map[string]string)
	hasData := make(map[string]bool)
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Class != qclass && qclass != dns.ClassANY {
			continue
		}
		owner := strings.ToLower(hdr.Name)
		if cname, isCNAME := rr.(*dns.CNAME); isCNAME {
			target := strings.ToLower(cname.Target)
			if previous, exists := targets[owner]; exists && previous != target {
				return false // conflicting targets for one owner
			}
			targets[owner] = target
			continue
		}
		if _, isSig := rr.(*dns.RRSIG); !isSig {
			hasData[owner] = true
		}
	}
	// Walk the chain from the qname: a loop or a name that carries both a
	// CNAME and other data is malformed.
	seen := map[string]struct{}{qname: {}}
	for name := qname; ; {
		target, ok := targets[name]
		if !ok {
			return true
		}
		if hasData[name] {
			return false // CNAME owner carrying other data
		}
		if _, duplicate := seen[target]; duplicate {
			return false // loop
		}
		seen[target] = struct{}{}
		name = target
	}
}

// answeringOwners returns the names whose records answer this question: the
// qname plus every name reachable from it through CNAMEs in the answer.
//
// The CNAMEs are indexed by owner once, then the chain is walked from the qname.
// Rescanning the answer per discovered name would be quadratic in the number of
// records — a hostile answer with thousands of CNAMEs would spend milliseconds
// here for every reply, on a path that runs before the race can be settled.
func answeringOwners(msg *dns.Msg, qname string, qclass uint16) map[string]struct{} {
	targets := make(map[string]string, len(msg.Answer))
	for _, rr := range msg.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok || (cname.Hdr.Class != qclass && qclass != dns.ClassANY) {
			continue
		}
		owner := strings.ToLower(cname.Hdr.Name)
		// A conflicting duplicate makes the chain ambiguous; keep the first and
		// let the answer filter deal with the rest.
		if _, exists := targets[owner]; !exists {
			targets[owner] = strings.ToLower(cname.Target)
		}
	}
	owners := map[string]struct{}{qname: {}}
	for name := qname; ; {
		target, ok := targets[name]
		if !ok {
			break
		}
		if _, seen := owners[target]; seen {
			// A loop: stop rather than walk forever.
			break
		}
		owners[target] = struct{}{}
		name = target
	}
	return owners
}

// replyRank orders non-settling replies so the best one is kept while the
// remaining addresses finish. The order follows what the resolver can act on:
//
//	NODATA       the name exists, this type does not       (most specific)
//	NXDOMAIN     the name does not exist
//	truncated    incomplete, but the client can retry over TCP
//	REFUSED etc. this upstream will not answer
//	SERVFAIL     this upstream tried and failed           (least specific)
//
// NODATA outranks NXDOMAIN because it says something narrower: the name may
// still have other record types. A truncated reply outranks a plain refusal
// because TC tells the client to retry rather than giving up.
func replyRank(msg, req *dns.Msg) int {
	if msg == nil {
		return -1
	}
	// A message the sanitizer will discard is not a negative answer. Ranking it
	// as NODATA would let a broken or hostile peer beat a valid NXDOMAIN from
	// another peer in the same group, and the server would then turn the whole
	// exchange into SERVFAIL.
	if !structurallyValid(msg, req) {
		return 0
	}
	// A reply that actually answers the question outranks every negative:
	// another peer may still improve on it, but nothing else in hand is closer
	// to an answer. This is what keeps a NODATA from displacing a
	// policy-rejected answer the selector would have used when the other group
	// is unavailable.
	//
	// A reply that delivers an address for this question outranks everything.
	// `deliverableRecord` is the test, not a record count and not `answered`:
	// it must be a record the sanitizer keeps and the selector can use, so a
	// CNAME-only or 0.0.0.0 answer for an A query does not qualify while a
	// CNAME owner carrying an extra record still does.
	if deliverableRecord(msg, req) {
		return 6
	}
	if msg.Truncated {
		// Truncation means records may have been cut, so the RCODE says less
		// than an untruncated reply's. Both truncation tiers still outrank a
		// refusal, because TC tells the client to retry.
		if msg.Rcode == dns.RcodeSuccess {
			return 3
		}
		return 2
	}
	// A NOERROR with no matching record is not NODATA: it may be a reply that
	// never answered this question, or an unsolicited record the sanitizer
	// drops. Rank it with the protocol failures so it cannot displace another
	// peer's NXDOMAIN.
	if msg.Rcode == dns.RcodeSuccess && len(msg.Answer) > 0 {
		return 0
	}
	switch msg.Rcode {
	case dns.RcodeSuccess:
		return 5
	case dns.RcodeNameError:
		return 4
	case dns.RcodeServerFailure:
		return 0
	default:
		return 1
	}
}

// usableResponse rejects protocol-level failures so a broken or hostile
// upstream that answers immediately cannot win the race and cancel healthy
// peers. NXDOMAIN and NODATA are valid answers and remain usable.
func usableResponse(msg *dns.Msg) bool {
	if msg == nil || !msg.Response {
		return false
	}
	// Only NOERROR and NXDOMAIN are statements about the name. Every other
	// rcode — the four classic failures and the extended ones (BADVERS,
	// NOTAUTH, YXDOMAIN, …) — describes a problem reaching an answer, so it
	// must not settle a race nor start the negative grace.
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return true
	}
	return false
}

// validateResponse enforces the DNS transaction contract that the miekg/dns
// client does not check: the reply must be a response to this exact question.
// Without this, a compromised upstream can place an answer for another name
// into the client's cache.
func validateResponse(req, resp *dns.Msg) error {
	if resp == nil {
		return errors.New("empty response")
	}
	if !resp.Response {
		return errors.New("reply does not have the QR bit set")
	}
	if resp.Opcode != req.Opcode {
		return fmt.Errorf("reply opcode %d does not match query opcode %d", resp.Opcode, req.Opcode)
	}
	if resp.Id != req.Id {
		return fmt.Errorf("reply id %d does not match query id %d", resp.Id, req.Id)
	}
	if len(req.Question) != 1 {
		return errors.New("query does not have exactly one question")
	}
	if len(resp.Question) != 1 {
		return fmt.Errorf("reply has %d questions", len(resp.Question))
	}
	want, got := req.Question[0], resp.Question[0]
	if !strings.EqualFold(want.Name, got.Name) || want.Qtype != got.Qtype || want.Qclass != got.Qclass {
		return fmt.Errorf("reply question %s/%d/%d does not match query %s/%d/%d",
			got.Name, got.Qtype, got.Qclass, want.Name, want.Qtype, want.Qclass)
	}
	return nil
}
func (g *Group) queryOne(ctx context.Context, addr string, msg *dns.Msg) (*dns.Msg, error) {
	// One budget covers the UDP attempt and the TCP retry, so the total never
	// exceeds the configured per-upstream timeout even when the caller has no
	// deadline of its own. The UDP attempt gets two thirds; the rest is
	// reserved for TCP, otherwise a UDP timeout would leave the fallback with
	// an expired context and a TCP-only upstream would look failed.
	attemptCtx, cancelAttempt := ctx, context.CancelFunc(func() {})
	if g.timeout > 0 {
		attemptCtx, cancelAttempt = context.WithTimeout(ctx, g.timeout)
	}
	defer cancelAttempt()

	udpCtx, cancelUDP := attemptCtx, context.CancelFunc(func() {})
	if g.timeout > 0 {
		udpCtx, cancelUDP = context.WithTimeout(attemptCtx, g.timeout*2/3)
	}
	r, _, e := g.udp.ExchangeContext(udpCtx, msg, addr)
	cancelUDP()
	if e != nil {
		return g.tcpQuery(attemptCtx, msg, addr, e)
	}
	if e := validateResponse(msg, r); e != nil {
		// A spoofed or broken UDP reply must not deny the query when the
		// upstream can still answer over TCP.
		return g.tcpQuery(attemptCtx, msg, addr, e)
	}
	if r.Truncated {
		return g.tcpQuery(attemptCtx, msg, addr, nil)
	}
	return r, nil
}
func (g *Group) tcpQuery(ctx context.Context, msg *dns.Msg, addr string, prior error) (*dns.Msg, error) {
	r, _, e := g.tcp.ExchangeContext(ctx, msg.Copy(), addr)
	if e != nil {
		if prior != nil {
			return nil, fmt.Errorf("udp: %v; tcp: %w", prior, e)
		}
		return nil, e
	}
	if e := validateResponse(msg, r); e != nil {
		return nil, e
	}
	return r, nil
}
