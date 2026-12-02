package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"gooddns/internal/ipv6"
)

// Member is one upstream server and the policy applied to its replies.
type Member struct {
	Addr string
	// DropIPv6 marks a server that must not provide IPv6 endpoints: it is not
	// asked AAAA questions at all, and its other replies have their AAAA records
	// and SVCB/HTTPS ipv6hint values removed before they enter the race.
	DropIPv6 bool
}

type Group struct {
	members  []Member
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

// DropsAllAAAA reports whether every configured member in g carries DropIPv6.
// A nil or empty group returns false so unconfigured/broken test servers return
// SERVFAIL rather than a synthesized NODATA.
func (g *Group) DropsAllAAAA() bool {
	if g == nil || len(g.members) == 0 {
		return false
	}
	for _, m := range g.members {
		if !m.DropIPv6 {
			return false
		}
	}
	return true
}

// SetDecisive installs a predicate that must accept a reply before it ends the
// intra-group race. A nil or non-accepting verdict only keeps the reply as a
// candidate; it never discards it.
//
// Call this during construction, before any Query. The field is read without a
// lock on the query path, which is safe under the happens-before edge of
// "construct, then start serving" but not if it is changed while queries run.
//
// The predicate sees the reply as the race will rank it: after the drop-ipv6
// filter has run for a marked member, but before the server sanitizes it. Both
// transformations only remove records, so a verdict of "every address here is
// acceptable" stays true for whatever survives them. A predicate must not rely
// on a record being present that either step would remove.
// ednsBufferSize is the UDP receive buffer, and must agree with the payload size
// server.upstreamRequest advertises in the forwarded query. A reply larger than
// the buffer cannot be unpacked, so the two values are one decision expressed in
// two packages.
const ednsBufferSize = 4096

// EDNSBufferSize reports the UDP receive buffer size. Exported so a caller can
// assert it against the payload size it advertises: the two must agree, and they
// live in different packages.
func EDNSBufferSize() int { return ednsBufferSize }

func (g *Group) SetDecisive(fn func(*dns.Msg) bool) { g.decisive = fn }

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
	// Normalize each address exactly as the string-only constructor always did:
	// a bare host or IP has no port, so give it the DNS default. DropIPv6
	// travels with the member; a policy lost in normalization would silently
	// restore the endpoints it marks away.
	normalized := make([]Member, len(members))
	for i, m := range members {
		if _, _, e := net.SplitHostPort(m.Addr); e != nil {
			m.Addr = net.JoinHostPort(m.Addr, "53")
		}
		normalized[i] = m
	}
	return &Group{members: normalized, timeout: timeout, udp: dns.Client{Net: "udp", Timeout: timeout, UDPSize: ednsBufferSize}, tcp: dns.Client{Net: "tcp", Timeout: timeout}}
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
	accepts := g.acceptable
	if decisive != nil {
		accepts = decisive
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result, len(eligible))
	for _, member := range eligible {
		go func(member Member) {
			// A panic here must not terminate the process: it runs on a
			// goroutine no caller can recover. Report it as this upstream's
			// failure instead. The send must happen on every path — Query
			// receives len(eligible) results, so a goroutine that returns
			// without sending would hang the caller.
			//
			// No test covers the panic branch: the reachable panic sites are
			// inside dns.Client and crypto/rand, which a test cannot inject.
			// TestQueryNeverHangsOnCancelledContext covers the send path.
			var r *dns.Msg
			var e error
			defer func() {
				if panicValue := recover(); panicValue != nil {
					e = fmt.Errorf("upstream %s panicked: %v", member.Addr, panicValue)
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
			r, e = g.queryOne(ctx, member.Addr, m)
			// A marked server's reply is filtered before classify sees it, so an
			// answer emptied by the filter is ranked as the NODATA it now is
			// rather than as the record-bearing reply it was. A class-IN A query
			// is exempt: an A answer holds no IPv6 endpoints, and rewriting an
			// empty one would turn the server's own NOERROR into a fabricated
			// negative.
			//
			// filterMarkedReply states the emptied reply as NODATA only when the
			// client could have used what was removed. Synthesizing unconditionally
			// would promote junk — an AAAA the question never asked for, at an
			// owner its chain never reaches — into a negative that opens the grace
			// window and cancels a peer holding the real answer.
			if e == nil && member.DropIPv6 && !questionIsA(msg) {
				r = filterMarkedReply(r, msg)
			}
		}(member)
	}
	errs := make([]error, 0, len(eligible))
	var fallback *dns.Msg
	// graceCh bounds how long a negative reply waits for a peer that might
	// still deliver records. Without it every NXDOMAIN and NODATA would wait
	// out the whole per-upstream budget; without any wait, a fast negative
	// would cancel a peer that is a few milliseconds behind. Start the timer
	// when the first non-settling reply arrives, so a slow group is not given
	// a budget it never used.
	var graceCh <-chan time.Time
	for range eligible {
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
			// Every decision below derives from one classification, so the
			// settle rule, the ranking and the grace cannot disagree.
			switch classify(r.msg, msg) {
			case kindDeliverable:
				if accepts(r.msg) {
					// The policy is satisfied: no peer can do better.
					cancel()
					return r.msg, nil
				}

				// A record-bearing answer the policy rejected. Keep it as a
				// candidate and let the peers that might satisfy the policy
				// use the full budget — a window an earlier negative opened
				// must not close on them.
				if replyRank(r.msg, msg) > replyRank(fallback, msg) {
					fallback = r.msg
				}
				graceCh = nil

			case kindNODATA, kindNXDOMAIN, kindTruncated:
				// A real statement about the name, but not the best one. Keep
				// the best so far and give the remaining peers a short window
				// — unless a policy-satisfying answer is already waiting on
				// them, which the caller's predicate can see.
				if replyRank(r.msg, msg) > replyRank(fallback, msg) {
					fallback = r.msg
				}
				if graceCh == nil && classify(fallback, msg) != kindDeliverable {
					graceCh = time.After(negativeGrace(g.timeout))
				}

			case kindGarbage, kindUnusable:
				// Says nothing about the name. Rank it (a protocol failure
				// outranks a NOERROR whose records all fail) but never let it
				// start the window: doing so would hand it the win over a peer
				// about to deliver a real record.
				if replyRank(r.msg, msg) > replyRank(fallback, msg) {
					fallback = r.msg
				}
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

// kind is what a reply is, from the race's point of view. Every decision the
// race makes — settle, rank, open or close the grace — derives from this one
// classification, so the three rules cannot drift apart. Fifteen review rounds
// produced six defects by computing "has a record", "is an answer" and "is a
// negative" independently and letting them disagree.
type kind int

const (
	// kindUnusable: not a reply, a protocol failure, or a structure the
	// sanitizer discards whole. It says nothing and is only a last resort.
	kindUnusable kind = iota
	// kindGarbage: a NOERROR whose records all fail to answer the question —
	// another owner, another class, a dropped type, an unspecified address.
	// The sanitizer removes them, so the client would see an empty answer.
	kindGarbage
	// kindTruncated: incomplete, but TC tells the client to retry over TCP.
	kindTruncated
	// kindNXDOMAIN: the name does not exist.
	kindNXDOMAIN
	// kindNODATA: the name exists, this type does not.
	kindNODATA
	// kindDeliverable: a record the client asked for, which the sanitizer
	// keeps and the selector can use.
	kindDeliverable
)

func (k kind) String() string {
	switch k {
	case kindUnusable:
		return "unusable"
	case kindGarbage:
		return "garbage"
	case kindTruncated:
		return "truncated"
	case kindNXDOMAIN:
		return "nxdomain"
	case kindNODATA:
		return "nodata"
	case kindDeliverable:
		return "deliverable"
	}
	return "unknown"
}

// classify decides what msg is. It is the only place these rules live.
//
// A reply is ranked by what the client can act on, not by having records:
//
//	deliverable  a record of the requested type, at a reachable owner, of the
//	             question's class, the sanitizer keeps — and if the question is
//	             A, not the unspecified address
//	NODATA       a NOERROR with no records at all
//	NXDOMAIN     the name does not exist (a CNAME chain may ride along)
//	truncated    TC set and the rcode is success or NXDOMAIN
//	garbage      a NOERROR whose records all fail the deliverable test
//	unusable     a protocol failure or a reply the sanitizer discards whole
func classify(msg, req *dns.Msg) kind {
	if msg == nil || !msg.Response || len(req.Question) != 1 {
		return kindUnusable
	}
	// A reply to a QUERY must be a QUERY response. An upstream that answers
	// with another opcode is confused or hostile, and its answer must not win
	// a race. validateResponse checks this before the reply reaches us; the
	// classification repeats it so the rule holds for any caller.
	if msg.Opcode != dns.OpcodeQuery {
		return kindUnusable
	}
	question := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(question.Name))
	// Conflicting CNAME targets or a loop make the sanitizer discard the whole
	// answer, whatever it contains.
	if !usableCNAMEChain(msg, qname, question.Qclass) {
		return kindUnusable
	}
	// Only NOERROR and NXDOMAIN describe the name; every other rcode describes
	// a problem reaching an answer.
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return kindUnusable
	}
	if msg.Truncated {
		return kindTruncated
	}
	if msg.Rcode == dns.RcodeNameError {
		// A CNAME chain may legally ride along with NXDOMAIN (RFC 2308 §2.1);
		// that makes it no less a negative.
		return kindNXDOMAIN
	}
	if len(msg.Answer) == 0 {
		return kindNODATA
	}
	if carriesDeliverableRecord(msg, question, qname) {
		return kindDeliverable
	}
	// A reply whose only records are CNAMEs *of the queried name's chain* is
	// the NODATA of the requested type: the chain is real, the name exists,
	// the record does not. It is a statement about the name, so it ranks with
	// NODATA. A CNAME or signature for some other owner, or in another class,
	// is data the sanitizer drops — that is garbage, and ranking it as NODATA
	// would let it beat a genuine NODATA and open the grace.
	if chainOnlyAnswer(msg, question, qname) {
		return kindNODATA
	}
	return kindGarbage
}

// chainOnlyAnswer reports whether every record in the answer describes the
// queried name's CNAME chain — the qname, a name it reaches, and signatures
// over those — with nothing else left over.
func chainOnlyAnswer(msg *dns.Msg, question dns.Question, qname string) bool {
	owners := answeringOwners(msg, qname, question.Qclass)
	sawCNAME := false
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		// A record outside the question's class or owners is data the
		// sanitizer drops; it does not make a real chain unreal. A chain that
		// switches class never reaches here: usableCNAMEChain rejects it
		// before classify calls this, so the records left are all one class.
		if hdr.Class != question.Qclass && question.Qclass != dns.ClassANY {
			continue
		}
		if _, ok := owners[strings.ToLower(hdr.Name)]; !ok {
			continue
		}
		if _, isCNAME := rr.(*dns.CNAME); isCNAME {
			sawCNAME = true
		}
		// Anything else on the chain is either the requested type (handled
		// before this call) or a signature, whose survival the sanitizer
		// decides. The chain is what makes this a statement about the name.
	}
	return sawCNAME
}

// chainClassOf returns the class the CNAME chain from qname lives in, or 0 when
// the answer carries no followable link. It mirrors the server's rule: the
// first link fixes the class and the chain is unusable if a later link differs.
// Callers use it so a record reached through the chain is counted only when the
// sanitizer would keep it.
func chainClassOf(msg *dns.Msg, qname string, qclass uint16) uint16 {
	targets := make(map[string]string)
	classes := make(map[string]uint16)
	conflicts := make(map[string]struct{})
	for _, rr := range msg.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok || (cname.Hdr.Class != qclass && qclass != dns.ClassANY) {
			continue
		}
		owner := strings.ToLower(cname.Hdr.Name)
		target := strings.ToLower(cname.Target)
		if previous, exists := targets[owner]; exists {
			if previous != target || classes[owner] != cname.Hdr.Class {
				conflicts[owner] = struct{}{}
			}
			continue
		}
		targets[owner] = target
		classes[owner] = cname.Hdr.Class
	}
	seen := map[string]struct{}{qname: {}}
	var chainClass uint16
	for name := qname; ; {
		target, ok := targets[name]
		if !ok {
			return chainClass
		}
		// A conflict or a loop makes the sanitizer discard the whole answer, so
		// nothing on the chain is deliverable. Returning 0 here is what keeps
		// this function from reporting a class for a chain that never reaches
		// the client — the server's cnameChain says ok=false in the same cases.
		if _, ambiguous := conflicts[name]; ambiguous {
			return 0
		}
		if chainClass == 0 {
			chainClass = classes[name]
		} else if classes[name] != chainClass {
			return 0
		}
		if _, dup := seen[target]; dup {
			return 0
		}
		seen[target] = struct{}{}
		name = target
	}
}

// carriesDeliverableRecord reports whether the answer holds a record the client
// asked for. A CNAME counts only when a CNAME was requested (or ANY); a
// signature only for an RRSIG query (or ANY, where a signature alone is still
// not an answer); an unspecified address never counts.
func carriesDeliverableRecord(msg *dns.Msg, question dns.Question, qname string) bool {
	owners := answeringOwners(msg, qname, question.Qclass)
	cnameOwners := cnameOwnerSet(msg, question.Qclass)
	chainClass := chainClassOf(msg, qname, question.Qclass)
	// For a DNAME (or ANY) query the sanitizer also keeps a DNAME at an
	// ancestor of the qname, which is the normal answer shape for a query
	// below the DNAME owner. Treat those owners as answering here too.
	if question.Qtype == dns.TypeDNAME || question.Qtype == dns.TypeANY {
		for _, rr := range msg.Answer {
			dname, ok := rr.(*dns.DNAME)
			if !ok {
				continue
			}
			owner := strings.ToLower(dname.Hdr.Name)
			if owner == qname || dns.IsSubDomain(owner, qname) {
				owners[owner] = struct{}{}
			}
		}
	}
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Rrtype == dns.TypeOPT || hdr.Rrtype == dns.TypeTSIG {
			// A pseudo-record carries EDNS or transaction parameters, never
			// answer data, and the sanitizer drops it from Answer.
			continue
		}
		if hdr.Class != question.Qclass && question.Qclass != dns.ClassANY {
			continue
		}
		// A record reached through the chain must share its class; the server
		// sanitizer drops anything else, so counting it here would report a
		// deliverable answer that arrives at the client as nil.
		if chainClass != 0 && hdr.Class != chainClass {
			continue
		}
		if _, ok := owners[strings.ToLower(hdr.Name)]; !ok {
			continue
		}
		// A CNAME owner cannot carry other data (RFC 1034 §3.6.2) and the
		// sanitizer drops it — except for an RRSIG query, whose requested type
		// is the signature RRset the sanitizer keeps wherever it appears.
		if _, hasCNAME := cnameOwners[strings.ToLower(hdr.Name)]; hasCNAME {
			if _, isCNAME := rr.(*dns.CNAME); !isCNAME && question.Qtype != dns.TypeRRSIG {
				continue
			}
		}
		switch record := rr.(type) {
		case *dns.CNAME:
			if question.Qtype == dns.TypeCNAME || question.Qtype == dns.TypeANY {
				return true
			}
		case *dns.RRSIG:
			// The signature RRset is the requested data only for an RRSIG
			// query. For ANY it is one of the things present, but a reply
			// carrying nothing else is not an answer.
			if question.Qtype == dns.TypeRRSIG {
				return true
			}
		case *dns.A:
			if record.A.IsUnspecified() {
				continue
			}
			if question.Qtype == dns.TypeANY || question.Qtype == dns.TypeA {
				return true
			}
		case *dns.DNAME:
			// A DNAME answers a DNAME (or ANY) query, and the passthrough
			// sanitizer keeps it when its owner is on the qname's ancestry —
			// the normal shape for a query below the DNAME owner.
			if question.Qtype != dns.TypeDNAME && question.Qtype != dns.TypeANY {
				continue
			}
			owner := strings.ToLower(record.Hdr.Name)
			if owner == qname || dns.IsSubDomain(owner, qname) {
				return true
			}
		default:
			if question.Qtype == dns.TypeANY || hdr.Rrtype == question.Qtype {
				return true
			}
		}
	}
	return false
}

// answered reports whether msg settles the race: it must be deliverable, carry
// records, and pass the caller's policy.
func answered(msg, req *dns.Msg) bool {
	return classify(msg, req) == kindDeliverable
}

// deliverableRecord reports whether msg carries a record the client asked for.
// Kept as a name for the call sites that ask that question directly.
func deliverableRecord(msg, req *dns.Msg) bool {
	return classify(msg, req) == kindDeliverable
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

// structurallyValid reports whether msg is a reply the server can use at all:
// it must be a response to this question whose CNAME structure survives
// sanitizing. This is the same test `answered` applies before letting a reply
// settle, reused for the fallback ranking.
func structurallyValid(msg, req *dns.Msg) bool {
	if msg == nil || !msg.Response || len(req.Question) != 1 {
		return false
	}
	question := req.Question[0]
	return usableCNAMEChain(msg, strings.ToLower(dns.Fqdn(question.Name)), question.Qclass)
}

// usableCNAMEChain reports whether the server's sanitizer can keep any part of
// the answer: false exactly when it throws the whole thing away — an owner
// claiming two targets, a loop, or a chain that switches class. The stricter
// rule, a CNAME owner carrying other data, makes sanitizeAResponse drop that one
// record and keep the rest of the chain, so a reply like that is still usable
// and must not be ranked alongside a protocol failure.
//
// The old name was `discardableCNAMEChain` and returned true when the chain was
// usable, which read as the opposite of what it meant at every call site.
func usableCNAMEChain(msg *dns.Msg, qname string, qclass uint16) bool {
	targets := make(map[string]string)
	classes := make(map[string]uint16)
	// A conflict is only fatal when the walk from the qname reaches that
	// owner. The server sanitizer keeps a valid answer beside a conflicting
	// CNAME for an unrelated name, so treating every conflict as fatal would
	// rank that answer as unusable and let a peer's negative win.
	conflicts := make(map[string]struct{})
	for _, rr := range msg.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok || (cname.Hdr.Class != qclass && qclass != dns.ClassANY) {
			continue
		}
		owner := strings.ToLower(cname.Hdr.Name)
		if previous, exists := targets[owner]; exists {
			if previous != target2(cname) || classes[owner] != cname.Hdr.Class {
				conflicts[owner] = struct{}{}
			}
			continue
		}
		targets[owner] = target2(cname)
		classes[owner] = cname.Hdr.Class
	}
	// The server rejects a chain that changes class midway, so this predicate
	// must too: reporting such an answer as usable would let it settle a race
	// and then reach the client as nil.
	var chainClass uint16
	seen := map[string]struct{}{qname: {}}
	for name := qname; ; {
		target, ok := targets[name]
		if !ok {
			return true
		}
		if _, ambiguous := conflicts[name]; ambiguous {
			return false
		}
		if chainClass == 0 {
			chainClass = classes[name]
		} else if classes[name] != chainClass {
			return false
		}
		if _, duplicate := seen[target]; duplicate {
			return false
		}
		seen[target] = struct{}{}
		name = target
	}
}

func target2(cname *dns.CNAME) string { return strings.ToLower(cname.Target) }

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

// replyRank orders replies so the best one is kept while the remaining
// addresses finish. It is a projection of classify: one ordering, one place.
//
//	deliverable  6  a record the client asked for
//	NODATA       5  the name exists, this type does not
//	NXDOMAIN     4  the name does not exist
//	truncated    3  incomplete, but the client can retry over TCP
//	             2  truncated with a non-success rcode
//	unusable     1  this upstream will not answer (REFUSED, NOTAUTH, …)
//	garbage      0  a NOERROR whose records all fail the question
//	             0  a protocol failure (SERVFAIL, …)
//
// NODATA outranks NXDOMAIN because it says something narrower. Truncation
// outranks a refusal because TC tells the client to retry. A NOERROR whose
// records all fail is ranked with the failures: it says nothing about the name,
// and the client would otherwise receive an empty answer.
func replyRank(msg, req *dns.Msg) int {
	if msg == nil {
		return -1
	}
	switch classify(msg, req) {
	case kindDeliverable:
		return 6
	case kindNODATA:
		return 5
	case kindNXDOMAIN:
		return 4
	case kindTruncated:
		if msg.Rcode == dns.RcodeSuccess {
			return 3
		}
		return 2
	case kindGarbage:
		return 0
	case kindUnusable:
		if msg != nil && msg.Response && msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
			// A protocol failure is above garbage: it is at least an honest
			// statement that this upstream could not answer.
			if msg.Rcode != dns.RcodeServerFailure {
				return 1
			}
		}
		return 0
	}
	return 0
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
	r, e := g.exchange(udpCtx, "udp", msg, addr)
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
		// TCP may give the complete answer; if it does not, the truncated
		// reply is still worth forwarding. TC tells the client to retry, which
		// is strictly better than the SERVFAIL that dropping it produces.
		if full, e := g.tcpQuery(attemptCtx, msg, addr, nil); e == nil {
			return full, nil
		}
		return r, nil
	}
	return r, nil
}

// exchange performs one query on a connection it dials itself, so the context
// can actually interrupt it.
//
// dns.Client.ExchangeContext derives socket deadlines from ctx.Deadline() but
// does not watch ctx.Done(): a cancelled exchange keeps blocking until its
// deadline. That turned cancellation into a delayed close — the caller returns,
// its max-inflight slot is released, and the loser's goroutine and socket live on
// for the rest of the attempt. Under sustained load the retained goroutines
// scaled with QPS × timeout and escaped the in-flight quota entirely; at 33k
// queries in two seconds they reached 17k.
//
// Dialing here and closing the conn from ctx gives cancellation the meaning it
// claims: the read unblocks immediately and the socket is released.
func (g *Group) exchange(ctx context.Context, network string, msg *dns.Msg, addr string) (*dns.Msg, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	// The read buffer must match what the forwarded query advertises. udpSize is
	// the buffer miekg/dns allocates for a UDP read; left at zero it falls back to
	// 512, so a legal reply between 513 and 4096 bytes fails to unpack with
	// "overflowing header size" — the client gets SERVFAIL on a UDP-only upstream,
	// or pays an unnecessary TCP retry where one exists.
	dnsConn := &dns.Conn{Conn: conn}
	if network == "udp" {
		dnsConn.UDPSize = ednsBufferSize
	}
	// Closing the connection is what unblocks a read in flight; the AfterFunc
	// fires on cancellation, and stop() removes the hook on the normal path so
	// it cannot close a connection we still need.
	stop := context.AfterFunc(ctx, func() { _ = dnsConn.Close() })
	defer func() {
		stop()
		_ = dnsConn.Close()
	}()

	client := g.udp
	if network == "tcp" {
		client = g.tcp
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = dnsConn.SetDeadline(deadline)
	} else if client.Timeout > 0 {
		_ = dnsConn.SetDeadline(time.Now().Add(client.Timeout))
	}

	if err := dnsConn.WriteMsg(msg); err != nil {
		return nil, err
	}
	r, err := dnsConn.ReadMsg()
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (g *Group) tcpQuery(ctx context.Context, msg *dns.Msg, addr string, prior error) (*dns.Msg, error) {
	// Same reason as the UDP attempt: ExchangeContext ignores cancellation, so a
	// cancelled TCP retry would hold a connection and a goroutine until its
	// deadline.
	if ctx.Err() != nil {
		if prior != nil {
			return nil, fmt.Errorf("udp: %v; tcp: %w", prior, ctx.Err())
		}
		return nil, ctx.Err()
	}
	r, e := g.exchange(ctx, "tcp", msg.Copy(), addr)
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

// filterMarkedReply removes IPv6 endpoints from a marked upstream's reply and
// states the result as NODATA only when the removal emptied an answer the
// client could actually have used.
//
// The synthesis is deliberately conditional. A reply whose only records are
// ones the sanitizer would drop anyway — an AAAA at an owner the question never
// reaches, or of a type the question did not ask for — is junk, not a NODATA.
// Labelling it NODATA would let it open the negative-grace window and cancel a
// peer holding a real answer, which is the failure this whole feature exists to
// prevent. classify is the single authority on that distinction; deriving the
// rule a second time here is how the two drift apart.
//
// The condition has to gate the emptying as well as the SOA: an empty NOERROR is
// NODATA to the race whether or not it carries an authority record, so removing
// a junk reply's records is itself the promotion. Garbage is therefore left for
// the server's sanitizer, which drops those records and ranks the reply as junk,
// exactly as it did before this filter moved ahead of it.
func filterMarkedReply(reply, request *dns.Msg) *dns.Msg {
	if reply == nil {
		return nil
	}
	// Capture what the reply was before the removal: only an answer the client
	// could have used can become a NODATA the client should be told about.
	before := classify(reply, request)
	wasEmpty := len(reply.Answer) == 0
	if before == kindGarbage {
		return reply
	}
	removed := ipv6.Remove(reply)
	// A reply that kept its records is untouched; so is one the filter did not
	// change and that was not already a negative.
	if !removed && !wasEmpty {
		return reply
	}
	// What remains decides: an empty answer or a CNAME chain is NODATA, while a
	// surviving record, an NXDOMAIN, a truncated reply or an error is not.
	if classify(reply, request) != kindNODATA {
		return reply
	}
	if hasSOA(reply) {
		return reply
	}
	reply.Ns = append(reply.Ns, ipv6.MinimalSOA(questionName(request), questionClass(request)))
	return reply
}

// hasSOA reports whether the authority section already holds an SOA, in which
// case a filtered NODATA carries the upstream's own negative proof and needs
// no fabricated replacement.
func hasSOA(msg *dns.Msg) bool {
	for _, rr := range msg.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			return true
		}
	}
	return false
}

// questionIsAAAA reports whether msg asks for an IN AAAA. The class is part of
// the test because the drop-ipv6 policy is about IPv6 endpoints discovered
// through ordinary resolution: a CHAOS AAAA asks for class-specific data, is
// not an endpoint the policy is about, and must not be skipped. This is the
// same class-IN rule the server applies before arithmetic on A records, so
// address routing and IPv6 skipping cannot disagree about which queries are
// address queries.
func questionIsAAAA(msg *dns.Msg) bool {
	return len(msg.Question) == 1 &&
		msg.Question[0].Qtype == dns.TypeAAAA &&
		msg.Question[0].Qclass == dns.ClassINET
}

// questionIsA reports whether msg asks for an IN A. The class is part of the
// test for the same reason as questionIsAAAA: a CHAOS A is answered from a
// separate namespace and is not the address answer whose shape the filter
// would otherwise fabricate a negative for. This matches the server's isA.
func questionIsA(msg *dns.Msg) bool {
	return len(msg.Question) == 1 &&
		msg.Question[0].Qtype == dns.TypeA &&
		msg.Question[0].Qclass == dns.ClassINET
}

// questionName returns the queried name, or "" when the message does not carry
// exactly one question. It guards rather than trusting the caller: the helpers
// also run on the query itself, and an index panic on the query path would take
// down the process.
func questionName(msg *dns.Msg) string {
	if len(msg.Question) != 1 {
		return ""
	}
	return msg.Question[0].Name
}

// questionClass returns the queried class, or IN when the message does not
// carry exactly one question. Guarded for the same reason as questionName.
func questionClass(msg *dns.Msg) uint16 {
	if len(msg.Question) != 1 {
		return dns.ClassINET
	}
	return msg.Question[0].Qclass
}
