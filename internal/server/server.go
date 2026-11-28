package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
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
)

type Options struct {
	UDPBinds        []string
	TCPBinds        []string
	UpstreamTimeout time.Duration
	CacheMaxTTL     time.Duration
	DropIPv6        bool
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

	nftLogMu sync.Mutex
	nftLogAt time.Time

	nftMu    sync.Mutex
	nftSeen  map[[32]byte]time.Time
	nftSwept time.Time
}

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
	return &Server{
		opts: opts, cn: cn, foreign: foreign, china: chinaFunc, cache: answerCache, nft: nft,
		inflight: make(chan struct{}, opts.MaxInflight),
	}
}

func (s *Server) cacheLen() int { return s.cache.Len() }

type upstreamResult struct {
	group int
	msg   *dns.Msg
}

func (s *Server) startQueries(ctx context.Context, req *dns.Msg) (<-chan upstreamResult, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	ch := make(chan upstreamResult, 2)
	go func() {
		var msg *dns.Msg
		if s.cn != nil {
			msg, _ = s.cn.Query(ctx, req)
		}
		ch <- upstreamResult{group: 0, msg: msg}
	}()
	go func() {
		var msg *dns.Msg
		if s.foreign != nil {
			msg, _ = s.foreign.Query(ctx, req)
		}
		ch <- upstreamResult{group: 1, msg: msg}
	}()
	return ch, cancel
}

func (s *Server) queryBoth(ctx context.Context, req *dns.Msg) (*dns.Msg, *dns.Msg) {
	ch, cancel := s.startQueries(ctx, req)
	defer cancel()

	var cn, foreign *dns.Msg
	for range 2 {
		result := <-ch
		if result.group == 0 {
			cn = result.msg
		} else {
			foreign = result.msg
		}
	}
	return cn, foreign
}

// queryPassthrough handles queries that do not use China/foreign selection.
// It returns as soon as one group supplies an actual answer, so a slow or
// broken group cannot delay a usable response, and otherwise picks the most
// useful response (an answer beats NODATA/NXDOMAIN/REFUSED).
func (s *Server) queryPassthrough(ctx context.Context, req *dns.Msg, question dns.Question) *dns.Msg {
	ch, cancel := s.startQueries(ctx, req)
	defer cancel()

	var best *dns.Msg
	bestScore := -1
	for range 2 {
		select {
		case <-ctx.Done():
			return best
		case result := <-ch:
			// Sanitize before ranking so unrelated records can neither win
			// the race nor reach the client.
			msg := sanitizePassthroughAnswer(result.msg, question)
			if msg == nil {
				continue
			}
			score := passthroughScore(msg, question)
			if score > bestScore || (score == bestScore && result.group == 0) {
				best, bestScore = msg, score
			}
			if score >= 2 {
				return msg
			}
		}
	}
	return best
}

func passthroughScore(msg *dns.Msg, question dns.Question) int {
	if msg == nil {
		return -1
	}
	switch msg.Rcode {
	case dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError:
		return 0
	}
	if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) == 0 {
		return 1
	}
	for _, rr := range msg.Answer {
		if rr.Header().Class != question.Qclass {
			continue
		}
		if question.Qtype == dns.TypeANY || rr.Header().Rrtype == question.Qtype {
			return 2
		}
		if _, ok := rr.(*dns.CNAME); ok {
			return 1
		}
	}
	return 1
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
	chain, cnameOwners, ok := cnameChain(msg.Answer, qname, question.Qclass)
	if !ok {
		return nil
	}
	allowed := allowedNames(qname, chain)
	filtered := make([]dns.RR, 0, len(msg.Answer))
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Class != question.Qclass {
			continue
		}
		owner := strings.ToLower(hdr.Name)
		if _, ok := allowed[owner]; !ok {
			continue
		}
		if _, isCNAME := rr.(*dns.CNAME); isCNAME {
			filtered = append(filtered, rr)
			continue
		}
		if msg.Rcode != dns.RcodeSuccess {
			// A negative reply may carry the CNAME chain, but any data of the
			// requested type is bogus (NXDOMAIN cannot have an answer).
			continue
		}
		// A CNAME owner cannot carry other data.
		if _, hasCNAME := cnameOwners[owner]; hasCNAME {
			continue
		}
		if question.Qtype == dns.TypeANY || hdr.Rrtype == question.Qtype {
			filtered = append(filtered, rr)
			continue
		}
		if sig, isSig := rr.(*dns.RRSIG); isSig && (sig.TypeCovered == question.Qtype || sig.TypeCovered == dns.TypeCNAME) {
			filtered = append(filtered, rr)
		}
	}
	msg.Answer = filtered
	sanitizeExtraSections(msg, question.Qclass, qname, chain)
	return msg
}

// cnameChain follows the CNAME records in answer from qname. ok is false when
// the chain loops or when one owner declares conflicting targets.
func cnameChain(answer []dns.RR, qname string, qclass uint16) (chain []string, owners map[string]string, ok bool) {
	owners = make(map[string]string, len(answer))
	for _, rr := range answer {
		cname, isCNAME := rr.(*dns.CNAME)
		if !isCNAME || cname.Hdr.Class != qclass {
			continue
		}
		owner, target := strings.ToLower(cname.Hdr.Name), strings.ToLower(cname.Target)
		if previous, exists := owners[owner]; exists && previous != target {
			return nil, nil, false
		}
		owners[owner] = target
	}
	seen := map[string]struct{}{qname: {}}
	for name := qname; ; {
		target, exists := owners[name]
		if !exists {
			break
		}
		if _, duplicate := seen[target]; duplicate {
			// Also stops CNAME loops.
			return nil, nil, false
		}
		seen[target] = struct{}{}
		chain = append(chain, target)
		name = target
	}
	return chain, owners, true
}

func allowedNames(qname string, chain []string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(chain)+1)
	allowed[qname] = struct{}{}
	for _, name := range chain {
		allowed[name] = struct{}{}
	}
	return allowed
}

func buildResponse(req, upstreamMsg *dns.Msg, limit int) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	// gooddns is a recursive forwarder.
	resp.RecursionAvailable = true
	if upstreamMsg != nil {
		resp.Rcode = upstreamMsg.Rcode
		resp.Truncated = upstreamMsg.Truncated
		// Do not copy AD: this process neither validates DNSSEC nor preserves
		// every record (drop-ipv6 synthesizes an SOA), so asserting AD would
		// claim validation it cannot guarantee.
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
	return s.handle(req, 0)
}

// handle builds a response for one request. limit is the maximum packed size;
// zero derives it from the request as a UDP query, while TCP callers pass
// dns.MaxMsgSize so a large answer is not truncated on the wire.
func (s *Server) handle(req *dns.Msg, limit int) *dns.Msg {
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
	// gooddns rewrites the response header and EDNS section, so it cannot
	// preserve a TSIG signature. Reject rather than return an invalid one.
	if req.IsTsig() != nil {
		return errorResponse(req, dns.RcodeNotImplemented)
	}

	question := req.Question[0]
	inClass := question.Qclass == dns.ClassINET
	isA := question.Qtype == dns.TypeA && inClass
	do, ecs := ednsFlags(req)
	cd := req.CheckingDisabled
	// A cached answer must not be replayed for a request whose EDNS inputs
	// would have produced a different one. ECS is per-client and fine-grained,
	// so keying on it would let clients flood the cache; bypass it instead.
	cacheAllowed := isA && !ecs
	if cacheAllowed {
		key := cache.Key(question.Name, question.Qtype, question.Qclass, do, cd)
		if cached, ok := s.cache.Get(key); ok {
			s.writeNFT(cached, s.china())
			return buildResponse(req, cached, limit)
		}
	}

	if !s.acquireInflight() {
		return errorResponse(req, dns.RcodeServerFailure)
	}
	defer s.releaseInflight()

	ctx, cancel := context.WithTimeout(context.Background(), s.opts.UpstreamTimeout)
	defer cancel()

	if !isA {
		resp := s.queryPassthrough(ctx, req, question)
		if resp == nil {
			return errorResponse(req, dns.RcodeServerFailure)
		}
		if s.opts.DropIPv6 {
			// Strip IPv6 endpoints from every passthrough type. Checking only
			// AAAA would let ANY and HTTPS/SVCB (ipv6hint) answers bypass the
			// policy.
			resp = resp.Copy()
			filterIPv6Response(resp, question.Name)
		}
		return buildResponse(req, resp, limit)
	}

	cnResp, foreignResp := s.queryBoth(ctx, req)
	cnResp = sanitizeAResponse(cnResp, question)
	foreignResp = sanitizeAResponse(foreignResp, question)

	// Load the route table once: selection and the nftables write must classify
	// the same answer with the same snapshot, even if a refresh lands between
	// them.
	china := s.china()
	choice := selector.Select(cnResp, foreignResp, china)
	if choice.Response == nil {
		return errorResponse(req, dns.RcodeServerFailure)
	}
	if cacheAllowed && !choice.Response.Truncated {
		s.cache.Set(cache.Key(question.Name, question.Qtype, question.Qclass, do, cd), choice.Response, min(choice.TTL, s.opts.CacheMaxTTL))
	}
	s.writeNFT(choice.Response, china)
	return buildResponse(req, choice.Response, limit)
}

// ednsFlags reports whether the request sets the DNSSEC-OK bit and whether it
// carries an EDNS Client Subnet option. Both can change the upstream answer;
// the DO bit is part of the cache key, while ECS requests bypass the cache so
// an attacker cannot fill it with arbitrary subnet-specific entries.
func ednsFlags(req *dns.Msg) (do, ecs bool) {
	opt := req.IsEdns0()
	if opt == nil {
		return false, false
	}
	do = opt.Do()
	for _, option := range opt.Option {
		if option.Option() == dns.EDNS0SUBNET {
			return do, true
		}
	}
	return do, false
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
	chain, cnameOwners, ok := cnameChain(msg.Answer, qname, question.Qclass)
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
			if msg.Rcode != dns.RcodeSuccess || record.Hdr.Class != question.Qclass {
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
			if record.Hdr.Class == question.Qclass {
				if _, ok := allowed[strings.ToLower(record.Hdr.Name)]; ok {
					filtered = append(filtered, rr)
				}
			}
		default:
			// An A answer may only carry its own RRSIG. Any other type is
			// unsolicited data that would be cached and replayed for the
			// queried name.
			if msg.Rcode != dns.RcodeSuccess {
				continue
			}
			sig, isSig := rr.(*dns.RRSIG)
			if !isSig || rr.Header().Class != question.Qclass {
				continue
			}
			owner := strings.ToLower(rr.Header().Name)
			if _, ok := allowed[owner]; !ok {
				continue
			}
			if sig.TypeCovered == dns.TypeA || sig.TypeCovered == dns.TypeCNAME {
				filtered = append(filtered, rr)
			}
		}
	}
	msg.Answer = filtered
	sanitizeExtraSections(msg, question.Qclass, qname, chain)
	return msg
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
	zone := ""
	for _, rr := range msg.Ns {
		hdr := rr.Header()
		if hdr.Class != qclass || hdr.Rrtype != dns.TypeSOA {
			continue
		}
		owner := strings.ToLower(hdr.Name)
		if _, ok := ancestors[owner]; ok && len(owner) > len(zone) {
			zone = owner
		}
	}

	type rrKey struct {
		owner  string
		rrtype uint16
	}
	selected := make([]dns.RR, 0, len(msg.Ns))
	present := make(map[rrKey]struct{}, len(msg.Ns))
	for _, rr := range msg.Ns {
		hdr := rr.Header()
		if hdr.Class != qclass {
			continue
		}
		owner := strings.ToLower(hdr.Name)
		switch hdr.Rrtype {
		case dns.TypeSOA:
			if zone == "" || owner != zone {
				continue
			}
		case dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
			if zone == "" || !withinZone(owner, zone) {
				continue
			}
		default:
			// RRSIGs are admitted in the second pass, only for data kept here.
			continue
		}
		selected = append(selected, rr)
		present[rrKey{owner, hdr.Rrtype}] = struct{}{}
	}
	for _, rr := range msg.Ns {
		sig, isSig := rr.(*dns.RRSIG)
		if !isSig || sig.Hdr.Class != qclass {
			continue
		}
		if _, ok := present[rrKey{strings.ToLower(sig.Hdr.Name), sig.TypeCovered}]; ok {
			selected = append(selected, rr)
		}
	}
	msg.Ns = selected

	// A recursive answer needs nothing from Additional; buildResponse adds
	// its own OPT record.
	msg.Extra = nil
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

func filterIPv6Response(msg *dns.Msg, qname string) {
	originalAnswerLen := len(msg.Answer)
	answer, removed := filterIPv6Records(msg.Answer)
	msg.Answer = answer

	filteredAuthority, _ := filterIPv6Records(msg.Ns)
	authority := make([]dns.RR, 0, len(filteredAuthority)+1)
	hasSOA := false
	for _, rr := range filteredAuthority {
		if rr.Header().Rrtype == dns.TypeSOA {
			hasSOA = true
		}
		authority = append(authority, rr)
	}
	// Only a NODATA result gets a synthesized SOA (RFC 2308): the answer must
	// have been emptied or lost IPv6 records, the rcode must be one that can
	// carry negative data, and the reply must not be truncated. Error replies
	// and positive CNAME-only answers must not gain fabricated SOA data.
	negativeRcode := msg.Rcode == dns.RcodeSuccess || msg.Rcode == dns.RcodeNameError
	if !hasSOA && !msg.Truncated && negativeRcode &&
		noUsableAnswer(msg.Answer) && (removed || originalAnswerLen == 0) {
		authority = append(authority, minimalSOA(qname))
	}
	msg.Ns = authority
	msg.Extra, _ = filterIPv6Records(msg.Extra)
}

// noUsableAnswer reports whether filtering left only CNAME/RRSIG records,
// meaning the response is NODATA rather than a positive answer.
func noUsableAnswer(records []dns.RR) bool {
	for _, rr := range records {
		switch rr.Header().Rrtype {
		case dns.TypeCNAME, dns.TypeRRSIG:
			continue
		}
		return false
	}
	return true
}

// filterIPv6Records removes IPv6 endpoints: AAAA records and SVCB/HTTPS
// ipv6hint values. Signatures covering a modified RRset are removed too, since
// they no longer validate against the rewritten records. The boolean reports
// whether any answer payload was modified, not whether a signature was dropped.
func filterIPv6Records(records []dns.RR) ([]dns.RR, bool) {
	modified := make(map[uint16]bool, 2)
	changed := false
	for _, rr := range records {
		switch record := rr.(type) {
		case *dns.AAAA:
			modified[dns.TypeAAAA] = true
			changed = true
		case *dns.SVCB:
			if usesIPv6Hint(record.Value) {
				modified[dns.TypeSVCB] = true
				changed = true
			}
		case *dns.HTTPS:
			if usesIPv6Hint(record.Value) {
				modified[dns.TypeHTTPS] = true
				changed = true
			}
		}
	}
	if len(modified) == 0 {
		return records, false
	}
	filtered := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		switch record := rr.(type) {
		case *dns.AAAA:
			continue
		case *dns.SVCB:
			record.Value = withoutIPv6Hints(record.Value)
		case *dns.HTTPS:
			record.Value = withoutIPv6Hints(record.Value)
		case *dns.RRSIG:
			if modified[record.TypeCovered] {
				continue
			}
		}
		filtered = append(filtered, rr)
	}
	return filtered, changed
}

// usesIPv6Hint reports whether a SVCB/HTTPS value list carries an ipv6hint,
// either directly or through mandatory. Both are rewritten together so the
// record stays self-consistent.
func usesIPv6Hint(values []dns.SVCBKeyValue) bool {
	for _, value := range values {
		if mandatory, ok := value.(*dns.SVCBMandatory); ok {
			for _, code := range mandatory.Code {
				if code == dns.SVCB_IPV6HINT {
					return true
				}
			}
			continue
		}
		if value.Key() == dns.SVCB_IPV6HINT {
			return true
		}
	}
	return false
}

// withoutIPv6Hints removes SVCB ipv6hint values, which are IPv6 endpoints
// embedded in an HTTPS/SVCB record. RFC 9460 requires every key named by
// mandatory to be present, so ipv6hint is removed from that list as well; a
// mandatory value left empty is dropped.
func withoutIPv6Hints(values []dns.SVCBKeyValue) []dns.SVCBKeyValue {
	if !usesIPv6Hint(values) {
		return values
	}
	out := values[:0]
	for _, value := range values {
		if mandatory, ok := value.(*dns.SVCBMandatory); ok {
			codes := mandatory.Code[:0]
			for _, code := range mandatory.Code {
				if code != dns.SVCB_IPV6HINT {
					codes = append(codes, code)
				}
			}
			if len(codes) == 0 {
				continue
			}
			mandatory.Code = codes
		} else if value.Key() == dns.SVCB_IPV6HINT {
			continue
		}
		out = append(out, value)
	}
	return out
}

func minimalSOA(qname string) *dns.SOA {
	name := dns.Fqdn(qname)
	mailbox := "hostmaster."
	if name != "." {
		// Prepending "hostmaster." to a near-maximum-length name would exceed
		// the 255-octet wire limit and make the whole response unparsable.
		if _, ok := dns.IsDomainName("hostmaster." + name); ok {
			mailbox = "hostmaster." + name
		}
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      name,
		Mbox:    mailbox,
		Minttl:  60,
		Refresh: 0,
		Retry:   0,
		Expire:  0,
	}
}

func splitByChina(msg *dns.Msg, china *chnroute.Set) (cn, foreign []net.IP) {
	if msg == nil || msg.Truncated || msg.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	for _, rr := range msg.Answer {
		if record, ok := rr.(*dns.A); ok {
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
	key, ok := s.nftWriteClaim(cn, foreign)
	if !ok {
		return
	}
	if err := s.nft.AddIPs(cn, foreign); err != nil {
		// Release the claim: a failed write (missing table/set, transient
		// permission error) must be retried by the next answer, not hidden for
		// the whole dedup window.
		s.nftWriteRelease(key)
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
func (s *Server) nftWriteClaim(cn, foreign []net.IP) ([32]byte, bool) {
	if len(cn) == 0 && len(foreign) == 0 {
		return [32]byte{}, false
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
		return key, false
	}
	if len(s.nftSeen) >= nftDedupMaxEntries {
		clear(s.nftSeen)
	}
	s.nftSeen[key] = now
	return key, true
}

func (s *Server) nftWriteRelease(key [32]byte) {
	s.nftMu.Lock()
	delete(s.nftSeen, key)
	s.nftMu.Unlock()
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	limit := 0
	if _, tcp := w.RemoteAddr().(*net.TCPAddr); tcp {
		limit = dns.MaxMsgSize
	}
	if resp := s.handle(req, limit); resp != nil {
		if err := w.WriteMsg(resp); err != nil {
			slog.Warn("failed to write DNS response", "error", err)
		}
	}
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
		servers = append(servers, &dns.Server{Listener: listener, Handler: dns.HandlerFunc(s.serve)})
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
		// Shutdown only closes listeners that have completed startup. Closing
		// the underlying socket as well covers cancellation during startup.
		if srv.PacketConn != nil {
			_ = srv.PacketConn.Close()
		}
		if srv.Listener != nil {
			_ = srv.Listener.Close()
		}
		_ = srv.Shutdown()
	}
}
