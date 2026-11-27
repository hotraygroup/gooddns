package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
	"gooddns/internal/selector"
	"gooddns/internal/upstream"
)

const defaultUpstreamTimeout = 2 * time.Second

type Options struct {
	UDPBinds        []string
	TCPBinds        []string
	UpstreamTimeout time.Duration
	CacheMaxTTL     time.Duration
	DropIPv6        bool
}

type Server struct {
	opts    Options
	cn      *upstream.Group
	foreign *upstream.Group
	china   func() *chnroute.Set
	cache   *cache.Cache
	nft     *nftset.Writer
}

func New(opts Options, cn, foreign *upstream.Group, chinaFunc func() *chnroute.Set, answerCache *cache.Cache, nft *nftset.Writer) *Server {
	if opts.UpstreamTimeout <= 0 {
		opts.UpstreamTimeout = defaultUpstreamTimeout
	}
	if chinaFunc == nil {
		chinaFunc = func() *chnroute.Set { return nil }
	}
	if answerCache == nil {
		answerCache = cache.New(0, 0)
	}
	return &Server{opts: opts, cn: cn, foreign: foreign, china: chinaFunc, cache: answerCache, nft: nft}
}

func (s *Server) cacheLen() int { return s.cache.Len() }

type upstreamResult struct {
	group int
	msg   *dns.Msg
}

func (s *Server) queryBoth(ctx context.Context, req *dns.Msg) (*dns.Msg, *dns.Msg) {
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

func buildResponse(req, upstreamMsg *dns.Msg, limit int) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	if upstreamMsg != nil {
		resp.Rcode = upstreamMsg.Rcode
		resp.Answer = cloneRRs(upstreamMsg.Answer)
		resp.Ns = cloneRRs(upstreamMsg.Ns)
		for _, rr := range upstreamMsg.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				resp.Extra = append(resp.Extra, dns.Copy(rr))
			}
		}
	}
	// The client-facing OPT advertises a large receive buffer, regardless of
	// whether the request itself used EDNS0.
	resp.SetEdns0(4096, false)

	if limit <= 0 {
		limit = dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > limit {
			limit = int(opt.UDPSize())
		}
	}

	// Msg.Truncate has its own OPT handling; remove ours so its size accounting
	// and the final packed size agree.
	var savedOPT *dns.OPT
	for i := len(resp.Extra) - 1; i >= 0; i-- {
		if opt, ok := resp.Extra[i].(*dns.OPT); ok {
			savedOPT = opt
			resp.Extra = append(resp.Extra[:i], resp.Extra[i+1:]...)
			break
		}
	}
	resp.Truncate(limit)
	if savedOPT != nil {
		resp.Extra = append(resp.Extra, savedOPT)
	}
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

	question := req.Question[0]
	if question.Qtype == dns.TypeA {
		key := cache.Key(question.Name, question.Qtype)
		if cached, ok := s.cache.Get(key); ok {
			s.writeNFT(cached)
			return buildResponse(req, cached, limit)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.opts.UpstreamTimeout)
	defer cancel()
	cnResp, foreignResp := s.queryBoth(ctx, req)

	if question.Qtype != dns.TypeA {
		resp := choosePassthrough(cnResp, foreignResp)
		if resp == nil {
			return errorResponse(req, dns.RcodeServerFailure)
		}
		if s.opts.DropIPv6 {
			resp = resp.Copy()
			filterIPv6Response(resp, question.Name)
		}
		return buildResponse(req, resp, limit)
	}

	choice := selector.Select(cnResp, foreignResp, s.china())
	if choice.Response == nil {
		return errorResponse(req, dns.RcodeServerFailure)
	}
	s.cache.Set(cache.Key(question.Name, question.Qtype), choice.Response, min(choice.TTL, s.opts.CacheMaxTTL))
	s.writeNFT(choice.Response)
	return buildResponse(req, choice.Response, limit)
}

func errorResponse(req *dns.Msg, rcode int) *dns.Msg {
	resp := new(dns.Msg)
	if req != nil {
		resp.SetReply(req)
	}
	resp.Rcode = rcode
	resp.SetEdns0(4096, false)
	return resp
}

func choosePassthrough(cnResp, foreignResp *dns.Msg) *dns.Msg {
	if usableResponse(cnResp) {
		return cnResp
	}
	if usableResponse(foreignResp) {
		return foreignResp
	}
	return nil
}

func usableResponse(msg *dns.Msg) bool {
	return msg != nil && msg.Rcode != dns.RcodeServerFailure
}

func filterIPv6Response(msg *dns.Msg, qname string) {
	msg.Answer = filterAAAA(msg.Answer)
	authority := make([]dns.RR, 0, len(msg.Ns)+1)
	for _, rr := range msg.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			authority = append(authority, rr)
		}
	}
	if len(authority) == 0 {
		authority = append(authority, minimalSOA(qname))
	}
	msg.Ns = authority
	msg.Extra = filterAAAA(msg.Extra)
}

func filterAAAA(records []dns.RR) []dns.RR {
	filtered := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		if rr.Header().Rrtype != dns.TypeAAAA {
			filtered = append(filtered, rr)
		}
	}
	return filtered
}

func minimalSOA(qname string) *dns.SOA {
	name := dns.Fqdn(qname)
	mailbox := "hostmaster."
	if name != "." {
		mailbox = "hostmaster." + name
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
	if msg == nil {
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

func (s *Server) writeNFT(msg *dns.Msg) {
	if s.nft == nil {
		return
	}
	cn, foreign := splitByChina(msg, s.china())
	if err := s.nft.AddIPs(cn, foreign); err != nil {
		slog.Warn("failed to write nftables DNS address sets", "error", err)
	}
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
		servers = append(servers, &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.serve)})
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
