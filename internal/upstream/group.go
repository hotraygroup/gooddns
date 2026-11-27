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
}

func NewGroup(addrs []string, timeout time.Duration) *Group {
	normalized := make([]string, len(addrs))
	for i, a := range addrs {
		if _, _, e := net.SplitHostPort(a); e != nil {
			if strings.Contains(a, ":") {
				a = net.JoinHostPort(a, "53")
			} else {
				a = net.JoinHostPort(a, "53")
			}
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
	if len(g.addrs) == 0 {
		return nil, errors.New("no upstreams configured")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result, len(g.addrs))
	for _, addr := range g.addrs {
		go func(a string) {
			m := msg.Copy()
			r, e := g.queryOne(a, m)
			if ctx.Err() != nil {
				return
			}
			ch <- result{r, e}
		}(addr)
	}
	errs := make([]error, 0, len(g.addrs))
	for range g.addrs {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-ch:
			if r.err == nil {
				cancel()
				return r.msg, nil
			}
			errs = append(errs, r.err)
		}
	}
	return nil, errors.Join(errs...)
}
func (g *Group) queryOne(addr string, msg *dns.Msg) (*dns.Msg, error) {
	r, _, e := g.udp.Exchange(msg, addr)
	if e != nil {
		return g.tcpQuery(msg, addr, e)
	}
	if r.Truncated {
		return g.tcpQuery(msg, addr, nil)
	}
	return r, nil
}
func (g *Group) tcpQuery(msg *dns.Msg, addr string, prior error) (*dns.Msg, error) {
	r, _, e := g.tcp.Exchange(msg.Copy(), addr)
	if e != nil {
		if prior != nil {
			return nil, fmt.Errorf("udp: %v; tcp: %w", prior, e)
		}
		return nil, e
	}
	return r, nil
}
