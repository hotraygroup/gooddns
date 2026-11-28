package upstream

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func zz8Reply(req *dns.Msg, texts ...string) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetReply(req)
	for _, text := range texts {
		rr, err := dns.NewRR(text)
		if err != nil {
			panic(err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	return msg
}

// zz8Upstream starts a UDP fake that answers after delay, recording when each
// query arrived.
func zz8Upstream(t *testing.T, delay time.Duration, respond func(*dns.Msg) *dns.Msg) (string, *[]time.Time) {
	t.Helper()
	var mu sync.Mutex
	var arrivals []time.Time
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		time.Sleep(delay)
		_ = w.WriteMsg(respond(r))
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String(), &arrivals
}

func zz8Req(qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("test.com.", qtype)
	return m
}

// A: the grace timer only exists when a peer is outstanding; measure the real
// wait when the first reply is a negative and the peer is slower than grace.
func TestZZ8GraceWait(t *testing.T) {
	const timeout = 600 * time.Millisecond // grace = 300ms
	fast, fastAt := zz8Upstream(t, 0, func(r *dns.Msg) *dns.Msg {
		m := zz8Reply(r)
		m.Rcode = dns.RcodeNameError
		return m
	})
	slow, slowAt := zz8Upstream(t, 2*timeout, func(r *dns.Msg) *dns.Msg {
		return zz8Reply(r, "test.com. 60 IN A 1.1.1.1")
	})
	g := NewGroup([]string{fast, slow}, timeout)
	start := time.Now()
	msg, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	elapsed := time.Since(start)
	t.Logf("elapsed=%v err=%v msg=%v fastArrival=%v slowArrival=%v",
		elapsed, err, msg, (*fastAt)[0].Sub(start), (*slowAt)[0].Sub(start))
	if msg == nil || len(msg.Answer) != 0 {
		t.Fatalf("want the negative fallback, got %v", msg)
	}
}

// B: a positive answer from a single address must return without grace.
func TestZZ8PositiveSingle(t *testing.T) {
	addr, _ := zz8Upstream(t, 0, func(r *dns.Msg) *dns.Msg {
		return zz8Reply(r, "test.com. 60 IN A 1.1.1.1")
	})
	g := NewGroup([]string{addr}, 2*time.Second)
	start := time.Now()
	msg, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	t.Logf("elapsed=%v err=%v", time.Since(start), err)
	if err != nil || len(msg.Answer) != 1 {
		t.Fatalf("msg=%v err=%v", msg, err)
	}
}

// C: a black-holed group. Both UDP and TCP silently drop.
func zz8Blackhole(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
				time.Sleep(10 * time.Second)
				_ = c.Close()
			}()
		}
	}()
	return pc.LocalAddr().String()
}

func TestZZ8BlackholeCost(t *testing.T) {
	addr := zz8Blackhole(t)
	g := NewGroup([]string{addr}, 600*time.Millisecond)
	start := time.Now()
	_, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	t.Logf("blackholed group returned after %v (err=%v)", time.Since(start), err)
	if time.Since(start) > 800*time.Millisecond {
		t.Fatalf("blackhole exceeded the budget: %v", time.Since(start))
	}
}

// D. validCNAMEChain / answered shapes.
func TestZZ8AnsweredShapes(t *testing.T) {
	tests := []struct {
		name   string
		answer []string
		want   bool
	}{
		{
			name:   "plain A",
			answer: []string{"test.com. 60 IN A 1.1.1.1"},
			want:   true,
		},
		{
			name: "CNAME plus A at the same IN owner",
			answer: []string{
				"test.com. 60 IN CNAME target.test.com.",
				"test.com. 60 IN A 1.1.1.1",
				"target.test.com. 60 IN A 8.8.8.8",
			},
			want: false,
		},
		{
			name: "CNAME IN plus A at the same owner in CH",
			answer: []string{
				"test.com. 60 IN CNAME target.test.com.",
				"test.com. 60 CH A 8.8.8.8",
				"target.test.com. 60 IN A 1.1.1.1",
			},
			want: true,
		},
		{
			name: "CNAME chain with an A at an intermediate alias owner",
			answer: []string{
				"test.com. 60 IN CNAME a.test.com.",
				"a.test.com. 60 IN CNAME b.test.com.",
				"a.test.com. 60 IN A 1.1.1.1",
				"b.test.com. 60 IN A 8.8.8.8",
			},
			want: false,
		},
		{
			name:   "CNAME-only",
			answer: []string{"test.com. 60 IN CNAME target.test.com."},
			want:   true,
		},
		{
			name: "wildcard-shaped A at qname",
			answer: []string{
				"foo.test.com. 60 IN A 1.1.1.1",
			},
			want: true,
		},
		{
			name: "CNAME to itself",
			answer: []string{
				"test.com. 60 IN CNAME test.com.",
				"test.com. 60 IN A 1.1.1.1",
			},
			want: false,
		},
		{
			name: "two CNAMEs to the same target",
			answer: []string{
				"test.com. 60 IN CNAME target.test.com.",
				"test.com. 60 IN CNAME target.test.com.",
				"target.test.com. 60 IN A 1.1.1.1",
			},
			want: true,
		},
		{
			name: "conflicting CNAME at an unrelated owner",
			answer: []string{
				"test.com. 60 IN A 1.1.1.1",
				"other.test. 60 IN CNAME a.test.",
				"other.test. 60 IN CNAME b.test.",
			},
			want: false,
		},
		{
			name: "DNAME at qname plus CNAME",
			answer: []string{
				"test.com. 60 IN DNAME target.test.",
				"test.com. 60 IN CNAME target.test.com.",
				"target.test.com. 60 IN A 1.1.1.1",
			},
			want: false,
		},
		{
			name: "TXT at a chain target, A at qname",
			answer: []string{
				"test.com. 60 IN A 1.1.1.1",
				"target.test.com. 60 IN TXT \"x\"",
			},
			want: true,
		},
		{
			name: "TXT at a CNAME owner",
			answer: []string{
				"test.com. 60 IN CNAME target.test.com.",
				"test.com. 60 IN TXT \"x\"",
				"target.test.com. 60 IN A 1.1.1.1",
			},
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := zz8Req(dns.TypeA)
			req.Question[0].Name = "test.com."
			if tc.name == "wildcard-shaped A at qname" {
				req.Question[0].Name = "foo.test.com."
			}
			msg := new(dns.Msg)
			msg.SetReply(req)
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			if got := answered(msg, req); got != tc.want {
				t.Fatalf("answered = %v, want %v", got, tc.want)
			}
		})
	}
}

// E. The false positive costs a real peer race: a fast sloppy answer (CNAME +
// A at the same owner + a usable target A) must not cancel the peer, so the
// group waits for the peer instead of using the fast answer.
func TestZZ8SloppyFastAnswerLosesRace(t *testing.T) {
	fast, _ := zz8Upstream(t, 0, func(r *dns.Msg) *dns.Msg {
		return zz8Reply(r,
			"test.com. 60 IN CNAME target.test.com.",
			"test.com. 60 IN A 1.1.1.1",
			"target.test.com. 60 IN A 1.1.1.2",
		)
	})
	slow, _ := zz8Upstream(t, 300*time.Millisecond, func(r *dns.Msg) *dns.Msg {
		return zz8Reply(r, "test.com. 60 IN A 9.9.9.9")
	})
	g := NewGroup([]string{fast, slow}, 2*time.Second)
	start := time.Now()
	msg, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	elapsed := time.Since(start)
	t.Logf("elapsed=%v err=%v answers=%v", elapsed, err, msg.Answer)
	if elapsed < 250*time.Millisecond {
		t.Log("the sloppy reply still settled the race")
	} else {
		t.Logf("the sloppy reply did NOT settle; the group waited %v for the peer", elapsed)
	}
}

// F. A negative answer from the only upstream must be immediate.
func TestZZ8SingleNegativeImmediate(t *testing.T) {
	addr, _ := zz8Upstream(t, 0, func(r *dns.Msg) *dns.Msg {
		m := zz8Reply(r)
		m.Rcode = dns.RcodeNameError
		return m
	})
	g := NewGroup([]string{addr}, 2*time.Second)
	start := time.Now()
	_, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	t.Logf("single negative took %v err=%v", time.Since(start), err)
}

var _ = fmt.Sprintf
