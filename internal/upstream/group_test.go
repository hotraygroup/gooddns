package upstream

import (
	"context"
	"errors"
	"github.com/miekg/dns"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func listenTestUDPAndTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 20 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", listener.Addr().String())
		if err == nil {
			return pc, listener
		}
		_ = listener.Close()
	}
	t.Fatal("could not bind a UDP/TCP port pair")
	return nil, nil
}

func fakeUpstream(t *testing.T, h dns.HandlerFunc) string {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", h)
	pc, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}
func TestGroupRaceTakesFastest(t *testing.T) {
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(800 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	fast := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 2.2.2.2")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	g := NewGroup([]string{slow, fast}, 2*time.Second)
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	start := time.Now()
	resp, e := g.Query(context.Background(), m)
	if e != nil {
		t.Fatal(e)
	}
	if time.Since(start) > 400*time.Millisecond {
		t.Errorf("slow: %v", time.Since(start))
	}
	if len(resp.Answer) != 1 || !resp.Answer[0].(*dns.A).A.Equal(net.ParseIP("2.2.2.2")) {
		t.Errorf("answer: %v", resp.Answer)
	}
}
func TestGroupRandomizesUpstreamTransactionID(t *testing.T) {
	var seen atomic.Uint32
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		seen.Store(uint32(r.Id))
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{addr}, time.Second)
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	const clientID = 0x4242
	m.Id = clientID

	// One random draw could coincide with the client's ID by chance, so query
	// a few times: forwarding the client ID unchanged makes every draw match.
	same := 0
	for range 8 {
		seen.Store(0)
		if _, err := g.Query(context.Background(), m); err != nil {
			t.Fatalf("query: %v", err)
		}
		if seen.Load() == clientID {
			same++
		}
	}
	if same == 8 {
		t.Fatal("every upstream query reused the client transaction ID")
	}
	if m.Id != clientID {
		t.Fatalf("client message ID changed to 0x%x", m.Id)
	}
}

func TestGroupAllFailed(t *testing.T) {
	g := NewGroup([]string{"127.0.0.1:1"}, 500*time.Millisecond)
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	if _, e := g.Query(context.Background(), m); e == nil {
		t.Error("expected error")
	}
}
func TestGroupTCFallsBackToTCP(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc("tc.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("tc.test. 60 IN A 10.0.0.1")
		m.Answer = append(m.Answer, rr)
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			m.Answer = nil
			for i := 0; i < 5; i++ {
				m.Answer = append(m.Answer, rr)
			}
		} else {
			m.Truncated = true
		}
		w.WriteMsg(m)
	})
	pc, ln := listenTestUDPAndTCP(t)
	addr := ln.Addr().String()
	u := &dns.Server{PacketConn: pc, Handler: mux}
	s := &dns.Server{Listener: ln, Handler: mux}
	go u.ActivateAndServe()
	go s.ActivateAndServe()
	defer u.Shutdown()
	defer s.Shutdown()
	time.Sleep(200 * time.Millisecond)
	g := NewGroup([]string{addr}, 2*time.Second)
	m := new(dns.Msg)
	m.SetQuestion("tc.test.", dns.TypeA)
	resp, e := g.Query(context.Background(), m)
	if e != nil {
		t.Fatal(e)
	}
	if resp.Truncated || len(resp.Answer) != 5 {
		t.Errorf("response: %v", resp)
	}
}

func TestGroupUDPTimeoutStillRetriesOverTCP(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
			// Drop UDP so only the TCP retry can produce an answer.
			return
		}
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("slow.test. 60 IN A 10.0.0.1")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	pc, ln := listenTestUDPAndTCP(t)
	addr := ln.Addr().String()
	u := &dns.Server{PacketConn: pc, Handler: mux}
	s := &dns.Server{Listener: ln, Handler: mux}
	go u.ActivateAndServe()
	go s.ActivateAndServe()
	defer u.Shutdown()
	defer s.Shutdown()

	const timeout = 200 * time.Millisecond
	g := NewGroup([]string{addr}, timeout)
	// The caller's deadline is the same as the per-upstream timeout; the UDP
	// attempt must not consume all of it before the TCP retry starts.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	m := new(dns.Msg)
	m.SetQuestion("slow.test.", dns.TypeA)
	resp, e := g.Query(ctx, m)
	if e != nil {
		t.Fatal(e)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "10.0.0.1" {
		t.Fatalf("answer = %v, want the TCP answer", resp.Answer)
	}
}

func TestGroupUsesOneBudgetForUDPAndTCP(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		// Accept the TCP connection but never answer, and drop UDP as well.
		// A caller with no deadline must still be bounded by g.timeout.
	})
	pc, ln := listenTestUDPAndTCP(t)
	addr := ln.Addr().String()
	u := &dns.Server{PacketConn: pc, Handler: mux}
	s := &dns.Server{Listener: ln, Handler: mux}
	go u.ActivateAndServe()
	go s.ActivateAndServe()
	defer u.Shutdown()
	defer s.Shutdown()

	const timeout = 150 * time.Millisecond
	g := NewGroup([]string{addr}, timeout)
	m := new(dns.Msg)
	m.SetQuestion("stall.test.", dns.TypeA)

	start := time.Now()
	if _, e := g.Query(context.Background(), m); e == nil {
		t.Fatal("expected a timeout error")
	}
	if elapsed := time.Since(start); elapsed > timeout*4/3 {
		t.Fatalf("took %v with a %v budget; UDP and TCP must share one budget", elapsed, timeout)
	}
}

func TestGroupRejectsResponseWithMismatchedQuestion(t *testing.T) {
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Question[0].Name = "evil.test."
		rr, _ := dns.NewRR("evil.test. 60 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{addr}, time.Second)
	m := new(dns.Msg)
	m.SetQuestion("victim.test.", dns.TypeA)
	if resp, err := g.Query(context.Background(), m); err == nil {
		t.Fatalf("Query accepted a reply for a different question: %v", resp)
	}
}

func TestGroupRejectsReplyWithResponseBitClear(t *testing.T) {
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Response = false
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{addr}, time.Second)
	m := new(dns.Msg)
	m.SetQuestion("victim.test.", dns.TypeA)
	if resp, err := g.Query(context.Background(), m); err == nil {
		t.Fatalf("Query accepted a message without the QR bit: %v", resp)
	}
}

func TestGroupDoesNotLetFailedUpstreamWinRace(t *testing.T) {
	servfail := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
	})
	refused := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
	})
	good := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(50 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	for _, failed := range []string{servfail, refused} {
		g := NewGroup([]string{failed, good}, time.Second)
		m := new(dns.Msg)
		m.SetQuestion("test.com.", dns.TypeA)
		resp, err := g.Query(context.Background(), m)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("chose failed upstream response: %v", resp)
		}
	}
}

func TestGroupRetriesOverTCPWhenUDPReplyMismatches(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc("q.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			rr, _ := dns.NewRR("q.test. 60 IN A 10.0.0.1")
			m.Answer = append(m.Answer, rr)
		} else {
			m.Question[0].Name = "evil.test."
		}
		_ = w.WriteMsg(m)
	})
	pc, ln := listenTestUDPAndTCP(t)
	addr := ln.Addr().String()
	udpServer := &dns.Server{PacketConn: pc, Handler: mux}
	tcpServer := &dns.Server{Listener: ln, Handler: mux}
	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = udpServer.Shutdown(); _ = tcpServer.Shutdown() })

	g := NewGroup([]string{addr}, time.Second)
	m := new(dns.Msg)
	m.SetQuestion("q.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), m)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Name != "q.test." {
		t.Fatalf("answer = %v, want the TCP answer for q.test.", resp.Answer)
	}
}

func TestGroupReturnsProtocolErrorWhenAllUpstreamsRefuse(t *testing.T) {
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{addr}, time.Second)
	m := new(dns.Msg)
	m.SetQuestion("blocked.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), m)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if resp.Rcode != dns.RcodeRefused {
		t.Fatalf("Rcode = %s, want REFUSED", dns.RcodeToString[resp.Rcode])
	}
}

// Query receives exactly len(addrs) results. A worker that returns without
// sending — whether it panicked or noticed cancellation — must not hang the
// caller, and an already-cancelled context must not deadlock on the send.
func TestQueryNeverHangsOnCancelledContext(t *testing.T) {
	// An address that will never answer, so both workers are inside queryOne
	// when the context is cancelled.
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(200 * time.Millisecond)
	})
	g := NewGroup([]string{addr, addr}, time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = g.Query(ctx, requestFor("slow.test.", dns.TypeA))
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Query hung after cancellation")
	}
}

func requestFor(name string, qtype uint16) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	return msg
}

// Within one group, addresses race. A reply that carries no answer must not
// cancel a peer that is still working: one stale negative entry or one
// empty NOERROR would otherwise override a healthy upstream and change the
// routing decision the selector makes from it.
func TestGroupNegativeDoesNotCancelAnsweringPeer(t *testing.T) {
	fastNegative := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	// The peer answers inside the negative grace period: it must win.
	slowAnswer := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("china.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{fastNegative, slowAnswer}, 2*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("china.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("rcode=%d answers=%d, want the peer's answer: a negative reply must not cancel a peer", resp.Rcode, len(resp.Answer))
	}
}

// An empty NOERROR (NODATA) behaves the same way.
func TestGroupNODATADoesNotCancelAnsweringPeer(t *testing.T) {
	fastNODATA := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	slowAnswer := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("china.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{fastNODATA, slowAnswer}, 2*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("china.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers=%d, want the peer's answer: NODATA must not cancel a peer", len(resp.Answer))
	}
}

// The fast answer must still win when both sides answer: waiting for the peer
// is not allowed to cost latency in the normal case.
func TestGroupPositiveStillReturnsImmediately(t *testing.T) {
	fast := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(2 * time.Second)
	})
	g := NewGroup([]string{fast, slow}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	start := time.Now()
	if _, err := g.Query(context.Background(), req); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Query took %v; a positive answer must return without waiting for the slow peer", elapsed)
	}
}

// The race must not add latency: a positive answer returns as soon as it
// arrives, regardless of how slow the other addresses are.
func TestGroupPositiveAnswerLatency(t *testing.T) {
	fast := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(1500 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 2.2.2.2")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{fast, slow}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	t.Logf("Query returned in %v", elapsed)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Query took %v, want an immediate return once an answer arrives", elapsed)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(resp.Answer))
	}
}

// A negative answer must not wait out the whole per-upstream budget when the
// other addresses are silent. The group still must not let a fast negative
// cancel a peer that is mid-flight, so the wait is bounded by a grace period
// derived from the budget rather than the budget itself.
func TestGroupNegativeReturnsWithinGracePeriod(t *testing.T) {
	nx := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	silent := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(1500 * time.Millisecond)
	})
	g := NewGroup([]string{nx, silent}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("missing.test.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	t.Logf("NXDOMAIN with a silent peer returned in %v (rcode %d)", elapsed, resp.Rcode)
	// The grace is half the 5s budget, capped at negativeGraceCeiling.
	want := negativeGraceCeiling + 200*time.Millisecond
	if elapsed > want {
		t.Fatalf("NXDOMAIN took %v, want at most %v", elapsed, want)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", resp.Rcode)
	}
}

// The grace period must still be long enough for a peer that answers quickly
// with records to win.
func TestGroupNegativeGraceLetsFastAnswerWin(t *testing.T) {
	nx := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	answer := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(30 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{nx, answer}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want the peer's answer within the grace period", len(resp.Answer))
	}
}

// replyRank decides which non-settling reply survives while peers finish. It
// must distinguish the cases the resolver can act on: a definite statement
// about the name (NODATA, NXDOMAIN) beats a problem reaching the upstream
// (REFUSED, SERVFAIL), and a truncated answer beats a plain refusal because it
// still tells the client to retry over TCP.
func TestReplyRankOrdering(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	mk := func(rcode int, truncated bool) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Rcode = rcode
		m.Truncated = truncated
		return m
	}
	// A truncated reply is ranked on its own tier: truncation means records may
	// have been cut, so its RCODE says less than an untruncated one. Within the
	// truncated tier NODATA and NXDOMAIN still order the same way.
	ordered := []struct {
		name string
		msg  *dns.Msg
	}{
		{"NODATA", mk(dns.RcodeSuccess, false)},
		{"NXDOMAIN", mk(dns.RcodeNameError, false)},
		{"truncated NODATA", mk(dns.RcodeSuccess, true)},
		{"truncated NXDOMAIN", mk(dns.RcodeNameError, true)},
		{"REFUSED", mk(dns.RcodeRefused, false)},
		{"SERVFAIL", mk(dns.RcodeServerFailure, false)},
	}
	for i := 1; i < len(ordered); i++ {
		hi, lo := ordered[i-1], ordered[i]
		if replyRank(hi.msg, req) <= replyRank(lo.msg, req) {
			t.Errorf("%s (rank %d) must outrank %s (rank %d)",
				hi.name, replyRank(hi.msg, req), lo.name, replyRank(lo.msg, req))
		}
	}
}

// An NXDOMAIN may legitimately carry a CNAME chain in Answer (RFC 2308 §2.1).
// Having records must not make it settle the race: it is still a negative
// answer, and a peer may hold the name's real address.
func TestGroupNXDOMAINWithCNAMEDoesNotSettle(t *testing.T) {
	nx := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		c, _ := dns.NewRR("x.test. 60 IN CNAME missing.test.")
		m.Answer = []dns.RR{c}
		_ = w.WriteMsg(m)
	})
	answer := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(50 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{nx, answer}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ARecordsIn(resp)) == 0 {
		t.Fatalf("rcode=%d answers=%v: an NXDOMAIN carrying a CNAME settled the race", resp.Rcode, resp.Answer)
	}
}

// A CNAME-only answer to an address query is not decisive, so a silent peer
// still costs the negative grace rather than being cancelled instantly. The
// grace bounds it; the point is that the peer is given its window.
func TestGroupCNAMEOnlyWaitsWithinGrace(t *testing.T) {
	cnameOnly := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		c, _ := dns.NewRR("x.test. 60 IN CNAME y.test.")
		m.Answer = []dns.RR{c}
		_ = w.WriteMsg(m)
	})
	silent := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(5 * time.Second)
	})
	g := NewGroup([]string{cnameOnly, silent}, 2*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	elapsed := time.Since(start)
	if len(resp.Answer) == 0 {
		t.Fatalf("empty answer: %v", resp.Answer)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("a CNAME-only answer waited %v, beyond the grace", elapsed)
	}
}

// ARecordsIn reports whether msg carries any A record, regardless of RCODE.
func ARecordsIn(msg *dns.Msg) []*dns.A {
	var out []*dns.A
	for _, rr := range msg.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a)
		}
	}
	return out
}

// The grace period is a single window, not one per reply: three staggered
// negatives must not extend it.
func TestGroupGraceIsNotRestarted(t *testing.T) {
	staggered := func(delay time.Duration) string {
		return fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(delay)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(m)
		})
	}
	g := NewGroup([]string{
		staggered(0),
		staggered(150 * time.Millisecond),
		staggered(300 * time.Millisecond),
	}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	start := time.Now()
	if _, err := g.Query(context.Background(), req); err != nil {
		t.Fatalf("Query: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 400*time.Millisecond {
		t.Fatalf("staggered negatives took %v: the grace period is restarting", elapsed)
	}
}

// An answer arriving inside the grace window must be picked up even when a
// third address is slower still.
func TestGroupGracePicksUpMidWindowAnswer(t *testing.T) {
	negative := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	inWindow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 2.2.2.2")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	tooLate := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(400 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("x.test. 60 IN A 3.3.3.3")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{negative, inWindow, tooLate}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ARecordsIn(resp)) == 0 {
		t.Fatalf("the answer that arrived inside the window was dropped: rcode=%d %v", resp.Rcode, resp.Answer)
	}
}

// The grace period only exists because peers might answer. A single-address
// group has no peer to wait for, so a negative answer must return at once.
func TestGroupSingleAddressNegativeIsImmediate(t *testing.T) {
	nx := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{nx}, 5*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("single-address NXDOMAIN took %v", elapsed)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", resp.Rcode)
	}
}

// Within the grace window a better negative replaces a worse one. These are
// the replacements replyRank exists for.
func TestGroupBetterNegativeReplacesWorse(t *testing.T) {
	mk := func(delay time.Duration, rcode int) string {
		return fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(delay)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = rcode
			_ = w.WriteMsg(m)
		})
	}
	tests := []struct {
		name  string
		first int
		later int
	}{
		{"NXDOMAIN replaces REFUSED", dns.RcodeRefused, dns.RcodeNameError},
		{"NODATA replaces NXDOMAIN", dns.RcodeNameError, dns.RcodeSuccess},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGroup([]string{mk(0, tc.first), mk(50*time.Millisecond, tc.later)}, 5*time.Second)
			req := new(dns.Msg)
			req.SetQuestion("x.test.", dns.TypeA)
			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if resp.Rcode != tc.later {
				t.Fatalf("rcode = %d, want %d", resp.Rcode, tc.later)
			}
		})
	}
}

// A reply settles the race only if it carries records that answer the question.
// Counting any record lets a broken or hostile upstream attach one unrelated
// record, win the race, and cancel the peer that has the real answer — exactly
// the class of failure this race logic exists to prevent.
func TestGroupUnrelatedRecordDoesNotSettle(t *testing.T) {
	tests := []struct {
		name  string
		build func(*dns.Msg) []dns.RR
	}{
		{
			name: "record for another owner",
			build: func(*dns.Msg) []dns.RR {
				rr, _ := dns.NewRR("evil.example. 60 IN A 203.0.113.9")
				return []dns.RR{rr}
			},
		},
		{
			name: "record in the wrong class",
			build: func(*dns.Msg) []dns.RR {
				return []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: "test.com.", Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 60},
					A:   []byte{203, 0, 113, 9},
				}}
			},
		},
		{
			name: "record of a type that was not asked for",
			build: func(*dns.Msg) []dns.RR {
				rr, _ := dns.NewRR("test.com. 60 IN TXT \"poison\"")
				return []dns.RR{rr}
			},
		},
		{
			name: "orphaned signature",
			build: func(*dns.Msg) []dns.RR {
				rr, _ := dns.NewRR("test.com. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 test.com. AAAA")
				return []dns.RR{rr}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			junk := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Answer = tc.build(r)
				_ = w.WriteMsg(m)
			})
			real := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				time.Sleep(300 * time.Millisecond)
				m := new(dns.Msg)
				m.SetReply(r)
				rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			g := NewGroup([]string{junk, real}, 5*time.Second)

			req := new(dns.Msg)
			req.SetQuestion("test.com.", dns.TypeA)
			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			var gotReal bool
			for _, rr := range resp.Answer {
				if a, ok := rr.(*dns.A); ok && a.Hdr.Class == dns.ClassINET &&
					strings.EqualFold(a.Hdr.Name, "test.com.") && a.A.String() == "1.1.1.1" {
					gotReal = true
				}
			}
			if !gotReal {
				t.Fatalf("the peer with the real answer was cancelled: %v", resp.Answer)
			}
		})
	}
}

// A healthy peer slower than a fixed short cutoff must still win. This is the
// cost the grace period trades against: with half the budget it holds for a
// congested international upstream, but a peer that never answers is cut off
// before the full budget is spent.
func TestGroupSlowHealthyPeerWinsInsideGrace(t *testing.T) {
	nodata := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	// 300ms is beyond a naive fixed 200ms cutoff but well inside half of the
	// 2s default budget.
	healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{nodata, healthy}, 2*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ARecordsIn(resp)) == 0 {
		t.Fatalf("a 300ms healthy peer was discarded: rcode=%d %v", resp.Rcode, resp.Answer)
	}
}

// negativeGrace is half the budget, capped.
func TestNegativeGraceBoundaries(t *testing.T) {
	tests := []struct {
		timeout time.Duration
		want    time.Duration
	}{
		{0, negativeGraceCeiling},
		{-time.Second, negativeGraceCeiling},
		{2 * time.Second, time.Second},
		{5 * time.Second, negativeGraceCeiling},
		{400 * time.Millisecond, 200 * time.Millisecond},
		{10 * time.Millisecond, 5 * time.Millisecond},
	}
	for _, tc := range tests {
		if got := negativeGrace(tc.timeout); got != tc.want {
			t.Errorf("negativeGrace(%v) = %v, want %v", tc.timeout, got, tc.want)
		}
	}
}

// answeringOwners must stay linear in the number of records. A 64 KiB response
// holds at most a few thousand minimally-encoded CNAMEs, so a handful of
// milliseconds is the ceiling; a quadratic walk (the previous implementation)
// spent far longer and ran on the path before a race could be settled.
func TestAnsweringOwnersStaysLinear(t *testing.T) {
	build := func(n int) *dns.Msg {
		m := new(dns.Msg)
		for i := 0; i < n; i++ {
			m.Answer = append(m.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: "n" + strconv.Itoa(i) + ".test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET},
				Target: "n" + strconv.Itoa(i+1) + ".test.",
			})
		}
		return m
	}
	const n = 5000
	start := time.Now()
	owners := answeringOwners(build(n), "n0.test.", dns.ClassINET)
	elapsed := time.Since(start)
	if len(owners) != n+1 {
		t.Fatalf("owners = %d, want %d", len(owners), n+1)
	}
	if elapsed > 50*time.Millisecond {
		t.Fatalf("answeringOwners took %v for %d records; the walk is not linear", elapsed, n)
	}
}

// A CNAME loop must not make the walk spin.
func TestAnsweringOwnersStopsAtLoop(t *testing.T) {
	m := new(dns.Msg)
	m.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "a.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "b.test."},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "b.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "a.test."},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		owners := answeringOwners(m, "a.test.", dns.ClassINET)
		if len(owners) > 3 {
			t.Errorf("loop produced %d owners", len(owners))
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("answeringOwners did not terminate on a CNAME loop")
	}
}

// A reply settles the race only if its answer would survive sanitizing. The
// server's sanitizer drops an answer whose CNAMEs conflict, and drops a record
// that sits at a CNAME owner; settling on either cancels the peer holding the
// real answer and leaves the client with SERVFAIL or a bare CNAME.
func TestGroupStructurallyInvalidAnswerDoesNotSettle(t *testing.T) {
	shapes := []struct {
		name   string
		answer []string
	}{
		{
			name: "conflicting CNAMEs for one owner",
			answer: []string{
				"test.com. 60 IN CNAME a.test.",
				"test.com. 60 IN CNAME b.test.",
				"test.com. 60 IN A 1.2.3.4",
			},
		},
		{
			name: "A record at a CNAME owner",
			answer: []string{
				"test.com. 60 IN CNAME target.test.",
				"test.com. 60 IN A 1.2.3.4",
			},
		},
		{
			name:   "CNAME loop",
			answer: []string{"test.com. 60 IN CNAME loop.test.", "loop.test. 60 IN CNAME test.com."},
		},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			junk := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				for _, text := range sh.answer {
					rr, err := dns.NewRR(text)
					if err != nil {
						t.Errorf("parse %q: %v", text, err)
						return
					}
					m.Answer = append(m.Answer, rr)
				}
				_ = w.WriteMsg(m)
			})
			real := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				time.Sleep(300 * time.Millisecond)
				m := new(dns.Msg)
				m.SetReply(r)
				rr, _ := dns.NewRR("test.com. 60 IN A 1.2.3.4")
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			g := NewGroup([]string{junk, real}, 3*time.Second)

			req := new(dns.Msg)
			req.SetQuestion("test.com.", dns.TypeA)
			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			var gotReal bool
			for _, rr := range resp.Answer {
				if a, ok := rr.(*dns.A); ok && a.Hdr.Name == "test.com." && a.A.String() == "1.2.3.4" {
					gotReal = true
				}
			}
			if !gotReal || resp.Rcode != dns.RcodeSuccess {
				t.Fatalf("the peer with the real answer was cancelled: rcode=%d %v", resp.Rcode, resp.Answer)
			}
		})
	}
}

// Reproduced within one group, a DNAME reply is structurally valid after the
// server drops the DNAME record: the synthesized CNAME and the A record at its
// target form a normal chain. Settling on it is correct — the alternative is to
// wait for a peer that may never answer, and the sanitizer keeps the chain.
func TestGroupDNAMEChainSettles(t *testing.T) {
	dname := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, text := range []string{
			"example.com. 60 IN DNAME evil.test.",
			"www.example.com. 60 IN CNAME www.evil.test.",
			"www.evil.test. 60 IN A 1.2.3.4",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Errorf("parse %q: %v", text, err)
				return
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
	})
	g := NewGroup([]string{dname, slow}, 3*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("www.example.com.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("a DNAME chain waited %v; the chain after the DNAME is valid", elapsed)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("empty answer: %v", resp.Answer)
	}
}

// Duplicate identical CNAMEs (same owner, same target) are not a conflict and
// must still settle.
func TestGroupDuplicateCNAMESettles(t *testing.T) {
	dup := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, text := range []string{
			"test.com. 60 IN CNAME a.test.",
			"test.com. 60 IN CNAME a.test.",
			"a.test. 60 IN A 1.2.3.4",
		} {
			rr, _ := dns.NewRR(text)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
	})
	g := NewGroup([]string{dup, slow}, 3*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	start := time.Now()
	if _, err := g.Query(context.Background(), req); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("identical duplicate CNAMEs were treated as a conflict (%v)", elapsed)
	}
}

// A reply that answers the question but fails the caller's policy is not a
// negative one. It must not start the short negative window: the peer that
// could satisfy the policy deserves the full per-upstream budget. Only a
// genuinely negative reply takes the short window.
func TestGroupPolicyRejectedAnswerWaitsFullBudget(t *testing.T) {
	mixed := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	// Later than negativeGrace(3s) == 1s, but inside the 3s budget.
	allChina := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(1500 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{mixed, allChina}, 3*time.Second)
	g.SetDecisive(func(m *dns.Msg) bool {
		for _, rr := range m.Answer {
			if a, ok := rr.(*dns.A); ok && a.A.String() != "1.1.1.1" {
				return false
			}
		}
		return true
	})

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("the policy-rejected answer came back, cancelling the peer at 1.5s: %v", resp.Answer)
	}
}

// With the predicate installed, a genuinely negative reply keeps the short
// window; the change above must not slow every NXDOMAIN down.
func TestGroupNegativeWithPredicateStillUsesGrace(t *testing.T) {
	nx := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	silent := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(5 * time.Second)
	})
	g := NewGroup([]string{nx, silent}, 3*time.Second)
	g.SetDecisive(func(*dns.Msg) bool { return true })

	req := new(dns.Msg)
	req.SetQuestion("x.test.", dns.TypeA)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d", resp.Rcode)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("a negative reply took %v; it must use the grace, not the full budget", elapsed)
	}
}

// Fallback interaction with the policy predicate: a policy-rejected answer is
// still a candidate. A later reply the predicate accepts settles immediately;
// a later negative does not displace it.
func TestGroupPolicyRejectedFallbackRanking(t *testing.T) {
	mixed := func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	}
	onlyChina := func(predicateAccepts *dns.Msg) {}

	t.Run("acceptable answer settles at once", func(t *testing.T) {
		first := fakeUpstream(t, mixed)
		acceptable := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(100 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
			m.Answer = []dns.RR{rr}
			_ = w.WriteMsg(m)
		})
		g := NewGroup([]string{first, acceptable}, 2*time.Second)
		g.SetDecisive(allChinaPredicate)
		req := new(dns.Msg)
		req.SetQuestion("test.com.", dns.TypeA)
		resp, err := g.Query(context.Background(), req)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("the acceptable answer did not win: %v", resp.Answer)
		}
	})

	t.Run("later negative does not displace it", func(t *testing.T) {
		first := fakeUpstream(t, mixed)
		nx := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(100 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(m)
		})
		g := NewGroup([]string{first, nx}, 2*time.Second)
		g.SetDecisive(allChinaPredicate)
		req := new(dns.Msg)
		req.SetQuestion("test.com.", dns.TypeA)
		resp, err := g.Query(context.Background(), req)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 2 {
			t.Fatalf("a negative displaced the record-bearing fallback: rcode=%d %v", resp.Rcode, resp.Answer)
		}
	})
	_ = onlyChina
}

// allChinaPredicate accepts an answer only when every A address is 1.1.1.1.
func allChinaPredicate(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() != "1.1.1.1" {
			return false
		}
	}
	return true
}

// For an address query a lone CNAME is not an answer: it is the same empty
// result as NODATA at that type. Settling on it cancels a peer that is 50ms
// away from the address, and the pipeline agrees it is not decisive —
// passthroughScore and negativeScore both rate a CNAME-only reply below a
// record of the requested type.
func TestGroupCNAMEOnlyDoesNotSettleAddressQuery(t *testing.T) {
	cnameOnly := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		c, _ := dns.NewRR("test.com. 60 IN CNAME target.test.com.")
		m.Answer = []dns.RR{c}
		_ = w.WriteMsg(m)
	})
	withAddress := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(50 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		c, _ := dns.NewRR("test.com. 60 IN CNAME target.test.com.")
		a, _ := dns.NewRR("target.test.com. 60 IN A 9.9.9.9")
		m.Answer = []dns.RR{c, a}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{cnameOnly, withAddress}, 2*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ARecordsIn(resp)) == 0 {
		t.Fatalf("a CNAME-only reply settled an A query and cancelled the peer with the address: %v", resp.Answer)
	}
}

// A CNAME query is answered by a CNAME, so it must still settle at once.
func TestGroupCNAMEQuerySettles(t *testing.T) {
	up := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		c, _ := dns.NewRR("test.com. 60 IN CNAME target.test.com.")
		m.Answer = []dns.RR{c}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
	})
	g := NewGroup([]string{up, slow}, 2*time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeCNAME)
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("empty answer: %v", resp.Answer)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("a CNAME query waited %v", elapsed)
	}
}

// The decisive predicate is the caller's; this pins that a China address
// alongside 0.0.0.0 is accepted, which is what the server's predicate must do
// to agree with the selector.
func TestDecisivePredicateReceivesUnspecifiedAddress(t *testing.T) {
	mixed := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, ip := range []string{"1.1.1.1", "0.0.0.0"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
	})
	g := NewGroup([]string{mixed, slow}, 2*time.Second)
	var sawUnspecified bool
	g.SetDecisive(func(m *dns.Msg) bool {
		for _, rr := range m.Answer {
			if a, ok := rr.(*dns.A); ok && a.A.IsUnspecified() {
				sawUnspecified = true
			}
		}
		return true
	})

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	start := time.Now()
	if _, err := g.Query(context.Background(), req); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if !sawUnspecified {
		t.Fatal("the predicate never saw the 0.0.0.0 record")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("the race waited %v although the predicate accepted", elapsed)
	}
}

// A 0.0.0.0-only reply is not an answer: the policy filters unspecified
// addresses out of the address set, so settling on one cancels a peer that has
// a real address and the client receives a block for a name that resolves.
func TestGroupUnspecifiedOnlyDoesNotSettle(t *testing.T) {
	blocking := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 0.0.0.0")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	real := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 9.9.9.9")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{blocking, real}, time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ARecordsIn(resp)) == 0 {
		t.Fatalf("a 0.0.0.0-only reply settled the race: %v", resp.Answer)
	}
	if a := ARecordsIn(resp)[0]; a.A.IsUnspecified() {
		t.Fatalf("the client received the blocking address instead of the real one: %v", resp.Answer)
	}
}

// A protocol failure says nothing about the name, so it must not start the
// negative grace: doing so cancels a peer that can still answer inside the
// budget.
func TestGroupProtocolFailureDoesNotStartGrace(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeFormatError} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			failing := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Rcode = rcode
				_ = w.WriteMsg(m)
			})
			// Answers after the 1s grace but inside the 2s budget.
			healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				time.Sleep(1200 * time.Millisecond)
				m := new(dns.Msg)
				m.SetReply(r)
				rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			g := NewGroup([]string{failing, healthy}, 2*time.Second)

			req := new(dns.Msg)
			req.SetQuestion("test.com.", dns.TypeA)
			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if len(ARecordsIn(resp)) == 0 {
				t.Fatalf("rcode %d cut the race short and lost the peer's answer", rcode)
			}
		})
	}
}

// A QCLASS=ANY query is answered with ordinary IN records. The sanitizer
// treats the class as a wildcard, so the race must too: otherwise an ordinary
// IN answer never settles and a peer returning NODATA can win.
func TestGroupClassANYQuerySettlesOnINRecord(t *testing.T) {
	up := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
	})
	g := NewGroup([]string{up, slow}, time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	req.Question[0].Qclass = dns.ClassANY
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("an IN answer did not settle a QCLASS=ANY query: %v", resp.Answer)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("the race waited %v; an ordinary IN record must settle a wildcard-class query", elapsed)
	}
}

// A QCLASS=ANY reply whose A record sits behind a CNAME must still settle the
// race: the chain walkers compare classes, and a wildcard-class question sees
// ordinary IN records.
func TestGroupClassANYChainSettles(t *testing.T) {
	up := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		c, _ := dns.NewRR("test.com. 60 IN CNAME target.test.")
		a, _ := dns.NewRR("target.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{c, a}
		_ = w.WriteMsg(m)
	})
	slow := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(300 * time.Millisecond)
	})
	g := NewGroup([]string{up, slow}, time.Second)

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	req.Question[0].Qclass = dns.ClassANY
	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ARecordsIn(resp)) == 0 {
		t.Fatalf("no address: %v", resp.Answer)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("a wildcard-class chain waited %v", elapsed)
	}
}

// A message the sanitizer will discard is not a negative answer. Ranking it as
// NODATA let a broken peer beat a valid NXDOMAIN from another peer in the same
// group, and the server then turned the exchange into SERVFAIL; starting the
// grace on one let it preempt a healthy peer.
func TestGroupStructurallyInvalidReplyIsNotANegative(t *testing.T) {
	malformedAnswer := func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		for _, target := range []string{"a.test.", "b.test."} {
			c, err := dns.NewRR("test.com. 60 IN CNAME " + target)
			if err != nil {
				t.Errorf("parse: %v", err)
				return m
			}
			m.Answer = append(m.Answer, c)
		}
		return m
	}

	t.Run("does not outrank a valid negative", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("test.com.", dns.TypeA)
		malformed := malformedAnswer(req)
		nxdomain := new(dns.Msg)
		nxdomain.SetReply(req)
		nxdomain.Rcode = dns.RcodeNameError

		if replyRank(malformed, req) >= replyRank(nxdomain, req) {
			t.Fatalf("malformed rank %d, NXDOMAIN rank %d",
				replyRank(malformed, req), replyRank(nxdomain, req))
		}
	})

	t.Run("does not start the grace", func(t *testing.T) {
		broken := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			_ = w.WriteMsg(malformedAnswer(r))
		})
		healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(1500 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
			m.Answer = []dns.RR{rr}
			_ = w.WriteMsg(m)
		})
		g := NewGroup([]string{broken, healthy}, 3*time.Second)

		req := new(dns.Msg)
		req.SetQuestion("test.com.", dns.TypeA)
		resp, err := g.Query(context.Background(), req)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(ARecordsIn(resp)) == 0 {
			t.Fatalf("the healthy peer's answer was lost: %v", resp.Answer)
		}
	})
}

// Only NOERROR and NXDOMAIN describe the name. The extended rcodes are
// failures too, and must not settle a race nor start the grace.
func TestUsableResponseRejectsExtendedErrors(t *testing.T) {
	for _, rcode := range []int{
		dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError,
		dns.RcodeBadVers, dns.RcodeNotAuth, dns.RcodeYXDomain, dns.RcodeNotZone,
	} {
		m := new(dns.Msg)
		m.Response = true
		m.Rcode = rcode
		if usableResponse(m) {
			t.Errorf("rcode %d (%s) is treated as a usable answer", rcode, dns.RcodeToString[rcode])
		}
	}
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		m := new(dns.Msg)
		m.Response = true
		m.Rcode = rcode
		if !usableResponse(m) {
			t.Errorf("rcode %d (%s) is rejected but describes the name", rcode, dns.RcodeToString[rcode])
		}
	}
}

// `structurallyValid` decides only whether a reply is well formed: the rcode
// is `usableResponse`'s job, and both feed different decisions. A legitimate
// reply of any rcode must pass the structural test, or the ranking would throw
// away replies it needs to rank.
func TestStructurallyValidJudgesShapeOnly(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("WWW.Test.COM.", dns.TypeA)

	legitimate := map[string]func() *dns.Msg{
		"plain A": func() *dns.Msg {
			m := new(dns.Msg)
			m.SetReply(req)
			rr, _ := dns.NewRR("www.test.com. 60 IN A 1.1.1.1")
			m.Answer = []dns.RR{rr}
			return m
		},
		"empty NOERROR": func() *dns.Msg { m := new(dns.Msg); m.SetReply(req); return m },
		"NXDOMAIN with SOA": func() *dns.Msg {
			m := new(dns.Msg)
			m.SetReply(req)
			m.Rcode = dns.RcodeNameError
			soa, _ := dns.NewRR("test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60")
			m.Ns = []dns.RR{soa}
			return m
		},
		"CNAME chain": func() *dns.Msg {
			m := new(dns.Msg)
			m.SetReply(req)
			c, _ := dns.NewRR("www.test.com. 60 IN CNAME a.test.")
			a, _ := dns.NewRR("a.test. 60 IN A 1.1.1.1")
			m.Answer = []dns.RR{c, a}
			return m
		},
		"truncated": func() *dns.Msg { m := new(dns.Msg); m.SetReply(req); m.Truncated = true; return m },
		"REFUSED":   func() *dns.Msg { m := new(dns.Msg); m.SetReply(req); m.Rcode = dns.RcodeRefused; return m },
		"SERVFAIL":  func() *dns.Msg { m := new(dns.Msg); m.SetReply(req); m.Rcode = dns.RcodeServerFailure; return m },
	}
	for name, build := range legitimate {
		if !structurallyValid(build(), req) {
			t.Errorf("a legitimate %s reply was rejected", name)
		}
	}

	malformed := map[string]func() *dns.Msg{
		"conflicting CNAMEs": func() *dns.Msg {
			m := new(dns.Msg)
			m.SetReply(req)
			for _, target := range []string{"a.test.", "b.test."} {
				c, _ := dns.NewRR("www.test.com. 60 IN CNAME " + target)
				m.Answer = append(m.Answer, c)
			}
			return m
		},
		"CNAME loop": func() *dns.Msg {
			m := new(dns.Msg)
			m.SetReply(req)
			c1, _ := dns.NewRR("www.test.com. 60 IN CNAME loop.test.")
			c2, _ := dns.NewRR("loop.test. 60 IN CNAME www.test.com.")
			m.Answer = []dns.RR{c1, c2}
			return m
		},
		"nil":   func() *dns.Msg { return nil },
		"query": func() *dns.Msg { m := new(dns.Msg); m.SetQuestion("www.test.com.", dns.TypeA); return m },
	}
	for name, build := range malformed {
		if structurallyValid(build(), req) {
			t.Errorf("a malformed %s reply was accepted", name)
		}
	}
}

// A record-bearing answer outranks every negative, and a negative that arrived
// earlier must not cut short the peer that could still satisfy the policy.
// Without both, a NXDOMAIN arriving first started the grace, the mixed answer
// arriving second kept the window open, and the all-China peer — 1.5 s away
// inside a 3 s budget — was cancelled: the client received the mixed answer
// and its foreign address went into the foreign set.
func TestGroupRecordBearingAnswerSurvivesEarlierNegative(t *testing.T) {
	negative := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})
	mixed := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(50 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
			rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	allChina := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(1500 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{negative, mixed, allChina}, 3*time.Second)
	g.SetDecisive(func(m *dns.Msg) bool {
		for _, rr := range m.Answer {
			if a, ok := rr.(*dns.A); ok && a.A.String() != "1.1.1.1" {
				return false
			}
		}
		return len(m.Answer) > 0
	})

	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("the mixed answer was returned instead of waiting for the policy one: %v", resp.Answer)
	}
}

// A reply the sanitizer salvages is not a failure. A CNAME owner carrying an A
// record is illegal, but sanitizeAResponse drops that one record and keeps the
// chain, so ranking the whole reply as SERVFAIL-tier let a fast failure beat a
// usable answer.
func TestGroupSalvageableAnswerOutranksFailure(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)

	salvageable := new(dns.Msg)
	salvageable.SetReply(req)
	for _, text := range []string{
		"test.com. 60 IN CNAME target.test.",
		"test.com. 60 IN A 8.8.8.8",
		"target.test. 60 IN A 1.1.1.1",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		salvageable.Answer = append(salvageable.Answer, rr)
	}
	failure := new(dns.Msg)
	failure.SetReply(req)
	failure.Rcode = dns.RcodeServerFailure

	if !structurallyValid(salvageable, req) {
		t.Fatal("an answer the sanitizer keeps was judged structurally invalid")
	}
	if replyRank(salvageable, req) <= replyRank(failure, req) {
		t.Fatalf("salvageable rank %d, failure rank %d",
			replyRank(salvageable, req), replyRank(failure, req))
	}
}

// Once a record-bearing answer is in hand, a later negative must neither
// displace it nor re-open the window that would cancel a policy-satisfying
// peer — while a group with nothing but negatives still returns after the
// grace rather than waiting out the budget.
func TestGroupGraceStaysClosedAfterRecords(t *testing.T) {
	t.Run("later negative neither displaces nor re-opens", func(t *testing.T) {
		mixed := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
				rr, _ := dns.NewRR("test.com. 60 IN A " + ip)
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		})
		negative := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(50 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(m)
		})
		policy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(600 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			rr, _ := dns.NewRR("test.com. 60 IN A 1.1.1.1")
			m.Answer = []dns.RR{rr}
			_ = w.WriteMsg(m)
		})
		g := NewGroup([]string{mixed, negative, policy}, time.Second)
		g.SetDecisive(func(m *dns.Msg) bool {
			for _, rr := range m.Answer {
				if a, ok := rr.(*dns.A); ok && a.A.String() != "1.1.1.1" {
					return false
				}
			}
			return len(m.Answer) > 0
		})

		req := new(dns.Msg)
		req.SetQuestion("test.com.", dns.TypeA)
		resp, err := g.Query(context.Background(), req)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("did not wait for the policy answer: %v", resp.Answer)
		}
	})

	t.Run("a purely negative group still returns after the grace", func(t *testing.T) {
		negative := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(m)
		})
		silent := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(5 * time.Second)
		})
		g := NewGroup([]string{negative, silent}, 2*time.Second)

		req := new(dns.Msg)
		req.SetQuestion("x.test.", dns.TypeA)
		start := time.Now()
		resp, err := g.Query(context.Background(), req)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if resp.Rcode != dns.RcodeNameError {
			t.Fatalf("rcode = %d", resp.Rcode)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("a purely negative group waited %v", elapsed)
		}
	})
}

// `usableCNAMEChain` must return true exactly when sanitizeAResponse keeps any
// part of the answer. A CNAME owner carrying other data is salvaged
// record-by-record, so it passes; conflicting targets, loops, and a chain that
// switches class make the sanitizer discard the whole answer, so they do not.
//
// These are hand-written expectations, not a comparison against the sanitizer:
// the upstream package cannot import the server, and a test that calls a
// sanitizer does not exist. The equivalence is therefore asserted here and
// checked end to end by TestDeliveryDifferential and its class variant, which
// drive a real Group and a real server. The name says what is checked; the old
// one claimed a comparison that never happened.
func TestUsableCNAMEChainVerdicts(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)

	// qclass is a dimension: under QCLASS=ANY the sanitizer admits records of
	// any class, so a chain that changes class midway is discarded whole and
	// this predicate must say so too.
	tests := []struct {
		name   string
		answer []string
		qclass uint16
		want   bool
	}{
		{"plain A", []string{"test.com. 60 IN A 1.1.1.1"}, dns.ClassINET, true},
		{"simple chain", []string{
			"test.com. 60 IN CNAME a.test.",
			"a.test. 60 IN A 1.1.1.1",
		}, dns.ClassINET, true},
		{"CNAME owner carrying an A", []string{
			"test.com. 60 IN CNAME target.test.",
			"test.com. 60 IN A 8.8.8.8",
			"target.test. 60 IN A 1.1.1.1",
		}, dns.ClassINET, true},
		{"conflicting targets", []string{
			"test.com. 60 IN CNAME a.test.",
			"test.com. 60 IN CNAME b.test.",
		}, dns.ClassINET, false},
		{"loop", []string{
			"test.com. 60 IN CNAME loop.test.",
			"loop.test. 60 IN CNAME test.com.",
		}, dns.ClassINET, false},
		{"self reference", []string{"test.com. 60 IN CNAME test.com."}, dns.ClassINET, false},
		{"ANY: chain that switches class", []string{
			"test.com. 60 IN CNAME a.test.",
			"a.test. 60 CH CNAME b.test.",
		}, dns.ClassANY, false},
		{"ANY: single-class chain is fine", []string{
			"test.com. 60 IN CNAME a.test.",
			"a.test. 60 IN CNAME b.test.",
		}, dns.ClassANY, true},
	}

	// carriesDeliverableRecord must agree with the sanitizer for the same
	// reason: a record reached through the chain in another class is dropped
	// there, so counting it here reports a deliverable answer that arrives at
	// the client as nil.
	deliverable := []struct {
		name   string
		answer []string
		want   bool
	}{
		{"same-class chain", []string{
			"test.com. 60 IN CNAME a.test.",
			"a.test. 60 IN A 6.6.6.6",
		}, true},
		{"address in another class", []string{
			"test.com. 60 IN CNAME a.test.",
			"a.test. 60 CH A 6.6.6.6",
		}, false},
	}
	for _, tc := range deliverable {
		t.Run("deliverable/"+tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Question[0].Qclass = dns.ClassANY
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			if got := carriesDeliverableRecord(msg, msg.Question[0], "test.com."); got != tc.want {
				t.Fatalf("deliverable = %v, want %v", got, tc.want)
			}
		})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Question[0].Qclass = tc.qclass
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			if got := usableCNAMEChain(msg, "test.com.", tc.qclass); got != tc.want {
				t.Fatalf("discardable = %v, want %v", got, tc.want)
			}
		})
	}
}

// A NOERROR carrying only a record the sanitizer will drop is not an answer.
// Ranking it above a valid NXDOMAIN, or letting it hold the grace closed, made
// the client receive an empty NOERROR instead of the name's real status.
func TestGroupUnrelatedRecordDoesNotOutrankNegative(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)

	junk := new(dns.Msg)
	junk.SetReply(req)
	txt, err := dns.NewRR(`test.com. 60 IN TXT "junk"`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	junk.Answer = []dns.RR{txt}

	nxdomain := new(dns.Msg)
	nxdomain.SetReply(req)
	nxdomain.Rcode = dns.RcodeNameError

	nodata := new(dns.Msg)
	nodata.SetReply(req)

	answer := new(dns.Msg)
	answer.SetReply(req)
	a, err := dns.NewRR("test.com. 60 IN A 1.1.1.1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	answer.Answer = []dns.RR{a}

	ranking := []struct {
		name string
		msg  *dns.Msg
	}{
		{"valid A", answer},
		{"NODATA", nodata},
		{"NXDOMAIN", nxdomain},
		{"unrelated TXT", junk},
	}
	for i := 1; i < len(ranking); i++ {
		hi, lo := ranking[i-1], ranking[i]
		if replyRank(hi.msg, req) <= replyRank(lo.msg, req) {
			t.Fatalf("%s (rank %d) must outrank %s (rank %d)",
				hi.name, replyRank(hi.msg, req), lo.name, replyRank(lo.msg, req))
		}
	}
}

// The reply ranking decides which non-settling reply survives, so it must
// distinguish what the client can actually use. A CNAME-only or 0.0.0.0 answer
// to an A query delivers no address and must not tie with a mixed answer, and
// an NXDOMAIN carrying a CNAME chain is still a negative — ranking it above
// NODATA would tell the client a name does not exist when another peer said it
// does.
func TestReplyRankReflectsDeliverableRecords(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)

	build := func(rcode int, answers ...string) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Rcode = rcode
		for _, text := range answers {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}

	ranking := []struct {
		name string
		msg  *dns.Msg
	}{
		{"deliverable A", build(dns.RcodeSuccess, "test.com. 60 IN A 1.1.1.1")},
		{"NODATA", build(dns.RcodeSuccess)},
		{"NXDOMAIN", build(dns.RcodeNameError)},
		{"SERVFAIL", build(dns.RcodeServerFailure)},
	}
	for i := 1; i < len(ranking); i++ {
		hi, lo := ranking[i-1], ranking[i]
		if replyRank(hi.msg, req) <= replyRank(lo.msg, req) {
			t.Fatalf("%s (%d) must outrank %s (%d)",
				hi.name, replyRank(hi.msg, req), lo.name, replyRank(lo.msg, req))
		}
	}

	// An NXDOMAIN carrying a CNAME chain is still a negative: it must rank
	// with a plain NXDOMAIN, below NODATA.
	if got, want := replyRank(build(dns.RcodeNameError, "test.com. 60 IN CNAME gone.test."), req),
		replyRank(build(dns.RcodeNameError), req); got != want {
		t.Fatalf("NXDOMAIN with a CNAME ranked %d, want %d", got, want)
	}

	// Neither a CNAME-only nor a 0.0.0.0 answer delivers an address for an A
	// query, so neither may reach the top tier. A CNAME chain is a real
	// statement about the name — the NODATA of the requested type — while a
	// 0.0.0.0 record is the address set's way of saying "blocked", which the
	// policy and the set writer both skip.
	if got := replyRank(build(dns.RcodeSuccess, "test.com. 60 IN CNAME target.test."), req); got != 5 {
		t.Fatalf("a CNAME-only reply ranked %d, want the NODATA tier", got)
	}
	if got := replyRank(build(dns.RcodeSuccess, "test.com. 60 IN A 0.0.0.0"), req); got != 0 {
		t.Fatalf("a 0.0.0.0 reply ranked %d, want the garbage tier", got)
	}
}

// `deliverableRecord` decides which replies rank as an answer, so it must be
// correct for every qtype. An earlier version enumerated record types in a
// switch and quietly rejected every type it did not list — AAAA, MX, TXT, NS
// and HTTPS answers could not settle a race at all.
func TestDeliverableRecordCoversEveryQtype(t *testing.T) {
	tests := []struct {
		qtype  uint16
		name   string
		answer string
		want   bool
	}{
		{dns.TypeA, "A answered by A", "test.com. 60 IN A 1.1.1.1", true},
		{dns.TypeA, "A answered by a CNAME alone", "test.com. 60 IN CNAME t.test.", false},
		{dns.TypeA, "A answered by 0.0.0.0", "test.com. 60 IN A 0.0.0.0", false},
		{dns.TypeA, "A answered by TXT", `test.com. 60 IN TXT "x"`, false},
		{dns.TypeAAAA, "AAAA answered by AAAA", "test.com. 60 IN AAAA 2001:db8::1", true},
		{dns.TypeAAAA, "AAAA answered by A", "test.com. 60 IN A 1.1.1.1", false},
		{dns.TypeMX, "MX answered by MX", "test.com. 60 IN MX 10 mail.test.com.", true},
		{dns.TypeTXT, "TXT answered by TXT", `test.com. 60 IN TXT "hello"`, true},
		{dns.TypeNS, "NS answered by NS", "test.com. 60 IN NS ns.test.com.", true},
		{dns.TypeSOA, "SOA answered by SOA", "test.com. 60 IN SOA ns.test.com. hostmaster.test.com. 1 2 3 4 60", true},
		{dns.TypeCNAME, "CNAME answered by CNAME", "test.com. 60 IN CNAME t.test.", true},
		{dns.TypeHTTPS, "HTTPS answered by HTTPS", `test.com. 60 IN HTTPS 1 . alpn="h2"`, true},
		{dns.TypeRRSIG, "RRSIG answered by RRSIG", "test.com. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 test.com. AAAA", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := new(dns.Msg)
			req.SetQuestion("test.com.", tc.qtype)
			msg := new(dns.Msg)
			msg.SetReply(req)
			rr, err := dns.NewRR(tc.answer)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.answer, err)
			}
			msg.Answer = []dns.RR{rr}
			if got := deliverableRecord(msg, req); got != tc.want {
				t.Fatalf("deliverable = %v, want %v", got, tc.want)
			}
		})
	}

	// §3.3: ANY accepts any non-signature record; a signature alone is not an
	// answer.
	any := new(dns.Msg)
	any.SetQuestion("test.com.", dns.TypeANY)
	for _, tc := range []struct {
		record string
		want   bool
	}{
		{"test.com. 60 IN A 1.1.1.1", true},
		{"test.com. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 test.com. AAAA", false},
	} {
		msg := new(dns.Msg)
		msg.SetReply(any)
		rr, err := dns.NewRR(tc.record)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.record, err)
		}
		msg.Answer = []dns.RR{rr}
		if got := deliverableRecord(msg, any); got != tc.want {
			t.Fatalf("ANY with %q: deliverable = %v, want %v", tc.record, got, tc.want)
		}
	}
}

// A CNAME owner cannot carry other data (RFC 1034 §3.6.2) and the sanitizer
// drops it. Counting that record as an answer let a reply of `CNAME + A at the
// same owner` settle the race, and the client received a bare CNAME while a
// peer was 100 ms from delivering the address.
func TestCNAMEOwnerDataIsNotAnAnswer(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)

	smuggling := new(dns.Msg)
	smuggling.SetReply(req)
	for _, text := range []string{
		"test.com. 60 IN CNAME target.test.",
		"test.com. 60 IN A 8.8.8.8",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		smuggling.Answer = append(smuggling.Answer, rr)
	}
	if answered(smuggling, req) {
		t.Fatal("a reply with an A at a CNAME owner settled the race")
	}
	if deliverableRecord(smuggling, req) {
		t.Fatal("a reply with an A at a CNAME owner counted as deliverable")
	}

	// A real chain still counts.
	proper := new(dns.Msg)
	proper.SetReply(req)
	for _, text := range []string{
		"test.com. 60 IN CNAME target.test.",
		"target.test. 60 IN A 1.1.1.1",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		proper.Answer = append(proper.Answer, rr)
	}
	if !answered(proper, req) || !deliverableRecord(proper, req) {
		t.Fatal("a proper CNAME chain was rejected")
	}
}

// The negative grace is for negative answers: a reply the ranking treats as
// garbage (rank 0) must not start it, or the timer hands that reply the win
// over a peer that is about to deliver a real address.
func TestGraceDoesNotOpenOnGarbage(t *testing.T) {
	garbage := map[string]string{
		"0.0.0.0 only":    "test.com. 60 IN A 0.0.0.0",
		"unrelated owner": "evil.example. 60 IN A 8.8.8.8",
		"wrong type":      "test.com. 60 IN TXT \"x\"",
	}
	for name, record := range garbage {
		t.Run(name, func(t *testing.T) {
			junk := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				rr, err := dns.NewRR(record)
				if err != nil {
					t.Errorf("parse %q: %v", record, err)
					return
				}
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				time.Sleep(1200 * time.Millisecond)
				m := new(dns.Msg)
				m.SetReply(r)
				rr, _ := dns.NewRR("test.com. 60 IN A 1.2.3.4")
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			g := NewGroup([]string{junk, healthy}, 2*time.Second)

			req := new(dns.Msg)
			req.SetQuestion("test.com.", dns.TypeA)
			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			records := ARecordsIn(resp)
			if len(records) == 0 || records[0].A.IsUnspecified() {
				t.Fatalf("the junk reply won over a real address: %v", resp.Answer)
			}
		})
	}
}

// §3.3's order is NODATA > NXDOMAIN > truncated > REFUSED > SERVFAIL. A
// truncated reply that still carries records must therefore outrank REFUSED —
// TC tells the client to retry over TCP, a refusal tells it to give up.
func TestTruncatedOutranksRefused(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeA)

	truncated := new(dns.Msg)
	truncated.SetReply(req)
	truncated.Truncated = true
	rr, err := dns.NewRR("test.com. 60 IN A 6.6.6.6")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	truncated.Answer = []dns.RR{rr}

	refused := new(dns.Msg)
	refused.SetReply(req)
	refused.Rcode = dns.RcodeRefused

	if replyRank(truncated, req) <= replyRank(refused, req) {
		t.Fatalf("truncated rank %d, REFUSED rank %d",
			replyRank(truncated, req), replyRank(refused, req))
	}
}

// An ANY query accepts any non-signature record; a signature alone is not an
// answer, and counting it made an RRSIG-only reply displace a NODATA and hold
// the grace closed.
func TestANYSignatureOnlyIsNotDeliverable(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("test.com.", dns.TypeANY)
	msg := new(dns.Msg)
	msg.SetReply(req)
	rr, err := dns.NewRR("test.com. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 test.com. AAAA")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg.Answer = []dns.RR{rr}

	if deliverableRecord(msg, req) {
		t.Fatal("a signature-only ANY answer counted as deliverable")
	}
	// A signature alone is not an answer: the sanitizer drops an RRSIG whose
	// RRset did not survive, so the client would receive nothing. It is
	// garbage — and must not open the grace, or it beats a peer that is about
	// to deliver a real record.
	if got := replyRank(msg, req); got >= replyRank(mustNODATA(t, req), req) {
		t.Fatalf("signature-only ANY ranked %d, want below the NODATA tier", got)
	}
}

func mustNODATA(t *testing.T, req *dns.Msg) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetReply(req)
	return m
}

// An RRSIG query whose answer sits at a CNAME owner must be deliverable: the
// sanitizer keeps that signature for an RRSIG query, so the CNAME-owner rule
// must not reject it.
func TestRRSIGAtCNAMEOwnerIsDeliverable(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("www.test.", dns.TypeRRSIG)
	msg := new(dns.Msg)
	msg.SetReply(req)
	for _, text := range []string{
		"www.test. 60 IN CNAME target.test.",
		"www.test. 60 IN RRSIG CNAME 8 2 60 20300101000000 20200101000000 1 test. AAAA",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	if !deliverableRecord(msg, req) {
		t.Fatal("an RRSIG at a CNAME owner was judged non-deliverable")
	}
	if !answered(msg, req) {
		t.Fatal("an RRSIG at a CNAME owner could not settle")
	}
}

// `classify` is the only place the race's rules live, so its six kinds must be
// correct for every shape an upstream can return. This table is the contract:
// a change that reclassifies any row is a behaviour change and must be argued.
func TestClassifyContract(t *testing.T) {
	tests := []struct {
		name   string
		rcode  int
		trunc  bool
		answer []string
		want   kind
	}{
		{"deliverable A", dns.RcodeSuccess, false, []string{"t.test. 60 IN A 1.1.1.1"}, kindDeliverable},
		{"NODATA", dns.RcodeSuccess, false, nil, kindNODATA},
		{"NODATA with a CNAME chain", dns.RcodeSuccess, false, []string{"t.test. 60 IN CNAME a.test."}, kindNODATA},
		// A chain for a name the question never reaches is data the sanitizer
		// drops, not a statement about the name.
		{"garbage: unrelated CNAME chain", dns.RcodeSuccess, false, []string{"junk.test. 60 IN CNAME elsewhere.test."}, kindGarbage},
		// A signature alone delivers nothing: the sanitizer drops an RRSIG
		// whose covered RRset did not survive.
		{"garbage: signature only", dns.RcodeSuccess, false, []string{
			"t.test. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 t.test. AAAA",
		}, kindGarbage},
		{"NXDOMAIN", dns.RcodeNameError, false, nil, kindNXDOMAIN},
		{"NXDOMAIN with a CNAME chain", dns.RcodeNameError, false, []string{"t.test. 60 IN CNAME gone.test."}, kindNXDOMAIN},
		{"NXDOMAIN carrying an A", dns.RcodeNameError, false, []string{"t.test. 60 IN A 1.1.1.1"}, kindNXDOMAIN},
		{"truncated", dns.RcodeSuccess, true, nil, kindTruncated},
		{"truncated NXDOMAIN", dns.RcodeNameError, true, nil, kindTruncated},
		{"truncated with records", dns.RcodeSuccess, true, []string{"t.test. 60 IN A 1.1.1.1"}, kindTruncated},
		{"garbage: unspecified address", dns.RcodeSuccess, false, []string{"t.test. 60 IN A 0.0.0.0"}, kindGarbage},
		{"garbage: unrelated owner", dns.RcodeSuccess, false, []string{"evil.test. 60 IN A 1.1.1.1"}, kindGarbage},
		{"garbage: wrong type", dns.RcodeSuccess, false, []string{`t.test. 60 IN TXT "x"`}, kindGarbage},
		{"unusable: REFUSED", dns.RcodeRefused, false, nil, kindUnusable},
		{"unusable: SERVFAIL", dns.RcodeServerFailure, false, nil, kindUnusable},
		{"unusable: BADVERS", dns.RcodeBadVers, false, nil, kindUnusable},
		{"unusable: conflicting CNAMEs", dns.RcodeSuccess, false, []string{
			"t.test. 60 IN CNAME a.test.",
			"t.test. 60 IN CNAME b.test.",
		}, kindUnusable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := new(dns.Msg)
			req.SetQuestion("t.test.", dns.TypeA)
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Rcode = tc.rcode
			msg.Truncated = tc.trunc
			for _, text := range tc.answer {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			if got := classify(msg, req); got != tc.want {
				t.Fatalf("classify = %v, want %v", got, tc.want)
			}
		})
	}

	// One deliverable record among junk still makes the reply deliverable.
	mixed := new(dns.Msg)
	mixed.SetQuestion("t.test.", dns.TypeA)
	mixed.SetReply(mixed)
	for _, text := range []string{"t.test. 60 IN A 1.1.1.1", `t.test. 60 IN TXT "x"`} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		mixed.Answer = append(mixed.Answer, rr)
	}
	if got := classify(mixed, mixed); got != kindDeliverable {
		t.Fatalf("one deliverable record among junk classified %v", got)
	}

	// A reply carrying another opcode is not an answer to a query.
	wrongOpcode := new(dns.Msg)
	wrongOpcode.SetQuestion("t.test.", dns.TypeA)
	wrongOpcode.Response = true
	wrongOpcode.Opcode = dns.OpcodeUpdate
	rr, err := dns.NewRR("t.test. 60 IN A 1.1.1.1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	wrongOpcode.Answer = []dns.RR{rr}
	if got := classify(wrongOpcode, wrongOpcode); got != kindUnusable {
		t.Fatalf("a non-QUERY opcode classified %v", got)
	}
}

// `replyRank` is a projection of `classify`, so shapes within one kind tie and
// the call site's strict `>` keeps whichever arrived first. That is sound only
// because the shapes that tie are interchangeable to a client: two NXDOMAINs
// differ only by the chain that led to the missing name, two NODATAs only by
// the chain that led to the missing type, and two garbage replies say nothing
// either way. This pins that reasoning so a future split into different kinds
// has to justify itself.
func TestRankingTiesAreInterchangeable(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeA)

	build := func(rcode int, answers ...string) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Rcode = rcode
		for _, text := range answers {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}

	t.Run("NXDOMAIN shapes tie", func(t *testing.T) {
		plain := replyRank(build(dns.RcodeNameError), req)
		chained := replyRank(build(dns.RcodeNameError, "t.test. 60 IN CNAME gone.test."), req)
		if plain != chained {
			t.Fatalf("NXDOMAIN %d vs NXDOMAIN+CNAME %d", plain, chained)
		}
		if got := classify(build(dns.RcodeNameError, "t.test. 60 IN CNAME gone.test."), req); got != kindNXDOMAIN {
			t.Fatalf("NXDOMAIN with a chain classified %v", got)
		}
	})

	t.Run("NODATA shapes tie", func(t *testing.T) {
		bare := replyRank(build(dns.RcodeSuccess), req)
		chained := replyRank(build(dns.RcodeSuccess, "t.test. 60 IN CNAME a.test."), req)
		if bare != chained {
			t.Fatalf("NODATA %d vs CNAME-only %d", bare, chained)
		}
	})

	t.Run("garbage shapes tie at the bottom", func(t *testing.T) {
		zero := replyRank(build(dns.RcodeSuccess, "t.test. 60 IN A 0.0.0.0"), req)
		unrelated := replyRank(build(dns.RcodeSuccess, "evil.test. 60 IN A 1.1.1.1"), req)
		if zero != unrelated || zero != 0 {
			t.Fatalf("garbage ranks %d and %d, want 0 and 0", zero, unrelated)
		}
	})
}

// The delivery differential: for every reply shape, either the fast peer's
// reply is a legitimate statement about the name and wins within the grace, or
// it is not and the healthy peer at 1.2 s must win. This is the invariant the
// classify refactor exists to hold, so it is asserted end to end rather than
// against `classify`'s own verdict — a bug in `classify` cannot hide here.
func TestDeliveryDifferential(t *testing.T) {
	type shape struct {
		name    string
		answers []string
		rcode   int
		trunc   bool
		// legitimate: the reply says something about the name, so it may win.
		legitimate bool
	}

	shapes := []shape{
		// Legitimate statements: a client can act on them.
		{name: "NODATA", legitimate: true},
		{name: "NXDOMAIN", rcode: dns.RcodeNameError, legitimate: true},
		{name: "NXDOMAIN with a chain", rcode: dns.RcodeNameError, legitimate: true,
			answers: []string{"t.test. 60 IN CNAME gone.test."}},
		// A truncated reply is a legitimate statement: TC tells the client to
		// retry over TCP, and `queryOne` already tried that inside the group.
		// It is forwarded rather than replaced by SERVFAIL.
		{name: "truncated", trunc: true, legitimate: true},
		{name: "CNAME-only chain", legitimate: true,
			answers: []string{"t.test. 60 IN CNAME a.test."}},

		// Everything else delivers nothing the client asked for.
		{name: "REFUSED", rcode: dns.RcodeRefused},
		{name: "SERVFAIL", rcode: dns.RcodeServerFailure},
		{name: "NOTIMP", rcode: dns.RcodeNotImplemented},
		{name: "FORMERR", rcode: dns.RcodeFormatError},
		{name: "BADVERS", rcode: dns.RcodeBadVers},
		{name: "0.0.0.0 only", answers: []string{"t.test. 60 IN A 0.0.0.0"}},
		{name: "unrelated owner", answers: []string{"evil.test. 60 IN A 1.1.1.1"}},
		{name: "wrong type", answers: []string{`t.test. 60 IN TXT "x"`}},
		{name: "signature only", answers: []string{
			"t.test. 60 IN RRSIG A 8 2 60 20300101000000 20200101000000 1 t.test. AAAA",
		}},
		{name: "unrelated CNAME chain", answers: []string{"junk.test. 60 IN CNAME elsewhere.test."}},
		{name: "conflicting CNAMEs", answers: []string{
			"t.test. 60 IN CNAME a.test.",
			"t.test. 60 IN CNAME b.test.",
		}},
		{name: "CNAME loop", answers: []string{
			"t.test. 60 IN CNAME loop.test.",
			"loop.test. 60 IN CNAME t.test.",
		}},
		// A CNAME at the qname plus an A the sanitizer drops: the client
		// receives the chain, which is the NODATA of the requested type. The
		// chain is real, so this is a statement about the name.
		{name: "A at a CNAME owner", legitimate: true, answers: []string{
			"t.test. 60 IN CNAME target.test.",
			"t.test. 60 IN A 8.8.8.8",
		}},
	}

	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			fast := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Rcode = sh.rcode
				m.Truncated = sh.trunc
				for _, text := range sh.answers {
					rr, err := dns.NewRR(text)
					if err != nil {
						t.Errorf("parse %q: %v", text, err)
						return
					}
					m.Answer = append(m.Answer, rr)
				}
				_ = w.WriteMsg(m)
			})
			healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				time.Sleep(1200 * time.Millisecond)
				m := new(dns.Msg)
				m.SetReply(r)
				rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			g := NewGroup([]string{fast, healthy}, 2*time.Second)

			req := new(dns.Msg)
			req.SetQuestion("t.test.", dns.TypeA)
			start := time.Now()
			resp, err := g.Query(context.Background(), req)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}

			gotHealthy := len(ARecordsIn(resp)) == 1 && ARecordsIn(resp)[0].A.String() == "1.1.1.1"
			switch {
			case sh.legitimate && gotHealthy:
				t.Fatalf("%s is a legitimate statement but the healthy peer won after %v", sh.name, elapsed.Round(time.Millisecond))
			case !sh.legitimate && !gotHealthy:
				t.Fatalf("%s delivers nothing but won after %v: %v", sh.name, elapsed.Round(time.Millisecond), resp.Answer)
			}
		})
	}
}

// The delivery differential above asks the IN question. QCLASS=ANY is a second
// input dimension: classMatches admits any class, so a reply can be internally
// well formed and still describe a chain no resolver may follow. Seven defects
// of that shape appeared in round 19, so the invariant is asserted end to end
// here too rather than only against the predicates.
func TestDeliveryDifferentialAcrossClasses(t *testing.T) {
	type shape struct {
		name       string
		answers    []string
		legitimate bool
	}
	shapes := []shape{
		{name: "chain wholly in IN", legitimate: true, answers: []string{
			"t.test. 60 IN CNAME a.test.",
			"a.test. 60 IN A 1.1.1.1",
		}},
		{name: "chain that switches class", answers: []string{
			"t.test. 60 IN CNAME a.test.",
			"a.test. 60 CH CNAME b.test.",
		}},
		// The CHAOS address is dropped, but the IN CNAME is a real statement
		// about the name, so the client receives a genuine NODATA-of-A answer.
		// That is the same shape as "CNAME-only chain" above and ranks with it.
		{name: "address in another class, chain in IN", legitimate: true, answers: []string{
			"t.test. 60 IN CNAME a.test.",
			"a.test. 60 CH A 6.6.6.6",
		}},
		{name: "CNAME and address both in CHAOS", legitimate: true, answers: []string{
			"t.test. 60 CH CNAME a.test.",
			"a.test. 60 CH A 6.6.6.6",
		}},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			fast := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				for _, text := range sh.answers {
					rr, err := dns.NewRR(text)
					if err != nil {
						t.Errorf("parse %q: %v", text, err)
						return
					}
					m.Answer = append(m.Answer, rr)
				}
				_ = w.WriteMsg(m)
			})
			healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				time.Sleep(1200 * time.Millisecond)
				m := new(dns.Msg)
				m.SetReply(r)
				rr, _ := dns.NewRR("t.test. 60 IN A 9.9.9.9")
				m.Answer = []dns.RR{rr}
				_ = w.WriteMsg(m)
			})
			g := NewGroup([]string{fast, healthy}, 2*time.Second)

			req := new(dns.Msg)
			req.SetQuestion("t.test.", dns.TypeA)
			req.Question[0].Qclass = dns.ClassANY
			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			gotHealthy := len(ARecordsIn(resp)) == 1 && ARecordsIn(resp)[0].A.String() == "9.9.9.9"
			switch {
			case sh.legitimate && gotHealthy:
				t.Fatalf("%s is a legitimate statement but the healthy peer won", sh.name)
			case !sh.legitimate && !gotHealthy:
				t.Fatalf("%s delivers nothing but won: %v", sh.name, resp.Answer)
			}
		})
	}
}

// The contract above covers an A question. These cover the shapes that only
// appear for other qtypes or with signatures whose covered RRset is absent —
// each was a place where `classify` once accepted data the sanitizer drops.
func TestClassifyContractAcrossQtypes(t *testing.T) {
	t.Run("orphan signature alone is garbage", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("t.test.", dns.TypeA)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR("t.test. 60 IN RRSIG MX 8 2 60 20300101000000 20200101000000 1 t.test. AAAA")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		msg.Answer = []dns.RR{rr}
		if got := classify(msg, req); got != kindGarbage {
			t.Fatalf("an orphan signature classified %v", got)
		}
	})

	t.Run("a DNAME answers only a DNAME or ANY query", func(t *testing.T) {
		for _, tc := range []struct {
			qtype uint16
			want  kind
		}{
			{dns.TypeDNAME, kindDeliverable},
			{dns.TypeANY, kindDeliverable},
			// The passthrough sanitizer drops a DNAME from any other qtype, so
			// a reply carrying only one would reach the client empty.
			{dns.TypeA, kindGarbage},
			{dns.TypeAAAA, kindGarbage},
		} {
			req := new(dns.Msg)
			req.SetQuestion("t.test.", tc.qtype)
			msg := new(dns.Msg)
			msg.SetReply(req)
			rr, err := dns.NewRR("t.test. 60 IN DNAME target.example.")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			msg.Answer = []dns.RR{rr}
			if got := classify(msg, req); got != tc.want {
				t.Fatalf("DNAME for %s classified %v, want %v", dns.TypeToString[tc.qtype], got, tc.want)
			}
		}
	})

	t.Run("a real chain survives unrelated records beside it", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("t.test.", dns.TypeA)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"t.test. 60 IN CNAME a.test.",
			"junk.test. 60 IN CNAME elsewhere.test.",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		// The sanitizer keeps the chain and drops the unrelated record, so the
		// reply is the NODATA of the requested type — not garbage.
		if got := classify(msg, req); got != kindNODATA {
			t.Fatalf("a real chain beside an unrelated record classified %v", got)
		}
	})

	t.Run("a deliverable record beside an orphan signature stays deliverable", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("t.test.", dns.TypeA)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"t.test. 60 IN A 1.1.1.1",
			"t.test. 60 IN RRSIG MX 8 2 60 20300101000000 20200101000000 1 t.test. AAAA",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		if got := classify(msg, req); got != kindDeliverable {
			t.Fatalf("classified %v", got)
		}
	})

	for _, tc := range []struct {
		qtype  uint16
		qname  string
		record string
	}{
		{dns.TypePTR, "1.0.0.127.in-addr.arpa.", "1.0.0.127.in-addr.arpa. 60 IN PTR host.test."},
		{dns.TypeSRV, "_s._tcp.test.", "_s._tcp.test. 60 IN SRV 1 1 80 host.test."},
		{dns.TypeHTTPS, "t.test.", `t.test. 60 IN HTTPS 1 . alpn="h2"`},
		{dns.TypeDNAME, "t.test.", "t.test. 60 IN DNAME real.example."},
	} {
		req := new(dns.Msg)
		req.SetQuestion(tc.qname, tc.qtype)
		msg := new(dns.Msg)
		msg.SetReply(req)
		rr, err := dns.NewRR(tc.record)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.record, err)
		}
		msg.Answer = []dns.RR{rr}
		if got := classify(msg, req); got != kindDeliverable {
			t.Fatalf("%s answered by its own type classified %v", dns.TypeToString[tc.qtype], got)
		}
	}
}

// The classifier must agree with the server sanitizers on three shapes that
// only appear outside the plain A path. Each was a predictor mismatch: the
// sanitizer kept the answer and `classify` called it unusable, so a peer's
// negative won over a reply the client would have received.
func TestClassifyAgreesWithSanitizersOnEdgeShapes(t *testing.T) {
	t.Run("a conflict off the chain does not invalidate the answer", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("t.test.", dns.TypeA)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"t.test. 60 IN A 1.2.3.4",
			"x.example.org. 60 IN CNAME a.example.org.",
			"x.example.org. 60 IN CNAME b.example.org.",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		if got := classify(msg, req); got != kindDeliverable {
			t.Fatalf("classified %v; the sanitizer keeps the A", got)
		}
	})

	t.Run("a conflict on the chain still invalidates it", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("t.test.", dns.TypeA)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"t.test. 60 IN CNAME a.test.",
			"t.test. 60 IN CNAME b.test.",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		if got := classify(msg, req); got != kindUnusable {
			t.Fatalf("classified %v", got)
		}
	})

	t.Run("an ancestor DNAME answers a DNAME query", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("foo.example.com.", dns.TypeDNAME)
		msg := new(dns.Msg)
		msg.SetReply(req)
		for _, text := range []string{
			"example.com. 60 IN DNAME example.net.",
			"foo.example.com. 60 IN CNAME foo.example.net.",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatalf("parse %q: %v", text, err)
			}
			msg.Answer = append(msg.Answer, rr)
		}
		if got := classify(msg, req); got != kindDeliverable {
			t.Fatalf("classified %v; the sanitizer keeps the DNAME", got)
		}
	})
}

// A truncated UDP reply is a valid result even when the TCP retry fails: TC
// tells the client to retry, and forwarding it is better than SERVFAIL. The
// retry exists to replace it with a complete answer, not to require one.
func TestGroupKeepsTruncatedReplyWhenTCPFails(t *testing.T) {
	// UDP-only upstream: it answers TC, and there is no TCP listener.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })

	g := NewGroup([]string{pc.LocalAddr().String()}, time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeA)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if !resp.Truncated {
		t.Fatalf("the truncated reply was replaced by %v", resp.Answer)
	}
}

// An OPT is a pseudo-record: it carries EDNS parameters, never answer data.
// The sanitizer drops it from Answer, so a reply whose only Answer record is an
// OPT must not be classified deliverable — otherwise it settles the race and
// cancels a peer whose answer would have reached the client.
func TestGroupOPTInAnswerIsNotDeliverable(t *testing.T) {
	optOnly := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		opt := new(dns.OPT)
		opt.Hdr.Name = "t.test."
		opt.Hdr.Rrtype = dns.TypeOPT
		opt.SetUDPSize(4096)
		m.Answer = []dns.RR{opt}
		_ = w.WriteMsg(m)
	})
	healthy := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR(`t.test. 60 IN TXT "real"`)
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{optOnly, healthy}, time.Second)

	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeANY)
	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeOPT {
			t.Fatalf("an OPT in Answer settled the race: %v", resp.Answer)
		}
	}
}

// chainClassOf mirrors the server's cnameChain, including its verdict on an
// unusable chain. It once kept the first target of a conflicting owner and
// reported that owner's class, so a caller could count a record on a chain the
// sanitizer discards whole.
func TestChainClassOfRejectsWhatTheSanitizerDiscards(t *testing.T) {
	unusable := map[string][]string{
		"conflicting targets in different classes": {
			"t.test. 60 IN CNAME a.test.",
			"t.test. 60 CH CNAME b.test.",
		},
		"a loop": {
			"t.test. 60 IN CNAME a.test.",
			"a.test. 60 IN CNAME t.test.",
		},
		"a self reference": {"t.test. 60 IN CNAME t.test."},
		"a chain that switches class": {
			"t.test. 60 IN CNAME a.test.",
			"a.test. 60 CH CNAME b.test.",
		},
	}
	for name, texts := range unusable {
		t.Run(name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("t.test.", dns.TypeA)
			msg.Question[0].Qclass = dns.ClassANY
			for _, text := range texts {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("parse %q: %v", text, err)
				}
				msg.Answer = append(msg.Answer, rr)
			}
			if got := chainClassOf(msg, "t.test.", dns.ClassANY); got != 0 {
				t.Fatalf("chainClassOf = %d, want 0: the sanitizer discards this chain", got)
			}
			if usableCNAMEChain(msg, "t.test.", dns.ClassANY) {
				t.Fatal("usableCNAMEChain accepted a chain the sanitizer rejects")
			}
		})
	}

	t.Run("a usable chain reports its class", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("t.test.", dns.TypeA)
		msg.Question[0].Qclass = dns.ClassANY
		for _, text := range []string{
			"t.test. 60 IN CNAME a.test.",
			"a.test. 60 IN CNAME b.test.",
		} {
			rr, _ := dns.NewRR(text)
			msg.Answer = append(msg.Answer, rr)
		}
		if got := chainClassOf(msg, "t.test.", dns.ClassANY); got != dns.ClassINET {
			t.Fatalf("chainClassOf = %d, want IN (%d)", got, dns.ClassINET)
		}
	})
}

// dualUpstream serves the same handler over UDP and TCP on one address, so a
// test can answer differently per transport — which the TCP-retry path needs.
func dualUpstream(t *testing.T, h dns.HandlerFunc) string {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", h)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	us := &dns.Server{PacketConn: pc, Handler: mux}
	ts := &dns.Server{Listener: l, Handler: mux}
	go us.ActivateAndServe()
	go ts.ActivateAndServe()
	t.Cleanup(func() { us.Shutdown(); ts.Shutdown() })
	return addr
}

// A cancelled exchange must stop, not run to its deadline.
//
// dns.Client.ExchangeContext derives socket deadlines from ctx.Deadline() but
// does not watch ctx.Done(), so a cancelled read kept blocking for the rest of
// the attempt. Every early return in the server — the cn-decisive shortcut, the
// negative grace, the passthrough race — cancels a group whose loser is still
// blocked, and those losers escaped max-inflight entirely: at 33k queries in two
// seconds they reached 17k goroutines and as many sockets.
//
// exchange dials the connection itself and closes it on cancellation, which is
// what actually unblocks the read. The measurement is the goroutine's lifetime,
// not Query's return: QueryWith returns as soon as one attempt reports, so the
// caller has its answer while the loser is still blocked. That gap is the defect.
func TestCancelledExchangeStopsPromptly(t *testing.T) {
	// A UDP socket that reads but never replies.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 4096)
		for {
			if _, _, e := pc.ReadFrom(buf); e != nil {
				return
			}
		}
	}()
	g := NewGroup([]string{pc.LocalAddr().String()}, 2*time.Second)

	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeA)
	_, queryErr := g.Query(ctx, req)
	cancel()
	if queryErr == nil {
		t.Fatal("a query against a silent upstream must not succeed")
	}

	// The attempt budget is 2s and UDP gets two thirds of it. A read that
	// honours cancellation frees its goroutine in milliseconds; one that waits
	// for the socket deadline sits for ~1.33s. Polling to 600ms separates them.
	deadline := time.Now().Add(600 * time.Millisecond)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("%d goroutines still alive 600ms after cancellation (was %d): "+
			"the cancelled read is blocked until its deadline", n, before)
	}
}

// The exchange rewrite replaced ExchangeContext on both transports, so the TCP
// retry for a truncated reply is re-asserted here.
func TestTCPRetryReturnsTheFullAnswer(t *testing.T) {
	addr := dualUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if _, isTCP := w.RemoteAddr().(*net.TCPAddr); isTCP {
			for i := 0; i < 5; i++ {
				rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
				m.Answer = append(m.Answer, rr)
			}
		} else {
			m.Truncated = true
			rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
			m.Answer = []dns.RR{rr}
		}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{addr}, 2*time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeA)
	r, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(r.Answer) != 5 {
		t.Fatalf("TCP retry returned %d records, want 5", len(r.Answer))
	}
	if r.Truncated {
		t.Fatal("the complete TCP answer is still marked truncated")
	}
}

// A reply returned with a nil error must be deliverable.
//
// When a truncated UDP reply's TCP retry fails, queryOne keeps the UDP reply and
// returns it with no error — deliberately, because TC is a better answer than
// SERVFAIL. That makes it the caller's answer, so it must keep its TC bit and its
// records; losing either turns a "retry over TCP" hint into an empty NOERROR.
func TestTruncatedReplySurvivesAFailedTCPRetry(t *testing.T) {
	// UDP-only: the TCP retry gets connection refused.
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		rr, _ := dns.NewRR("t.test. 60 IN A 1.1.1.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})
	g := NewGroup([]string{addr}, time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeA)
	r, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("a truncated reply with a failed TCP retry must not be an error: %v", err)
	}
	if r == nil {
		t.Fatal("no reply and no error")
	}
	if !r.Truncated {
		t.Fatal("the retained reply lost its TC bit")
	}
	if len(r.Answer) != 1 {
		t.Fatalf("the retained reply lost its record: %d answers", len(r.Answer))
	}
}

// The UDP receive buffer must match the payload size the forwarded query
// advertises. Left at zero, miekg/dns falls back to a 512-byte buffer, so a legal
// reply between 513 and 4096 bytes cannot be unpacked: "overflowing header size",
// SERVFAIL on a UDP-only upstream, or an unnecessary TCP retry where one exists.
//
// Every load shape before round 24 used A queries, whose replies fit 512 bytes,
// which is why this survived 23 rounds.
func TestLargeUDPReplyIsReadable(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()
	// A UDP-only upstream: no TCP listener, so a retry cannot mask the problem.
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, e := pc.ReadFrom(buf)
			if e != nil {
				return
			}
			var q dns.Msg
			if e := q.Unpack(buf[:n]); e != nil {
				continue
			}
			reply := new(dns.Msg)
			reply.SetReply(&q)
			for i := 0; i < 14; i++ {
				rr, _ := dns.NewRR(`t.test. 60 IN TXT "` +
					"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"`)
				reply.Answer = append(reply.Answer, rr)
			}
			out, _ := reply.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()

	g := NewGroup([]string{pc.LocalAddr().String()}, time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeTXT)
	req.SetEdns0(ednsBufferSize, false)
	reply, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("a %d-EDNS reply over UDP failed: %v", ednsBufferSize, err)
	}
	if len(reply.Answer) != 14 {
		t.Fatalf("got %d answers, want 14", len(reply.Answer))
	}
	packed, _ := reply.Pack()
	if len(packed) <= dns.MinMsgSize {
		t.Fatalf("the reply was %d bytes; the test did not exercise the buffer", len(packed))
	}
}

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
	// Assert the plain peer won, not merely that no AAAA was returned: if the
	// filter ran at the settle point instead of before the race, the marked
	// server's instant reply would still win and be emptied there, leaving an
	// answer that also contains no AAAA. Only the winner's identity distinguishes
	// a pre-race filter from a post-race one.
	if len(got.Answer) != 1 {
		t.Fatalf("answer = %v, want exactly the plain peer's A record", got.Answer)
	}
	a, ok := got.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.ParseIP("1.1.1.1")) {
		t.Fatalf("answer = %v, want the plain peer's A 1.1.1.1", got.Answer)
	}
}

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

	// Assert the first shape inside this test: a marked server's HTTPS answer
	// keeps its record while losing the ipv6hint.
	httpsAddr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		https, _ := dns.NewRR(`t.test. 60 IN HTTPS 1 . ipv6hint=2001:db8::1`)
		m.Answer = append(m.Answer, https)
		w.WriteMsg(m)
	})
	httpsGroup := NewGroupWith([]Member{{Addr: httpsAddr, DropIPv6: true}}, time.Second)
	httpsMsg := new(dns.Msg)
	httpsMsg.SetQuestion("t.test.", dns.TypeHTTPS)
	httpsReply, err := httpsGroup.Query(context.Background(), httpsMsg)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(httpsReply.Answer) != 1 {
		t.Fatalf("answer = %v, want the HTTPS record with its hint removed", httpsReply.Answer)
	}
	if hintPresent(httpsReply.Answer[0]) {
		t.Fatalf("ipv6hint survived the filter: %v", httpsReply.Answer[0])
	}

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

// The NODATA-synthesis table moved here with the synthesis itself. Remove only
// removes; whether an emptied reply becomes NODATA is the group's decision,
// made from the question the ipv6 package never sees.
func TestMarkedUpstreamSOASynthesisOnlyForNegativeReplies(t *testing.T) {
	tests := []struct {
		name    string
		qtype   uint16
		rcode   int
		trunc   bool
		answers []string
		wantSOA bool
	}{
		// An AAAA query never reaches a marked upstream, so the rows below ask
		// other types — the shapes a marked reply can actually take.
		{"refused", dns.TypeANY, dns.RcodeRefused, false, nil, false},
		{"servfail", dns.TypeANY, dns.RcodeServerFailure, false, nil, false},
		{"empty NODATA", dns.TypeANY, dns.RcodeSuccess, false, nil, true},
		// Nothing was removed and nothing was empty, so there is nothing to
		// state: the upstream's own chain crosses the group untouched.
		{"cname only", dns.TypeTXT, dns.RcodeSuccess, false, []string{"t.test. 60 IN CNAME edge.test."}, false},
		{"cname plus stripped AAAA", dns.TypeTXT, dns.RcodeSuccess, false, []string{
			"t.test. 60 IN CNAME edge.test.",
			"edge.test. 60 IN AAAA 2001:db8::1",
		}, true},
		// An ANY answer's CNAME is itself deliverable, so nothing was emptied.
		{"cname answers an ANY query", dns.TypeANY, dns.RcodeSuccess, false, []string{
			"t.test. 60 IN CNAME edge.test.",
			"edge.test. 60 IN AAAA 2001:db8::1",
		}, false},
		// An NXDOMAIN is not a NODATA result: RFC 2308 puts the negative SOA
		// at a zone apex, and one owned by the qname would assert that a name
		// which does not exist is a zone.
		{"nxdomain", dns.TypeANY, dns.RcodeNameError, false, nil, false},
		// A truncated reply is incomplete, not a negative.
		{"truncated", dns.TypeANY, dns.RcodeSuccess, true, nil, false},
		{"truncated with a stripped AAAA", dns.TypeANY, dns.RcodeSuccess, true, []string{
			"t.test. 60 IN AAAA 2001:db8::1",
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Rcode = tt.rcode
				m.Truncated = tt.trunc
				for _, text := range tt.answers {
					rr, err := dns.NewRR(text)
					if err != nil {
						t.Errorf("parse %q: %v", text, err)
						return
					}
					m.Answer = append(m.Answer, rr)
				}
				w.WriteMsg(m)
			})
			g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, time.Second)
			req := new(dns.Msg)
			req.SetQuestion("t.test.", tt.qtype)

			resp, err := g.Query(context.Background(), req)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			got := false
			for _, rr := range resp.Ns {
				if soa, ok := rr.(*dns.SOA); ok {
					got = true
					if soa.Hdr.Name != "t.test." {
						t.Fatalf("SOA owner = %q, want the queried name", soa.Hdr.Name)
					}
				}
			}
			if got != tt.wantSOA {
				t.Fatalf("SOA present = %v, want %v (rcode=%s answer=%v authority=%v)",
					got, tt.wantSOA, dns.RcodeToString[resp.Rcode], resp.Answer, resp.Ns)
			}
		})
	}
}

// A reply that keeps records after the removal is untouched: the synthesis must
// not fire beside a surviving answer, and the upstream's own authority data must
// not be joined by a fabricated SOA.
func TestMarkedUpstreamReplyWithRecordsLeftIsUntouched(t *testing.T) {
	addr := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, text := range []string{
			"t.test. 60 IN A 1.1.1.1",
			"t.test. 60 IN AAAA 2001:db8::1",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Errorf("parse %q: %v", text, err)
				return
			}
			m.Answer = append(m.Answer, rr)
		}
		soa, _ := dns.NewRR("t.test. 60 IN SOA ns.test. hostmaster.test. 1 2 3 4 60")
		m.Ns = append(m.Ns, soa)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: addr, DropIPv6: true}}, time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeANY)

	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatalf("answer = %v, want only the A record", resp.Answer)
	}
	if len(resp.Ns) != 1 {
		t.Fatalf("authority = %v, want only the upstream's SOA", resp.Ns)
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok || soa.Ns != "ns.test." {
		t.Fatalf("authority = %v, want the upstream's SOA, not a synthesized one", resp.Ns[0])
	}
}

func TestMarkedUpstreamJunkReplyCannotCancelARealPeer(t *testing.T) {
	// A marked upstream answering with an AAAA at an owner the question never
	// reaches is junk the sanitizer drops. Before the fix it was filtered into a
	// fabricated NODATA, which opened the grace window and cancelled the peer.
	marked := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		aaaa, _ := dns.NewRR("evil.example. 60 IN AAAA 2001:db8::1")
		m.Answer = append(m.Answer, aaaa)
		w.WriteMsg(m)
	})
	// The peer answers NXDOMAIN with its own SOA after the grace window would
	// have closed. The client must see that NXDOMAIN, not a fabricated NOERROR
	// NODATA owned by the qname.
	peer := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(50 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		soa, _ := dns.NewRR("test. 60 IN SOA ns.test. hostmaster.test. 1 2 3 4 60")
		m.Ns = append(m.Ns, soa)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: marked, DropIPv6: true}, {Addr: peer}}, 2*time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeANY)

	resp, err := g.Query(context.Background(), req)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN: junk must not become a NODATA that cancels the peer",
			dns.RcodeToString[resp.Rcode])
	}
	// The junk AAAA must not have reached the client either.
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Fatalf("the marked upstream's junk AAAA reached the client: %v", rr)
		}
	}
}

func TestMarkedUpstreamStrayAaaaForAnotherTypeIsNotNodata(t *testing.T) {
	// A TXT query answered with an AAAA at the qname: the sanitizer would drop
	// it, so removing it must not manufacture a NODATA.
	marked := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		aaaa, _ := dns.NewRR("t.test. 60 IN AAAA 2001:db8::1")
		m.Answer = append(m.Answer, aaaa)
		w.WriteMsg(m)
	})
	// The peer's real TXT arrives at 1.5s, after the 1s negative grace a
	// fabricated NODATA would have opened. A peer inside the grace would win
	// under both the broken and fixed code, so it could not catch this defect.
	peer := fakeUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(1500 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		txt, _ := dns.NewRR(`t.test. 60 IN TXT "real"`)
		m.Answer = append(m.Answer, txt)
		w.WriteMsg(m)
	})
	g := NewGroupWith([]Member{{Addr: marked, DropIPv6: true}, {Addr: peer}}, 3*time.Second)
	req := new(dns.Msg)
	req.SetQuestion("t.test.", dns.TypeTXT)

	start := time.Now()
	resp, err := g.Query(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("after %v answer = %v, want the peer's TXT: a stray AAAA must not become a NODATA",
			elapsed.Round(time.Millisecond), resp.Answer)
	}
	txt, ok := resp.Answer[0].(*dns.TXT)
	if !ok || len(txt.Txt) == 0 || txt.Txt[0] != "real" {
		t.Fatalf("answer = %v, want the peer's TXT \"real\"", resp.Answer)
	}
}

// hintPresent reports whether rr is a SVCB/HTTPS record that still names an
// IPv6 hint, directly or through mandatory.
func hintPresent(rr dns.RR) bool {
	var values []dns.SVCBKeyValue
	switch record := rr.(type) {
	case *dns.HTTPS:
		values = record.Value
	case *dns.SVCB:
		values = record.Value
	default:
		return false
	}
	for _, value := range values {
		if value.Key() == dns.SVCB_IPV6HINT {
			return true
		}
		if mandatory, ok := value.(*dns.SVCBMandatory); ok {
			for _, code := range mandatory.Code {
				if code == dns.SVCB_IPV6HINT {
					return true
				}
			}
		}
	}
	return false
}

func TestDropsAllAAAATracksEveryMember(t *testing.T) {
	if (&Group{}).DropsAllAAAA() {
		t.Fatal("an empty group reports no eligible upstream; it must not claim the IPv6 policy")
	}
	if (*Group)(nil).DropsAllAAAA() {
		t.Fatal("a nil group must not claim the IPv6 policy")
	}
	marked := NewGroupWith([]Member{{Addr: "127.0.0.1", DropIPv6: true}}, time.Second)
	if !marked.DropsAllAAAA() {
		t.Fatal("a fully marked group must report it")
	}
	mixed := NewGroupWith([]Member{
		{Addr: "127.0.0.1", DropIPv6: true},
		{Addr: "127.0.0.2", DropIPv6: false},
	}, time.Second)
	if mixed.DropsAllAAAA() {
		t.Fatal("one unmarked member must clear the policy")
	}
}
