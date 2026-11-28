package upstream

import (
	"context"
	"github.com/miekg/dns"
	"net"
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
