package upstream

import (
	"context"
	"github.com/miekg/dns"
	"net"
	"testing"
	"time"
)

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
		time.Sleep(300 * time.Millisecond)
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
	if time.Since(start) > 250*time.Millisecond {
		t.Errorf("slow: %v", time.Since(start))
	}
	if len(resp.Answer) != 1 || !resp.Answer[0].(*dns.A).A.Equal(net.ParseIP("2.2.2.2")) {
		t.Errorf("answer: %v", resp.Answer)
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
	pc, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := pc.LocalAddr().String()
	host, port, _ := net.SplitHostPort(addr)
	ln, e := net.Listen("tcp", net.JoinHostPort(host, port))
	if e != nil {
		t.Fatal(e)
	}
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
