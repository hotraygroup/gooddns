package server

import (
	"context"
	"testing"
	"time"

	"net"

	"github.com/miekg/dns"
	"gooddns/internal/chnroute"
	"gooddns/internal/upstream"
)

func TestZZ8DebugMixedTiming(t *testing.T) {
	var start time.Time
	mk := func(name string, delay time.Duration, answers ...string) string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		mux := dns.NewServeMux()
		mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
			t.Logf("%s arrived at %v", name, time.Since(start))
			time.Sleep(delay)
			msg := new(dns.Msg)
			msg.SetReply(r)
			for _, text := range answers {
				rr, _ := dns.NewRR(text)
				msg.Answer = append(msg.Answer, rr)
			}
			_ = w.WriteMsg(msg)
		})
		srv := &dns.Server{PacketConn: pc, Handler: mux}
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
		return pc.LocalAddr().String()
	}
	start = time.Now()
	fast := mk("mixed", 0, "test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 8.8.8.8")
	slow := mk("slow", 2*time.Second, "test.com. 60 IN A 8.8.8.8")
	g := upstream.NewGroup([]string{fast, slow}, 500*time.Millisecond)
	china := chinaSet(t)
	New(Options{UpstreamTimeout: 500 * time.Millisecond}, g, nil,
		func() *chnroute.Set { return china }, nil, nil)

	msg, err := g.Query(context.Background(), request(dns.TypeA))
	t.Logf("group returned at %v err=%v answers=%v", time.Since(start), err, msg)
}
