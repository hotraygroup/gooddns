package upstream

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestZZ8DebugRejectTiming(t *testing.T) {
	var start time.Time
	mk := func(name string, delay time.Duration, answers ...string) string {
		addr, _ := zz8Upstream(t, delay, func(r *dns.Msg) *dns.Msg {
			t.Logf("%s replied at %v", name, time.Since(start))
			return zz8Reply(r, answers...)
		})
		return addr
	}
	start = time.Now()
	fast := mk("mixed", 0, "test.com. 60 IN A 1.1.1.1", "test.com. 60 IN A 8.8.8.8")
	slow := mk("slow", 2*time.Second, "test.com. 60 IN A 8.8.8.8")
	g := NewGroup([]string{fast, slow}, 500*time.Millisecond)
	g.SetDecisive(func(m *dns.Msg) bool { return false })
	msg, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	t.Logf("returned at %v err=%v answers=%v", time.Since(start), err, msg.Answer)
}

func TestZZ8DebugRejectSingle(t *testing.T) {
	start := time.Now()
	addr, _ := zz8Upstream(t, 0, func(r *dns.Msg) *dns.Msg {
		t.Logf("replied at %v", time.Since(start))
		return zz8Reply(r, "test.com. 60 IN A 1.1.1.1")
	})
	g := NewGroup([]string{addr}, 500*time.Millisecond)
	g.SetDecisive(func(m *dns.Msg) bool { return false })
	msg, err := g.Query(context.Background(), zz8Req(dns.TypeA))
	t.Logf("single returned at %v err=%v answers=%v", time.Since(start), err, msg.Answer)
}
