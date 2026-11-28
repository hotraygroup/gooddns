package cache

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testMsg(ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	rr, _ := dns.NewRR("example.com. 60 IN A 1.1.1.1")
	m.Answer = append(m.Answer, rr)
	m.Answer[0].Header().Ttl = ttl
	return m
}
func TestKeyNormalizesCase(t *testing.T) {
	if Key("ExAmPlE.com.", dns.TypeA, dns.ClassINET, false, false, 1) != Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 1) {
		t.Error("keys should be case-insensitive")
	}
	if Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 1) == Key("example.com.", dns.TypeAAAA, dns.ClassINET, false, false, 1) {
		t.Error("different qtypes must produce different keys")
	}
	if Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 1) == Key("example.com.", dns.TypeA, dns.ClassCHAOS, false, false, 1) {
		t.Error("different qclasses must produce different keys")
	}
	// The DO bit changes whether the upstream returns RRSIG records, so a
	// cached non-DNSSEC answer must not be replayed to a DNSSEC-aware client.
	if Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 1) == Key("example.com.", dns.TypeA, dns.ClassINET, true, false, 1) {
		t.Error("different DO bits must produce different keys")
	}
	// CD asks a validating upstream to return data it could not validate, so
	// the two modes must not share an entry either.
	if Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 1) == Key("example.com.", dns.TypeA, dns.ClassINET, false, true, 1) {
		t.Error("different CD bits must produce different keys")
	}
}
func TestGetSetHit(t *testing.T) {
	c := New(10, 600*time.Second)
	c.Set(Key("a.com.", dns.TypeA, dns.ClassINET, false, false, 1), testMsg(60), 60*time.Second)
	got, ok := c.Get(Key("a.com.", dns.TypeA, dns.ClassINET, false, false, 1))
	if !ok || len(got.Answer) != 1 {
		t.Fatal("expected hit")
	}
}
func TestZeroTTLNotCached(t *testing.T) {
	c := New(10, time.Minute)
	c.Set("a", testMsg(0), 0)
	if _, ok := c.Get("a"); ok {
		t.Error("cached")
	}
}
func TestTTLClampedToMax(t *testing.T) {
	c := New(10, 30*time.Second)
	c.Set("a", testMsg(1), time.Hour)
	if c.Len() != 1 {
		t.Fatal(c.Len())
	}
}
func TestExpiredEntryNotReturned(t *testing.T) {
	c := New(10, time.Minute)
	c.Set("a", testMsg(1), time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	if _, ok := c.Get("a"); ok {
		t.Error("expired")
	}
}
func TestLRUEviction(t *testing.T) {
	c := New(2, time.Minute)
	c.Set("a", testMsg(1), time.Minute)
	c.Set("b", testMsg(1), time.Minute)
	c.Get("a")
	c.Set("c", testMsg(1), time.Minute)
	if _, ok := c.Get("b"); ok {
		t.Error("b retained")
	}
}
func TestDisabledCache(t *testing.T) {
	c := New(0, time.Minute)
	c.Set("a", testMsg(1), time.Minute)
	if _, ok := c.Get("a"); ok || c.Len() != 0 {
		t.Error("cache enabled")
	}
}

func TestTTLClampAffectsExpiry(t *testing.T) {
	c := New(10, 50*time.Millisecond)
	c.Set("long", testMsg(1), time.Hour)
	if _, ok := c.Get("long"); !ok {
		t.Fatal("expected entry immediately after storing")
	}
	time.Sleep(120 * time.Millisecond)
	if _, ok := c.Get("long"); ok {
		t.Fatal("entry should expire at the clamped maximum TTL")
	}
}

func TestNegativeTTLNotCached(t *testing.T) {
	c := New(10, time.Minute)
	c.Set("negative", testMsg(1), -time.Second)
	if c.Len() != 0 {
		t.Fatalf("expected empty cache, got %d entries", c.Len())
	}
	if _, ok := c.Get("negative"); ok {
		t.Fatal("negative-TTL entry was cached")
	}
}

func TestSetSkipsOversizedMessages(t *testing.T) {
	c := New(4, time.Minute)
	big := testMsg(60)
	for range 500 {
		rr, err := dns.NewRR("other.example. 60 IN A 1.1.1.1")
		if err != nil {
			t.Fatal(err)
		}
		big.Answer = append(big.Answer, rr)
	}
	if big.Len() <= maxMessageLen {
		t.Fatalf("test message is only %d bytes, want over %d", big.Len(), maxMessageLen)
	}
	c.Set("big", big, time.Minute)
	if _, ok := c.Get("big"); ok {
		t.Fatal("oversized answer was cached")
	}
	// Small answers still use the cache.
	c.Set("small", testMsg(60), time.Minute)
	if _, ok := c.Get("small"); !ok {
		t.Fatal("small answer was not cached")
	}
}

func TestSetMeasuresOversizedMessageWithoutCompression(t *testing.T) {
	c := New(4, time.Minute)
	// A long owner name repeated many times is tiny when compressed but over
	// the cap uncompressed. Msg.Len would report the compressed size.
	name := strings.Repeat(strings.Repeat("a", 61)+".", 4)
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	ip := net.ParseIP("1.1.1.1").To4()
	for range 400 {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip,
		})
	}
	m.Compress = true
	if m.Len() >= maxMessageLen {
		t.Fatalf("compressed Len = %d, test needs it under %d", m.Len(), maxMessageLen)
	}
	if uncompressedLen(m) <= maxMessageLen {
		t.Fatalf("uncompressed Len = %d, test needs it over %d", uncompressedLen(m), maxMessageLen)
	}
	c.Set("big", m, time.Minute)
	if _, ok := c.Get("big"); ok {
		t.Fatal("oversized message was cached because Len reported its compressed size")
	}
}

func TestZeroMaxTTLNotCached(t *testing.T) {
	c := New(10, 0)
	c.Set("zero-max", testMsg(1), time.Hour)
	if c.Len() != 0 {
		t.Fatalf("expected empty cache, got %d entries", c.Len())
	}
	if _, ok := c.Get("zero-max"); ok {
		t.Fatal("entry was cached with zero maximum TTL")
	}
}

func TestGetAgesAndClampsTTL(t *testing.T) {
	c := New(10, 30*time.Second)
	c.Set("aged", testMsg(3600), time.Hour)
	time.Sleep(1100 * time.Millisecond)
	got, ok := c.Get("aged")
	if !ok {
		t.Fatal("expected a hit before the entry expires")
	}
	ttl := got.Answer[0].Header().Ttl
	if ttl == 0 || ttl > 30 {
		t.Fatalf("TTL = %d, want a positive value no greater than cache-max-ttl (30)", ttl)
	}
}

// The route-table generation is part of the key: an answer selected against one
// table must not be replayed after a refresh changes it.
func TestKeySeparatesRouteTableGenerations(t *testing.T) {
	one := Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 1)
	two := Key("example.com.", dns.TypeA, dns.ClassINET, false, false, 2)
	if one == two {
		t.Fatal("two route-table generations produced the same key")
	}
}
