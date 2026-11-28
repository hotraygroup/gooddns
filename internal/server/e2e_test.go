package server

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/nftset"
)

func TestEndToEndOverUDP(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := New(Options{UpstreamTimeout: 2 * time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(10, time.Minute), nftset.NewWriter(nil, nil))

	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for client: %v", err)
	}
	dnsServer := newUDPServer(packetConn, dns.HandlerFunc(s.serve))
	started := make(chan struct{})
	dnsServer.NotifyStartedFunc = func() { close(started) }
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS server did not start")
	}

	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	resp, _, err := client.Exchange(request(dns.TypeA), packetConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("DNS exchange: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answer = %v, want one A record", resp.Answer)
	}
	if got := resp.Answer[0].(*dns.A).A.String(); got != "1.1.1.1" {
		t.Fatalf("answer IP = %s, want 1.1.1.1", got)
	}
	if resp.IsEdns0() == nil {
		t.Fatal("response must carry OPT")
	}
}

// TestEndToEndPaddedQueryOverUDP guards the UDP read buffer: a query larger
// than the miekg/dns 512-byte default must be read whole instead of being
// truncated and answered with FORMERR.
func TestEndToEndPaddedQueryOverUDP(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := New(Options{UpstreamTimeout: 2 * time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(10, time.Minute), nftset.NewWriter(nil, nil))

	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for client: %v", err)
	}
	dnsServer := newUDPServer(packetConn, dns.HandlerFunc(s.serve))
	started := make(chan struct{})
	dnsServer.NotifyStartedFunc = func() { close(started) }
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS server did not start")
	}

	req := request(dns.TypeA)
	req.SetEdns0(4096, false)
	req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 800)})
	packed, err := req.Pack()
	if err != nil {
		t.Fatalf("pack padded query: %v", err)
	}
	if len(packed) <= dns.MinMsgSize {
		t.Fatalf("padded query is only %d bytes, not over %d", len(packed), dns.MinMsgSize)
	}

	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: 4096}
	resp, _, err := client.Exchange(req, packetConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("DNS exchange: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("Rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answer = %v, want one A record", resp.Answer)
	}
}

func TestEndToEndOverTCP(t *testing.T) {
	cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := New(Options{UpstreamTimeout: 2 * time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(10, time.Minute), nftset.NewWriter(nil, nil))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for client: %v", err)
	}
	dnsServer := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(s.serve)}
	started := make(chan struct{})
	dnsServer.NotifyStartedFunc = func() { close(started) }
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS server did not start")
	}

	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	resp, _, err := client.Exchange(request(dns.TypeA), listener.Addr().String())
	if err != nil {
		t.Fatalf("DNS exchange: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "1.1.1.1" {
		t.Fatalf("response = %v, want China A answer", resp)
	}
}

func TestEndToEndLargeAnswerOverTCP(t *testing.T) {
	answers := make([]string, 0, 40)
	for i := 1; i <= 40; i++ {
		answers = append(answers, fmt.Sprintf("test.com. 60 IN A 1.0.0.%d", i))
	}
	cn, _ := fakeGroup(t, answers...)
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := New(Options{UpstreamTimeout: 2 * time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
		func() *chnroute.Set { return chinaSet(t) }, cache.New(10, time.Minute), nftset.NewWriter(nil, nil))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for client: %v", err)
	}
	dnsServer := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(s.serve)}
	started := make(chan struct{})
	dnsServer.NotifyStartedFunc = func() { close(started) }
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS server did not start")
	}

	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	resp, _, err := client.Exchange(request(dns.TypeA), listener.Addr().String())
	if err != nil {
		t.Fatalf("DNS exchange: %v", err)
	}
	if len(resp.Answer) != 40 {
		t.Fatalf("answer count = %d, want 40 over TCP", len(resp.Answer))
	}
}
