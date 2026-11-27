//go:build integration

package server

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/config"
	"gooddns/internal/nftset"
)

// TestNftSetWriteEndToEnd checks that the selected answer's IPs reach the
// configured nftables sets. It needs root (CAP_NET_ADMIN) and the nft binary.
func TestNftSetWriteEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root or CAP_NET_ADMIN")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed")
	}

	table := fmt.Sprintf("gooddns_it_%d", os.Getpid())
	_ = exec.Command("nft", "delete", "table", "inet", table).Run()
	runNft(t, "add", "table", "inet", table)
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", table).Run() })
	runNft(t, "add", "set", "inet", table, "cn_v4", "{", "type", "ipv4_addr;", "}")
	runNft(t, "add", "set", "inet", table, "foreign_v4", "{", "type", "ipv4_addr;", "}")

	newServer := func(cnIP, foreignIP string) *Server {
		cn, _ := fakeGroup(t, "test.com. 60 IN A "+cnIP)
		foreign, _ := fakeGroup(t, "test.com. 60 IN A "+foreignIP)
		china := chinaSet(t)
		return New(Options{UpstreamTimeout: time.Second, CacheMaxTTL: time.Minute}, cn, foreign,
			func() *chnroute.Set { return china }, cache.New(10, time.Minute),
			nftset.NewWriter(
				&config.NftSet{Family: "inet", Table: table, Set: "cn_v4"},
				&config.NftSet{Family: "inet", Table: table, Set: "foreign_v4"},
			))
	}

	resp := newServer("1.1.1.1", "8.8.8.8").Handle(request(dns.TypeA))
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "1.1.1.1" {
		t.Fatalf("China selection response = %v", resp)
	}
	resp = newServer("8.8.8.8", "9.9.9.9").Handle(request(dns.TypeA))
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
		t.Fatalf("foreign selection response = %v", resp)
	}

	if out := runNft(t, "list", "set", "inet", table, "cn_v4"); !strings.Contains(out, "1.1.1.1") {
		t.Fatalf("cn_v4 does not contain 1.1.1.1:\n%s", out)
	}
	if out := runNft(t, "list", "set", "inet", table, "foreign_v4"); !strings.Contains(out, "9.9.9.9") {
		t.Fatalf("foreign_v4 does not contain 9.9.9.9:\n%s", out)
	}
}

func runNft(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
