package server

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gooddns/internal/cache"
	"gooddns/internal/chnroute"
	"gooddns/internal/config"
	"gooddns/internal/domainlist"
	"gooddns/internal/querylog"
	"gooddns/internal/upstream"
)

// openReader attaches a reader to the pipe. It must happen before any query
// whose line the test wants: a write with no reader is dropped by design.
func openReader(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	return f
}

// readLines polls the attached reader until want lines arrive.
func readLines(t *testing.T, f *os.File, want int) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	buf := make([]byte, 8192)
	var acc strings.Builder
	for time.Now().Before(deadline) {
		n, err := f.Read(buf)
		if n > 0 {
			acc.Write(buf[:n])
			if strings.Count(acc.String(), "\n") >= want {
				return acc.String()
			}
		}
		if err != nil && err != syscall.EAGAIN && err != syscall.EWOULDBLOCK {
			t.Fatalf("read: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("wanted %d lines, got %q", want, acc.String())
	return ""
}

func query(t *testing.T, addr string) {
	t.Helper()
	c := &dns.Client{Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion("test.com.", dns.TypeA)
	if _, _, err := c.Exchange(m, addr); err != nil {
		t.Fatalf("query: %v", err)
	}
}

// startLoggedServer runs a server on a real socket with the query log
// attached, so the test exercises the serve path the log is wired into.
func startLoggedServer(t *testing.T, path, addr string) {
	t.Helper()
	w, err := querylog.Open(path)
	if err != nil {
		t.Fatalf("querylog.Open: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	cn, _ := fakeGroup(t, "test.com. 60 IN A 1.1.1.1")
	foreign, _ := fakeGroup(t, "test.com. 60 IN A 8.8.8.8")
	s := New(Options{UDPBinds: []string{addr}, CacheMaxTTL: time.Minute},
		cn, foreign, nil, cache.New(16, time.Minute), nil)
	s.SetQueryLog(w)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.Serve(ctx) }()

	// Serve binds the addresses it was given; poll until the port answers so
	// the test does not race the listener coming up.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c := &dns.Client{Timeout: 200 * time.Millisecond}
		// A name the fake upstream does not answer: the probe only needs the
		// listener to be up, and querying test.com here would prime the cache
		// the assertions below depend on.
		m := new(dns.Msg)
		m.SetQuestion("probe.invalid.", dns.TypeA)
		if _, _, err := c.Exchange(m, addr); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server did not become ready")
}

func TestQueryLogReceivesOneLinePerQuery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	addr := freePort(t)
	startLoggedServer(t, path, addr)

	// Attach the reader before querying. A FIFO write with no reader is
	// dropped by design, so a reader opened afterwards would see nothing.
	r := openReader(t, path)
	defer r.Close()

	query(t, addr)

	line := readLines(t, r, 1)
	for _, want := range []string{"UDP", "test.com.", " A ", "NOERROR", "cache=miss"} {
		if !strings.Contains(line, want) {
			t.Fatalf("line %q does not contain %q", line, want)
		}
	}
}

func TestQueryLogMarksACacheHit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	addr := freePort(t)
	startLoggedServer(t, path, addr)

	r := openReader(t, path)
	defer r.Close()

	query(t, addr)
	query(t, addr)

	out := readLines(t, r, 2)
	if !strings.Contains(out, "cache=miss") || !strings.Contains(out, "cache=hit") {
		t.Fatalf("want one miss and one hit line, got %q", out)
	}
	if !strings.Contains(out, "cache=hit route=cache resp=8.8.8.8") {
		t.Fatalf("want compact cache hit details, got %q", out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.Contains(line, "cache=hit") && (strings.Contains(line, "cn=") || strings.Contains(line, "foreign=")) {
			t.Fatalf("cache hit line should omit cn/foreign: %q", line)
		}
	}
}

func startLoggedServerWith(t *testing.T, path, addr string, cn, foreign *upstream.Group, matcher *domainlist.Matcher) {
	t.Helper()
	w, err := querylog.Open(path)
	if err != nil {
		t.Fatalf("querylog.Open: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	china := chinaSet(t)
	s := New(Options{
		UDPBinds:        []string{addr},
		UpstreamTimeout: time.Second,
		CacheMaxTTL:     time.Minute,
		DomainList:      func() *domainlist.Matcher { return matcher },
	}, cn, foreign, func() *chnroute.Set { return china }, cache.New(32, time.Minute), nil)
	s.SetQueryLog(w)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.Serve(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c := &dns.Client{Timeout: 200 * time.Millisecond}
		m := new(dns.Msg)
		m.SetQuestion("probe.invalid.", dns.TypeA)
		if _, _, err := c.Exchange(m, addr); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server did not become ready")
}

func exchangeType(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	c := &dns.Client{Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange %s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

func TestQueryLogShowsUpstreamResponsesAndDecisions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	addr := freePort(t)

	cnHandler := func(req *dns.Msg) *dns.Msg {
		q := req.Question[0]
		msg := new(dns.Msg)
		msg.SetReply(req)
		switch q.Name {
		case "cn.test.":
			switch q.Qtype {
			case dns.TypeA:
				cname, _ := dns.NewRR("cn.test. 60 IN CNAME cn.edge.test.")
				rr, _ := dns.NewRR("cn.edge.test. 60 IN A 1.1.1.1")
				msg.Answer = []dns.RR{cname, rr}
			case dns.TypeAAAA:
				rr, _ := dns.NewRR("cn.test. 60 IN AAAA 240e::1")
				msg.Answer = []dns.RR{rr}
			}
		case "foreign.test.", "probe.invalid.":
			switch q.Qtype {
			case dns.TypeA:
				cname, _ := dns.NewRR(q.Name + " 60 IN CNAME foreign.edge.test.")
				rr, _ := dns.NewRR("foreign.edge.test. 60 IN A 8.8.8.8")
				msg.Answer = []dns.RR{cname, rr}
			case dns.TypeAAAA:
				if q.Name == "foreign.test." {
					rr, _ := dns.NewRR("foreign.test. 60 IN AAAA 2403::1")
					msg.Answer = []dns.RR{rr}
				}
			}
		case "https.test.":
			switch q.Qtype {
			case dns.TypeA:
				rr, _ := dns.NewRR("https.test. 60 IN A 1.1.1.1")
				msg.Answer = []dns.RR{rr}
			case dns.TypeHTTPS:
				rr, _ := dns.NewRR("https.test. 60 IN HTTPS 1 . ipv4hint=1.1.1.1 ipv6hint=240e::1")
				msg.Answer = []dns.RR{rr}
			}
		case "txt.test.":
			if q.Qtype == dns.TypeTXT {
				// Inject spaces and newline to verify log-line sanitization.
				msg.Answer = []dns.RR{&dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{"hello world\nforged line"},
				}}
			}
		}
		return msg
	}
	foreignHandler := func(req *dns.Msg) *dns.Msg {
		q := req.Question[0]
		msg := new(dns.Msg)
		msg.SetReply(req)
		switch q.Name {
		case "cn.test.":
			if q.Qtype == dns.TypeA {
				time.Sleep(40 * time.Millisecond)
				rr, _ := dns.NewRR("cn.test. 60 IN A 9.9.9.9")
				msg.Answer = []dns.RR{rr}
			}
		case "foreign.test.", "probe.invalid.":
			if q.Qtype == dns.TypeA {
				cname, _ := dns.NewRR(q.Name + " 60 IN CNAME foreign.edge.test.")
				rr, _ := dns.NewRR("foreign.edge.test. 60 IN A 9.9.9.9")
				msg.Answer = []dns.RR{cname, rr}
			}
		case "forced.blocked.test.":
			if q.Qtype == dns.TypeA {
				rr, _ := dns.NewRR("forced.blocked.test. 60 IN A 9.9.9.9")
				msg.Answer = []dns.RR{rr}
			}
		case "fail.blocked.test.":
			msg.Rcode = dns.RcodeServerFailure
		}
		return msg
	}

	cn, _ := fakeGroupHandler(t, cnHandler)
	foreign, _ := fakeGroupHandler(t, foreignHandler)
	rs, err := domainlist.Parse(strings.NewReader("blocked.test\n"), config.GroupForeign)
	if err != nil {
		t.Fatal(err)
	}
	startLoggedServerWith(t, path, addr, cn, withDrop(t, foreign), domainlist.Compile(rs))

	r := openReader(t, path)
	defer r.Close()

	// 1. China A query (early-exits foreign or drops it cleanly); CNAME target is omitted.
	exchangeType(t, addr, "cn.test.", dns.TypeA)
	lineCN := readLines(t, r, 1)
	if !strings.Contains(lineCN, "route=auto:cn cn=use(1.1.1.1)") {
		t.Fatalf("unexpected CN log line: %q", lineCN)
	}
	if strings.Contains(lineCN, "CNAME") || strings.Contains(lineCN, "NOERROR:") || strings.Contains(lineCN, "resp=") {
		t.Fatalf("CN log line still contains verbose non-IP fields: %q", lineCN)
	}
	if !strings.Contains(lineCN, "foreign=skip") && !strings.Contains(lineCN, "foreign=drop(") {
		t.Fatalf("unexpected CN foreign disposition: %q", lineCN)
	}

	// 2. Cached replay: omits cn/foreign and prints compact resp=<ips>.
	exchangeType(t, addr, "cn.test.", dns.TypeA)
	lineCache := readLines(t, r, 1)
	if !strings.Contains(lineCache, "cache=hit route=cache resp=1.1.1.1") {
		t.Fatalf("unexpected cache log line: %q", lineCache)
	}
	if strings.Contains(lineCache, "cn=") || strings.Contains(lineCache, "foreign=") || strings.Contains(lineCache, "CNAME") {
		t.Fatalf("cache hit log line contains redundant fields: %q", lineCache)
	}

	// 3. Foreign A query: cn kept foreign IP so dropped in favor of foreign; CNAME omitted.
	exchangeType(t, addr, "foreign.test.", dns.TypeA)
	lineForeign := readLines(t, r, 1)
	if !strings.Contains(lineForeign, "route=auto:foreign cn=drop(8.8.8.8) foreign=use(9.9.9.9)") {
		t.Fatalf("unexpected foreign log line: %q", lineForeign)
	}
	if strings.Contains(lineForeign, "CNAME") || strings.Contains(lineForeign, "resp=") {
		t.Fatalf("foreign A log line contains redundant fields: %q", lineForeign)
	}

	// 3b. Foreign-routed AAAA with foreign marked -drop-ipv6: strictly follows
	// foreign without falling back to cn's AAAA.
	respForeignV6 := exchangeType(t, addr, "foreign.test.", dns.TypeAAAA)
	if respForeignV6.Rcode != dns.RcodeSuccess || len(respForeignV6.Answer) != 0 {
		t.Fatalf("foreign.test. AAAA = %v, want synthetic NODATA", respForeignV6)
	}
	if len(respForeignV6.Ns) != 1 || respForeignV6.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("foreign.test. AAAA Ns = %v, want synthetic SOA", respForeignV6.Ns)
	}
	lineForeignV6 := readLines(t, r, 1)
	if !strings.Contains(lineForeignV6, "route=ipv6:foreign cn=skip foreign=drop(drop-ipv6)") {
		t.Fatalf("unexpected foreign AAAA log line: %q", lineForeignV6)
	}

	// 3c. China-routed AAAA: queries only cn and returns cn's AAAA.
	respCNV6 := exchangeType(t, addr, "cn.test.", dns.TypeAAAA)
	if respCNV6.Rcode != dns.RcodeSuccess || len(respCNV6.Answer) != 1 {
		t.Fatalf("cn.test. AAAA = %v, want 1 answer", respCNV6)
	}
	lineCNV6 := readLines(t, r, 1)
	if !strings.Contains(lineCNV6, "route=ipv6:cn cn=use(240e::1) foreign=skip") {
		t.Fatalf("unexpected cn AAAA log line: %q", lineCNV6)
	}

	// 3d. China-routed HTTPS: extracts bare ipv4hint/ipv6hint IPs without HTTPS(...) wrapper.
	respHTTPS := exchangeType(t, addr, "https.test.", dns.TypeHTTPS)
	if respHTTPS.Rcode != dns.RcodeSuccess || len(respHTTPS.Answer) != 1 {
		t.Fatalf("https.test. HTTPS = %v, want 1 answer", respHTTPS)
	}
	lineHTTPS := readLines(t, r, 1)
	if !strings.Contains(lineHTTPS, "route=ipv6:cn cn=use(1.1.1.1,240e::1) foreign=skip") {
		t.Fatalf("unexpected HTTPS log line: %q", lineHTTPS)
	}
	if strings.Contains(lineHTTPS, "HTTPS(") || strings.Contains(lineHTTPS, "ipv4hint=") {
		t.Fatalf("HTTPS log line still contains verbose SVCB metadata: %q", lineHTTPS)
	}

	// 4. Forced foreign A: cn skipped by rule.
	exchangeType(t, addr, "forced.blocked.test.", dns.TypeA)
	lineForced := readLines(t, r, 1)
	if !strings.Contains(lineForced, "route=rule:foreign cn=skip foreign=use(9.9.9.9)") {
		t.Fatalf("unexpected forced A log line: %q", lineForced)
	}

	// 5. Forced foreign with -drop-ipv6 on AAAA: synthetic NODATA, 0 packets sent.
	exchangeType(t, addr, "forced.blocked.test.", dns.TypeAAAA)
	lineDropV6 := readLines(t, r, 1)
	if !strings.Contains(lineDropV6, "route=rule:foreign cn=skip foreign=drop(drop-ipv6)") {
		t.Fatalf("unexpected forced AAAA drop-ipv6 log line: %q", lineDropV6)
	}

	// 6. Forced foreign SERVFAIL.
	exchangeType(t, addr, "fail.blocked.test.", dns.TypeA)
	lineFail := readLines(t, r, 1)
	if !strings.Contains(lineFail, "SERVFAIL") ||
		!strings.Contains(lineFail, "route=rule:foreign cn=skip foreign=drop(SERVFAIL)") {
		t.Fatalf("unexpected forced fail log line: %q", lineFail)
	}

	// 7. TXT record without IPs logs NOERROR status and keeps single-line FIFO invariant.
	exchangeType(t, addr, "txt.test.", dns.TypeTXT)
	lineTXT := readLines(t, r, 1)
	if strings.Count(lineTXT, "\n") != 1 {
		t.Fatalf("TXT response broke single-line FIFO invariant: %q", lineTXT)
	}
	if !strings.Contains(lineTXT, "cn=use(NOERROR)") {
		t.Fatalf("unexpected TXT log line: %q", lineTXT)
	}
	if strings.Contains(lineTXT, "hello") || strings.Contains(lineTXT, "forged") {
		t.Fatalf("TXT payload leaked into IP-only log line: %q", lineTXT)
	}
	if got := sanitizeLogToken("a b\nc\rd", 64); got != "a_b_c_d" {
		t.Fatalf("sanitizeLogToken = %q, want a_b_c_d", got)
	}
}

func TestFormatIPsAndQtypeName(t *testing.T) {
	var records []dns.RR
	for _, s := range []string{
		"example.com. 60 IN CNAME edge.example.com.",
		"edge.example.com. 60 IN A 1.1.1.1",
		"edge.example.com. 60 IN A 1.1.1.1",
		"edge.example.com. 60 IN A 2.2.2.2",
		"edge.example.com. 60 IN AAAA 240e::1",
		"edge.example.com. 60 IN HTTPS 1 . ipv4hint=2.2.2.2,3.3.3.3 ipv6hint=240e::2,240e::3",
	} {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rr)
	}
	if got := formatIPs(records, 4, 128); got != "1.1.1.1,2.2.2.2,240e::1,3.3.3.3,+2" {
		t.Fatalf("formatIPs = %q, want deduplicated capped IP list", got)
	}
	txt, _ := dns.NewRR(`example.com. 60 IN TXT "ignored"`)
	if got := formatIPs([]dns.RR{txt}, 4, 128); got != "" {
		t.Fatalf("formatIPs(TXT) = %q, want empty", got)
	}
	if got := qtypeName(dns.TypeA); got != "A" {
		t.Fatalf("qtypeName(A) = %q", got)
	}
	if got := qtypeName(65500); got != "TYPE65500" {
		t.Fatalf("qtypeName(65500) = %q, want TYPE65500", got)
	}
}

// freePort reserves and releases a UDP port, returning the address to bind.
// The brief gap between release and the server's bind is unavoidable without
// changing Serve's signature to report the chosen port.
func freePort(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}
