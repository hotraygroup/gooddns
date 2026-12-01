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
	"gooddns/internal/querylog"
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
