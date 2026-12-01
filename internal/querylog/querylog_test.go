package querylog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// isWouldBlock reports the error a non-blocking read returns when no data has
// arrived yet, which is expected while polling rather than a failure.
func isWouldBlock(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK)
}

func TestOpenCreatesAFifo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("mode = %v, want a named pipe", st.Mode())
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm = %o, want 600", perm)
	}
}

func TestOpenReplacesAStaleFile(t *testing.T) {
	// A process that died leaves whatever was at the path. The next start must
	// not adopt it: a regular file would accept writes and silently never reach
	// a reader, and a stale FIFO could have been opened by something else.
	path := filepath.Join(t.TempDir(), "query.fifo")
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open over a stale regular file: %v", err)
	}
	defer w.Close()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("mode = %v, want the stale file replaced by a named pipe", st.Mode())
	}
}

func TestWriteDoesNotBlockWithoutAReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()

	// No external reader is attached. Write far more than the pipe buffer can
	// hold, which is where a blocking write would stall forever — and in
	// production would stall the query that produced the line. The surplus is
	// dropped; what matters is that Write returns.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10000; i++ {
			w.Write("a line nobody is reading\n")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Write blocked with no reader attached")
	}
}

func TestAReaderThatAttachesLaterStillReceivesLines(t *testing.T) {
	// The operator starts the daemon, then runs `tail -f`. If the pipe were
	// left reader-less after startup, every later write would fail EPIPE and
	// the reader would never see anything — the feature would look broken
	// exactly when someone tried to use it.
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()

	// Drain what the writer buffered before any reader existed, so the
	// assertion below is about a line written after the reader joined.
	r, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	defer r.Close()

	w.Write("after the reader joined\n")

	deadline := time.Now().Add(3 * time.Second)
	buf := make([]byte, 4096)
	var acc strings.Builder
	for time.Now().Before(deadline) {
		n, err := r.Read(buf)
		if n > 0 {
			acc.Write(buf[:n])
			if strings.Contains(acc.String(), "after the reader joined") {
				return
			}
		}
		if err != nil && !isWouldBlock(err) {
			t.Fatalf("read: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("a reader that attached after startup saw %q", acc.String())
}

func TestWriteReachesAReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()

	r, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	defer r.Close()

	// A non-blocking reader needs the writer's data to have landed before the
	// read, so retry briefly rather than assuming scheduling order.
	w.Write("hello\n")
	deadline := time.Now().Add(2 * time.Second)
	var got strings.Builder
	buf := make([]byte, 64)
	for time.Now().Before(deadline) {
		n, err := r.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
			if strings.Contains(got.String(), "hello") {
				return
			}
		}
		if err != nil && !isWouldBlock(err) {
			t.Fatalf("read: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("reader saw %q, want the written line", got.String())
}

func TestWriteSurvivesAReaderThatGoesAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()

	r, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	w.Write("before\n")
	r.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			w.Write("after the reader left\n")
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Write blocked after the reader disconnected")
	}
}

func TestCloseRemovesTheFifoItCreated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stat after Close = %v, want the FIFO removed", err)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestOpenWithEmptyPathDisables(t *testing.T) {
	w, err := Open("")
	if err != nil {
		t.Fatalf("Open(\"\"): %v", err)
	}
	if w != nil {
		t.Fatal("Open(\"\") returned a writer; it must report disabled")
	}
}

func TestWriteAndCloseAreSafeFromManyGoroutines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.fifo")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				w.Write("concurrent line\n")
			}
		}()
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestNilWriterIsUsable(t *testing.T) {
	// The server holds a nil *Writer when the feature is off. Every call site
	// must be able to call through without a nil check of its own.
	var w *Writer
	w.Write("ignored\n")
	if err := w.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
	if got := w.Dropped(); got != 0 {
		t.Fatalf("nil Dropped = %d, want 0", got)
	}
}
