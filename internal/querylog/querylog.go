// Package querylog streams one line per DNS query to a named pipe so an
// operator can watch traffic with `tail -f`.
//
// The pipe is opened non-blocking and every write tolerates a missing reader.
// That is the whole point of this package: a FIFO with no reader makes a plain
// write block until one appears, and a query path that blocks on logging would
// exhaust max-inflight and stop answering DNS for everyone. A line nobody is
// reading is worth nothing; a query stalled behind it is an outage.
package querylog

import (
	"errors"

	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// fifoMode is the permission of the created pipe. It is 0600 rather than 0666:
// query lines carry client addresses and the names they looked up, which is
// exactly the material an eavesdropper wants, and only the daemon's own user
// needs to read it.
const fifoMode = 0o600

// Writer appends lines to the pipe. A nil *Writer is valid and discards
// everything, so callers never need their own nil check.
type Writer struct {
	path string
	file *os.File
	// reader is held open, never read, so the pipe never becomes reader-less.
	// See Open for why that matters.
	reader *os.File

	dropped atomic.Uint64

	// logMu and lastLog rate-limit the "dropping lines" warning. Without it a
	// pipe nobody reads turns every query into a log line, which is the same
	// flood the pipe was meant to prevent, redirected at the journal.
	logMu   sync.Mutex
	lastLog time.Time

	closeOnce sync.Once
	closeErr  error
}

// Open prepares the pipe at path and returns a writer for it. An empty path
// means the feature is off and returns (nil, nil).
//
// Whatever already sits at path is removed first. A previous run that crashed
// leaves its FIFO behind, and a path that has been repurposed as a regular file
// would accept writes that no reader ever sees — both are stale state that must
// not survive into this run. Removing unconditionally is deliberate: the path
// is configuration, and the operator who points it at something they care about
// has made a mistake this function should not paper over.
func Open(path string) (*Writer, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := syscall.Mkfifo(path, fifoMode); err != nil {
		return nil, err
	}

	// Opening the write end non-blocking fails ENXIO while no reader is
	// attached, which is the normal state at startup: the operator has not run
	// `tail -f` yet. Open a non-blocking reader first to satisfy the kernel,
	// then the writer.
	//
	// The reader is kept open for the process's lifetime, deliberately. Closing
	// it would mark the pipe reader-less in the kernel, and a `tail -f` started
	// afterwards would never receive anything — writes would return EPIPE
	// forever even though a reader had since attached. Holding this descriptor
	// keeps the pipe writable so a reader may join at any time.
	//
	// It costs nothing at runtime: the descriptor is never read from, and a
	// write with no *other* reader fills the pipe buffer and then returns
	// EAGAIN, which Write treats as a drop.
	rfd, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK|os.O_APPEND, 0)
	if err != nil {
		_ = rfd.Close()
		// Leave no half-created pipe behind: a FIFO with no writer and no
		// reader is exactly the stale state the next start has to clean up.
		_ = os.Remove(path)
		return nil, err
	}
	return &Writer{path: path, file: f, reader: rfd}, nil
}

// Write appends one line to the pipe. It never blocks: a missing reader, a full
// pipe buffer, or a closed descriptor all drop the line and count it.
func (w *Writer) Write(line string) {
	if w == nil {
		return
	}
	// syscall.Write, not os.File.Write: Go registers a FIFO with the runtime
	// poller, so an os.File write that would block parks the goroutine until
	// the pipe drains. That is exactly the stall this package exists to avoid —
	// the query that produced the line would wait for a reader. A raw write
	// returns EAGAIN instead, which is treated as a drop.
	//
	// A partial write is not retried for the same reason: the remainder would
	// have to wait for buffer space, and a truncated line is better than a
	// stalled query.
	_, err := syscall.Write(int(w.file.Fd()), []byte(line))
	if err != nil {
		w.dropped.Add(1)
		w.noteDrops(err)
	}
}

// Dropped reports how many lines could not be delivered. A non-zero count
// usually means nobody is reading the pipe.
func (w *Writer) Dropped() uint64 {
	if w == nil {
		return 0
	}
	return w.dropped.Load()
}

// noteDrops emits at most one warning per interval so an unread pipe cannot
// flood the journal it was meant to relieve.
func (w *Writer) noteDrops(err error) {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	now := time.Now()
	if now.Sub(w.lastLog) < dropLogInterval {
		return
	}
	w.lastLog = now
	slog.Warn("query log pipe is not accepting writes; dropping lines",
		"path", w.path, "dropped", w.dropped.Load(), "error", err)
}

const dropLogInterval = 30 * time.Second

// Close shuts the pipe down and removes it. Removal is unconditional because
// Open created the path this run is using: nothing else owns it.
func (w *Writer) Close() error {
	if w == nil {
		return nil
	}
	w.closeOnce.Do(func() {
		if err := w.file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			w.closeErr = err
		}
		if err := w.reader.Close(); err != nil && !errors.Is(err, os.ErrClosed) && w.closeErr == nil {
			w.closeErr = err
		}
		if err := os.Remove(w.path); err != nil && !errors.Is(err, os.ErrNotExist) && w.closeErr == nil {
			w.closeErr = err
		}
	})
	return w.closeErr
}
