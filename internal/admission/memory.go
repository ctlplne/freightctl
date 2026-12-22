package admission

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Memory is what messages may hold between them while they arrive, for
// protocols whose message can only be checked once it is complete. A message
// takes memory as its bytes come in, not when it is announced: a slow or a
// silent sender holds next to nothing, so there can be many of them.
type Memory struct {
	mu   sync.Mutex
	free int64
}

func NewMemory(bytes int64) *Memory { return &Memory{free: bytes} }

// ErrMemory says that other messages hold all the memory for now. Nobody
// waits for it, or messages that have half arrived could wait for each other
// for ever: the one that asks is sent away and may come back.
var ErrMemory = errors.New("messages that are arriving hold all the memory set aside for them")

// Held is one message's part of the memory. Its methods may be called from
// one goroutine at a time. A nil Held has no limit.
type Held struct {
	memory *Memory
	bytes  int64
}

func (m *Memory) Hold() *Held { return &Held{memory: m} }

// Take asks for n bytes more.
func (h *Held) Take(n int) error {
	if h == nil {
		return nil
	}
	h.memory.mu.Lock()
	defer h.memory.mu.Unlock()
	if int64(n) > h.memory.free {
		return ErrMemory
	}
	h.memory.free -= int64(n)
	h.bytes += int64(n)
	return nil
}

// Release gives everything back, once the message's bytes are not needed
// any more. It may be called again.
func (h *Held) Release() {
	if h == nil {
		return
	}
	h.memory.mu.Lock()
	defer h.memory.mu.Unlock()
	h.memory.free += h.bytes
	h.bytes = 0
}

// Reader hands on what r reads and counts it as held, for a reader that
// keeps all of it.
func (h *Held) Reader(r io.Reader) io.Reader { return heldReader{r, h} }

type heldReader struct {
	r    io.Reader
	held *Held
}

func (h heldReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if failed := h.held.Take(n); failed != nil {
		return 0, failed
	}
	return n, err
}

// SignIn gives a new connection this long to prove who it is and closes it
// then, whatever it is doing. The caller calls in once it knows the peer, or
// when the connection ends.
func SignIn(c net.Conn, limit time.Duration) (in func()) {
	t := time.AfterFunc(limit, func() { _ = c.Close() })
	return func() { t.Stop() }
}
