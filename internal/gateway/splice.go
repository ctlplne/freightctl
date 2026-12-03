package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// The wire between edge and link carries one session per connection. After
// the mutual TLS handshake the link waits; the edge writes "OPEN <route>\n"
// and the link answers one byte: replyReady once its internal connection is
// open, replyRefused otherwise. Everything after replyReady is the client's
// own bytes, copied unchanged in both directions.
const (
	replyReady   byte = 'R'
	replyRefused byte = 'F'
	headerLimit       = 40
	bufferBytes       = 32 << 10
)

type closeWriter interface{ CloseWrite() error }

// splice copies both directions through fixed 32 KiB buffers. A clean end of
// one direction is passed on as a half-close, so request/response protocols
// finish normally. The pair closes when both directions end, on any error,
// when ctx ends, or after idle with no bytes in either direction.
func splice(ctx context.Context, a, b net.Conn, idle time.Duration) (ab, ba int64, err error) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var once sync.Once
	var first error
	closeAll := func(e error) {
		once.Do(func() {
			first = e
			a.Close()
			b.Close()
		})
	}
	stop := context.AfterFunc(ctx, func() { closeAll(ctx.Err()) })
	defer stop()
	copyOne := func(dst, src net.Conn, n *int64, wg *sync.WaitGroup) {
		defer wg.Done()
		buf := make([]byte, bufferBytes)
		for {
			src.SetReadDeadline(time.Now().Add(idle))
			k, rerr := src.Read(buf)
			if k > 0 {
				last.Store(time.Now().UnixNano())
				dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:k]); werr != nil {
					closeAll(werr)
					return
				}
				*n += int64(k)
			}
			if rerr == nil {
				continue
			}
			if errors.Is(rerr, os.ErrDeadlineExceeded) && time.Since(time.Unix(0, last.Load())) < idle {
				continue // The other direction is still moving.
			}
			if errors.Is(rerr, io.EOF) {
				if w, ok := dst.(closeWriter); ok && w.CloseWrite() == nil {
					return
				}
			}
			closeAll(rerr)
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go copyOne(b, a, &ab, &wg)
	go copyOne(a, b, &ba, &wg)
	wg.Wait()
	closeAll(nil)
	if errors.Is(first, io.EOF) {
		first = nil
	}
	return ab, ba, first
}

// readHeader reads one "OPEN <route>\n" line byte by byte, so no client byte
// that might follow is consumed by a buffer.
func readHeader(c net.Conn) (string, error) {
	var line []byte
	one := make([]byte, 1)
	for len(line) <= headerLimit {
		if _, err := io.ReadFull(c, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			s := string(line)
			if len(s) < 6 || s[:5] != "OPEN " || !routeName.MatchString(s[5:]) {
				return "", ErrProtocol
			}
			return s[5:], nil
		}
		line = append(line, one[0])
	}
	return "", ErrProtocol
}

// ErrProtocol reports a malformed edge/link exchange.
var ErrProtocol = errors.New("gateway link protocol violation")
