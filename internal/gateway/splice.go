package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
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

// Dial-out requests: the link sends "DIAL <route> <ip> <port>\n" to the edge
// on a connection that agreed the dial purpose, and the internal server sends
// "DIAL <ip> <port>\n" to the link's active_listen. Either answer is one
// byte, replyReady once the client connection is open or replyRefused; after
// replyReady the bytes are the data connection's own.
const dialLimit = 128

// readLine reads one line of at most dialLimit bytes, byte by byte, so no
// byte that follows it is consumed by a buffer.
func readLine(c net.Conn) (string, error) {
	var line []byte
	one := make([]byte, 1)
	for len(line) <= dialLimit {
		if _, err := io.ReadFull(c, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return string(line), nil
		}
		line = append(line, one[0])
	}
	return "", ErrProtocol
}

// dialTarget parses "<ip> <port>": a canonical IP literal and a canonical
// port from 1 to 65535.
func dialTarget(ipText, portText string) (net.IP, int, error) {
	ip := net.ParseIP(ipText)
	port, err := strconv.Atoi(portText)
	if ip == nil || ip.String() != ipText || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return nil, 0, ErrProtocol
	}
	return ip, port, nil
}

// readDial reads the link's "DIAL <route> <ip> <port>" request.
func readDial(c net.Conn) (string, net.IP, int, error) {
	line, err := readLine(c)
	if err != nil {
		return "", nil, 0, err
	}
	f := strings.Split(line, " ")
	if len(f) != 4 || f[0] != "DIAL" || !routeName.MatchString(f[1]) {
		return "", nil, 0, ErrProtocol
	}
	ip, port, err := dialTarget(f[2], f[3])
	return f[1], ip, port, err
}

// readLocalDial reads the internal server's "DIAL <ip> <port>" request.
func readLocalDial(c net.Conn) (net.IP, int, error) {
	line, err := readLine(c)
	if err != nil {
		return nil, 0, err
	}
	f := strings.Split(line, " ")
	if len(f) != 3 || f[0] != "DIAL" {
		return nil, 0, ErrProtocol
	}
	return dialTarget(f[1], f[2])
}

// ErrProtocol reports a malformed edge/link exchange.
var ErrProtocol = errors.New("gateway link protocol violation")
