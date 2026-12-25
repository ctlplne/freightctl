//go:build integration

package workflow

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// farLine is a line to a partner far away, in front of its stock OpenSSH:
// what goes in comes out later, and only so much a second.
type farLine struct {
	address string
	// speed is in bytes a second, in each direction; 0 means as fast as this
	// machine can.
	speed atomic.Int64
	// mute keeps everything back that is on its way.
	mute atomic.Bool
	// sent and back count the bytes to the partner and from there.
	// breaksAfter and breaksAfterBack end each connection after so many of
	// them; 0 means never.
	sent, back, breaksAfter, breaksAfterBack atomic.Int64
}

func newFarLine(t *testing.T, target string, away time.Duration, speed int64) *farLine {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	line := &farLine{address: l.Addr().String()}
	line.speed.Store(speed)
	var wg sync.WaitGroup
	t.Cleanup(func() { l.Close(); wg.Wait() })
	carry := func(from, to net.Conn, all, most *atomic.Int64) {
		type piece struct {
			data []byte
			at   time.Time
		}
		// The line itself holds at most this many pieces, like the routers on
		// the way; then the sender has to wait.
		under, hungUp := make(chan piece, 256), make(chan struct{})
		wg.Go(func() {
			defer close(under)
			defer close(hungUp)
			here := int64(0)
			for {
				data := make([]byte, 16<<10)
				n, err := from.Read(data)
				if n > 0 {
					under <- piece{data[:n], time.Now().Add(away)}
				}
				all.Add(int64(n))
				here += int64(n)
				if end := most.Load(); end > 0 && here > end {
					from.Close()
					to.Close()
					return
				}
				if err != nil {
					return
				}
			}
		})
		wg.Go(func() {
			defer from.Close()
			defer to.Close()
			free := time.Now()
			for p := range under {
				if speed := line.speed.Load(); speed > 0 {
					if now := time.Now(); free.Before(now) {
						free = now
					}
					free = free.Add(time.Duration(int64(len(p.data)) * int64(time.Second) / speed))
					time.Sleep(time.Until(free))
				}
				time.Sleep(time.Until(p.at))
				for line.mute.Load() {
					select {
					case <-hungUp:
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
				if _, err := to.Write(p.data); err != nil {
					for range under {
					}
					return
				}
			}
		})
	}
	wg.Go(func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			carry(client, server, &line.sent, &line.breaksAfter)
			carry(server, client, &line.back, &line.breaksAfterBack)
		}
	})
	return line
}

// brief says where a delivery stands, for the message of a failed test.
func brief(d *store.Delivery) string {
	if d == nil {
		return "nothing"
	}
	return fmt.Sprintf("%s %s after %d attempts, lease %v", d.State, delivery.Code(d), d.Attempts, d.LeaseUntil)
}
