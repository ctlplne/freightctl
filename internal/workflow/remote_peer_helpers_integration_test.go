//go:build integration && (ftpdpeer || sshpeer)

package workflow

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// replyCutProxy relays one control connection (FTPS or SSH) to the server and
// closes it, instead of relaying, the first time the server answers after
// cut() becomes true. Encryption stays end to end: the proxy never sees a
// command, only that the server spoke. FTPS data connections go straight to
// the server.
type replyCutProxy struct {
	net.Listener
	target string
	cut    atomic.Pointer[func() bool]
	fired  atomic.Bool
	wg     sync.WaitGroup
}

func newReplyCutProxy(t *testing.T, target string) *replyCutProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &replyCutProxy{Listener: l, target: target}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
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
			p.wg.Add(2)
			go func() { defer p.wg.Done(); io.Copy(server, client); server.Close() }()
			go func() {
				defer p.wg.Done()
				defer client.Close()
				buf := make([]byte, 32<<10)
				for {
					n, err := server.Read(buf)
					if n > 0 {
						if f := p.cut.Load(); f != nil && !p.fired.Load() && (*f)() && p.fired.CompareAndSwap(false, true) {
							server.Close()
							return
						}
						if _, werr := client.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); p.wg.Wait() })
	return p
}

func (p *replyCutProxy) after(f func() bool) { p.cut.Store(&f) }

func observationCode(t *testing.T, d *store.Delivery) string {
	t.Helper()
	var o struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(d.Observation, &o); err != nil {
		t.Fatal(err)
	}
	return o.Code
}

// remotePayload holds bytes a text-mode client would be tempted to
// change: CRLF, bare LF and CR, NUL and every other byte value.
func remotePayload(size int) []byte {
	out := make([]byte, 0, size)
	seed := []byte("account,amount\r\n0001,1.01\n0002,2.02\r\x00")
	for i := 0; len(out) < size; i++ {
		out = append(out, seed...)
		out = append(out, byte(i))
	}
	return out[:size]
}

func acceptRemotePayload(t *testing.T, f *fixture, name string, data []byte) *store.File {
	t.Helper()
	file, _, err := f.s.Custody.Accept(f.ctx, f.scope, name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return file
}
