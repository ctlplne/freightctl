//go:build integration && (s3peer || azurepeer || gcspeer || as4peer || oftppeer || pesitpeer || graphcontract) && (linux || darwin)

package api

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Helpers shared by the object-storage journeys (stock MinIO, stock Azurite
// and Google's storage testbench): a task-owned OpenSSL CA and a TCP fault
// proxy.

func s3OpenSSL(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("openssl", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl %v: %v\n%s", args, err, out)
	}
}

func s3CA(t *testing.T, dir, name string) []byte {
	t.Helper()
	s3OpenSSL(t, dir, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name+"-ca.key", "-out", name+"-ca.pem",
		"-days", "2", "-subj", "/CN=freightctl "+name+" S3 CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
	pem, err := os.ReadFile(filepath.Join(dir, name+"-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return pem
}

func writeS3File(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// faultProxy forwards TCP. When armed, it counts new connections and, on the
// chosen one, either cuts it after a number of client bytes (an upload
// broken mid-part) or keeps forwarding the request while discarding the
// reply and closing a moment later (an answer lost after the service acted).
// freightctl opens one connection per S3 request, so a connection number is
// a request number.
type faultProxy struct {
	address  string
	armed    atomic.Bool
	count    atomic.Int32
	tripped  atomic.Int32
	target   int32
	cutAfter int64
	hook     func()
	// dropWait is how long a dropped connection keeps forwarding the
	// request before it closes; zero means three seconds.
	dropWait time.Duration
}

func startFaultProxy(t *testing.T, upstream string) *faultProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &faultProxy{address: l.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { l.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", upstream)
			if err != nil {
				client.Close()
				continue
			}
			faulty := p.armed.Load() && p.count.Add(1) == p.target
			if faulty {
				p.armed.Store(false)
				p.tripped.Add(1)
			}
			// A hook changes the receiver just before this request arrives,
			// then the request goes through untouched.
			hooked := faulty && p.hook != nil
			if hooked {
				p.hook()
			}
			cut, drop := faulty && !hooked && p.cutAfter > 0, faulty && !hooked && p.cutAfter == 0
			// In drop mode the TLS handshake still completes: replies are
			// discarded only once the client has written twice (its
			// ClientHello, then its Finished and the request).
			var writes atomic.Int32
			wg.Add(2)
			go func() {
				defer wg.Done()
				buf := make([]byte, 32<<10)
				for {
					n, err := server.Read(buf)
					if n > 0 && !(drop && writes.Load() >= 2) {
						if _, werr := client.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						client.Close()
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 32<<10)
				var sent int64
				if drop {
					wait := p.dropWait
					if wait == 0 {
						wait = 3 * time.Second
					}
					time.AfterFunc(wait, func() { client.Close(); server.Close() })
				}
				for {
					n, err := client.Read(buf)
					if n > 0 {
						writes.Add(1)
						if cut && sent+int64(n) > p.cutAfter {
							client.Close()
							server.Close()
							return
						}
						sent += int64(n)
						if _, werr := server.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						server.Close()
						return
					}
				}
			}()
		}
	}()
	return p
}

func (p *faultProxy) arm(connection int32, cutAfter int64) {
	p.count.Store(0)
	p.target, p.cutAfter, p.hook = connection, cutAfter, nil
	p.armed.Store(true)
}

func (p *faultProxy) armHook(connection int32, hook func()) {
	p.count.Store(0)
	p.target, p.cutAfter, p.hook = connection, 0, hook
	p.armed.Store(true)
}
