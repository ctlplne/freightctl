// Package admissiontest helps tests show that one address cannot take a
// server from the others.
package admissiontest

import (
	"net"
	"sync"
	"testing"
)

// Listener is one server reached at two loopback addresses, so that its
// clients can be two machines.
type Listener struct {
	First, Second net.Listener
	conns         chan net.Conn
	closed        chan struct{}
	once          sync.Once
}

// Listen opens the two addresses and closes them with the test.
func Listen(t *testing.T) *Listener {
	t.Helper()
	l := &Listener{conns: make(chan net.Conn), closed: make(chan struct{})}
	var err error
	if l.First, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if l.Second, err = net.Listen("tcp", "[::1]:0"); err != nil {
		l.First.Close()
		t.Fatal("this test needs the IPv6 loopback address too:", err)
	}
	for _, one := range []net.Listener{l.First, l.Second} {
		go func() {
			for {
				c, err := one.Accept()
				if err != nil {
					return
				}
				select {
				case l.conns <- c:
				case <-l.closed:
					c.Close()
				}
			}
		}()
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.First.Close()
		l.Second.Close()
	})
	return nil
}

func (l *Listener) Addr() net.Addr { return l.First.Addr() }

// Dial connects to one of the two and closes the connection with the test.
func Dial(t *testing.T, at net.Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", at.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
