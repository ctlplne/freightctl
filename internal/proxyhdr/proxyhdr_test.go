package proxyhdr

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestHeadersRoundTripAndRefuseAnythingElse(t *testing.T) {
	for _, c := range []struct{ src, dst *net.TCPAddr }{
		{&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 40001}, &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 990}},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 40001}, &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 990}},
	} {
		var b bytes.Buffer
		if err := Write(&b, c.src, c.dst); err != nil {
			t.Fatal(err)
		}
		b.WriteString("USER after the header")
		src, dst, err := Read(&b)
		if err != nil || src.String() != c.src.String() || dst.String() != c.dst.String() || b.String() != "USER after the header" {
			t.Fatalf("round trip: %v %v %v %q", src, dst, err, b.String())
		}
	}
	if err := Write(&bytes.Buffer{}, &net.TCPAddr{IP: net.ParseIP("203.0.113.7")}, &net.TCPAddr{IP: net.ParseIP("2001:db8::1")}); !errors.Is(err, ErrHeader) {
		t.Fatal("mixed families", err)
	}
	var good bytes.Buffer
	Write(&good, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1}, &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 2})
	local := append([]byte(nil), good.Bytes()...)
	local[12] = 0x20
	if src, dst, err := Read(bytes.NewReader(local)); err != nil || src != nil || dst != nil {
		t.Fatal("LOCAL", src, dst, err)
	}
	for name, edit := range map[string]func([]byte) []byte{
		"version 1 text":   func([]byte) []byte { return []byte("PROXY TCP4 203.0.113.7 192.0.2.1 1 2\r\n") },
		"wrong signature":  func(b []byte) []byte { b[0] = 'X'; return b },
		"version 3":        func(b []byte) []byte { b[12] = 0x31; return b },
		"unknown command":  func(b []byte) []byte { b[12] = 0x22; return b },
		"UDP":              func(b []byte) []byte { b[13] = 0x12; return b },
		"short IPv4 block": func(b []byte) []byte { b[15] = 4; return b[:20] },
		"oversized block":  func(b []byte) []byte { b[14], b[15] = 0x01, 0x00; return b },
		"truncated":        func(b []byte) []byte { return b[:10] },
	} {
		if _, _, err := Read(bytes.NewReader(edit(append([]byte(nil), good.Bytes()...)))); !errors.Is(err, ErrHeader) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Only a trusted peer's header is read; anyone else's bytes stay theirs.
func TestAcceptReadsHeadersOnlyFromTrustedPeers(t *testing.T) {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	_, elsewhere, _ := net.ParseCIDR("10.0.0.0/8")
	dial := func(trusted []*net.IPNet, send []byte) (net.Conn, error) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			c, err := net.Dial("tcp", l.Addr().String())
			if err == nil {
				c.Write(send)
				time.Sleep(200 * time.Millisecond)
				c.Close()
			}
		}()
		raw, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return Accept(raw, trusted, time.Second)
	}
	var header bytes.Buffer
	Write(&header, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 40001}, &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 990})
	c, err := dial([]*net.IPNet{loopback}, append(header.Bytes(), "AUTH TLS"...))
	if err != nil || c.RemoteAddr().String() != "203.0.113.7:40001" {
		t.Fatal("a trusted peer's header", err)
	}
	rest := make([]byte, 8)
	if _, err = c.Read(rest); err != nil || string(rest) != "AUTH TLS" {
		t.Fatal("the bytes after the header", string(rest), err)
	}
	c.Close()
	if c, err = dial([]*net.IPNet{elsewhere}, header.Bytes()); err != nil || c.RemoteAddr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		t.Fatal("an untrusted peer's bytes were read as a header", err)
	} else {
		c.Close()
	}
	if _, err = dial([]*net.IPNet{loopback}, []byte("USER no header\r\n")); !errors.Is(err, ErrHeader) {
		t.Fatal("a trusted peer without a header", err)
	}
}

// TestSilentConnectionsHoldUpNobody: a trusted forwarder's connections that
// never send a header, as a port check makes them, wait beside the others
// and end by themselves or when the listener closes.
func TestSilentConnectionsHoldUpNobody(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")
	l := &Listener{Listener: inner, Trusted: []*net.IPNet{loopback}, Timeout: time.Minute}
	t.Cleanup(func() { l.Close() })
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	var silent []net.Conn
	for range maxPending - 1 {
		silent = append(silent, dial())
	}
	type accepted struct {
		c   net.Conn
		err error
	}
	next := func() chan accepted {
		got := make(chan accepted, 1)
		go func() { c, err := l.Accept(); got <- accepted{c, err} }()
		return got
	}
	for _, name := range []string{"203.0.113.7:40001", "203.0.113.8:40002"} {
		client, _ := net.ResolveTCPAddr("tcp", name)
		got := next()
		if err := Write(dial(), client, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}); err != nil {
			t.Fatal(err)
		}
		select {
		case a := <-got:
			if a.err != nil || a.c.RemoteAddr().String() != name {
				t.Fatal(name, a.c, a.err)
			}
			a.c.Close()
		case <-time.After(10 * time.Second):
			t.Fatal("silent connections hold up a client")
		}
	}
	got := next()
	time.Sleep(20 * time.Millisecond)
	l.Close()
	if a := <-got; !errors.Is(a.err, net.ErrClosed) {
		t.Fatal("after closing", a.err)
	}
	for _, c := range silent {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("a waiting connection outlived its listener", err)
		}
	}
	if _, err = l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("asked again", err)
	}
}

// brokenListener fails once, as when a process runs out of file handles.
type brokenListener struct {
	net.Listener
	failed bool
}

var errOnce = errors.New("too many open files")

func (l *brokenListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, errOnce
	}
	return l.Listener.Accept()
}

func TestAListenersTroubleIsPassedOn(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &Listener{Listener: &brokenListener{Listener: inner}, Timeout: time.Second}
	defer l.Close()
	if _, err = l.Accept(); !errors.Is(err, errOnce) {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c, err = l.Accept(); err != nil {
		t.Fatal("the server gave up after one failure", err)
	}
	c.Close()
	inner.Close()
	if _, err = l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("somebody else closed it", err)
	}
}

func TestNobodyTrustsEveryAddress(t *testing.T) {
	network := func(s string) *net.IPNet { _, n, _ := net.ParseCIDR(s); return n }
	many := make([]*net.IPNet, 17)
	for i := range many {
		many[i] = network("10.0.0.5/32")
	}
	if !ValidTrust(nil) || !ValidTrust(many[:16]) || !ValidTrust([]*net.IPNet{network("10.0.0.0/8"), network("fd00::/8")}) {
		t.Error("a good list was refused")
	}
	for name, bad := range map[string][]*net.IPNet{"every IPv4 address": {network("0.0.0.0/0")}, "every IPv6 address": {network("::/0")}, "too many": many, "nothing": {nil}, "half": {{}}} {
		if ValidTrust(bad) {
			t.Error("accepted", name)
		}
	}
}

func FuzzRead(f *testing.F) {
	var b bytes.Buffer
	Write(&b, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1}, &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 2})
	f.Add(b.Bytes())
	f.Add([]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		src, _, err := Read(r)
		if err == nil && src != nil && src.IP == nil {
			t.Fatal("an address without an IP")
		}
		if consumed := len(data) - r.Len(); consumed > 16+MaxBlock {
			t.Fatal("read past the bound", consumed)
		}
	})
}
