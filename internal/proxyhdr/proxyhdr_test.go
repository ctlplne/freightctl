package proxyhdr

import (
	"bytes"
	"errors"
	"net"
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
