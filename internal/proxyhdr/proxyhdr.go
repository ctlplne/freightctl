// Package proxyhdr carries a client's address across a forwarding hop with
// the PROXY protocol version 2 header (HAProxy's specification), like the
// slip a receptionist clips to a parcel saying who handed it in: the
// gateway edge writes it first on each forwarded connection, and a server
// reads it only from a forwarder it trusts. From anyone else the same bytes
// are not read as a header, so a client cannot name its own address.
package proxyhdr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

// signature is the fixed 12-byte start of every version 2 header.
var signature = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

// MaxBlock bounds the address block and any TLVs after the 16-byte prefix.
const MaxBlock = 216

var ErrHeader = errors.New("not a valid PROXY protocol version 2 header")

// Write sends a PROXY header for a TCP connection from src to dst. Both must
// be the same family.
func Write(w io.Writer, src, dst *net.TCPAddr) error {
	var b bytes.Buffer
	b.Write(signature)
	b.WriteByte(0x21) // version 2, command PROXY
	if s4, d4 := src.IP.To4(), dst.IP.To4(); s4 != nil && d4 != nil {
		b.WriteByte(0x11) // TCP over IPv4
		binary.Write(&b, binary.BigEndian, uint16(12))
		b.Write(s4)
		b.Write(d4)
	} else if s16, d16 := src.IP.To16(), dst.IP.To16(); s16 != nil && d16 != nil && s4 == nil && d4 == nil {
		b.WriteByte(0x21) // TCP over IPv6
		binary.Write(&b, binary.BigEndian, uint16(36))
		b.Write(s16)
		b.Write(d16)
	} else {
		return ErrHeader
	}
	binary.Write(&b, binary.BigEndian, uint16(src.Port))
	binary.Write(&b, binary.BigEndian, uint16(dst.Port))
	_, err := w.Write(b.Bytes())
	return err
}

// Read reads one header. It returns the source and destination for a PROXY
// command over TCP, or nil addresses for LOCAL (the forwarder's own
// connection, such as a health check). Anything else is ErrHeader. At most
// 16+MaxBlock bytes are read; TLVs inside the block are skipped.
func Read(r io.Reader) (src, dst *net.TCPAddr, err error) {
	var head [16]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return nil, nil, ErrHeader
	}
	if !bytes.Equal(head[:12], signature) || head[12]>>4 != 2 {
		return nil, nil, ErrHeader
	}
	length := int(binary.BigEndian.Uint16(head[14:]))
	if length > MaxBlock {
		return nil, nil, ErrHeader
	}
	block := make([]byte, length)
	if _, err = io.ReadFull(r, block); err != nil {
		return nil, nil, ErrHeader
	}
	switch head[12] & 0x0f {
	case 0: // LOCAL: no address follows that applies
		return nil, nil, nil
	case 1: // PROXY
	default:
		return nil, nil, ErrHeader
	}
	switch head[13] {
	case 0x11:
		if length < 12 {
			return nil, nil, ErrHeader
		}
		return &net.TCPAddr{IP: net.IP(slices.Clone(block[0:4])), Port: int(binary.BigEndian.Uint16(block[8:10]))},
			&net.TCPAddr{IP: net.IP(slices.Clone(block[4:8])), Port: int(binary.BigEndian.Uint16(block[10:12]))}, nil
	case 0x21:
		if length < 36 {
			return nil, nil, ErrHeader
		}
		return &net.TCPAddr{IP: net.IP(slices.Clone(block[0:16])), Port: int(binary.BigEndian.Uint16(block[32:34]))},
			&net.TCPAddr{IP: net.IP(slices.Clone(block[16:32])), Port: int(binary.BigEndian.Uint16(block[34:36]))}, nil
	}
	return nil, nil, ErrHeader
}

// Trusted reports whether addr's IP is inside one of nets.
func Trusted(addr net.Addr, nets []*net.IPNet) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	for _, n := range nets {
		if n.Contains(tcp.IP) {
			return true
		}
	}
	return false
}

// Conn is a connection whose RemoteAddr is the client the header named.
type Conn struct {
	net.Conn
	remote net.Addr
}

func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// Accept reads the header from c if c's peer is trusted, within timeout,
// and returns a connection reporting the client's address; a LOCAL header
// keeps the peer's own address. A connection from a peer that is not
// trusted is returned as it is, unread. A trusted peer that sends no valid
// header in time is closed and ErrHeader returned.
func Accept(c net.Conn, trusted []*net.IPNet, timeout time.Duration) (net.Conn, error) {
	if !Trusted(c.RemoteAddr(), trusted) {
		return c, nil
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	src, _, err := Read(c)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return nil, ErrHeader
	}
	if src == nil {
		return c, nil
	}
	return &Conn{Conn: c, remote: src}, nil
}

// HeaderTimeout is how long a trusted forwarder may take to send its header.
const HeaderTimeout = 5 * time.Second

// ValidTrust says whether nets can be a list of trusted forwarders. One that
// covers every address would let any client name itself.
func ValidTrust(nets []*net.IPNet) bool {
	if len(nets) > 16 {
		return false
	}
	for _, n := range nets {
		if n == nil || n.IP == nil || n.Mask == nil {
			return false
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			return false
		}
	}
	return true
}

// maxPending is how many forwarded connections may wait for their header at
// once; further ones stay in the operating system's queue.
const maxPending = 64

// Listener applies Accept to each connection. A trusted peer that fails is
// dropped. Headers are read side by side: a forwarder's connection that says
// nothing holds up none of the others.
type Listener struct {
	net.Listener
	Trusted []*net.IPNet
	Timeout time.Duration

	start, accepting, stop sync.Once
	ready                  chan net.Conn
	failed                 chan error
	closed                 chan struct{}
}

func (l *Listener) open() {
	l.start.Do(func() {
		l.ready, l.failed, l.closed = make(chan net.Conn), make(chan error), make(chan struct{})
	})
}

func (l *Listener) finish() {
	l.open()
	l.stop.Do(func() { close(l.closed) })
}

// Close also drops the connections whose header has not come yet.
func (l *Listener) Close() error {
	l.finish()
	return l.Listener.Close()
}

func (l *Listener) Accept() (net.Conn, error) {
	l.open()
	l.accepting.Do(func() { go l.run() })
	select {
	case c := <-l.ready:
		return c, nil
	case err := <-l.failed:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *Listener) run() {
	pending := make(chan struct{}, maxPending)
	for {
		c, err := l.Listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			l.finish()
			return
		}
		if err != nil {
			select {
			case l.failed <- err:
				continue
			case <-l.closed:
				return
			}
		}
		if !Trusted(c.RemoteAddr(), l.Trusted) {
			l.deliver(c)
			continue
		}
		select {
		case pending <- struct{}{}:
		case <-l.closed:
			c.Close()
			return
		}
		go func() {
			defer func() { <-pending }()
			read := make(chan struct{})
			go func() {
				select {
				case <-l.closed:
					c.Close()
				case <-read:
				}
			}()
			named, err := Accept(c, l.Trusted, l.Timeout)
			close(read)
			if err == nil {
				l.deliver(named)
			}
		}()
	}
}

func (l *Listener) deliver(c net.Conn) {
	select {
	case l.ready <- c:
	case <-l.closed:
		c.Close()
	}
}
