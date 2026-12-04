// Package mailsend hands one message to a partner's mail server over SMTP
// with implicit TLS 1.3 (RFC 8314) and a pinned CA.
//
// Think of a post office counter with three windows. At the first window the
// clerk checks the sender and the addressee (MAIL, RCPT). At the second the
// clerk says "hand it over" (DATA, 354). Only at the third does the parcel
// cross the counter. Nothing can be delivered before the third window, so a
// caller can record its promise to send exactly between the second and the
// third, and treat any later silence as "maybe delivered".
package mailsend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Bounds on what one session may read from the server.
const (
	maxReplyBytes  = 256 << 10
	commandTimeout = 60 * time.Second
	dataTimeout    = 5 * time.Minute
)

var (
	// ErrProtocol means the server's replies did not follow SMTP.
	ErrProtocol = errors.New("SMTP server reply outside the protocol")
	// ErrMessage means the caller's message is not safe to put on the wire.
	ErrMessage = errors.New("message lines must be CRLF, at most 998 octets, and free of NUL")
)

// ReplyError is a definite refusal: the server answered with a 4xx or 5xx code.
type ReplyError struct {
	Stage string
	Code  int
	Text  string
}

func (e *ReplyError) Error() string {
	return fmt.Sprintf("SMTP %s refused: %d %s", e.Stage, e.Code, e.Text)
}

// Permanent reports a 5xx refusal; 4xx means try again later.
func (e *ReplyError) Permanent() bool { return e.Code >= 500 }

type Destination struct {
	Address    string // IP:port
	ServerName string // certificate name to verify
	CAPEM      []byte // the only trusted CA certificates
	Hello      string // our EHLO name
}

type Conn struct {
	raw  net.Conn
	text *textproto.Conn
}

// limited caps the total bytes a hostile server can make us buffer.
type limited struct {
	net.Conn
	left int
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, ErrProtocol
	}
	if len(p) > l.left {
		p = p[:l.left]
	}
	n, err := l.Conn.Read(p)
	l.left -= n
	return n, err
}

func validHello(v string) bool {
	if v == "" || len(v) > 253 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// Dial connects, completes the TLS 1.3 handshake against the pinned CA,
// reads the 220 greeting and sends EHLO.
func Dial(ctx context.Context, d Destination) (*Conn, error) {
	if len(d.CAPEM) == 0 || !validHello(d.Hello) {
		return nil, ErrProtocol
	}
	var dialer net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tcp, err := dialer.DialContext(dctx, "tcp", d.Address)
	if err != nil {
		return nil, err
	}
	tlsConn, err := secure.UpgradeClientTLS(dctx, tcp, d.ServerName, d.CAPEM)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	c := &Conn{raw: tlsConn, text: textproto.NewConn(&limited{Conn: tlsConn, left: maxReplyBytes})}
	if err = c.expect(ctx, "greeting", 220, ""); err != nil {
		c.raw.Close()
		return nil, err
	}
	if err = c.expect(ctx, "EHLO", 250, "EHLO "+d.Hello); err != nil {
		c.raw.Close()
		return nil, err
	}
	return c, nil
}

func (c *Conn) deadline(ctx context.Context, limit time.Duration) {
	until := time.Now().Add(limit)
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	_ = c.raw.SetDeadline(until)
}

// expect sends one command (none for the greeting) and requires the code.
func (c *Conn) expect(ctx context.Context, stage string, code int, command string) error {
	c.deadline(ctx, commandTimeout)
	if command != "" {
		if err := c.text.PrintfLine("%s", command); err != nil {
			return err
		}
	}
	got, _, err := c.text.ReadResponse(code)
	if err != nil {
		var proto *textproto.Error
		if errors.As(err, &proto) && proto.Code >= 400 && proto.Code < 600 {
			return &ReplyError{Stage: stage, Code: proto.Code, Text: firstLine(proto.Msg)}
		}
		if errors.As(err, &proto) || errors.Is(err, ErrProtocol) {
			return ErrProtocol
		}
		return err
	}
	if got != code {
		return ErrProtocol
	}
	return nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func plainAddress(v string) bool {
	return v != "" && len(v) <= 254 && !strings.ContainsAny(v, "<> \t\r\n")
}

// Envelope names the sender and the one recipient. A refusal here means no
// message was handed over.
func (c *Conn) Envelope(ctx context.Context, from, to string) error {
	if !plainAddress(from) || !plainAddress(to) {
		return ErrMessage
	}
	if err := c.expect(ctx, "MAIL", 250, "MAIL FROM:<"+from+">"); err != nil {
		return err
	}
	return c.expect(ctx, "RCPT", 250, "RCPT TO:<"+to+">")
}

// BeginData asks to hand the message over. After its 354 nothing has been
// delivered yet; the next byte written is the message.
func (c *Conn) BeginData(ctx context.Context) error {
	return c.expect(ctx, "DATA", 354, "DATA")
}

// ValidMessage checks that a message can be written without the transport
// changing it: CRLF lines, none over 998 octets, no NUL and no bare CR or LF.
func ValidMessage(message []byte) bool {
	line := 0
	for i, b := range message {
		switch {
		case b == 0:
			return false
		case b == '\r':
			if i+1 >= len(message) || message[i+1] != '\n' {
				return false
			}
		case b == '\n':
			if i == 0 || message[i-1] != '\r' {
				return false
			}
			line = -1
		}
		line++
		if line > 999 { // 998 octets plus the CR
			return false
		}
	}
	return len(message) > 0 && message[len(message)-1] == '\n'
}

// SendData writes the dot-stuffed message and the terminating dot, then
// reads the server's verdict. Any error here is ambiguous to the caller:
// the server may already hold the message.
func (c *Conn) SendData(ctx context.Context, message []byte) (string, error) {
	if !ValidMessage(message) {
		return "", ErrMessage
	}
	c.deadline(ctx, dataTimeout)
	w := c.text.DotWriter()
	if _, err := w.Write(message); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	c.deadline(ctx, dataTimeout)
	code, text, err := c.text.ReadResponse(250)
	if err != nil {
		var proto *textproto.Error
		if errors.As(err, &proto) && proto.Code >= 400 && proto.Code < 600 {
			return "", &ReplyError{Stage: "message", Code: proto.Code, Text: firstLine(proto.Msg)}
		}
		return "", err
	}
	if code != 250 {
		return "", ErrProtocol
	}
	return firstLine(text), nil
}

// Close says QUIT when it can and always closes the connection.
func (c *Conn) Close() error {
	_ = c.raw.SetDeadline(time.Now().Add(5 * time.Second))
	_ = c.text.PrintfLine("QUIT")
	_, _, _ = c.text.ReadResponse(221)
	_, _ = io.Copy(io.Discard, io.LimitReader(c.raw, 4096))
	return c.raw.Close()
}
