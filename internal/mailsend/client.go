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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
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
	// StartTLS connects in plain text and upgrades with STARTTLS (RFC 3207,
	// submission on 587) instead of implicit TLS. Nothing but the greeting,
	// EHLO and STARTTLS is ever sent before TLS, and a server that does not
	// offer STARTTLS is refused.
	StartTLS bool
	// User and Password, when set, sign in with AUTH PLAIN (RFC 4954) after
	// TLS; a server that does not offer PLAIN is refused.
	User     string
	Password []byte
}

// ErrNoStartTLS means the server did not offer STARTTLS; nothing was sent.
var ErrNoStartTLS = errors.New("SMTP server does not offer STARTTLS")

// ErrNoAuthPlain means the server did not offer AUTH PLAIN after TLS.
var ErrNoAuthPlain = errors.New("SMTP server does not offer AUTH PLAIN")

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

// Dial connects, completes the TLS 1.3 handshake against the pinned CA
// (at once, or after STARTTLS), reads the 220 greeting, sends EHLO and,
// when a user is set, signs in.
func Dial(ctx context.Context, d Destination) (*Conn, error) {
	if len(d.CAPEM) == 0 || !validHello(d.Hello) || (d.User == "") != (len(d.Password) == 0) ||
		d.User != "" && (len(d.User) > 255 || strings.ContainsAny(d.User, "\x00\r\n")) || len(d.Password) > 1024 {
		return nil, ErrProtocol
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tcp, err := egress.Dial(dctx, d.Address, 15*time.Second)
	if err != nil {
		return nil, err
	}
	var c *Conn
	if d.StartTLS {
		// Plain text only until the upgrade; what was said before it is
		// forgotten (RFC 3207 section 4.2), so EHLO is sent again.
		plain := &Conn{raw: tcp, text: textproto.NewConn(&limited{Conn: tcp, left: 64 << 10})}
		if err = plain.expect(ctx, "greeting", 220, ""); err != nil {
			tcp.Close()
			return nil, err
		}
		offered, err := plain.ehlo(ctx, d.Hello)
		if err != nil {
			tcp.Close()
			return nil, err
		}
		if !hasExtension(offered, "STARTTLS") {
			tcp.Close()
			return nil, ErrNoStartTLS
		}
		if err = plain.expect(ctx, "STARTTLS", 220, "STARTTLS"); err != nil {
			tcp.Close()
			return nil, err
		}
		// Bytes already waiting after the 220 were sent before TLS and would
		// be read as if they came after it (STARTTLS command injection).
		if plain.text.R.Buffered() != 0 {
			tcp.Close()
			return nil, ErrProtocol
		}
		_ = tcp.SetDeadline(time.Time{})
		tlsConn, err := secure.UpgradeClientTLS(dctx, tcp, d.ServerName, d.CAPEM)
		if err != nil {
			tcp.Close()
			return nil, err
		}
		c = &Conn{raw: tlsConn, text: textproto.NewConn(&limited{Conn: tlsConn, left: maxReplyBytes})}
	} else {
		tlsConn, err := secure.UpgradeClientTLS(dctx, tcp, d.ServerName, d.CAPEM)
		if err != nil {
			tcp.Close()
			return nil, err
		}
		c = &Conn{raw: tlsConn, text: textproto.NewConn(&limited{Conn: tlsConn, left: maxReplyBytes})}
		if err = c.expect(ctx, "greeting", 220, ""); err != nil {
			c.raw.Close()
			return nil, err
		}
	}
	offered, err := c.ehlo(ctx, d.Hello)
	if err != nil {
		c.raw.Close()
		return nil, err
	}
	if d.User != "" {
		if err = c.authPlain(ctx, offered, d.User, d.Password); err != nil {
			c.raw.Close()
			return nil, err
		}
	}
	return c, nil
}

// ehlo sends EHLO and returns the extension lines the server offered.
// PeerCertificateNotAfter is when the certificate the server presented on
// this verified TLS session stops being valid.
func (c *Conn) PeerCertificateNotAfter() time.Time {
	return secure.PeerCertificateNotAfter(c.raw)
}

func (c *Conn) ehlo(ctx context.Context, hello string) ([]string, error) {
	c.deadline(ctx, commandTimeout)
	if err := c.text.PrintfLine("EHLO %s", hello); err != nil {
		return nil, err
	}
	code, msg, err := c.text.ReadResponse(250)
	if err != nil {
		var proto *textproto.Error
		if errors.As(err, &proto) && proto.Code >= 400 && proto.Code < 600 {
			return nil, &ReplyError{Stage: "EHLO", Code: proto.Code, Text: firstLine(proto.Msg)}
		}
		return nil, ErrProtocol
	}
	if code != 250 {
		return nil, ErrProtocol
	}
	lines := strings.Split(msg, "\n")
	return lines[1:], nil
}

// hasExtension reports whether an EHLO extension line names keyword, and
// for AUTH whether it lists the mechanism.
func hasExtension(lines []string, keyword string, mechanism ...string) bool {
	for _, l := range lines {
		f := strings.Fields(strings.ToUpper(l))
		if len(f) == 0 || f[0] != keyword {
			continue
		}
		if len(mechanism) == 0 {
			return true
		}
		for _, m := range f[1:] {
			if m == mechanism[0] {
				return true
			}
		}
	}
	return false
}

// authPlain signs in with AUTH PLAIN. It is only ever called on a TLS
// connection; the credential is cleared from the encoded buffer after use.
func (c *Conn) authPlain(ctx context.Context, offered []string, user string, password []byte) error {
	if !hasExtension(offered, "AUTH", "PLAIN") {
		return ErrNoAuthPlain
	}
	raw := make([]byte, 0, 2+len(user)+len(password))
	raw = append(append(append(append(raw, 0), user...), 0), password...)
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(encoded, raw)
	secure.Clear(raw)
	defer secure.Clear(encoded)
	c.deadline(ctx, commandTimeout)
	if _, err := fmt.Fprintf(c.text.W, "AUTH PLAIN %s\r\n", encoded); err != nil {
		return err
	}
	if err := c.text.W.Flush(); err != nil {
		return err
	}
	code, msg, err := c.text.ReadResponse(235)
	if err != nil {
		var proto *textproto.Error
		if errors.As(err, &proto) && proto.Code >= 400 && proto.Code < 600 {
			return &ReplyError{Stage: "AUTH", Code: proto.Code, Text: firstLine(proto.Msg)}
		}
		return ErrProtocol
	}
	if code != 235 {
		return ErrProtocol
	}
	_ = msg
	return nil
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
