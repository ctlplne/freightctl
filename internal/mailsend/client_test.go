package mailsend

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

func TestValidMessageRefusesBytesTheTransportWouldChange(t *testing.T) {
	ok := "Subject: x\r\n\r\n" + strings.Repeat("a", 998) + "\r\n.leading dot is stuffed\r\n"
	if !ValidMessage([]byte(ok)) {
		t.Fatal("transport-safe message refused")
	}
	for name, m := range map[string]string{
		"empty":         "",
		"bare LF":       "a\nb\r\n",
		"bare CR":       "a\rb\r\n",
		"leading LF":    "\na\r\n",
		"NUL":           "a\x00b\r\n",
		"999 octets":    strings.Repeat("a", 999) + "\r\n",
		"no final CRLF": "a\r\nb",
		"trailing CR":   "a\r",
	} {
		if ValidMessage([]byte(m)) {
			t.Error("admitted:", name)
		}
	}
	for _, v := range []string{"", "Mail.Example", "a b", "x_y", strings.Repeat("a", 254)} {
		if validHello(v) {
			t.Error("EHLO name admitted:", v)
		}
	}
	for _, v := range []string{"", "a <b@c>", "a@b\r\nRCPT TO:<x@y>", "a\t@b", strings.Repeat("a", 255)} {
		if plainAddress(v) {
			t.Errorf("address admitted: %q", v)
		}
	}
}

// server runs a scripted peer on the other end of an in-memory pipe.
func server(t *testing.T, script func(*textproto.Conn)) (*Conn, func()) {
	t.Helper()
	ours, theirs := net.Pipe()
	done := make(chan struct{})
	go func() {
		script(textproto.NewConn(theirs))
		theirs.Close()
		close(done)
	}()
	return &Conn{raw: ours, text: textproto.NewConn(&limited{Conn: ours, left: maxReplyBytes})}, func() { <-done }
}

func TestRepliesAreClassifiedAndTheMessageIsDotStuffed(t *testing.T) {
	ctx := egresstest.Here(context.Background())
	var mail, rcpt, data string
	var body []string
	c, wait := server(t, func(p *textproto.Conn) {
		mail, _ = p.ReadLine()
		p.PrintfLine("250 ok")
		rcpt, _ = p.ReadLine()
		p.PrintfLine("250 ok")
		data, _ = p.ReadLine()
		p.PrintfLine("354 go ahead")
		b, _ := p.ReadDotLines()
		body = b
		p.PrintfLine("250 2.0.0 queued as 7\r\n")
	})
	if err := c.Envelope(ctx, "edi@files.example.net", "as1@partner.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.BeginData(ctx); err != nil {
		t.Fatal(err)
	}
	reply, err := c.SendData(ctx, []byte("A: b\r\n\r\n.x\r\n"))
	if err != nil || !strings.HasPrefix(reply, "2.0.0 queued") {
		t.Fatal(reply, err)
	}
	c.raw.Close()
	wait()
	if mail != "MAIL FROM:<edi@files.example.net>" || rcpt != "RCPT TO:<as1@partner.example>" || data != "DATA" {
		t.Fatal("envelope commands differ:", mail, rcpt, data)
	}
	if strings.Join(body, "|") != "A: b||.x" {
		t.Fatal("the receiver did not recover the exact lines:", body)
	}

	for _, tc := range []struct {
		reply     string
		permanent bool
	}{{"550 5.1.1 no such mailbox", true}, {"451 4.3.0 try later", false}} {
		c, wait := server(t, func(p *textproto.Conn) {
			p.ReadLine()
			p.PrintfLine("%s", tc.reply)
		})
		err := c.Envelope(ctx, "a@b", "c@d")
		var r *ReplyError
		if !errors.As(err, &r) || r.Stage != "MAIL" || r.Permanent() != tc.permanent {
			t.Fatal("reply not classified:", tc.reply, err)
		}
		c.raw.Close()
		wait()
	}

	// A 3xx where 250 is required, or an endless reply, is outside the protocol.
	c, wait = server(t, func(p *textproto.Conn) {
		p.ReadLine()
		p.PrintfLine("354 not now")
	})
	if err := c.Envelope(ctx, "a@b", "c@d"); !errors.Is(err, ErrProtocol) {
		t.Fatal("wrong code accepted:", err)
	}
	c.raw.Close()
	wait()
	c, wait = server(t, func(p *textproto.Conn) {
		p.ReadLine()
		line := "250-" + strings.Repeat("x", 1000)
		for i := 0; i < maxReplyBytes/1000+2; i++ {
			if p.PrintfLine("%s", line) != nil {
				return
			}
		}
	})
	if err := c.Envelope(ctx, "a@b", "c@d"); !errors.Is(err, ErrProtocol) {
		t.Fatal("unbounded reply accepted:", err)
	}
	c.raw.Close()
	wait()
}

// plainServer runs a scripted SMTP peer on a loopback TCP port, for the
// steps that happen before TLS.
func plainServer(t *testing.T, script func(*textproto.Conn) []string) (string, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		ln.Close()
		if err != nil {
			seen <- nil
			return
		}
		defer conn.Close()
		seen <- script(textproto.NewConn(conn))
	}()
	return ln.Addr().String(), func() []string { return <-seen }
}

func TestStartTLSIsRequiredAndNothingElseIsSaidInPlainText(t *testing.T) {
	ctx := egresstest.Here(context.Background())
	dest := func(addr string) Destination {
		return Destination{Address: addr, ServerName: "relay.example.net", CAPEM: []byte("pinned"), Hello: "files.example.net", StartTLS: true,
			User: "alice", Password: []byte("secret")}
	}
	// A server that does not offer STARTTLS gets nothing after EHLO.
	addr, lines := plainServer(t, func(p *textproto.Conn) []string {
		p.PrintfLine("220 relay ESMTP")
		var got []string
		for {
			l, err := p.ReadLine()
			if err != nil {
				return got
			}
			got = append(got, l)
			p.PrintfLine("250-relay\r\n250 AUTH PLAIN")
		}
	})
	if _, err := Dial(ctx, dest(addr)); !errors.Is(err, ErrNoStartTLS) {
		t.Fatalf("no STARTTLS offered: %v", err)
	}
	if got := lines(); len(got) != 1 || got[0] != "EHLO files.example.net" {
		t.Fatalf("plain text sent beyond EHLO: %q", got)
	}
	// Bytes pushed after the 220 to STARTTLS (command injection) refuse
	// the session before any TLS or credential.
	addr, lines = plainServer(t, func(p *textproto.Conn) []string {
		p.PrintfLine("220 relay ESMTP")
		var got []string
		l, _ := p.ReadLine()
		got = append(got, l)
		p.PrintfLine("250-relay\r\n250 STARTTLS")
		l, _ = p.ReadLine()
		got = append(got, l)
		p.W.WriteString("220 go ahead\r\n250 injected\r\n")
		p.W.Flush()
		if l, err := p.ReadLine(); err == nil {
			got = append(got, l)
		}
		return got
	})
	if _, err := Dial(ctx, dest(addr)); !errors.Is(err, ErrProtocol) {
		t.Fatalf("injected bytes after STARTTLS: %v", err)
	}
	if got := lines(); len(got) != 2 || got[1] != "STARTTLS" {
		t.Fatalf("after injection: %q", got)
	}
	// A credential with no user, or a user with a line break, is refused
	// before connecting.
	for _, d := range []Destination{
		{Address: "127.0.0.1:1", ServerName: "x", CAPEM: []byte("p"), Hello: "a.example", Password: []byte("s")},
		{Address: "127.0.0.1:1", ServerName: "x", CAPEM: []byte("p"), Hello: "a.example", User: "a\r\nRCPT", Password: []byte("s")},
	} {
		if _, err := Dial(ctx, d); !errors.Is(err, ErrProtocol) {
			t.Fatalf("loose credential accepted: %v", err)
		}
	}
}
