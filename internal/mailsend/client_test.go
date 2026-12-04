package mailsend

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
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
	ctx := context.Background()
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
