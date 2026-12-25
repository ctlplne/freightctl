package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/mailsend"
	"github.com/ctlplne/freightctl/internal/store"
)

// mailMessage is one notification as a plain-text message. Its Message-ID
// is the notification id, the same on every attempt, so a mailbox or
// filter can recognise a repeat after a lost reply.
func mailMessage(m *store.NotificationMail, b Body, now time.Time) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "A file is available in freightctl.\r\n\r\nPath: %s\r\nFile ID: %s\r\nSize: %d bytes\r\nSHA-256: %s\r\nPublished: %s\r\n\r\n",
		b.Path, b.FileID, b.Size, b.SHA256, b.PublishedAt.Format(time.RFC3339))
	fmt.Fprintf(qp, "This note only says the file is available. Fetching it is a separate step with its own permission.\r\nNotification %s (attempt %d) for subscription %s.\r\n",
		b.NotificationID, b.Attempt, b.SubscriptionID)
	qp.Close()
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.From + ">"},
		{"To", "<" + m.To + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "File available: "+b.Path)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + b.NotificationID + "@notifications.freightctl.invalid>"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Notification-Id", b.NotificationID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

type sender = func(context.Context, *store.NotificationMail, func(time.Time) []byte) (int, error)

// underRules sends through a relay that a tenant's account named, so only
// where the installation's network rules allow it (internal/egress).
func underRules(db *store.Store, tenant string, send sender) sender {
	return func(ctx context.Context, m *store.NotificationMail, message func(time.Time) []byte) (int, error) {
		ctx, err := db.Connecting(ctx, tenant)
		if err == nil {
			err = egress.Check(ctx, m.Address)
		}
		if err != nil {
			return 0, err
		}
		return send(ctx, m, message)
	}
}

// SendMail delivers one notification through the subscription's relay and
// returns the SMTP status: 250 when the relay accepted it, the relay's
// code when it refused, 0 with an error when no answer arrived.
func SendMail(ctx context.Context, m *store.NotificationMail, b Body) (int, error) {
	return SendMessage(ctx, m, func(now time.Time) []byte { return mailMessage(m, b, now) })
}

// SendMessage delivers one prepared plain-text message (built at send
// time) through a mail channel's pinned relay, with the same answers as
// SendMail: 250 accepted, the relay's code when it refused, 0 with an
// error when no answer arrived.
func SendMessage(ctx context.Context, m *store.NotificationMail, message func(time.Time) []byte) (int, error) {
	if !store.ValidNotificationMail(m) {
		return 0, secure.ErrNotification
	}
	ca, err := secure.ReadPinnedCA(m.CAReference, m.CASHA256)
	if err != nil {
		return 0, secure.ErrNotification
	}
	d := mailsend.Destination{Address: m.Address, ServerName: m.ServerName, CAPEM: ca, StartTLS: m.StartTLS,
		Hello: m.From[strings.LastIndexByte(m.From, '@')+1:]}
	if m.User != "" {
		password, err := secure.ReadSecret(m.PasswordReference, 4096)
		if err != nil {
			return 0, secure.ErrNotification
		}
		defer password.Close()
		if secure.Digest(password.Bytes) != m.PasswordSHA256 {
			return 0, secure.ErrNotification
		}
		d.User, d.Password = m.User, bytes.TrimRight(password.Bytes, "\r\n")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, err := mailsend.Dial(ctx, d)
	if err != nil {
		return replyStatus(err)
	}
	defer conn.Close()
	if err = conn.Envelope(ctx, m.From, m.To); err != nil {
		return replyStatus(err)
	}
	if err = conn.BeginData(ctx); err != nil {
		return replyStatus(err)
	}
	if _, err = conn.SendData(ctx, message(time.Now())); err != nil {
		return replyStatus(err)
	}
	return 250, nil
}

// replyStatus turns a definite SMTP refusal into its code (no error), and
// anything else into "no answer".
func replyStatus(err error) (int, error) {
	var reply *mailsend.ReplyError
	if errors.As(err, &reply) && reply.Code >= 400 && reply.Code <= 599 {
		return reply.Code, nil
	}
	return 0, secure.ErrNotification
}
