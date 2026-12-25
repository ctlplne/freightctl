package smtpd

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/mailsend"
	"github.com/ctlplne/freightctl/internal/store"
)

// Secure mail turns an ordinary email with attachments into share links.
//
// Think of a front desk that will not let parcels leave the building in a
// courier's bag. The sender drops the parcel and a covering note at the
// desk. The desk puts each parcel in its own locker, mails the recipient a
// card with the locker addresses and the note, and hands the sender the
// combinations to pass on by another route. The desk says "done" (250) only
// once the relay has taken both cards. If either card cannot be handed over
// for sure, every lock is changed at once, and the sender's mail client
// simply tries again later with new lockers.

// secureSendWindow bounds one try from parsed message to settled record;
// the session's context ends there, so nothing of that try runs later.
const secureSendWindow = 4 * time.Minute

// supersedable reports whether an unsettled try is past its send window
// (with a minute's margin for clock and commit delay), so no session can
// still be relaying it.
func supersedable(a store.SecureMailAttempt, now time.Time) bool {
	return a.State == "sending" && now.Sub(a.CreatedAt) > secureSendWindow+time.Minute
}

var errSecureRelay = refuse(451, "4.4.1", "secure mail relay unavailable; links withdrawn, try again later", "relay_unavailable")

// secureSender says whether this session may send secure mail as from.
func (ss *session) secureSender(from string) bool {
	m := ss.s.cfg.SecureMail
	if m == nil || ss.scope == nil {
		return false
	}
	for _, s := range m.Senders {
		if strings.EqualFold(s.Address, from) && s.Tenant == ss.scope.Tenant && s.Partner == ss.scope.Partner && s.Actor == ss.actor {
			return true
		}
	}
	return false
}

// secureRecipient checks an outside recipient against the allowed domains
// and returns it in the canonical form written into headers.
func (ss *session) secureRecipient(address string) (string, *refusal) {
	m := ss.s.cfg.SecureMail
	local, domain, ok := strings.Cut(address, "@")
	domain = strings.ToLower(domain)
	if !ok || !mailAddress(local+"@"+domain) {
		return "", refuse(501, "5.1.3", "secure mail needs a plain recipient address", "secure_recipient_syntax")
	}
	if !ss.secureSender(ss.from) {
		return "", refuse(550, "5.7.1", "this sender address is not bound to the signed-in credential for secure mail", "secure_sender_unbound")
	}
	for _, d := range m.RecipientDomains {
		if d == domain {
			return local + "@" + domain, nil
		}
	}
	return "", refuse(550, "5.7.1", "secure mail to this recipient domain is not allowed", "secure_recipient_domain")
}

// maxSecureRecipients bounds the outside recipients of one message.
const maxSecureRecipients = 8

// secureIdentity names one message from one credential to one recipient:
// the attempt record and its links.
func (ss *session) secureIdentity(recipient string, m *message) string {
	return secure.Digest([]byte("secure-mail.v1\n" + ss.actor + "\n" + recipient + "\n" + m.id))
}

// secureStorage names one message from one credential: its attachments are
// kept once, however many recipients get links to them.
func (ss *session) secureStorage(m *message) string {
	return secure.Digest([]byte("secure-mail.store.v1\n" + ss.actor + "\n" + m.id))
}

type issuedLink struct {
	share    store.Share
	secret   string
	passcode string
}

// secureSend runs one secure-mail message: the attachments are kept once,
// then each recipient gets its own links, attempt record and mails. SMTP has
// one answer for all recipients of a DATA, so a temporary failure for any
// recipient is a 4xx (the client sends the message again, and recipients
// already sent are recognised and skipped), and otherwise a permanent one is
// a 5xx that names who was refused and who was sent.
func (ss *session) secureSend(ctx context.Context, recipients []string, m *message) (string, *refusal) {
	// The attachments are stored first, every time: a resend with the same
	// Message-ID but different files is refused as a conflict here.
	batch, _, _, _, files, verdict := ss.storeIn(ctx, ss.s.cfg.SecureMail.Folder, ss.secureStorage(m), m)
	if verdict != nil {
		return "", verdict
	}
	var sent, refused []string
	var temporary, permanent *refusal
	for _, to := range recipients {
		v := ss.secureSendOne(ctx, to, m, batch, files)
		switch {
		case v == nil:
			sent = append(sent, to)
		case v.code/100 == 4:
			refused = append(refused, to)
			temporary = cmp.Or(temporary, v)
		default:
			refused = append(refused, to)
			permanent = cmp.Or(permanent, v)
		}
	}
	verdict = cmp.Or(temporary, permanent)
	if verdict == nil {
		return fmt.Sprintf("%d attachment(s) kept as %s; secure links sent to %s", len(files), batch, strings.Join(sent, ", ")), nil
	}
	if len(recipients) > 1 {
		done := "none"
		if len(sent) > 0 {
			done = strings.Join(sent, ", ")
		}
		verdict = refuse(verdict.code, verdict.status, verdict.text+" (not sent: "+strings.Join(refused, ", ")+"; sent: "+done+")", verdict.reason)
	}
	return "", verdict
}

// secureSendOne sends one recipient its links: the attempt record, both
// mails through the relay, then the settlement. A recipient already sent
// (the client lost our 250) is skipped.
func (ss *session) secureSendOne(ctx context.Context, recipient string, m *message, batch string, files []*store.File) *refusal {
	cfg := ss.s.cfg.SecureMail
	db := ss.s.custody.DB
	identity := ss.secureIdentity(recipient, m)
	prior, err := db.SecureMailAttempts(ctx, *ss.scope, identity)
	if err != nil {
		return storeRefusal(err)
	}
	for _, a := range prior {
		switch a.State {
		case "sent":
			// The client lost our 250: the recipient already has links.
			return nil
		case "sending":
			// An earlier try has not settled. While its send window is open
			// another session may still be talking to the relay for it (the
			// client gave up waiting and retried): recalling its links now
			// could turn that session's 250 into dead links. After the window
			// it can no longer be sending (the server stopped mid-send); its
			// links may or may not have reached anyone, so withdraw them.
			if !supersedable(a, time.Now()) || !ss.recallAttempt(ctx, a.ID, a.ShareIDs, "superseded") {
				return refuse(451, "4.3.0", "an earlier try for this message is still settling, try again later", "secure_attempt_unsettled")
			}
		}
	}
	attempt := len(prior) + 1
	links := make([]issuedLink, 0, len(files))
	ids := make([]string, 0, len(files))
	withdraw := func(reason string) {
		for _, l := range links {
			ss.recallShare(ctx, l.share.ID)
		}
		ss.s.log.Warn("secure mail links withdrawn", "event", "secure_mail_withdrawn", "session", ss.id, "reason", reason)
	}
	for i, f := range files {
		key := "secure-mail:" + secure.Digest([]byte(identity+"\n"+strconv.Itoa(attempt)+"\n"+strconv.Itoa(i)))
		issue, err := db.CreateShare(ctx, *ss.scope, key, store.ShareInput{FileID: f.ID, FileName: m.attachments[i].name, Recipient: recipient,
			ExpiresInSeconds: cfg.ExpiresInSeconds, MaxDownloads: cfg.MaxDownloads})
		if err == nil && (issue.Replayed || issue.Secret == "" || issue.Passcode == "") {
			err = store.ErrConflict
		}
		if err != nil {
			withdraw("link_issue_failed")
			return shareRefusal(err)
		}
		links = append(links, issuedLink{share: issue.Share, secret: issue.Secret, passcode: issue.Passcode})
		ids = append(ids, issue.Share.ID)
	}
	notificationID := "<" + secure.NewID() + "@" + ss.s.cfg.Domain + ">"
	a, err := db.StartSecureMail(ctx, *ss.scope, identity, ss.from, recipient, notificationID, ids)
	if err != nil {
		withdraw("attempt_not_recorded")
		return refuse(451, "4.3.0", "secure mail could not be recorded, try again later", "secure_attempt_unrecorded")
	}
	now := time.Now().UTC()
	notice := ss.notification(recipient, notificationID, m, links, now)
	receipt := ss.senderReceipt(recipient, m, links, now)
	defer secure.Clear(notice)
	defer secure.Clear(receipt)
	reply, outcome, verdict := ss.relay(ctx, recipient, notice, receipt)
	if verdict != nil {
		if !ss.recallAttempt(ctx, a.ID, ids, outcome) {
			ss.s.log.Error("secure mail links not withdrawn", "event", "secure_mail_withdraw_failed", "session", ss.id, "attempt", a.ID)
		}
		return verdict
	}
	if err = db.SettleSecureMail(ctx, *ss.scope, a.ID, "sent", "250 "+reply); err != nil {
		// Both mails left; only our own record of it failed. The links work,
		// and the attempt stays "sending" until a resend supersedes it.
		ss.s.log.Error("secure mail sent but not settled", "event", "secure_mail_settle_failed", "session", ss.id, "attempt", a.ID)
	}
	ss.s.log.Info("secure mail sent", "event", "secure_mail_sent", "session", ss.id, "attempt", a.ID, "links", len(links), "batch", batch)
	return nil
}

func (ss *session) recallShare(ctx context.Context, id string) bool {
	_, err := ss.s.custody.DB.RecallShare(ctx, *ss.scope, "secure-mail-recall:"+id, id)
	return err == nil || errors.Is(err, store.ErrShareRecalled)
}

// recallAttempt withdraws every link of an attempt, then settles it.
func (ss *session) recallAttempt(ctx context.Context, attempt string, shares []string, outcome string) bool {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	for _, id := range shares {
		if !ss.recallShare(rctx, id) {
			return false
		}
	}
	return ss.s.custody.DB.SettleSecureMail(rctx, *ss.scope, attempt, "recalled", outcome) == nil
}

// relay hands the sender's receipt, then the recipient's notification, to
// the operator's relay. The receipt goes first: if anything fails after it,
// only the sender holds withdrawn passcodes, never an outside recipient
// holding dead links without explanation.
func (ss *session) relay(ctx context.Context, recipient string, notice, receipt []byte) (string, string, *refusal) {
	cfg := ss.s.cfg.SecureMail
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ca, err := secure.ReadPinnedCA(cfg.Relay.CAFile, cfg.Relay.CASHA256)
	if err != nil {
		return "", "relay_unavailable", refuse(451, "4.7.5", "secure mail relay trust changed; links withdrawn, operator action needed", "relay_trust_changed")
	}
	dest := mailsend.Destination{Address: cfg.Relay.Address, ServerName: cfg.Relay.ServerName, CAPEM: ca, Hello: ss.s.cfg.Domain, StartTLS: cfg.Relay.StartTLS}
	if cfg.Relay.User != "" {
		password, err := secure.ReadSecret(cfg.Relay.PasswordFile, 1024)
		if err != nil {
			return "", "relay_unavailable", refuse(451, "4.7.5", "secure mail relay credential unavailable; links withdrawn, operator action needed", "relay_credential_unavailable")
		}
		defer password.Close()
		dest.User, dest.Password = cfg.Relay.User, bytes.TrimRight(password.Bytes, "\r\n")
	}
	conn, err := mailsend.Dial(egress.Configured(rctx), dest)
	var signIn *mailsend.ReplyError
	switch {
	case errors.As(err, &signIn) && signIn.Stage == "AUTH" || errors.Is(err, mailsend.ErrNoAuthPlain) || errors.Is(err, mailsend.ErrNoStartTLS):
		// The relay refused our sign-in or would not protect it: nothing
		// was handed over, and retrying will not help until an operator acts.
		return "", "relay_unavailable", refuse(451, "4.7.0", "secure mail relay refused freightctl's sign-in or TLS; links withdrawn, operator action needed", "relay_sign_in_refused")
	case err != nil:
		return "", "relay_unavailable", errSecureRelay
	}
	defer conn.Close()
	var reply string
	for _, send := range []struct {
		to      string
		message []byte
	}{{ss.from, receipt}, {recipient, notice}} {
		if err = conn.Envelope(rctx, ss.s.cfg.SecureMail.NotifyFrom, send.to); err == nil {
			if err = conn.BeginData(rctx); err == nil {
				reply, err = conn.SendData(rctx, send.message)
				if err != nil {
					var r *mailsend.ReplyError
					if !errors.As(err, &r) {
						// The relay may hold this mail: links withdrawn anyway.
						return "", "relay_ambiguous", refuse(451, "4.4.2", "secure mail relay did not confirm; links withdrawn, try again later", "relay_ambiguous")
					}
				}
			}
		}
		if err != nil {
			var r *mailsend.ReplyError
			if errors.As(err, &r) && r.Permanent() {
				return "", "relay_refused", refuse(550, "5.7.1", "secure mail relay refused this message: "+safeReply(r.Text), "relay_refused")
			}
			return "", "relay_unavailable", errSecureRelay
		}
	}
	return safeReply(reply), "", nil
}

func safeReply(v string) string {
	v = cleanText(v, 200)
	return strings.Map(func(r rune) rune {
		if r == '\n' || r > 126 {
			return ' '
		}
		return r
	}, v)
}

func shareRefusal(err error) *refusal {
	switch {
	case errors.Is(err, store.ErrForbidden), errors.Is(err, store.ErrUnauthorized):
		return refuse(550, "5.7.1", "this credential may not issue share links (needs read and deliver)", "secure_not_authorized")
	case errors.Is(err, store.ErrShareLimit):
		return refuse(452, "4.5.3", "too many open share links for this sender, try again later", "share_limit")
	default:
		return refuse(451, "4.3.0", "share links unavailable, try again later", "link_issue_failed")
	}
}

func (ss *session) link(l issuedLink) string {
	return ss.s.cfg.SecureMail.LinkBase + "/#share=" + ss.scope.Tenant + "/" + ss.scope.Partner + "/" + l.share.ID + "/" + l.secret
}

// headerText encodes a header value as RFC 2047 words when it is not plain
// ASCII.
func headerText(v string) string {
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			return mime.QEncoding.Encode("utf-8", v)
		}
	}
	return v
}

// compose builds a plain-text UTF-8 message, quoted-printable encoded so
// every line stays under the SMTP limit whatever the note holds.
func compose(headers [][2]string, body string) []byte {
	var b bytes.Buffer
	for _, h := range headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(body))
	q.Close()
	if !bytes.HasSuffix(b.Bytes(), []byte("\r\n")) {
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func (ss *session) notification(recipient, id string, m *message, links []issuedLink, now time.Time) []byte {
	cfg := ss.s.cfg.SecureMail
	subject := "Secure files from " + ss.from
	if m.subject != "" {
		subject += ": " + m.subject
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s sent you %s through secure mail. The files are not attached to this email.\n\n", ss.from, plural(len(links), "file", "files"))
	if m.note != "" {
		b.WriteString("Their message:\n\n")
		for _, line := range strings.Split(m.note, "\n") {
			b.WriteString("> " + line + "\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Each link below opens one file after you type its passcode. %s gives you the passcodes separately, not in this email.\n\n", ss.from)
	for i, l := range links {
		fmt.Fprintf(&b, "%d. %s (%d bytes)\n   SHA-256 %s\n   %s\n\n", i+1, l.share.FileName, l.share.FileSize, l.share.FileSHA256, ss.link(l))
	}
	fmt.Fprintf(&b, "The links stop working at %s UTC and allow %s each. Compare the SHA-256 shown on the download page with the one above.\n",
		links[0].share.ExpiresAt.UTC().Format("2006-01-02 15:04"), plural(cfg.MaxDownloads, "download", "downloads"))
	return compose([][2]string{{"From", cfg.NotifyFrom}, {"To", recipient}, {"Reply-To", ss.from}, {"Subject", headerText(subject)},
		{"Date", now.Format(time.RFC1123Z)}, {"Message-ID", id}, {"Auto-Submitted", "auto-generated"}}, b.String())
}

func (ss *session) senderReceipt(recipient string, m *message, links []issuedLink, now time.Time) []byte {
	cfg := ss.s.cfg.SecureMail
	subject := "Passcodes for your secure mail to " + recipient
	if m.subject != "" {
		subject += ": " + m.subject
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s now has links to %s. The links do not open without these passcodes. Give them to %s by phone or another channel; do not forward this email.\n\n",
		recipient, plural(len(links), "file", "files"), recipient)
	for i, l := range links {
		fmt.Fprintf(&b, "%d. %s: passcode %s (link %s)\n", i+1, l.share.FileName, l.passcode, l.share.ID)
	}
	fmt.Fprintf(&b, "\nThe links stop working at %s UTC. To withdraw one sooner, recall it under Share links in freightctl.\n",
		links[0].share.ExpiresAt.UTC().Format("2006-01-02 15:04"))
	return compose([][2]string{{"From", cfg.NotifyFrom}, {"To", ss.from}, {"Subject", headerText(subject)}, {"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<" + secure.NewID() + "@" + ss.s.cfg.Domain + ">"}, {"Auto-Submitted", "auto-generated"}}, b.String())
}
