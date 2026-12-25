package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// Stop notices (store/account_stop_notices.go): before the unused-accounts
// rule stops an account with a notice address, an account manager's worker
// mails that address once through the operator's relay.
//
// ELI5: like a library writing "your card lapses on Friday unless you
// visit". The letter names the account's label and the date, nothing else:
// no password, no link to click, no file names.

// stopNoticeMessage is one notice as a plain-text message. Its Message-ID
// is the notice ID, the same on every attempt, so a mailbox can spot a
// repeat after a lost reply.
func stopNoticeMessage(j *store.AccountStopNoticeJob, now time.Time) []byte {
	stops := j.StopsAt.UTC().Format("2006-01-02 15:04 UTC")
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "The freightctl account %q has not been used for a while.\r\n\r\n", j.Label)
	fmt.Fprintf(qp, "Unless someone signs in with it before %s, the partner's unused-accounts rule stops it, and an account manager would then have to reactivate it.\r\n\r\n", stops)
	fmt.Fprintf(qp, "If the account is still needed, sign in with it as usual before then. If it is not needed, nothing has to be done.\r\n\r\n")
	fmt.Fprintf(qp, "This notice names only the account's label and the date. It never asks for a password and carries no link.\r\n")
	fmt.Fprintf(qp, "Notice %s (attempt %d).\r\n", j.NoticeID, j.Attempts+1)
	qp.Close()
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + j.Mail.From + ">"},
		{"To", "<" + j.Mail.To + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "freightctl: your account stops on "+j.StopsAt.UTC().Format("2006-01-02")+" unless used")},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + j.NoticeID + "@stop-notices.freightctl.invalid>"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Stop-Notice", j.NoticeID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

// NoticeWorker queues due stop notices and works them with an account
// manager's own credential.
type NoticeWorker struct {
	DB    *store.Store
	Scope store.Scope
	// Send delivers a message; nil means SendMessage through the notice's
	// relay. Tests may observe it.
	Send func(context.Context, *store.NotificationMail, func(time.Time) []byte) (int, error)
}

// NoticeResult counts what one pass did.
type NoticeResult struct {
	Queued, Sent, Retried, Failed, Superseded int
}

// Once queues every due notice, then works each due one once.
func (w *NoticeWorker) Once(ctx context.Context) (*NoticeResult, error) {
	r := &NoticeResult{}
	var err error
	if r.Queued, err = w.DB.TickAccountStopNotices(ctx, w.Scope); err != nil {
		return r, err
	}
	send := w.Send
	if send == nil {
		send = SendMessage
	}
	send = underRules(w.DB, w.Scope.Tenant, send)
	for {
		j, err := w.DB.ClaimAccountStopNotice(ctx, w.Scope, 5*time.Minute)
		if errors.Is(err, store.ErrNotFound) {
			return r, nil
		}
		if err != nil {
			return r, err
		}
		var o store.AccountStopNoticeOutcome
		if j.Superseded {
			o = store.AccountStopNoticeOutcome{State: "superseded"}
		} else {
			status, err := send(ctx, j.Mail, func(now time.Time) []byte { return stopNoticeMessage(j, now) })
			switch {
			case err == nil && status == 250:
				o = store.AccountStopNoticeOutcome{State: "sent", Status: &status}
			case err == nil && status >= 500:
				refused := "relay_refused"
				o = store.AccountStopNoticeOutcome{State: "failed", Status: &status, Error: &refused}
			default:
				o = noticeRetry(j, unreached(err, "relay_name_unknown", "relay_unanswered"))
				if err == nil {
					o.Status = &status
				}
			}
		}
		if err = w.DB.FinishAccountStopNotice(ctx, w.Scope, j, o); err != nil {
			return r, err
		}
		switch o.State {
		case "sent":
			r.Sent++
		case "superseded":
			r.Superseded++
		case "queued":
			r.Retried++
		default:
			r.Failed++
		}
	}
}

// noticeRetry waits 5 s, 20 s, 80 s, … (at most an hour) for the next
// attempt; the eighth attempt fails for good.
func noticeRetry(j *store.AccountStopNoticeJob, code string) store.AccountStopNoticeOutcome {
	if j.Attempts+1 >= 8 {
		return store.AccountStopNoticeOutcome{State: "failed", Error: &code}
	}
	wait := 5 * time.Second << (2 * j.Attempts)
	if wait > time.Hour {
		wait = time.Hour
	}
	at := time.Now().Add(wait)
	return store.AccountStopNoticeOutcome{State: "queued", Error: &code, RetryAt: &at}
}

// Run repeats Once every poll until ctx ends, reporting each pass.
func (w *NoticeWorker) Run(ctx context.Context, poll time.Duration, report func(*NoticeResult)) error {
	for {
		r, err := w.Once(ctx)
		if err != nil && ctx.Err() == nil {
			return err
		}
		if report != nil && r != nil {
			report(r)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}
