package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// Attention digests (store/attention_digests.go): the digest worker mails
// an account's own Attention list as counts only.
//
// ELI5: once per window it reads the to-do list exactly as the account
// sees it, and if anything is on it, it posts a short note saying how many
// things are in each part and when the soonest is due. The note never
// carries names, labels, paths or file contents: some of those words come
// from strangers (a sign-up request's name), and a mailbox is not the place
// to act on them anyway. One run is one window: a run the relay accepted is
// never sent again, and a window nobody ran is not mailed later.

// digestTitles names each Attention section as the browser does.
var digestTitles = map[string]string{
	"credential_expiry":           "Credentials expiring",
	"report_schedule_overdue":     "Report schedules with no worker",
	"report_windows_missed":       "Report windows missed",
	"delivery_attention":          "Deliveries needing a decision",
	"held_files":                  "Files held by intake checks",
	"collection_missing":          "Expected files not collected",
	"arrival_missing":             "Scheduled files late or missing",
	"partner_certificate_expiry":  "Partner certificates expiring",
	"guest_registration_requests": "Sign-up requests waiting for you",
	"accounts_stopping":           "Accounts stopping unless used",
	"stop_notices_failed":         "Stop notices that did not arrive",
	store.StorageNearLimit:        "Storage nearly full",
}

// chosenSections keeps only the sections a digest names, in the list's
// order; a digest that names none keeps every section.
func chosenSections(a *store.Attention, kinds []string) *store.Attention {
	if len(kinds) == 0 {
		return a
	}
	kept := *a
	kept.Sections = nil
	for _, s := range a.Sections {
		if slices.Contains(kinds, s.Kind) {
			kept.Sections = append(kept.Sections, s)
		}
	}
	return &kept
}

// digestLines counts the readable sections' items. A truncated section
// holds at least what it lists, so it says "or more".
func digestLines(a *store.Attention) (lines []string, total int, more bool) {
	for _, s := range a.Sections {
		if !s.Visible || len(s.Items) == 0 {
			continue
		}
		title, ok := digestTitles[s.Kind]
		if !ok {
			title = s.Kind
		}
		soonest := s.Items[0].At
		for _, it := range s.Items {
			if it.At.Before(soonest) {
				soonest = it.At
			}
		}
		count := fmt.Sprintf("%d", len(s.Items))
		if s.Truncated {
			count += " or more"
			more = true
		}
		total += len(s.Items)
		if s.Kind == store.StorageNearLimit {
			// Nobody knows when it will be full, only that it may be soon.
			lines = append(lines, fmt.Sprintf("  %s: %s", title, count))
			continue
		}
		lines = append(lines, fmt.Sprintf("  %s: %s (soonest %s)", title, count, soonest.UTC().Format(time.RFC3339)))
	}
	return lines, total, more
}

// storageUnchecked says the digest names the section on full storage, but
// this worker could not read it. Unlike a permission the account lacks, that
// comes from how the worker was started, so it must not look like good news.
func storageUnchecked(j *store.AttentionDigestJob, a *store.Attention) bool {
	return slices.Contains(j.Sections, store.StorageNearLimit) && slices.ContainsFunc(a.Sections, func(s store.AttentionSection) bool {
		return s.Kind == store.StorageNearLimit && !s.Visible
	})
}

// digestMessage is one digest as plain text. Its Message-ID is the run, the
// same on every attempt, so a mailbox can spot a repeat after a lost reply.
func digestMessage(m *store.NotificationMail, j *store.AttentionDigestJob, a *store.Attention, now time.Time) []byte {
	lines, total, more := digestLines(a)
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "Your freightctl Attention list, as your account sees it at %s, looking %s ahead:\r\n\r\n", a.ObservedAt.UTC().Format(time.RFC3339), time.Duration(a.Horizon)*time.Second)
	if len(j.Sections) > 0 {
		titles := make([]string, 0, len(j.Sections))
		for _, kind := range j.Sections {
			if title, ok := digestTitles[kind]; ok {
				titles = append(titles, title)
			} else {
				titles = append(titles, kind)
			}
		}
		fmt.Fprintf(qp, "This digest counts only: %s.\r\n\r\n", strings.Join(titles, "; "))
	}
	for _, l := range lines {
		fmt.Fprintf(qp, "%s\r\n", l)
	}
	if storageUnchecked(j, a) {
		fmt.Fprintf(qp, "\r\nNot checked: %s. The digest worker could not read the storage, or this account may not.\r\n", digestTitles[store.StorageNearLimit])
	}
	fmt.Fprintf(qp, "\r\nOpen Attention in freightctl to see and act on them. This message carries counts only: never names, labels, paths or file contents.\r\n")
	fmt.Fprintf(qp, "Digest %s, window %s, run %s (attempt %d).\r\n", j.DigestID, j.WindowAt.UTC().Format(time.RFC3339), j.RunID, j.Attempts+1)
	qp.Close()
	subject := fmt.Sprintf("freightctl: %d things need attention", total)
	if more {
		subject = fmt.Sprintf("freightctl: %d or more things need attention", total)
	} else if total == 1 {
		subject = "freightctl: 1 thing needs attention"
	}
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.From + ">"},
		{"To", "<" + m.To + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", subject)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + j.RunID + "@attention.freightctl.invalid>"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Digest-Run", j.RunID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

// DigestWorker queues due windows and works the runs of one account's
// digests with that account's own token, so the list it reads is exactly
// what that account may see.
type DigestWorker struct {
	DB    *store.Store
	Scope store.Scope
	// Attention reads the list; nil means DB.Attention, which cannot say
	// who is near its storage limit (custody.Service.Attention can).
	Attention func(context.Context, store.Scope, time.Duration) (*store.Attention, error)
	// Send delivers a message; nil means SendMessage through the digest's
	// relay. Tests may observe it.
	Send func(context.Context, *store.NotificationMail, func(time.Time) []byte) (int, error)
}

// DigestResult counts what one pass did.
type DigestResult struct {
	Queued, Sent, Empty, Retried, Failed, Superseded int
}

// Once queues every due window, then works each due run once.
func (w *DigestWorker) Once(ctx context.Context) (*DigestResult, error) {
	r := &DigestResult{}
	var err error
	if r.Queued, err = w.DB.TickAttentionDigests(ctx, w.Scope); err != nil {
		return r, err
	}
	send := w.Send
	if send == nil {
		send = SendMessage
	}
	send = underRules(w.DB, w.Scope.Tenant, send)
	attention := w.Attention
	if attention == nil {
		attention = w.DB.Attention
	}
	for {
		j, err := w.DB.ClaimAttentionDigest(ctx, w.Scope, 5*time.Minute)
		if errors.Is(err, store.ErrNotFound) {
			return r, nil
		}
		if err != nil {
			return r, err
		}
		if j.Superseded {
			if err = w.DB.FinishAttentionDigest(ctx, w.Scope, j, store.AttentionDigestOutcome{State: "superseded"}); err != nil {
				return r, err
			}
			r.Superseded++
			continue
		}
		o := store.AttentionDigestOutcome{}
		a, err := attention(ctx, w.Scope, time.Duration(j.HorizonSeconds)*time.Second)
		if err == nil {
			a = chosenSections(a, j.Sections)
		}
		if err != nil {
			o = w.retry(j, "attention_unavailable")
		} else if _, total, _ := digestLines(a); total == 0 && storageUnchecked(j, a) {
			o = w.retry(j, "attention_unavailable")
		} else if total == 0 {
			zero := 0
			o = store.AttentionDigestOutcome{State: "nothing_to_report", Items: &zero}
		} else {
			status, err := send(ctx, j.Mail, func(now time.Time) []byte { return digestMessage(j.Mail, j, a, now) })
			switch {
			case err == nil && status == 250:
				o = store.AttentionDigestOutcome{State: "sent", Status: &status, Items: &total}
			case err == nil && status >= 500:
				refused := "relay_refused"
				o = store.AttentionDigestOutcome{State: "failed", Status: &status, Error: &refused}
			default:
				o = w.retry(j, unreached(err, "relay_name_unknown", "relay_unanswered"))
				if err == nil {
					o.Status = &status
				}
			}
		}
		if err = w.DB.FinishAttentionDigest(ctx, w.Scope, j, o); err != nil {
			return r, err
		}
		switch o.State {
		case "sent":
			r.Sent++
		case "nothing_to_report":
			r.Empty++
		case "queued":
			r.Retried++
		default:
			r.Failed++
		}
	}
}

// retry waits 5 s, 20 s, 80 s, … (at most an hour) for the next attempt;
// the eighth attempt fails for good.
func (w *DigestWorker) retry(j *store.AttentionDigestJob, code string) store.AttentionDigestOutcome {
	if j.Attempts+1 >= 8 {
		return store.AttentionDigestOutcome{State: "failed", Error: &code}
	}
	wait := 5 * time.Second << (2 * j.Attempts)
	if wait > time.Hour {
		wait = time.Hour
	}
	at := time.Now().Add(wait)
	return store.AttentionDigestOutcome{State: "queued", Error: &code, RetryAt: &at}
}

// Run repeats Once every poll until ctx ends, reporting each pass.
func (w *DigestWorker) Run(ctx context.Context, poll time.Duration, report func(*DigestResult)) error {
	for {
		r, err := w.Once(ctx)
		if err != nil {
			return err
		}
		if report != nil {
			report(r)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}
