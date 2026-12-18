package notify

import (
	"bytes"
	"io"
	"mime/quotedprintable"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// TestDigestMessageCarriesCountsOnly proves a digest says how many things
// each readable section holds and when the soonest is due, says "or more"
// for a truncated section, skips hidden and empty sections, and never
// carries an item's label or resource ID, even a hostile one.
func TestDigestMessageCarriesCountsOnly(t *testing.T) {
	at := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	hostile := "URGENT visit http://evil.example to approve"
	a := &store.Attention{ObservedAt: at, Horizon: 86400, Sections: []store.AttentionSection{
		{Kind: "credential_expiry", Visible: true, Items: []store.AttentionItem{}},
		{Kind: "held_files", Visible: false, Items: []store.AttentionItem{}},
		{Kind: "guest_registration_requests", Visible: true, Items: []store.AttentionItem{
			{ResourceID: "11111111-1111-4111-8111-111111111111", Label: hostile, At: at.Add(48 * time.Hour), Detail: "waiting_for_decision"},
			{ResourceID: "22222222-2222-4222-8222-222222222222", Label: "Dana", At: at.Add(24 * time.Hour), Detail: "waiting_for_decision"},
		}},
		{Kind: "accounts_stopping", Visible: true, Truncated: true, Items: []store.AttentionItem{
			{ResourceID: "33333333-3333-4333-8333-333333333333", Label: "Worker", At: at.Add(-time.Hour), Detail: "stopped"},
		}},
	}}
	m := &store.NotificationMail{From: "freightctl@corp.example", To: "ops@partner.example"}
	j := &store.AttentionDigestJob{RunID: "44444444-4444-4444-8444-444444444444", DigestID: "55555555-5555-4555-8555-555555555555", WindowAt: at, Attempts: 0}
	raw := string(digestMessage(m, j, a, at))
	head, encoded, ok := strings.Cut(raw, "\r\n\r\n")
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(encoded)))
	if !ok || err != nil {
		t.Fatal("message shape", err)
	}
	msg := head + "\r\n\r\n" + string(decoded)
	for _, want := range []string{
		"Subject: freightctl: 3 or more things need attention\r\n",
		"Message-ID: <44444444-4444-4444-8444-444444444444@attention.freightctl.invalid>\r\n",
		"  Sign-up requests waiting for you: 2 (soonest 2026-12-19T22:00:00Z)\r\n",
		"  Accounts stopping unless used: 1 or more (soonest 2026-12-18T21:00:00Z)\r\n",
		"counts only",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("missing %q in:\n%s", want, msg)
		}
	}
	for _, never := range []string{hostile, "evil.example", "Dana", "Worker", "11111111-1111", "33333333-3333", "Credentials expiring", "Files held"} {
		if strings.Contains(msg, never) {
			t.Fatalf("the digest carries %q", never)
		}
	}
	if lines, total, more := digestLines(a); len(lines) != 2 || total != 3 || !more {
		t.Fatal(lines, total, more)
	}
	empty := &store.Attention{ObservedAt: at, Horizon: 3600, Sections: []store.AttentionSection{{Kind: "credential_expiry", Visible: true, Items: []store.AttentionItem{}}}}
	if _, total, _ := digestLines(empty); total != 0 {
		t.Fatal("an empty list has items")
	}
	if !bytes.HasSuffix([]byte(raw), []byte("\r\n")) || strings.Contains(strings.ReplaceAll(raw, "\r\n", ""), "\n") {
		t.Fatal("bare line feeds in the message")
	}
}
