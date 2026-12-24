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

// A digest that names sections counts and mails only those, says so, and
// has nothing to report when only the other sections hold anything; one
// that names none keeps every section.
func TestDigestNamingSectionsCountsOnlyThose(t *testing.T) {
	at := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	a := &store.Attention{ObservedAt: at, Horizon: 86400, Sections: []store.AttentionSection{
		{Kind: "credential_expiry", Visible: true, Items: []store.AttentionItem{{ResourceID: "11111111-1111-4111-8111-111111111111", At: at.Add(time.Hour), Detail: "expires_soon"}}},
		{Kind: "held_files", Visible: true, Items: []store.AttentionItem{
			{ResourceID: "22222222-2222-4222-8222-222222222222", At: at, Detail: "held"},
			{ResourceID: "33333333-3333-4333-8333-333333333333", At: at, Detail: "held"},
		}},
		{Kind: "partner_certificate_expiry", Visible: true, Items: []store.AttentionItem{}},
	}}
	if all := chosenSections(a, nil); all != a {
		t.Fatal("a digest naming no sections dropped some")
	}
	only := chosenSections(a, []string{"held_files", "partner_certificate_expiry"})
	if len(only.Sections) != 2 || only.Sections[0].Kind != "held_files" || only.Sections[1].Kind != "partner_certificate_expiry" || len(a.Sections) != 3 {
		t.Fatalf("chosen sections: %+v (original %d)", only.Sections, len(a.Sections))
	}
	if _, total, _ := digestLines(only); total != 2 {
		t.Fatalf("chosen sections counted %d items, want the two held files", total)
	}
	if _, total, _ := digestLines(chosenSections(a, []string{"partner_certificate_expiry"})); total != 0 {
		t.Fatal("a digest of an empty section had something to report")
	}
	m := &store.NotificationMail{From: "freightctl@corp.example", To: "ops@partner.example"}
	j := &store.AttentionDigestJob{RunID: "44444444-4444-4444-8444-444444444444", DigestID: "55555555-5555-4555-8555-555555555555", WindowAt: at,
		Sections: []string{"held_files", "partner_certificate_expiry"}}
	raw := string(digestMessage(m, j, only, at))
	_, encoded, _ := strings.Cut(raw, "\r\n\r\n")
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	body := string(decoded)
	if !strings.Contains(body, "This digest counts only: "+digestTitles["held_files"]+"; "+digestTitles["partner_certificate_expiry"]+".") ||
		strings.Contains(body, digestTitles["credential_expiry"]) || !strings.Contains(raw, "Subject: freightctl: 2 things need attention") {
		t.Fatalf("message:\n%s", raw)
	}
}

// TestDigestSaysWhenStorageWasNotChecked: a worker that cannot read the
// storage says so in the mail of a digest that asked for it, and only there.
// Where it can, the section is counted without a date, because nobody knows
// when the storage will be full.
func TestDigestSaysWhenStorageWasNotChecked(t *testing.T) {
	at := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	list := func(visible bool) *store.Attention {
		a := &store.Attention{ObservedAt: at, Horizon: 86400, Sections: []store.AttentionSection{
			{Kind: "held_files", Visible: true, Items: []store.AttentionItem{{ResourceID: "22222222-2222-4222-8222-222222222222", At: at, Detail: "held"}}},
			{Kind: store.StorageNearLimit, Visible: visible, Items: []store.AttentionItem{}},
		}}
		if visible {
			a.Sections[1].Items = []store.AttentionItem{{ResourceID: "33333333-3333-4333-8333-333333333333", Label: "Payroll", At: at, Detail: "full: all of the bytes the partner may store"}}
		}
		return a
	}
	m := &store.NotificationMail{From: "freightctl@corp.example", To: "ops@partner.example"}
	for _, c := range []struct {
		say      string
		sections []string
		visible  bool
		want     string
	}{
		{"chosen, not readable", []string{"held_files", store.StorageNearLimit}, false, "Not checked: Storage nearly full."},
		{"not chosen", []string{"held_files"}, false, ""},
		{"every section", nil, false, ""},
		{"chosen and readable", []string{"held_files", store.StorageNearLimit}, true, "  Storage nearly full: 1\r\n"},
	} {
		a := chosenSections(list(c.visible), c.sections)
		j := &store.AttentionDigestJob{RunID: "44444444-4444-4444-8444-444444444444", DigestID: "55555555-5555-4555-8555-555555555555", WindowAt: at, Sections: c.sections}
		_, encoded, _ := strings.Cut(string(digestMessage(m, j, a, at)), "\r\n\r\n")
		decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(encoded)))
		if body := string(decoded); err != nil || !strings.Contains(body, c.want) || strings.Contains(body, "Not checked") != (c.want != "" && !c.visible) || strings.Contains(body, "Payroll") {
			t.Fatalf("%s: %v\n%s", c.say, err, body)
		}
	}
}
