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

// A stop notice names the account's label and the stop date, keeps the
// same Message-ID on every attempt, and carries no link, path or secret.
func TestStopNoticeNamesOnlyTheLabelAndTheDate(t *testing.T) {
	stops := time.Date(2026, 12, 24, 5, 24, 51, 0, time.UTC)
	j := &store.AccountStopNoticeJob{NoticeID: "11111111-2222-4333-8444-555555555555", Label: "Billing robot", StopsAt: stops, Attempts: 2,
		Mail: &store.NotificationMail{From: "freightctl@corp.example", To: "ops@partner.example", CAReference: "/etc/freightctl/relay-ca.pem"}}
	raw := stopNoticeMessage(j, time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC))
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		t.Fatal("no header end")
	}
	for _, want := range []string{"From: <freightctl@corp.example>", "To: <ops@partner.example>", "Subject: freightctl: your account stops on 2026-12-24 unless used",
		"Message-ID: <11111111-2222-4333-8444-555555555555@stop-notices.freightctl.invalid>", "Freightctl-Stop-Notice: 11111111-2222-4333-8444-555555555555"} {
		if !bytes.Contains(head, []byte(want)) {
			t.Errorf("missing header %q", want)
		}
	}
	text, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"Billing robot"`, "before 2026-12-24 05:24 UTC", "Notice 11111111-2222-4333-8444-555555555555 (attempt 3)", "never asks for a password"} {
		if !bytes.Contains(text, []byte(want)) {
			t.Errorf("body lacks %q:\n%s", want, text)
		}
	}
	for _, never := range []string{"http", "relay-ca.pem", "@corp.example"} {
		if strings.Contains(string(text), never) {
			t.Errorf("body carries %q", never)
		}
	}
	if again := stopNoticeMessage(j, time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)); !bytes.Contains(again, []byte("Message-ID: <11111111-2222-4333-8444-555555555555@")) {
		t.Fatal("a later attempt changed the Message-ID")
	}
}
