//go:build integration && securemailpeer

package api

import (
	"bytes"
	"context"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestFileNotificationsByMailThroughAStockRelay: three mail subscriptions
// on one folder go through the operator's stock relay (nginx TLS 1.3 and
// a Python standard-library SMTP sink): one over implicit TLS, one over STARTTLS on
// submission with AUTH PLAIN, and one to a mailbox the relay refuses (550,
// recorded as failed after one try). The messages carry metadata only.
func TestFileNotificationsByMailThroughAStockRelay(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	dir := t.TempDir()
	relay := startSecureRelay(t, dir)
	private := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(private, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caRef := write("relay-ca.pem", relay.caPEM, 0o644)
	passwordRef := write("relay.password", []byte(relay.password), 0o600)

	credential := filepath.Join(private, "subscriber.credential")
	if err := secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, _ := secure.ReadSecret(credential, 64)
	subscriber := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	if _, err := service.DB.ChangeAccount(ctx, scope, "create-mail-subscriber", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: subscriber.TokenHash,
		Policy: &store.AccountPolicy{Label: "mail subscriber", Root: "/", Permissions: []string{"connections_manage", "list", "read"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.PathCommand(ctx, scope, "mail-notify-mkdir", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
		t.Fatal(err)
	}
	mailTo := func(to, address string, starttls bool) *store.NotificationMail {
		m := &store.NotificationMail{Address: address, ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM),
			StartTLS: starttls, From: "freightctl@corp.example", To: to}
		if starttls {
			m.User, m.PasswordReference, m.PasswordSHA256 = "svc-files@corp.example", passwordRef, secure.Digest([]byte(relay.password))
		}
		return m
	}
	subs := map[string]string{}
	for to, m := range map[string]*store.NotificationMail{
		"ops@partner.example":    mailTo("ops@partner.example", relay.address, false),
		"audit@partner.example":  mailTo("audit@partner.example", relay.submission, true),
		"nobody@partner.example": mailTo("nobody@partner.example", relay.address, false),
	} {
		sub, err := service.DB.CreateNotificationSubscription(ctx, subscriber, store.NotificationSubscription{ID: secure.NewID(), Folder: "/inbox", FilenameRegex: `\.csv$`, Mail: m})
		if err != nil {
			t.Fatal(to, err)
		}
		subs[sub.ID] = to
	}
	data := []byte("id;amount\n1;4711.00\n")
	f, _, err := service.Accept(ctx, scope, "mail-notify-file", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "mail-notify-publish", store.PathCommand{Operation: "publish", Path: "/inbox/Liefer März.csv", FileID: f.ID}); err != nil {
		t.Fatal(err)
	}
	worker := &notify.Worker{Custody: service, Scope: subscriber}
	ids := map[string]string{}
	for i := 0; i < 3; i++ {
		r, err := worker.Once(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %s %d", r.ID, r.State, r.Status)
		ids[r.ID] = r.State
	}
	outcome := map[string]store.NotificationRecord{}
	for id, to := range subs {
		st, err := service.DB.NotificationSubscriptionStatus(ctx, subscriber, id)
		if err != nil || len(st.Latest) != 1 {
			t.Fatalf("%s: %+v %v", to, st, err)
		}
		outcome[to] = st.Latest[0]
	}
	if outcome["ops@partner.example"].State != "delivered" || outcome["audit@partner.example"].State != "delivered" ||
		outcome["nobody@partner.example"].State != "failed" || *outcome["nobody@partner.example"].LastStatus != 550 || outcome["nobody@partner.example"].Attempts != 1 {
		t.Fatalf("outcomes: %+v", outcome)
	}
	if relay.signIns.Load() < 1 {
		t.Fatal("the STARTTLS subscription did not sign in")
	}
	got := map[string]relayed{}
	for _, m := range relay.messages(t) {
		got[strings.Join(m.to, ",")] = m
	}
	if len(got) != 2 || got["ops@partner.example"].raw == nil || got["audit@partner.example"].raw == nil {
		t.Fatalf("relay kept: %v", got)
	}
	for to, m := range got {
		msg, body := decodedMail(t, m.raw)
		if m.from != "freightctl@corp.example" || !strings.Contains(msg.Header.Get("Message-ID"), outcome[to].ID) ||
			!strings.Contains(body, "/inbox/Liefer März.csv") || !strings.Contains(body, secure.Digest(data)) || !strings.Contains(body, "only says the file is available") ||
			strings.Contains(string(m.raw), "4711.00") {
			t.Fatalf("%s message:\n%s", to, m.raw)
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
		if err != nil || subject != "File available: /inbox/Liefer März.csv" {
			t.Fatalf("%s subject %q %v", to, subject, err)
		}
	}

	// Where the operator's rules do not lead, and where a name has no address,
	// nobody is asked, and the notification says which of the two it was.
	refused := map[string]string{}
	for reason, address := range map[string]string{"network_not_allowed": "10.255.255.1:443", "receiver_name_unknown": "nobody.invalid:443"} {
		for _, in := range []store.NotificationSubscription{
			{Mail: mailTo("ops@partner.example", address, false)},
			{Endpoint: &secure.NotificationEndpoint{Address: address, ServerName: "hooks.partner.example", Path: "/files", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM),
				SecretReference: passwordRef, SecretSHA256: secure.Digest([]byte(relay.password))}},
		} {
			in.ID, in.Folder, in.FilenameRegex = secure.NewID(), "/inbox", `\.txt$`
			sub, err := service.DB.CreateNotificationSubscription(ctx, subscriber, in)
			if err != nil {
				t.Fatal(reason, err)
			}
			refused[sub.ID] = reason
		}
	}
	if f, _, err = service.Accept(ctx, scope, "mail-notify-refused", int64(len(data)), secure.Digest(data), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "mail-notify-refused", store.PathCommand{Operation: "publish", Path: "/inbox/again.txt", FileID: f.ID}); err != nil {
		t.Fatal(err)
	}
	for range refused {
		if r, err := worker.Once(ctx); err != nil || r.State != "queued" || r.Status != 0 {
			t.Fatalf("a receiver that is not to be asked: %+v %v", r, err)
		}
	}
	for id, reason := range refused {
		st, err := service.DB.NotificationSubscriptionStatus(ctx, subscriber, id)
		if err != nil || len(st.Latest) != 1 || st.Latest[0].State != "queued" || st.Latest[0].LastError == nil || *st.Latest[0].LastError != reason || st.Latest[0].LastStatus != nil {
			t.Fatalf("want %s: %+v %v", reason, st.Latest, err)
		}
	}
	t.Logf("relay kept 2 notifications (implicit TLS and STARTTLS with AUTH PLAIN, %d sign-ins); nobody@ refused with 550 and recorded failed; four to servers outside the rules or without an address named the reason and waited", relay.signIns.Load())
}
