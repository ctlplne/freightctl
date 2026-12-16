//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestNotificationNativeBrowserListsDetailsAndRevokes: a real browser reads
// a subscription, its delivered and refused notifications, and revokes it.
func TestNotificationNativeBrowserListsDetailsAndRevokes(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-notify-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			os.RemoveAll(private)
		}
	})
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	// The subscriber: an account that manages connections and lists files.
	credential := filepath.Join(private, "subscriber.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	subscriberScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	account := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: subscriberScope.TokenHash,
		Policy: &store.AccountPolicy{Label: "notification subscriber", Root: "/", Permissions: []string{"connections_manage", "list", "read", "write"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-notification-subscriber", account); err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "browser-notify-mkdir", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
		t.Fatal(err)
	}
	sub, err := service.DB.CreateNotificationSubscription(ctx, subscriberScope, store.NotificationSubscription{ID: secure.NewID(), Folder: "/inbox", FilenameRegex: `\.csv$`,
		Endpoint: &secure.NotificationEndpoint{Address: "10.0.0.7:8443", ServerName: "hooks.partner.example", Path: "/hooks/files",
			CAReference: "/etc/freightctl/hooks-ca.pem", CASHA256: secure.Digest([]byte("ca")), SecretReference: "/etc/freightctl/hooks.secret", SecretSHA256: secure.Digest([]byte("secret"))}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.csv", "b.csv"} {
		data := []byte("id;amount\n1;" + name + "\n")
		f, _, err := service.Accept(ctx, scope, "browser-notify-"+name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, "browser-notify-publish-"+name, store.PathCommand{Operation: "publish", Path: "/inbox/" + name, FileID: f.ID}); err != nil {
			t.Fatal(err)
		}
	}
	// The receiver here is a stand-in that answers 204 for a.csv and 400 for
	// b.csv; the real receiver is proven in cmd/freightctl (F731).
	worker := &notify.Worker{Custody: service, Scope: subscriberScope, Post: func(_ context.Context, _ secure.NotificationEndpoint, _ string, body []byte) (int, error) {
		if bytes.Contains(body, []byte(`"/inbox/a.csv"`)) {
			return 204, nil
		}
		return 400, nil
	}}
	for i := 0; i < 2; i++ {
		if _, err := worker.Once(ctx); err != nil {
			t.Fatal(err)
		}
	}

	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "subscription_id": sub.ID, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/notifications-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase         string `json:"phase"`
		Browser       string `json:"browser"`
		Listed        bool   `json:"listed"`
		Delivered     int    `json:"delivered"`
		Failed        int    `json:"failed"`
		Revoked       bool   `json:"revoked"`
		Accessibility int    `json:"accessibility"`
		External      int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if runErr != nil || json.Unmarshal(raw, &observed) != nil || observed.Phase != "complete" {
		out, _ := os.ReadFile(filepath.Join(private, "browser.log"))
		t.Fatalf("browser journey: %v %s\n%s", runErr, raw, out)
	}
	status, err := service.DB.NotificationSubscriptionStatus(ctx, subscriberScope, sub.ID)
	if err != nil || status.Subscription.State != "revoked" || status.Counts["delivered"] != 1 || status.Counts["failed"] != 1 ||
		!observed.Listed || observed.Delivered != 1 || observed.Failed != 1 || !observed.Revoked || observed.Accessibility != 3 || observed.External != 0 {
		t.Fatalf("the screen and the database disagree: %+v %+v %v", observed, status, err)
	}
	t.Logf("browser %s listed, detailed and revoked the subscription with %d accessibility checks", observed.Browser, observed.Accessibility)
}
