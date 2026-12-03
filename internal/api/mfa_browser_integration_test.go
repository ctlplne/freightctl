//go:build integration && mfabrowser && (linux || darwin)

package api

import (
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
	"github.com/ctlplne/freightctl/internal/store"
)

// TestMFANativeBrowserEnrollsSignsInRecoversAndTurnsOff serves the embedded
// UI from the real HTTPS API on real PostgreSQL and drives it with a real
// sandboxed Chromium-family browser. scripts/mfa-browser.mjs is the person
// and their phone: it reads the key off the page and computes codes with
// Node's HMAC, not freightctl's.
func TestMFANativeBrowserEnrollsSignsInRecoversAndTurnsOff(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-mfa-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(private); err != nil {
				t.Error(err)
			}
		}
	})
	keyPath := filepath.Join(private, "mfa.key")
	if err = secure.WriteToken(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := secure.LoadMFAKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, MFAKey: key}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	// The person: an ordinary read/list account with its own credential file.
	credential := filepath.Join(private, "person.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	person := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "browser person", Root: "/", Permissions: []string{"read", "list"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-person", person); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/mfa-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string   `json:"phase"`
		Browser  string   `json:"browser"`
		Node     string   `json:"node"`
		SignIns  int      `json:"sign_ins"`
		Refusals []string `json:"refusals"`
		Revoked  bool     `json:"revoked_by_enrollment"`
		Axe      int      `json:"accessibility"`
		External int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" ||
		observed.SignIns != 4 || !observed.Revoked || observed.Axe != 5 || observed.External != 0 || len(observed.Refusals) != 5 {
		t.Fatalf("native MFA browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screen claimed.
	tx, err := service.DB.Begin(ctx, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: person.CredentialHash})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var ops []string
	rows, err := tx.Tx.Query(ctx, `SELECT payload->>'operation' FROM events WHERE kind='AccountMFAChanged' ORDER BY happened_at,event_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var op string
		if err = rows.Scan(&op); err != nil {
			t.Fatal(err)
		}
		ops = append(ops, op)
	}
	rows.Close()
	want := []string{"enroll", "confirm", "fail", "verify", "recover", "fail", "disable"}
	if len(ops) != len(want) {
		t.Fatalf("MFA event history %v, want %v", ops, want)
	}
	for i := range want {
		if ops[i] != want[i] {
			t.Fatalf("MFA event history %v, want %v", ops, want)
		}
	}
	var withProof, revoked int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE mfa_event_id IS NOT NULL),count(*) FILTER(WHERE state='revoked') FROM browser_sessions`).Scan(&withProof, &revoked); err != nil || withProof != 2 || revoked < 1 {
		t.Fatalf("sessions admitted with MFA proof %d, revoked %d: %v", withProof, revoked, err)
	}
	t.Logf("sandboxed %s, Node %s: enroll, confirm (own session revoked), code sign-in, recovery sign-in, spent-code refusals, turn off, %d axe checks", observed.Browser, observed.Node, observed.Axe)
}
