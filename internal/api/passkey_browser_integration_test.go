//go:build integration && mfabrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPasskeyNativeBrowserAddsSignsInAndRemoves serves the embedded UI from
// the real HTTPS API on real PostgreSQL at https://localhost and drives it
// with a real sandboxed Chromium-family browser whose own WebAuthn virtual
// authenticator is the security key (scripts/passkey-browser.mjs): two-step
// sign-in turned on with a code, a key added from that session, a sign-in
// with the key instead of a code, the key removed, and the removed key
// refused at the next sign-in.
func TestPasskeyNativeBrowserAddsSignsInAndRemoves(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-passkey-")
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
	// The relying party is the exact origin the browser shows, so take the
	// port first and build the server for it.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	public := "https://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	rp, err := store.NewPasskeyOrigin(public)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, MFAKey: key, PasskeyOrigin: rp}))
	server.Listener.Close()
	server.Listener = listener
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
	person := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "passkey person", Root: "/", Permissions: []string{"read", "list"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-passkey-person", person); err != nil {
		t.Fatal(err)
	}
	// The administrator: the partner's root credential, as its own file.
	adminCredential := filepath.Join(private, "admin.credential")
	if err = os.WriteFile(adminCredential, admin.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": public, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "admin_credential": adminCredential, "person_account": person.ID, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/passkey-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase       string   `json:"phase"`
		Browser     string   `json:"browser"`
		Node        string   `json:"node"`
		SignIns     int      `json:"sign_ins"`
		PasskeyIns  int      `json:"passkey_sign_ins"`
		Refusals    []string `json:"refusals"`
		Credentials int      `json:"credentials"`
		SignCount   int      `json:"sign_count"`
		RPID        string   `json:"rp_id"`
		Manager     bool     `json:"manager_removed"`
		Axe         int      `json:"accessibility"`
		External    int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || observed.SignIns != 6 || observed.PasskeyIns != 1 ||
		observed.Credentials != 1 || observed.SignCount < 1 || observed.RPID != "localhost" || !observed.Manager || observed.Axe != 3 || observed.External != 0 || len(observed.Refusals) != 2 {
		t.Fatalf("native passkey browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screen claimed: a key added, used
	// once to admit a session and removed by the person; a second key added
	// and removed by the administrator.
	tx, err := service.DB.Begin(ctx, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: person.CredentialHash})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var ops []string
	rows, err := tx.Tx.Query(ctx, `SELECT payload->>'operation' FROM events WHERE kind='AccountPasskeyChanged' ORDER BY happened_at,event_id`)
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
	if strings.Join(ops, ",") != "register,use,remove,register,remove" {
		t.Fatalf("passkey event history %v, want register, use, remove, register, remove", ops)
	}
	var byManager int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE kind='AccountPasskeyChanged' AND actor_id<>$1 AND payload->>'operation'='remove'`, person.ID).Scan(&byManager); err != nil || byManager != 1 {
		t.Fatalf("removals by the administrator %d: %v", byManager, err)
	}
	var viaKey int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM browser_sessions b JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(b.tenant_id,b.partner_id,b.mfa_event_id) WHERE e.kind='AccountPasskeyChanged' AND e.payload->>'operation'='use'`).Scan(&viaKey); err != nil || viaKey != 1 {
		t.Fatalf("sessions admitted by a passkey %d: %v", viaKey, err)
	}
	t.Logf("sandboxed %s, Node %s: two-step on, key added at %s, one sign-in by key (counter %d), key removed and refused, a second key removed by the administrator and refused, %d axe checks", observed.Browser, observed.Node, observed.RPID, observed.SignCount, observed.Axe)
}
