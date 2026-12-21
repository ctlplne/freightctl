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
	"github.com/ctlplne/freightctl/internal/store"
)

// TestShareNativeBrowserCreatesDownloadsAndRecalls serves the embedded UI
// from the real HTTPS API on real PostgreSQL and drives it with a real
// sandboxed Chromium-family browser as two people: a signed-in creator and a
// recipient with no account in a separate browser profile.
func TestShareNativeBrowserCreatesDownloadsAndRecalls(t *testing.T) {
	runShareBrowser(t, false)
}

func TestShareNativeBrowserResumesAfterCut(t *testing.T) {
	runShareBrowser(t, true)
}

func runShareBrowser(t *testing.T, cut bool) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-share-")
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
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute})
	if cut {
		handler = cutFirstGuestDownload(t, handler)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	// The creator: an ordinary account with read, write, list and deliver.
	credential := filepath.Join(private, "creator.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	creator := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "browser creator", Root: "/", Permissions: []string{"read", "write", "list", "deliver"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-creator", creator); err != nil {
		t.Fatal(err)
	}
	creatorScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: creator.CredentialHash}
	content := make([]byte, 3<<20+17)
	secure.FillRandom(content)
	file, _, err := service.Accept(ctx, creatorScope, "browser-share-file", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result,
		"file_id": file.ID, "file_sha256": file.SHA256, "file_size": file.Size})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/share-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string   `json:"phase"`
		Browser   string   `json:"browser"`
		Node      string   `json:"node"`
		Downloads int      `json:"downloads"`
		Refusals  []string `json:"refusals"`
		Scrubbed  bool     `json:"secret_left_address_bar"`
		Axe       int      `json:"accessibility"`
		External  int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" ||
		observed.Downloads != 1 || !observed.Scrubbed || observed.Axe != 4 || observed.External != 0 || len(observed.Refusals) != 2 {
		t.Fatalf("native share browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screens claimed.
	tx, err := service.DB.Begin(ctx, creatorScope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var ops []string
	rows, err := tx.Tx.Query(ctx, `SELECT payload->>'operation' FROM events WHERE kind='FileShareChanged' ORDER BY happened_at,event_id`)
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
	want := []string{"issue", "fail", "retrieve", "recall"}
	if len(ops) != len(want) {
		t.Fatalf("share event history %v, want %v", ops, want)
	}
	for i := range want {
		if ops[i] != want[i] {
			t.Fatalf("share event history %v, want %v", ops, want)
		}
	}
	var completed, sent int64
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE state='completed'),coalesce(sum(bytes_sent),0) FROM file_share_retrievals`).Scan(&completed, &sent); err != nil || completed != 1 || sent != file.Size {
		t.Fatalf("retrievals completed %d, bytes %d: %v", completed, sent, err)
	}
	if cut {
		var resumed int
		if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM file_share_retrievals WHERE resumes=1 AND bytes_total=bytes_sent AND state='completed'`).Scan(&resumed); err != nil || resumed != 1 {
			t.Fatalf("expected one completed resume without resending bytes, got %d: %v", resumed, err)
		}
	}
	t.Logf("sandboxed %s, Node %s: creator issued a link, recipient refused once then saved %d verified bytes natively, creator saw it and recalled, %d axe checks", observed.Browser, observed.Node, sent, observed.Axe)
}
