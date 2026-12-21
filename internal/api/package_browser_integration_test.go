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
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPackageNativeBrowserProposesApprovesDownloadsAndRecalls serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with a
// real sandboxed Chromium-family browser as three people in separate
// profiles: a sender, the approver the sender names, and a recipient with no
// account.
func TestPackageNativeBrowserProposesApprovesDownloadsAndRecalls(t *testing.T) {
	runPackageBrowser(t, false)
}

func TestPackageNativeBrowserResumesAfterCut(t *testing.T) {
	runPackageBrowser(t, true)
}

func runPackageBrowser(t *testing.T, cut bool) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-package-")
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

	account := func(name string, permissions ...string) (string, string, store.Scope) {
		t.Helper()
		slug := strings.ReplaceAll(name, " ", "-")
		credential := filepath.Join(private, slug+".credential")
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "browser " + name, Root: "/", Permissions: permissions}}
		secret.Close()
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-"+slug, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, credential, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: command.CredentialHash}
	}
	_, senderCredential, senderScope := account("sender", "read", "write", "list", "deliver")
	approverID, approverCredential, _ := account("approver", "read", "list", "inspect", "workflow_approve")
	secondApproverID, secondApproverCredential, _ := account("second approver", "read", "list", "inspect", "workflow_approve")
	_, managerCredential, _ := account("manager", "read", "list", "deliver", "admin", "accounts_manage")
	type member struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Name   string `json:"name"`
	}
	var members []member
	for i, size := range []int{3<<20 + 17, 4096} {
		content := make([]byte, size)
		secure.FillRandom(content)
		name := []string{"freight.bin", "manifest.csv"}[i]
		file, _, err := service.Accept(ctx, senderScope, "browser-package-file-"+name, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		// Published to a path the approver can also read.
		if _, err = service.PathCommand(ctx, senderScope, "browser-package-publish-"+name, store.PathCommand{Operation: "publish", Path: "/" + name, FileID: file.ID}); err != nil {
			t.Fatal(err)
		}
		members = append(members, member{ID: file.ID, SHA256: file.SHA256, Size: file.Size, Name: name})
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "sender_credential": senderCredential, "approver_credential": approverCredential,
		"approver_id": approverID, "second_approver_id": secondApproverID, "second_approver_credential": secondApproverCredential, "manager_credential": managerCredential,
		"result": result, "files": members})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/package-browser.mjs", config)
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
		Approved  bool     `json:"approved"`
		Two       bool     `json:"two_approvers"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || !observed.Approved || !observed.Two ||
		observed.Downloads != 3 || !observed.Scrubbed || observed.Axe != 9 || observed.External != 0 || len(observed.Refusals) != 4 {
		t.Fatalf("native package browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screens claimed.
	tx, err := service.DB.Begin(ctx, senderScope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var ops []string
	rows, err := tx.Tx.Query(ctx, `SELECT payload->>'operation' FROM events WHERE kind='FilePackageChanged' ORDER BY happened_at,event_id`)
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
	// Then the second package: proposed, approved by each of its two
	// approvers, and retrieved once.
	want := []string{"propose", "approve", "fail", "retrieve", "retrieve", "recall", "propose", "approve", "approve", "retrieve"}
	if strings.Join(ops, ",") != strings.Join(want, ",") {
		t.Fatalf("package event history %v, want %v", ops, want)
	}
	var completed, sent int64
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE state='completed'),coalesce(sum(bytes_sent),0) FROM file_package_retrievals`).Scan(&completed, &sent); err != nil || completed != 3 || sent != members[0].Size+2*members[1].Size {
		t.Fatalf("retrievals completed %d, bytes %d: %v", completed, sent, err)
	}
	if cut {
		var resumed int
		if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM file_package_retrievals WHERE resumes=1 AND bytes_total=bytes_sent AND state='completed'`).Scan(&resumed); err != nil || resumed != 1 {
			t.Fatalf("expected one completed resume without resending bytes, got %d: %v", resumed, err)
		}
	}
	t.Logf("sandboxed %s, Node %s: sender proposed, recipient was refused before approval, approver approved the exact list, recipient saved verified bytes in native downloads, sender recalled; then a manager required two approvers, the recipient was refused after one approval and downloaded after both; %d bytes in 3 downloads, %d axe checks", observed.Browser, observed.Node, sent, observed.Axe)
}
