//go:build integration && sharebrowser && (linux || darwin)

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

// TestAccountGroupsNativeBrowserLimitAFolderToItsMembers serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with
// a real sandboxed Chromium-family browser: a manager makes a group and
// limits a folder to it, the member uploads into the folder, and another
// account of the partner is refused it. PostgreSQL must agree that the
// folder and the uploaded file both name the group.
func TestAccountGroupsNativeBrowserLimitAFolderToItsMembers(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-groups-")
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
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	account := func(file, label string, permissions ...string) (string, store.Scope) {
		t.Helper()
		credential := filepath.Join(private, file)
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		token, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		hash := secure.Digest(token.Bytes)
		token.Close()
		if _, err = service.DB.ChangeAccount(ctx, scope, "groups-"+file, store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: hash,
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return credential, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: hash}
	}
	managerFile, manager := account("manager.credential", "Group manager", "admin", "accounts_manage", "read", "write", "list", "manage_paths")
	memberFile, member := account("member.credential", "Member Alice", "read", "write", "list")
	otherFile, _ := account("other.credential", "Other Bob", "read", "write", "list")
	shared := uint32(0o770)
	if _, err = service.PathCommand(ctx, scope, "groups-mkdir-finance", store.PathCommand{Operation: "mkdir", Path: "/finance", Mode: &shared}); err != nil {
		t.Fatal(err)
	}
	upload := filepath.Join(private, "ledger.csv")
	if err = os.WriteFile(upload, []byte("account,amount\n4000,12.50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerFile, "member_credential": memberFile, "other_credential": otherFile,
		"upload": upload, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/account-groups-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Group    bool   `json:"group_made"`
		Limited  bool   `json:"folder_limited"`
		Uploaded bool   `json:"member_uploaded"`
		Refused  bool   `json:"other_refused"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Group || !observed.Limited || !observed.Uploaded || !observed.Refused ||
		observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native account group proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	groups, err := service.DB.AccountGroups(ctx, manager)
	if err != nil || len(groups) != 1 || groups[0].Label != "Finance" || len(groups[0].Members) != 1 {
		t.Fatal("groups", err, groups)
	}
	for _, path := range []string{"/finance", "/finance/ledger.csv"} {
		e, err := service.StatPath(ctx, member, path)
		if err != nil || e.Group != groups[0].ID {
			t.Fatalf("%s does not name the group: %+v %v", path, e, err)
		}
	}
	t.Logf("sandboxed %s, Node %s: a manager made a group and limited a folder to it; the member uploaded into it and the new file took the folder's group; another account was refused; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}
