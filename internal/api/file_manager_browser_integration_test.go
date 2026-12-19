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
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestFileManagerNativeBrowserMakesRenamesMovesAndDeletes serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with
// a real sandboxed Chromium-family browser: a shared folder is made, a file
// renamed, two files moved at once (keeping their stored files), a
// non-empty folder refused by item while a file is deleted. PostgreSQL
// must agree on every name, mode and file identity.
func TestFileManagerNativeBrowserMakesRenamesMovesAndDeletes(t *testing.T) {
	service, scope, adminToken, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-files-")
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
	credential := filepath.Join(private, "manager.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.ChangeAccount(ctx, scope, "files-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "file manager", Root: "/", Permissions: []string{"read", "write", "list", "manage_paths"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	// The administrator signs in too, to give a folder to Bob.
	adminCredential := filepath.Join(private, "admin.credential")
	if len(adminToken.Bytes) != 64 {
		t.Fatal("the fixture administrator's credential is not a 64-byte token")
	}
	if err = os.WriteFile(adminCredential, adminToken.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	bobID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "files-bob", store.AccountCommand{Operation: "create", ID: bobID, CredentialHash: secure.Digest([]byte("files bob " + bobID)),
		Policy: &store.AccountPolicy{Label: "Bob", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	shared := uint32(0o770)
	for _, dir := range []string{"/work", "/archive", "/work/sub"} {
		if _, err = service.PathCommand(ctx, scope, "files-mkdir"+secure.Digest([]byte(dir))[:16], store.PathCommand{Operation: "mkdir", Path: dir, Mode: &shared}); err != nil {
			t.Fatal(err)
		}
	}
	fileIDs := map[string]string{}
	for _, name := range []string{"a.csv", "b.csv", "c.csv", "e.csv", "sub/d.csv"} {
		content := []byte("name,value\n" + name + ",1\n")
		stored, _, err := service.Accept(ctx, scope, "files-accept-"+secure.Digest([]byte(name))[:16], int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, "files-publish-"+secure.Digest([]byte(name))[:16], store.PathCommand{Operation: "publish", Path: "/work/" + name, FileID: stored.ID}); err != nil {
			t.Fatal(err)
		}
		fileIDs[name] = stored.ID
	}
	// A second revision of a.csv, so the walk can list and download both.
	first, err := service.StatPath(ctx, scope, "/work/a.csv")
	if err != nil {
		t.Fatal(err)
	}
	second := []byte("name,value\na.csv,2\n")
	if _, _, err = service.AcceptAt(ctx, scope, "files-a-second", int64(len(second)), secure.Digest(second), bytes.NewReader(second),
		custody.UploadTarget{Path: "/work/a.csv", ExpectedRevision: &first.Revision}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "admin_credential": adminCredential, "owner_label": "Bob", "owner_id": bobID, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/file-manager-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Folder   bool   `json:"folder_made"`
		Renamed  bool   `json:"renamed"`
		Moved    int    `json:"moved"`
		Dragged  bool   `json:"dragged"`
		Refused  int    `json:"refused_by_item"`
		Deleted  int    `json:"deleted"`
		Tree     bool   `json:"tree_deleted"`
		Access   bool   `json:"access_set"`
		Versions int    `json:"revisions"`
		Owner    bool   `json:"owner_given"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Folder || !observed.Renamed || observed.Moved != 2 || !observed.Dragged ||
		observed.Refused != 1 || observed.Deleted != 1 || !observed.Tree || !observed.Access || observed.Versions != 2 || !observed.Owner || observed.Axe != 6 || observed.External != 0 {
		t.Fatalf("native file manager proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	entry := func(path string) *store.PathEntry {
		e, err := tx.Entry(ctx, path)
		if err != nil {
			return nil
		}
		return e
	}
	if e := entry("/work/reports"); e == nil || e.Kind != "dir" || e.Mode != 0o750 || e.Owner != bobID {
		t.Fatal("the folder's access was not set to 0750, or it was not given to Bob", e)
	}
	administrator, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var given int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE kind='PathAttrsChanged' AND actor_id=$1 AND payload->>'path'='/work/reports' AND payload->>'owner_actor_id'=$2`, administrator.Actor, bobID).Scan(&given); err != nil || given != 1 {
		t.Fatal("the journal does not say the administrator gave the folder to Bob", given, err)
	}
	for name, path := range map[string]string{"b.csv": "/archive/b.csv", "c.csv": "/archive/c.csv", "e.csv": "/work/reports/e.csv"} {
		if e := entry(path); e == nil || e.FileID != fileIDs[name] {
			t.Fatalf("%s is not the same stored file at %s: %+v", name, path, e)
		}
	}
	for _, gone := range []string{"/work/a.csv", "/work/a-renamed.csv", "/work/b.csv", "/work/c.csv", "/work/e.csv", "/work/sub", "/work/sub/d.csv"} {
		if entry(gone) != nil {
			t.Fatal("still present", gone)
		}
	}
	var renamedThenRemoved int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE kind IN ('PathMoved','PathRemoved') AND payload::text LIKE '%a-renamed.csv%'`).Scan(&renamedThenRemoved); err != nil || renamedThenRemoved < 2 {
		t.Fatal("the rename and removal are not both in the event journal", renamedThenRemoved, err)
	}
	t.Logf("sandboxed %s, Node %s: made a shared folder, renamed a file, moved two at once keeping their stored files, deleted one file while a non-empty folder was refused by item, deleted that folder with its contents after typing delete, narrowed a folder's access, and (as the administrator, after the manager was not offered it) gave that folder to Bob; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}
