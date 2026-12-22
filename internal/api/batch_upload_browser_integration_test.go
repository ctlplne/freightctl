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
	"github.com/jackc/pgx/v5"
)

// TestBatchUploadNativeBrowserDropsAndChoosesSeveralFiles serves the
// embedded UI from the real HTTPS API on real PostgreSQL and has a real
// sandboxed Chromium-family browser upload two batches into one folder: one
// dropped onto the drop zone (with a file over the size limit refused in the
// page) and one chosen at once (with a file whose name already exists
// refused by the server). The database must hold exactly the accepted bytes
// and leave the existing file untouched.
func TestBatchUploadNativeBrowserDropsAndChoosesSeveralFiles(t *testing.T) {
	service, scope, _, _, references := browserAPIWithReferences(t, 10*time.Minute)
	service.MaxFile = 2 << 20
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-batch-")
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
	credential := filepath.Join(private, "uploader.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-batch-uploader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "batch uploader", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	uploader := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	token.Close()
	// Folder modes apply to every account: the folder is group-writable so
	// an account other than its creator may add files to it.
	shared := uint32(0o770)
	if _, err = service.PathCommand(ctx, scope, "batch-mkdir-inbound", store.PathCommand{Operation: "mkdir", Path: "/inbound", Mode: &shared}); err != nil {
		t.Fatal(err)
	}
	type file struct {
		Name   string `json:"name"`
		Path   string `json:"path"`
		Size   int    `json:"size"`
		SHA256 string `json:"sha256"`
	}
	make := func(name string, size int) file {
		t.Helper()
		content := bytes.Repeat([]byte{0}, size)
		secure.FillRandom(content)
		p := filepath.Join(private, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return file{Name: name, Path: p, Size: size, SHA256: secure.Digest(content)}
	}
	drop := []file{make("drop-a.csv", 1<<20+17), make("drop-b.csv", 4096)}
	choose := []file{make("choose-c.csv", 300000), make("choose-d.csv", 0)}
	tooLarge := make("too-large.bin", 2<<20+1)
	// Interrupted in the large file's second chunk, then chosen again.
	resume := []file{make("resume-a.csv", 4096), make("resume-b.bin", 2<<20), make("resume-c.csv", 1000)}
	existing := make("existing.csv", 512)
	original := []byte("already here\n")
	stored, _, err := service.Accept(ctx, scope, "batch-existing", int64(len(original)), secure.Digest(original), bytes.NewReader(original))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "batch-existing-publish", store.PathCommand{Operation: "publish", Path: "/inbound/existing.csv", FileID: stored.ID}); err != nil {
		t.Fatal(err)
	}
	// Two uploads this account left unfinished: one still waiting, one whose
	// time ran out while nobody looked.
	unfinished := func(name string) string {
		t.Helper()
		whole := bytes.Repeat([]byte(name[:1]), 128<<10)
		ticket, err := service.CreateUpload(ctx, uploader, "leave-"+name, custody.CreateUpload{Path: "/inbound/" + name, Size: int64(len(whole)), SHA256: secure.Digest(whole)})
		if err != nil {
			t.Fatal(err)
		}
		part := whole[:64<<10]
		if _, err = service.AppendUpload(ctx, uploader, ticket.Upload.ID, "leave-"+name+"-0", 0, int64(len(part)), secure.Digest(part), bytes.NewReader(part)); err != nil {
			t.Fatal(err)
		}
		return ticket.Upload.ID
	}
	waiting, abandoned := unfinished("waiting.csv"), unfinished("abandoned.csv")
	admins, err := secure.ReadSecret(references.Admin, 4096)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, string(admins.Bytes))
	admins.Close()
	if err != nil {
		t.Fatal("test administrator")
	}
	defer owner.Close(context.WithoutCancel(ctx))
	if _, err = owner.Exec(ctx, `SET session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if tag, err := owner.Exec(ctx, `UPDATE upload_sessions SET expires_at=clock_timestamp()-interval '1 minute' WHERE upload_id=$1`, abandoned); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("end the abandoned upload", err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result,
		"drop": drop, "choose": choose, "too_large": tooLarge, "existing": existing, "resume": resume, "waiting": waiting, "abandoned": abandoned})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/batch-upload-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string           `json:"phase"`
		Browser  string           `json:"browser"`
		Node     string           `json:"node"`
		Dropped  int              `json:"dropped"`
		Chosen   int              `json:"chosen"`
		Refused  int              `json:"refused_in_page"`
		Failed   int              `json:"failed_on_server"`
		Found    int              `json:"search_results"`
		CutAt    int64            `json:"cut_at"`
		Earlier  int              `json:"uploaded_earlier"`
		Resumed  bool             `json:"resumed"`
		Expired  bool             `json:"expired_shown"`
		PhaseMS  map[string]int64 `json:"phase_ms"`
		Axe      int              `json:"accessibility"`
		External int              `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || observed.Dropped != 2 || observed.Chosen != 2 || observed.Refused != 1 ||
		observed.Failed != 1 || observed.Found != 2 || observed.CutAt <= 0 || observed.CutAt >= 2<<20 || observed.Earlier != 1 || !observed.Resumed || !observed.Expired || observed.Axe != 6 || observed.External != 0 {
		t.Fatalf("native batch upload proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	for _, f := range append(append(append([]file{}, drop...), choose...), resume...) {
		var size int64
		var sha string
		if err = tx.Tx.QueryRow(ctx, `SELECT f.size_bytes,f.sha256 FROM namespace_entries n JOIN files f ON (f.tenant_id,f.partner_id,f.file_id)=(n.tenant_id,n.partner_id,n.file_id)
			WHERE n.path=$1 AND NOT n.deleted`, "/inbound/"+f.Name).Scan(&size, &sha); err != nil || size != int64(f.Size) || sha != f.SHA256 {
			t.Fatalf("%s is not the exact bytes the browser sent: %v", f.Name, err)
		}
	}
	var sha string
	if err = tx.Tx.QueryRow(ctx, `SELECT f.sha256 FROM namespace_entries n JOIN files f ON (f.tenant_id,f.partner_id,f.file_id)=(n.tenant_id,n.partner_id,n.file_id)
		WHERE n.path='/inbound/existing.csv' AND NOT n.deleted`).Scan(&sha); err != nil || sha != secure.Digest(original) {
		t.Fatalf("the existing file changed: %v", err)
	}
	// Each interrupted-batch file has exactly one saved upload, and every
	// byte of it was stored once: the large file continued its own upload
	// from the confirmed prefix instead of starting again.
	utx, err := service.DB.Begin(ctx, uploader)
	if err != nil {
		t.Fatal(err)
	}
	defer utx.Tx.Rollback(ctx)
	for _, f := range resume {
		var sessions int
		var stored int64
		if err = utx.Tx.QueryRow(ctx, `SELECT count(DISTINCT s.upload_id),coalesce(sum(c.size_bytes),0) FROM upload_sessions s LEFT JOIN upload_chunks c ON (c.tenant_id,c.partner_id,c.upload_id)=(s.tenant_id,s.partner_id,s.upload_id)
			WHERE s.expected_sha256=$1`, f.SHA256).Scan(&sessions, &stored); err != nil || sessions != 1 || stored != int64(f.Size) {
			t.Fatalf("%s: %d saved uploads storing %d bytes, want one storing %d: %v", f.Name, sessions, stored, f.Size, err)
		}
	}
	var tooLargeUploads int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM namespace_entries WHERE path='/inbound/too-large.bin'`).Scan(&tooLargeUploads); err != nil || tooLargeUploads != 0 {
		t.Fatalf("a file over the limit reached the folder: %d %v", tooLargeUploads, err)
	}
	t.Logf("milliseconds from launch at the end of each phase: %v", observed.PhaseMS)
	t.Logf("sandboxed %s, Node %s: dropped %d files (one over the limit refused in the page) and chose %d more (one existing name refused by the server); every accepted file is the exact bytes; a batch cut at byte %d of its large file continued each saved upload when chosen again; a case-insensitive name search found %d; %d axe checks",
		observed.Browser, observed.Node, observed.Dropped, observed.Chosen, observed.CutAt, observed.Found, observed.Axe)
}
