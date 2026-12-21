//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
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

// TestJ04InvitedGuestUploadsResumesSharesAndIsRevoked walks journey J04 in
// one native served-browser run on real PostgreSQL and HTTPS: an account
// manager delegates a folder, a staff member invites a guest, the guest
// redeems the invitation and uploads a large file whose connection is cut in
// the middle and which resumes from the server's confirmed position after a
// reload; the staff member shares that exact file under an expiry, a
// download limit and a separate passcode; an outside recipient with no
// account resumes a share download cut after 1 MiB and saves the exact
// bytes; the staff member sees the one retrieval recorded, recalls the link
// and revokes the guest. The database must agree with every screen.
func TestJ04InvitedGuestUploadsResumesSharesAndIsRevoked(t *testing.T) {
	runJ04Browser(t, false, false)
}

// The same full journey kills Chromium while the guest has a second upload
// chunk pending, then signs in from a new browser process to finish the ticket.
func TestJ04GuestUploadRecoversAfterBrowserCrash(t *testing.T) {
	runJ04Browser(t, true, false)
}

// Kill the actual HTTPS process after it receives only part of the second
// chunk, then let a new process use the same PostgreSQL journal and custody.
func TestJ04GuestUploadRecoversAfterServerCrash(t *testing.T) {
	runJ04Browser(t, false, true)
}

func runJ04Browser(t *testing.T, crashBrowser, crashServer bool) {
	service, scope, _, _, refs := browserAPIWithReferences(t, 10*time.Minute)
	// The shared fixture admits files up to 8 MiB; a deployment that takes
	// large files from people configures more, as this one does.
	service.MaxFile, service.MaxStored = 32<<20, 128<<20
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-j04-")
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
	var server *httptest.Server
	origin := ""
	serverConfig := map[string]any{}
	if crashServer {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		origin = fmt.Sprintf("https://127.0.0.1:%d", listener.Addr().(*net.TCPAddr).Port)
		listener.Close()
		binary := filepath.Join(private, "freightctl")
		build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-trimpath", "-o", binary, "./cmd/freightctl")
		build.Dir = "../.."
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build server: %v: %s", err, out)
		}
		serverConfig = map[string]any{"binary": binary, "runtime": refs.Runtime, "storage": refs.Storage, "cert": certFile, "key": keyFile}
	} else {
		var handler http.Handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute})
		if !crashBrowser {
			// In the ordinary J04 walk, cut the first share download at
			// 1 MiB. Chromium must finish this same retrieval with Range.
			handler = cutFirstGuestDownload(t, handler)
		}
		server = httptest.NewUnstartedServer(handler)
		server.TLS = tlsConfig
		server.Config.ReadHeaderTimeout = 5 * time.Second
		server.StartTLS()
		defer server.Close()
		origin = server.URL
	}

	account := func(name string, permissions ...string) (string, string) {
		t.Helper()
		credential := filepath.Join(private, name+".credential")
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "j04 " + name, Root: "/", Permissions: permissions}}
		secret.Close()
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-j04-"+name, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, credential
	}
	_, managerCredential := account("manager", "admin", "accounts_manage", "read", "list")
	// The staff member invites guests and shares files: it needs deliver to
	// issue a share link, which a guest can never hold.
	staffID, staffCredential := account("staff", "deliver", "list", "read", "write")
	// Directory modes still apply to guests: the shared folder is group
	// writable, as it must be for a guest with write to add files there.
	shared := uint32(0o770)
	for _, dir := range []string{"/clients", "/clients/acme", "/internal"} {
		command := store.PathCommand{Operation: "mkdir", Path: dir}
		if dir == "/clients/acme" {
			command.Mode = &shared
		}
		if _, err = service.PathCommand(ctx, scope, "j04-mkdir"+strings.ReplaceAll(dir, "/", "-"), command); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/clients/acme/statement.csv", "/internal/payroll.csv"} {
		content := make([]byte, 64<<10+7)
		secure.FillRandom(content)
		key := "j04-file" + strings.ReplaceAll(path, "/", "-")
		stored, _, err := service.Accept(ctx, scope, key, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, key+"-publish", store.PathCommand{Operation: "publish", Path: path, FileID: stored.ID}); err != nil {
			t.Fatal(err)
		}
	}
	// The large file: 24 MiB and a few bytes, several browser chunks.
	large := make([]byte, 24<<20+77)
	secure.FillRandom(large)
	largePath := filepath.Join(private, "handover.bin")
	if err = os.WriteFile(largePath, large, 0o600); err != nil {
		t.Fatal(err)
	}
	largeSHA := secure.Digest(large)
	// A mebibyte over the largest accepted file: refused in the browser.
	oversizedPath := filepath.Join(private, "too-large.bin")
	if err = os.WriteFile(oversizedPath, make([]byte, service.MaxFile+1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": origin, "certificate_der": base64.StdEncoding.EncodeToString(tlsConfig.Certificates[0].Certificate[0]), "server": serverConfig,
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "staff_credential": staffCredential,
		"staff_id": staffID, "private": private, "guest_credential": filepath.Join(private, "guest.credential"), "result": result,
		"crash_browser": crashBrowser, "crash_server": crashServer,
		"visible_name": "statement.csv", "outside_name": "payroll.csv",
		"large":     map[string]any{"path": largePath, "name": "handover.bin", "size": len(large), "sha256": largeSHA},
		"oversized": map[string]any{"path": oversizedPath, "size": service.MaxFile + 1<<20}, "max_file_bytes": service.MaxFile})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	started := time.Now()
	child := exec.CommandContext(ctx, "node", "../../scripts/j04-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	elapsed := time.Since(started)
	var observed struct {
		Phase       string   `json:"phase"`
		Browser     string   `json:"browser"`
		Node        string   `json:"node"`
		Guest       string   `json:"guest_id_prefix"`
		Upload      string   `json:"upload_id"`
		Interrupted int64    `json:"interrupted_at"`
		UploadSize  int64    `json:"upload_size"`
		File        string   `json:"file_id"`
		Share       string   `json:"share_id"`
		Downloads   int      `json:"downloads"`
		Refusals    []string `json:"refusals"`
		Confined    bool     `json:"confined"`
		SignedOut   bool     `json:"revoked_signed_out"`
		Axe         int      `json:"accessibility"`
		External    int      `json:"external_requests"`
		Crashed     bool     `json:"browser_crashed"`
		ServerCrash bool     `json:"server_crashed"`
		ServerPIDs  []int    `json:"server_pids"`
		PartialSent int      `json:"partial_chunk_bytes_sent"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	wantRefusals := "file_too_large,upload_connection_cut,share_recalled,guest_revoked_sign_in"
	if crashBrowser || crashServer {
		wantRefusals = "file_too_large,share_recalled,guest_revoked_sign_in"
	}
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || observed.Downloads != 1 ||
		!observed.Confined || !observed.SignedOut || observed.Axe != 6 || observed.External != 0 || observed.Crashed != crashBrowser || observed.ServerCrash != crashServer || strings.Join(observed.Refusals, ",") != wantRefusals ||
		observed.UploadSize != int64(len(large)) || observed.Interrupted <= 0 || observed.Interrupted >= observed.UploadSize {
		t.Fatalf("native J04 browser walk failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if crashServer && (len(observed.ServerPIDs) != 2 || observed.ServerPIDs[0] <= 0 || observed.ServerPIDs[0] == observed.ServerPIDs[1]) {
		t.Fatalf("server process was not replaced: %v", observed.ServerPIDs)
	}
	if crashServer && observed.PartialSent != 256<<10 {
		t.Fatalf("server crash did not cut a partial second chunk: %d bytes", observed.PartialSent)
	}

	// Read through the non-owner runtime role with row-level security on:
	// the tenant administrator sees the guest's journal and the upload's
	// events (upload rows themselves are private to their uploader), and the
	// staff member's own scope sees the file it shared and its share.
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	db := tx.Tx
	var guestID string
	var journal []string
	if err = db.QueryRow(ctx, `SELECT g.guest_id::text,array_agg(c.operation ORDER BY c.revision) FROM guest_accounts g JOIN guest_credentials c USING(tenant_id,partner_id,guest_id)
		WHERE g.state='revoked' GROUP BY g.guest_id`).Scan(&guestID, &journal); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(guestID, observed.Guest) || strings.Join(journal, ",") != "issue,revoke" {
		t.Fatalf("guest %s journal %v", guestID, journal)
	}
	// The guest's upload, from the event journal: created by the guest,
	// checkpointed chunk after chunk from 0 to the end with no gap and no
	// repeat, one checkpoint starting exactly at the position the cut left,
	// then completed. Nothing was sent twice or skipped.
	rows, err := db.Query(ctx, `SELECT kind,actor_id::text,coalesce((payload->>'chunk_offset')::bigint,-1),coalesce((payload->>'chunk_size')::bigint,0),payload->>'state'
		FROM events WHERE resource_id=$1 AND kind IN ('UploadSessionCreated','UploadCheckpointed','UploadCompleted') ORDER BY happened_at,event_id`, observed.Upload)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	var next int64
	chunks, resumedAtCut := 0, false
	for rows.Next() {
		var kind, actor, state string
		var offset, size int64
		if err = rows.Scan(&kind, &actor, &offset, &size, &state); err != nil {
			t.Fatal(err)
		}
		if actor != guestID {
			t.Fatalf("%s by %s, not the guest", kind, actor)
		}
		if kind == "UploadCheckpointed" {
			if offset != next {
				t.Fatalf("checkpoint at %d, expected %d", offset, next)
			}
			resumedAtCut = resumedAtCut || offset == observed.Interrupted
			next += size
			chunks++
		}
		if kind == "UploadCompleted" && state != "completed" {
			t.Fatalf("completion event in state %s", state)
		}
		kinds = append(kinds, kind)
	}
	rows.Close()
	if len(kinds) < 2 || kinds[0] != "UploadSessionCreated" || kinds[len(kinds)-1] != "UploadCompleted" || next != int64(len(large)) || chunks < 3 || !resumedAtCut {
		t.Fatalf("upload journal: %d events, %d checkpoints covering %d of %d, resumed at the cut %v", len(kinds), chunks, next, len(large), resumedAtCut)
	}
	tx.Tx.Rollback(ctx)

	secret, err := secure.ReadSecret(staffCredential, 64)
	if err != nil {
		t.Fatal(err)
	}
	staffScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	stx, err := service.DB.Begin(ctx, staffScope)
	if err != nil {
		t.Fatal(err)
	}
	defer stx.Tx.Rollback(ctx)
	// The published file is the guest's exact bytes, and it is what the
	// share bound.
	var fileOwner, fileSHA string
	if err = stx.Tx.QueryRow(ctx, `SELECT n.owner_actor_id::text,f.sha256 FROM namespace_entries n JOIN files f USING(tenant_id,partner_id,file_id)
		WHERE n.path='/clients/acme/handover.bin' AND NOT n.deleted AND n.file_id=$1`, observed.File).Scan(&fileOwner, &fileSHA); err != nil {
		t.Fatal(err)
	}
	if fileOwner != guestID || fileSHA != largeSHA {
		t.Fatalf("published file owner %s sha %s", fileOwner, fileSHA)
	}
	// The share: the staff member's, for that exact revision, one download
	// counted, recalled; its one retrieval completed with every byte. The
	// ordinary walk also requires one ranged resume after the 1 MiB cut.
	var creator, shareFile, shareState string
	var downloads int
	if err = stx.Tx.QueryRow(ctx, `SELECT actor_id::text,file_id::text,state,downloads FROM file_shares WHERE share_id=$1`, observed.Share).Scan(&creator, &shareFile, &shareState, &downloads); err != nil {
		t.Fatal(err)
	}
	if creator != staffID || shareFile != observed.File || shareState != "recalled" || downloads != 1 {
		t.Fatalf("share by %s of %s is %s after %d downloads", creator, shareFile, shareState, downloads)
	}
	var retrievals []string
	if err = stx.Tx.QueryRow(ctx, `SELECT coalesce(array_agg(state||':'||bytes_sent::text ORDER BY ordinal),'{}') FROM file_share_retrievals WHERE share_id=$1`, observed.Share).Scan(&retrievals); err != nil {
		t.Fatal(err)
	}
	if len(retrievals) != 1 || retrievals[0] != "completed:"+strconv.Itoa(len(large)) {
		t.Fatalf("share retrievals %v", retrievals)
	}
	if !crashBrowser && !crashServer {
		var resumes int
		if err = stx.Tx.QueryRow(ctx, `SELECT resumes FROM file_share_retrievals WHERE share_id=$1`, observed.Share).Scan(&resumes); err != nil {
			t.Fatal(err)
		}
		if resumes != 1 {
			t.Fatalf("recipient download did not resume after the cut: %d resumes", resumes)
		}
	}
	interruption := "connection cut, then page reload"
	if crashBrowser {
		interruption = "Chromium process killed, then fresh browser sign-in"
	}
	if crashServer {
		interruption = "HTTPS process killed after 256 KiB of an incomplete PATCH, then fresh process on the same PostgreSQL and custody"
	}
	downloadNote := ""
	if !crashBrowser && !crashServer {
		downloadNote = " after a 1 MiB cut and one ranged resume"
	}
	t.Logf("sandboxed %s, Node %s, %.1f s: guest invited and redeemed; %d-byte upload interrupted by %s at %d and resumed from that position in %d chunks; staff shared the exact revision; a recipient with no account downloaded it%s; retrieval recorded; link recalled and the recipient refused; guest revoked; %d axe checks",
		observed.Browser, observed.Node, elapsed.Seconds(), len(large), interruption, observed.Interrupted, chunks, downloadNote, observed.Axe)
}
