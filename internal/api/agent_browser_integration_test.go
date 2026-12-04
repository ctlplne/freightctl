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

// TestAgentNativeBrowserWatchesQueuesRotatesAndRevokes serves the embedded
// UI from the real HTTPS API on real PostgreSQL and drives it with a real
// sandboxed Chromium-family browser as an account manager. One agent has
// checked in and proposed its next credential; another never checked in.
// The manager reads their health, queues a collect and an update job, meets
// a page refusal and a server refusal, cancels a job, schedules a recurring
// draining collect and pauses it, rotates the agent to exactly the credential
// it proposed and revokes it, which also cancels the recurring job. The database must then
// hold exactly what the screens said.
func TestAgentNativeBrowserWatchesQueuesRotatesAndRevokes(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-agent-")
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

	managerCredential := filepath.Join(private, "manager.credential")
	if err = secure.WriteToken(managerCredential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(managerCredential, 64)
	if err != nil {
		t.Fatal(err)
	}
	manager := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes),
		Policy: &store.AccountPolicy{Label: "browser manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-agent-manager", manager); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/branch7", "/branch7/in", "/branch7/releases", "/branch7/releases/2", "/warehouse"} {
		if _, err = service.PathCommand(ctx, scope, "browser-agent-mkdir"+strings.ReplaceAll(dir, "/", "-"), store.PathCommand{Operation: "mkdir", Path: dir}); err != nil {
			t.Fatal(err)
		}
	}
	manifest := []byte(`{"payload_base64":"","signature_base64":"","key_sha256_der":""}`)
	stored, _, err := service.Accept(ctx, scope, "browser-agent-manifest", int64(len(manifest)), secure.Digest(manifest), bytes.NewReader(manifest))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "browser-agent-manifest-publish", store.PathCommand{Operation: "publish", Path: "/branch7/releases/2/release.json", FileID: stored.ID}); err != nil {
		t.Fatal(err)
	}

	// Two agents: one checks in (as the agent itself) and proposes its next
	// credential; the other never checks in.
	enroll := func(label, root string) (*store.Agent, store.Scope) {
		t.Helper()
		code := secure.Digest([]byte("code-" + secure.NewID()))
		issued, err := service.DB.CreateAgentEnrollment(ctx, scope, "browser-enroll-"+root[1:], store.AgentEnrollmentRequest{Label: label, Root: root,
			Permissions: []string{"list", "read", "write"}, MaxJobs: 2, LifetimeSeconds: 900, CodeHash: secure.Digest([]byte(code))})
		if err != nil {
			t.Fatal(err)
		}
		credential := secure.Digest([]byte("credential-" + secure.NewID()))
		a, err := service.DB.ClaimAgentEnrollment(ctx, scope.Tenant, scope.Partner, issued.Enrollment.ID, secure.Digest([]byte(code)), credential)
		if err != nil {
			t.Fatal(err)
		}
		return a, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: credential}
	}
	branch, branchScope := enroll("Branch 7 server", "/branch7")
	enroll("Warehouse PC", "/warehouse")
	next := secure.Digest([]byte("next-" + secure.NewID()))
	if _, err = service.DB.AgentHeartbeat(ctx, branchScope, store.AgentReport{Version: "release-2", Platform: "linux/amd64", IntervalSeconds: 300,
		NextCredentialHash: next, StartedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}

	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "agent_id": branch.ID,
		"next_credential_sha256": next, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/agent-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string   `json:"phase"`
		Browser   string   `json:"browser"`
		Node      string   `json:"node"`
		Jobs      []string `json:"jobs"`
		Schedule  string   `json:"schedule"`
		Refusals  []string `json:"refusals"`
		RotatedTo string   `json:"rotated_to"`
		Revoked   bool     `json:"revoked"`
		Axe       int      `json:"accessibility"`
		External  int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || len(observed.Jobs) != 2 ||
		len(observed.Refusals) != 2 || observed.RotatedTo != next || !observed.Revoked || observed.Axe != 7 || !store.ValidID(observed.Schedule) || observed.External != 0 {
		t.Fatalf("native agent browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}

	// The database agrees with the screens.
	a, err := service.DB.AgentStatus(ctx, scope, branch.ID)
	if err != nil || a.State != "revoked" || a.Health != "revoked" {
		t.Fatalf("agent after the browser: %+v %v", a, err)
	}
	collect, err := service.DB.AgentJobStatus(ctx, scope, observed.Jobs[0])
	if err != nil || collect.Kind != "collect" || collect.Folder != "outbox" || collect.RemotePath != "/in" || collect.State != "cancelled" || collect.Error != "cancelled" {
		t.Fatalf("collect job: %+v %v", collect, err)
	}
	update, err := service.DB.AgentJobStatus(ctx, scope, observed.Jobs[1])
	if err != nil || update.Kind != "update" || update.Folder != "self" || update.RemotePath != "/releases/2/release.json" || update.State != "cancelled" || update.Error != "agent_revoked" {
		t.Fatalf("update job: %+v %v", update, err)
	}
	sc, err := service.DB.AgentJobScheduleStatus(ctx, scope, observed.Schedule)
	if err != nil || sc.Kind != "collect" || sc.Folder != "outbox" || sc.RemotePath != "/in" || sc.IntervalSeconds != 300 || !sc.Drain ||
		sc.State != "cancelled" || sc.Reason != "agent_revoked" || sc.Fires != 0 || sc.FiredJobID != nil {
		t.Fatalf("recurring job: %+v %v", sc, err)
	}
	if page, err := service.DB.AgentJobs(ctx, scope, branch.ID, "", 10); err != nil || len(page.Jobs) != 2 {
		t.Fatalf("the refused job was stored: %+v %v", page, err)
	}
	// Rotation switched the account to exactly the proposed digest: the old
	// credential stopped working, and revocation then stopped the new one.
	for name, hash := range map[string]string{"original": branchScope.TokenHash, "proposed": next} {
		if _, err = service.DB.AgentStatus(ctx, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: hash}, ""); err == nil {
			t.Fatalf("the %s credential still works after revocation", name)
		}
	}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var hashes []string
	if err = tx.Tx.QueryRow(ctx, `SELECT coalesce(array_agg((payload->'definition'->>'credential_sha256')||':'||(payload->>'operation') ORDER BY happened_at,event_id),'{}')
		FROM events WHERE kind='AccountChanged' AND resource_id=$1`, branch.ID).Scan(&hashes); err != nil {
		t.Fatal(err)
	}
	if strings.Join(hashes, ",") != branchScope.TokenHash+":create,"+next+":rotate,"+next+":revoke" {
		t.Fatalf("account history %v, want create, rotate to exactly the proposed %s, revoke", hashes, next)
	}
	var operations []string
	if err = tx.Tx.QueryRow(ctx, `SELECT coalesce(array_agg((payload->>'operation')||':'||(payload->>'state') ORDER BY happened_at,event_id),'{}')
		FROM events WHERE kind='AgentJobScheduleChanged' AND resource_id=$1`, observed.Schedule).Scan(&operations); err != nil {
		t.Fatal(err)
	}
	if strings.Join(operations, ",") != "create:active,pause:paused,cancel:cancelled" {
		t.Fatalf("recurring job history %v", operations)
	}
	t.Logf("sandboxed %s, Node %s: manager saw online and never-seen agents, queued collect and update jobs, met %v, cancelled one, scheduled and paused a recurring drain, rotated to the proposed credential and revoked, releasing the other; %d axe checks", observed.Browser, observed.Node, observed.Refusals, observed.Axe)
}
