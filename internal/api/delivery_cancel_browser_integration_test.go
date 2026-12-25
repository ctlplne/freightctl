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
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestDeliveryCancelNativeBrowser serves the embedded UI from the real
// HTTPS API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: an administrator finds their draft and ambiguous
// SFTP deliveries listed under Approvals with their states, inspects the
// draft from the list, reviews queuing it and confirms, then reviews
// cancelling it and confirms. PostgreSQL must show
// it cancelled by that administrator, and nothing was sent: nothing listens
// at the delivery's address.
func TestDeliveryCancelNativeBrowser(t *testing.T) {
	service, scope, adminToken, _, refs := browserAPIWithReferences(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-delivery-cancel-")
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
	credential := filepath.Join(private, "admin.credential")
	if len(adminToken.Bytes) != 64 {
		t.Fatal("the fixture administrator's credential is not a 64-byte token")
	}
	if err = os.WriteFile(credential, adminToken.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// A queued SFTP delivery to an address where nothing listens.
	host, hostPub := filepath.Join(private, "host"), filepath.Join(private, "host.pub")
	key, keyPub := filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	for _, pair := range [][2]string{{host, hostPub}, {key, keyPub}} {
		if err = secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "browser-cancel-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: service}
	created, err := engine.Create(ctx, scope, "browser-cancel-create", delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		Filename: "settlement.csv", HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	// A second delivery whose last attempt left its outcome uncertain.
	second, err := engine.Create(ctx, scope, "browser-cancel-create-uncertain", delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		Filename: "uncertain.csv", HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	approvedSecond, err := engine.Command(ctx, scope, second.Delivery.ID, "browser-cancel-approve-uncertain", "approve", second.Delivery.DefinitionHash, second.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	uncertain := advanceDelivery(t, service.DB, scope, approvedSecond.Delivery, "staging", "publishing", "ambiguous")
	// A third, queued when a backup was taken and held by restore-hold after
	// the restore: its owner releases it from the browser.
	third, err := engine.Create(ctx, scope, "browser-cancel-create-held", delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		Filename: "held.csv", HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Command(ctx, scope, third.Delivery.ID, "browser-cancel-approve-held", "approve", third.Delivery.DefinitionHash, third.Delivery.Revision); err != nil {
		t.Fatal(err)
	}
	// Two more, held with it, which the walk cancels together.
	var together []string
	for _, name := range []string{"held-two.csv", "held-three.csv"} {
		made, err := engine.Create(ctx, scope, "browser-cancel-create-"+name, delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
			Filename: name, HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = engine.Command(ctx, scope, made.Delivery.ID, "browser-cancel-approve-"+name, "approve", made.Delivery.DefinitionHash, made.Delivery.Revision); err != nil {
			t.Fatal(err)
		}
		together = append(together, made.Delivery.ID)
	}
	if held, err := store.HoldAfterRestore(ctx, refs.Admin); err != nil || held.Held != 3 {
		t.Fatalf("restore-hold: %+v %v", held, err)
	}
	// One more, tried six times at the address where nobody listens, waits
	// for a minute: its owner makes it due now from the browser.
	sixth, err := engine.Create(ctx, scope, "browser-cancel-create-waiting", delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		Filename: "waiting.csv", HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	waiting, action := sixth.Delivery, "approve"
	for range 6 {
		due, err := engine.Command(ctx, scope, waiting.ID, "browser-again-"+secure.NewID(), action, waiting.DefinitionHash, waiting.Revision)
		if err != nil {
			t.Fatal(err)
		}
		if waiting, err = engine.Work(ctx, scope, due.Delivery.ID); err != nil || waiting.State != "retry" {
			t.Fatal(waiting, err)
		}
		action = "retry"
	}

	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "delivery": created.Delivery.ID, "ambiguous_delivery": uncertain.ID, "held_delivery": third.Delivery.ID, "waiting_delivery": waiting.ID, "held_together": together, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/delivery-cancel-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		Browser   string `json:"browser"`
		Node      string `json:"node"`
		Listed    bool   `json:"listed"`
		Filtered  bool   `json:"filtered"`
		Inspected bool   `json:"inspected"`
		Queued    bool   `json:"queued"`
		Cancelled bool   `json:"cancelled"`
		Gone      bool   `json:"control_gone"`
		Uncertain bool   `json:"ambiguous_cancelled"`
		Released  bool   `json:"held_released"`
		Together  bool   `json:"held_cancelled_together"`
		Again     bool   `json:"tried_again"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Listed || !observed.Filtered || !observed.Inspected || !observed.Queued || !observed.Cancelled || !observed.Gone ||
		!observed.Uncertain || !observed.Released || !observed.Together || !observed.Again || observed.Axe != 10 || observed.External != 0 {
		t.Fatalf("native delivery cancellation proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if d, err := engine.Status(ctx, scope, waiting.ID); err != nil || d.State != "retry" || d.Attempts != 6 || d.Revision != waiting.Revision+1 || !d.NextAt.Before(waiting.NextAt) {
		t.Fatal("the waiting delivery is not due now", d, err)
	}
	status, err := engine.Status(ctx, scope, created.Delivery.ID)
	if err != nil || status.State != "cancelled" || status.Revision != created.Delivery.Revision+2 || status.Attempts != 0 {
		t.Fatal("the delivery is not queued then cancelled, unattempted, two revisions later", err, status)
	}
	administrator, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var by string
	if err = tx.Tx.QueryRow(ctx, `SELECT e.actor_id::text FROM delivery_intents d JOIN events e ON e.event_id=d.changed_event_id WHERE d.delivery_id=$1`, created.Delivery.ID).Scan(&by); err != nil || by != administrator.Actor {
		t.Fatal("the cancellation's journal event is not the administrator's", by, err)
	}
	if ended, err := engine.Status(ctx, scope, uncertain.ID); err != nil || ended.State != "cancelled" || ended.Revision != uncertain.Revision+1 {
		t.Fatal("the ambiguous delivery is not cancelled", err, ended)
	}
	if released, err := engine.Status(ctx, scope, third.Delivery.ID); err != nil || released.State != "queued" || string(released.Observation) != `{"code": "released_after_restore"}` && string(released.Observation) != `{"code":"released_after_restore"}` {
		t.Fatal("the held delivery is not released", err, released)
	}
	// The two cancelled together, each by its own ordinary cancellation.
	for _, id := range together {
		ended, err := engine.Status(ctx, scope, id)
		var why struct {
			Code string `json:"code"`
		}
		if err != nil || ended.State != "cancelled" || json.Unmarshal(ended.Observation, &why) != nil || why.Code != "cancelled_after_restore" {
			t.Fatal("a delivery cancelled together is not cancelled after the restore", id, err, ended)
		}
	}
	t.Logf("sandboxed %s, Node %s: an administrator found their deliveries listed with their states, inspected the draft SFTP delivery from the list, queued it, reviewed and confirmed its cancellation, and saw it cancelled with the control gone; an ambiguous one was cancelled after a review that says the receiver may already hold the file; one held after a restore was released after a review that asks for the receiver's word; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}
