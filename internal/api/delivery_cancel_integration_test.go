//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestOutboundDeliveryCancelOverHTTPS queues and cancels direct SFTP
// deliveries through POST outbound-deliveries/{delivery}/approve and
// /cancel, the HTTPS faces of delivery-approve and delivery-cancel. A draft
// is queued (a limited account refused, a retry replayed, queuing it again
// refused); a queued delivery and a draft one are cancelled (state
// cancelled, one revision later), and a retry with the same key replays. A
// delivery left publishing is refused; one left ambiguous is cancelled and
// cannot be queued again. An account without delivery management is refused
// (permission_denied), so are a stale revision (revision_conflict), an
// unknown delivery (not_found), a malformed body and a second cancellation
// under a new key (operation_state_conflict). The answer names the
// delivery's state and revision only, never the server's key files, and a
// cancelled delivery's worker refuses to send it.
func TestOutboundDeliveryCancelOverHTTPS(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	private := t.TempDir()
	host, hostPub := filepath.Join(private, "host"), filepath.Join(private, "host.pub")
	key, keyPub := filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	for _, pair := range [][2]string{{host, hostPub}, {key, keyPub}} {
		if err := secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "cancel-https-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: service}
	create := func(name string) *store.Delivery {
		t.Helper()
		// Nothing listens at the address: a delivery that tried to send
		// would fail, and none should try.
		r, err := engine.Create(ctx, scope, "cancel-https-create-"+name, delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
			Filename: name, HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(err)
		}
		return r.Delivery
	}
	queued := create("queued.csv")
	draft := create("draft.csv")

	bearer := func(token []byte, key string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + string(token), "Idempotency-Key": key}
	}
	post := func(action string, token []byte, key, id string, body any, want int) []byte {
		t.Helper()
		raw, ok := body.([]byte)
		if !ok {
			var err error
			if raw, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		_, answer := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-deliveries/"+id+"/"+action, nil, bearer(token, key), raw, want)
		return answer
	}
	cancel := func(token []byte, key, id string, body any, want int) []byte {
		t.Helper()
		return post("cancel", token, key, id, body, want)
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	// Who may queue or cancel: the same delivery management
	// delivery-approve and delivery-cancel need.
	limited := []byte(secure.Digest([]byte("cancel over https " + secure.NewID())))
	if _, err = service.DB.ChangeAccount(ctx, scope, "cancel-https-limited", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(limited),
		Policy: &store.AccountPolicy{Label: "sender", Root: "/", Permissions: []string{"read", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	// Queue the first draft over HTTPS, as delivery-approve does.
	first := delivery.DispatchDecision{Hash: queued.DefinitionHash, Revision: queued.Revision}
	refused(post("approve", limited, "cancel-https-approve-limited", queued.ID, first, 403), "permission_denied")
	var approved deliveryChanged
	if json.Unmarshal(post("approve", admin.Bytes, "cancel-https-approve", queued.ID, first, 200), &approved) != nil || approved.State != "queued" || approved.Revision != queued.Revision+1 || approved.Replayed {
		t.Fatal("queue a draft over HTTPS", approved)
	}
	if json.Unmarshal(post("approve", admin.Bytes, "cancel-https-approve", queued.ID, first, 200), &approved) != nil || !approved.Replayed || approved.State != "queued" {
		t.Fatal("a retried queuing did not replay", approved)
	}
	refused(post("approve", admin.Bytes, "cancel-https-approve-again", queued.ID, delivery.DispatchDecision{Hash: queued.DefinitionHash, Revision: approved.Revision}, 409), "operation_state_conflict")
	if queued, err = engine.Status(ctx, scope, queued.ID); err != nil || queued.State != "queued" {
		t.Fatal("the queued delivery's status", err, queued)
	}
	decision := delivery.DispatchDecision{Hash: queued.DefinitionHash, Revision: queued.Revision}

	refused(cancel(limited, "cancel-https-limited", queued.ID, decision, 403), "permission_denied")
	refused(cancel(admin.Bytes, "cancel-https-stale", queued.ID, delivery.DispatchDecision{Hash: queued.DefinitionHash, Revision: queued.Revision - 1}, 409), "revision_conflict")
	refused(cancel(admin.Bytes, "cancel-https-unknown", secure.NewID(), decision, 404), "not_found")
	refused(cancel(admin.Bytes, "cancel-https-malformed", queued.ID, []byte(`{"definition_hash":"`+queued.DefinitionHash+`","expected_revision":"two"}`), 400), "invalid_outbound_dispatch_approval")

	var done deliveryChanged
	raw := cancel(admin.Bytes, "cancel-https-queued", queued.ID, decision, 200)
	if json.Unmarshal(raw, &done) != nil || done.ID != queued.ID || done.State != "cancelled" || done.Revision != queued.Revision+1 || done.Replayed {
		t.Fatalf("cancel a queued delivery: %s", raw)
	}
	if bytes.Contains(raw, []byte(key)) || bytes.Contains(raw, []byte("key_file")) {
		t.Fatalf("the answer names the server's key files: %s", raw)
	}
	var again deliveryChanged
	if json.Unmarshal(cancel(admin.Bytes, "cancel-https-queued", queued.ID, decision, 200), &again) != nil || !again.Replayed || again.State != "cancelled" || again.Revision != done.Revision {
		t.Fatal("a retried cancellation did not replay", again)
	}
	refused(cancel(admin.Bytes, "cancel-https-twice", queued.ID, delivery.DispatchDecision{Hash: queued.DefinitionHash, Revision: done.Revision}, 409), "operation_state_conflict")
	status, err := engine.Status(ctx, scope, queued.ID)
	if err != nil || status.State != "cancelled" {
		t.Fatal("the cancelled delivery's status", err, status)
	}
	if _, err = engine.Work(ctx, scope, queued.ID); err == nil || errors.Is(err, store.ErrDispatchApproval) {
		t.Fatal("a worker picked up a cancelled delivery", err)
	}

	// A draft that was never approved is cancelled the same way.
	var dropped deliveryChanged
	if json.Unmarshal(cancel(admin.Bytes, "cancel-https-draft", draft.ID, delivery.DispatchDecision{Hash: draft.DefinitionHash, Revision: draft.Revision}, 200), &dropped) != nil ||
		dropped.State != "cancelled" || dropped.Revision != draft.Revision+1 {
		t.Fatal("cancel a draft delivery", dropped)
	}
	// What a worker can leave behind: one delivery stopped while publishing
	// and one whose publication outcome is uncertain. Each step is a
	// journaled, fenced transition the database checks, as a worker's is.
	advance := func(d *store.Delivery, steps ...string) *store.Delivery {
		t.Helper()
		return advanceDelivery(t, service.DB, scope, d, steps...)
	}
	approve := func(d *store.Delivery) *store.Delivery {
		t.Helper()
		r, err := engine.Command(ctx, scope, d.ID, "cancel-https-approve-"+d.ID[:8], "approve", d.DefinitionHash, d.Revision)
		if err != nil {
			t.Fatal(err)
		}
		return r.Delivery
	}
	// Publishing: the receiver may be taking the file right now, and only
	// an observation can say, so the cancellation is refused.
	publishing := advance(approve(create("publishing.csv")), "staging", "publishing")
	refused(cancel(admin.Bytes, "cancel-https-publishing", publishing.ID, delivery.DispatchDecision{Hash: publishing.DefinitionHash, Revision: publishing.Revision}, 409), "operation_state_conflict")
	// Ambiguous: the outcome is uncertain. Cancelling ends the record and
	// every retry or reconciliation of it, as delivery-cancel does, without
	// pretending the file was not delivered.
	uncertain := advance(approve(create("uncertain.csv")), "staging", "publishing", "ambiguous")
	var ended deliveryChanged
	if json.Unmarshal(cancel(admin.Bytes, "cancel-https-ambiguous", uncertain.ID, delivery.DispatchDecision{Hash: uncertain.DefinitionHash, Revision: uncertain.Revision}, 200), &ended) != nil ||
		ended.State != "cancelled" || ended.Revision != uncertain.Revision+1 {
		t.Fatal("cancel an ambiguous delivery", ended)
	}
	if _, err = engine.Command(ctx, scope, uncertain.ID, "cancel-https-retry-after", "retry", uncertain.DefinitionHash, ended.Revision); err == nil {
		t.Fatal("a cancelled ambiguous delivery was queued again")
	}
	t.Logf("a draft queued over HTTPS; a queued, a draft and an ambiguous SFTP delivery cancelled over HTTPS; retry replayed; a publishing delivery, limited account, stale revision, unknown delivery, malformed body and a second cancellation refused by name")
}

// advanceDelivery moves a delivery through worker states the way a worker
// does: each step is one journaled, fenced transition the database checks.
// Staging takes a lease and an attempt; ambiguous gives the lease up with
// an uncertain publication outcome.
func advanceDelivery(t *testing.T, db *store.Store, scope store.Scope, d *store.Delivery, steps ...string) *store.Delivery {
	t.Helper()
	ctx := t.Context()
	for _, next := range steps {
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tx.Delivery(ctx, d.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		previous := got.Revision
		got.Revision++
		got.State = next
		switch next {
		case "staging":
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				t.Fatal(err)
			}
			until := now.Add(30 * time.Second)
			got.LeaseUntil, got.LeaseOwner = &until, secure.NewID()
			got.Fence++
			got.Attempts++
		case "ambiguous":
			got.LeaseUntil, got.LeaseOwner = nil, ""
			got.Observation = json.RawMessage(`{"code":"publication_outcome_uncertain"}`)
		}
		if err = tx.SaveDelivery(ctx, got, previous); err != nil {
			t.Fatal(next, err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		d = got
	}
	return d
}
