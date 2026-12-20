//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestReleaseHeldDeliveryOverHTTPS releases and cancels deliveries that
// restore-hold stopped after a restore, through POST
// outbound-deliveries/{delivery}/release and /cancel, the HTTPS faces of
// delivery-release and delivery-cancel. An account without delivery
// management is refused; the release answers the queued state and next
// revision only, and a retry with the same key replays it; releasing it
// again under a new key, or releasing a draft that was never held, is an
// operation_state_conflict. Cancelling the other held delivery ends it.
func TestReleaseHeldDeliveryOverHTTPS(t *testing.T) {
	service, scope, admin, _, refs := browserAPIWithReferences(t, time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	private := t.TempDir()
	hostPub, key, keyPub := filepath.Join(private, "host.pub"), filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	if err := secure.GenerateSSHHostIdentity(filepath.Join(private, "host"), hostPub); err != nil {
		t.Fatal(err)
	}
	if err := secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "release-https-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: service}
	create := func(name string, queue bool) *store.Delivery {
		t.Helper()
		r, err := engine.Create(ctx, scope, "release-https-"+name, delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
			Filename: name, HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(err)
		}
		if !queue {
			return r.Delivery
		}
		q, err := engine.Command(ctx, scope, r.Delivery.ID, "release-https-approve-"+name, "approve", r.Delivery.DefinitionHash, r.Delivery.Revision)
		if err != nil {
			t.Fatal(err)
		}
		return q.Delivery
	}
	first, second, draft := create("first.csv", true), create("second.csv", true), create("draft.csv", false)
	if held, err := store.HoldAfterRestore(ctx, refs.Admin); err != nil || held.Held != 2 {
		t.Fatalf("restore-hold: %+v %v", held, err)
	}
	// The list says which blocked deliveries the restore held.
	_, listed := exchangeAPIRequest(t, server, "GET", prefix+"/outbound-deliveries?state=blocked", nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}, nil, 200)
	var blocked delivery.DeliveryPage
	if json.Unmarshal(listed, &blocked) != nil || len(blocked.Deliveries) != 2 {
		t.Fatalf("blocked deliveries %s", listed)
	}
	for _, d := range blocked.Deliveries {
		if !d.HeldAfterRestore {
			t.Fatalf("a delivery the restore held is not listed as held: %s", listed)
		}
	}
	status := func(d *store.Delivery) *store.Delivery {
		t.Helper()
		now, err := engine.Status(ctx, scope, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return now
	}
	post := func(action string, token []byte, key string, d *store.Delivery, want int) []byte {
		t.Helper()
		now := status(d)
		raw, err := json.Marshal(delivery.DispatchDecision{Hash: now.DefinitionHash, Revision: now.Revision})
		if err != nil {
			t.Fatal(err)
		}
		_, answer := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-deliveries/"+d.ID+"/"+action, nil,
			map[string]string{"Authorization": "Bearer " + string(token), "Idempotency-Key": key}, raw, want)
		return answer
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	limited := []byte(secure.Digest([]byte("release over https " + secure.NewID())))
	if _, err = service.DB.ChangeAccount(ctx, scope, "release-https-limited", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(limited),
		Policy: &store.AccountPolicy{Label: "sender", Root: "/", Permissions: []string{"read", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	refused(post("release", limited, "release-https-limited", first, 403), "permission_denied")
	held := status(first)
	var released deliveryChanged
	if json.Unmarshal(post("release", admin.Bytes, "release-https", first, 200), &released) != nil || released.State != "queued" || released.Revision != held.Revision+1 || released.Replayed {
		t.Fatalf("release over HTTPS: %+v", released)
	}
	// A retry with the same key replays the answer, even though the
	// delivery's revision moved on.
	raw, err := json.Marshal(delivery.DispatchDecision{Hash: held.DefinitionHash, Revision: held.Revision})
	if err != nil {
		t.Fatal(err)
	}
	_, answer := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-deliveries/"+first.ID+"/release", nil,
		map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Idempotency-Key": "release-https"}, raw, 200)
	var replayed deliveryChanged
	if json.Unmarshal(answer, &replayed) != nil || !replayed.Replayed || replayed.State != "queued" {
		t.Fatalf("release replay: %s", answer)
	}
	refused(post("release", admin.Bytes, "release-https-again", first, 409), "operation_state_conflict")
	refused(post("release", admin.Bytes, "release-https-draft", draft, 409), "operation_state_conflict")
	var cancelled deliveryChanged
	if json.Unmarshal(post("cancel", admin.Bytes, "cancel-https-held", second, 200), &cancelled) != nil || cancelled.State != "cancelled" {
		t.Fatalf("cancel a held delivery over HTTPS: %+v", cancelled)
	}
	if now := status(second); now.State != "cancelled" || string(now.Observation) != `{"code": "cancelled_after_restore"}` && string(now.Observation) != `{"code":"cancelled_after_restore"}` {
		t.Fatalf("the cancelled delivery: %+v %s", now, now.Observation)
	}
}
