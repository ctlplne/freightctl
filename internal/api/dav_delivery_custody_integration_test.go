//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestDAVDeliveryFreightctlCustodyOnLoopback(t *testing.T) {
	digest := proveDAVDeliveryFreightctlCustodyPeer(t)
	t.Logf("separate loopback custody instances; source SHA-256 %s; conditional collision preserved", digest)
}

func proveDAVDeliveryFreightctlCustodyPeer(t *testing.T) string {
	t.Helper()
	source, sourceScope, _, _ := browserAPI(t, time.Minute)
	receiver, receiverScope, administrator, server := browserAPI(t, time.Minute)
	if sourceScope.Tenant == receiverScope.Tenant || source.Disk.Identity() == receiver.Disk.Identity() {
		t.Fatal("sender and receiver must have separate custody and identity")
	}
	prefix := "/v1/tenants/" + receiverScope.Tenant + "/partners/" + receiverScope.Partner
	cookie, csrf := loginBrowser(t, server, receiverScope, administrator)
	writer, _ := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"list", "read", "write", "manage_paths"})
	writerScope := receiverScope
	writerScope.TokenHash = secure.Digest(writer.Bytes)
	for _, dir := range []string{"/stage", "/inbox"} {
		if _, err := receiver.PathCommand(t.Context(), writerScope, "mkdir-"+strings.TrimPrefix(dir, "/"), store.PathCommand{Operation: "mkdir", Path: dir}); err != nil {
			t.Fatal("create the receiver's separate directories", err)
		}
	}
	privateMode := uint32(0700)
	stageDirectory, err := receiver.StatPath(t.Context(), writerScope, "/stage")
	if err != nil {
		t.Fatal("inspect the staging directory before changing its mode", err)
	}
	privateStage, err := receiver.PathCommand(t.Context(), writerScope, "private-stage", store.PathCommand{
		Operation: "setstat", Path: "/stage", ExpectedRevision: &stageDirectory.Revision, Mode: &privateMode,
	})
	if err != nil || privateStage.Entry.Mode != privateMode || privateStage.Entry.ID != stageDirectory.ID ||
		privateStage.Entry.Revision != stageDirectory.Revision+1 {
		t.Fatal("bind the exact staging directory to owner-only access", err)
	}
	reader, identity := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"list", "read"})
	_, err = receiver.DB.ChangeAccount(t.Context(), receiverScope, "native-dav-inbox-mount", store.AccountCommand{
		Operation: "update", ID: identity.Actor, ExpectedRevision: 1,
		Policy: &store.AccountPolicy{Label: "DAV inbox reader", Root: "/inbox", Permissions: []string{"list", "read"}},
	})
	if err != nil {
		t.Fatal("bind the recipient to its inbox", err)
	}
	davRoot := prefix + "/dav"
	auth := map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}
	writerAuth := map[string]string{"Authorization": "Bearer " + string(writer.Bytes)}
	data := bytes.Repeat([]byte("durable conditional delivery between two custody instances\n"), 1000)
	digest := secure.Digest(data)
	file, _, err := source.Accept(t.Context(), sourceScope, "native-dav-input", int64(len(data)), digest, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := secure.NativeProofCertificatePEM(server.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caRef, tokenRef := filepath.Join(dir, "peer-ca.pem"), filepath.Join(dir, "peer-token")
	for ref, body := range map[string][]byte{caRef: ca, tokenRef: writer.Bytes} {
		if err = os.WriteFile(ref, body, 0600); err != nil {
			t.Fatal("protect receiver reference", err)
		}
	}
	definition := delivery.DAVDefinition{
		Destination: secure.HTTPSReadDestination{
			Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "example.com",
			CAFile: caRef, CASHA256: secure.Digest(ca), TokenFile: tokenRef, TokenSHA256: writerScope.TokenHash,
		},
		StagingDirectory: davRoot + "/stage",
		ReceiverContract: store.DAVReceiverContract{
			Schema: 1, DocumentSHA256: secure.Digest([]byte("freightctl native custody receiver conditional DAV fixture")),
			StagingVisibility: "receiver-private", Put: "exclusive-create", Move: "source-etag-no-overwrite",
			Duplicates: "receiver-deduplicates-delivery-id", Receipt: "exact-readback",
		},
	}
	sender := &delivery.Service{Custody: source}
	queue := func(key string) *store.Delivery {
		t.Helper()
		created, err := sender.Create(t.Context(), sourceScope, key+"-create", delivery.Request{
			FileID: file.ID, Directory: davRoot + "/inbox", Filename: "input.dat", DAV: &definition,
		})
		if err != nil {
			t.Fatal(err)
		}
		draft := created.Delivery
		queued, err := sender.Command(t.Context(), sourceScope, draft.ID, key+"-approve", "approve", draft.DefinitionHash, draft.Revision)
		if err != nil {
			t.Fatal(err)
		}
		return queued.Delivery
	}
	complete := queue("custody-peer")
	worked, err := sender.Work(t.Context(), sourceScope, complete.ID)
	if err != nil || worked.State != "succeeded" || worked.Fence != 1 || worked.Attempts != 1 {
		t.Fatal("ordinary delivery did not finish one conditional attempt", err)
	}
	var receipt map[string]any
	if json.Unmarshal(worked.Observation, &receipt) != nil || receipt["sha256"] != digest ||
		receipt["move_acknowledged"] != true || receipt["business_acceptance"] != "unknown" || receipt["file_fsync_acknowledged"] != false {
		t.Fatal("sender receipt lost exact bytes or overstated acceptance")
	}
	// The receipt records when the certificate the receiver presented
	// expires, so Attention can warn before it does.
	if want := server.Certificate().NotAfter.UTC().Format(time.RFC3339); receipt["receiver_certificate_not_after"] != want {
		t.Fatalf("receiver certificate expiry %v, want %s", receipt["receiver_certificate_not_after"], want)
	}
	// The same receiver behind a listener whose certificate expired an hour
	// ago: the delivery is refused before any request reaches it, says why,
	// and waits to retry.
	expiredDir := t.TempDir()
	expiredCert, expiredKey := filepath.Join(expiredDir, "expired.pem"), filepath.Join(expiredDir, "expired.key")
	if err = secure.DevCertificateValid(expiredCert, expiredKey, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, expiredTLS, err := secure.NativeProofTLS(expiredCert, expiredKey)
	if err != nil {
		t.Fatal(err)
	}
	expiredServer := httptest.NewUnstartedServer(server.Config.Handler)
	expiredServer.TLS = expiredTLS
	expiredServer.StartTLS()
	defer expiredServer.Close()
	expiredCA, err := os.ReadFile(expiredCert)
	if err != nil {
		t.Fatal(err)
	}
	expiredRef := filepath.Join(dir, "expired-ca.pem")
	if err = os.WriteFile(expiredRef, expiredCA, 0600); err != nil {
		t.Fatal(err)
	}
	stale := definition
	stale.Destination.Address, stale.Destination.ServerName = strings.TrimPrefix(expiredServer.URL, "https://"), "localhost"
	stale.Destination.CAFile, stale.Destination.CASHA256 = expiredRef, secure.Digest(expiredCA)
	created, err := sender.Create(t.Context(), sourceScope, "expired-receiver-create", delivery.Request{FileID: file.ID, Directory: davRoot + "/inbox", Filename: "expired.dat", DAV: &stale})
	if err != nil {
		t.Fatal(err)
	}
	refusedQueue, err := sender.Command(t.Context(), sourceScope, created.Delivery.ID, "expired-receiver-approve", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	refused, err := sender.Work(t.Context(), sourceScope, refusedQueue.Delivery.ID)
	var refusal map[string]any
	if err != nil || refused.State != "retry" || json.Unmarshal(refused.Observation, &refusal) != nil || refusal["code"] != "receiver_certificate_expired" {
		t.Fatalf("an expired receiver certificate: %v, state %v, code %v", err, refused.State, refusal["code"])
	}
	if _, err = receiver.StatPath(t.Context(), writerScope, "/inbox/"+refused.ID+"-expired.dat"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the receiver holds a file after an expired certificate", err)
	}
	response, got := exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/"+complete.ID+"-input.dat", nil, auth, nil, 200)
	if !bytes.Equal(got, data) || response.Header.Get("X-File-Revision-ID") == "" {
		t.Fatal("independent read principal failed to observe the exact receiver revision")
	}
	exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/stage/.freightctl-"+complete.ID+".partial", nil, writerAuth, nil, 404)

	collision := queue("custody-collision")
	old := []byte("independent prior final bytes")
	finalName := collision.ID + "-input.dat"
	if _, _, err = receiver.AcceptAt(t.Context(), writerScope, "native-dav-existing-final", int64(len(old)), secure.Digest(old), bytes.NewReader(old), custody.UploadTarget{Path: "/inbox/" + finalName}); err != nil {
		t.Fatal(err)
	}
	// Something other than this delivery's bytes already holds its reserved
	// final name: the worker blocks before staging anything, and the
	// receiver's file and stage stay exactly as they were.
	collided, err := sender.Work(t.Context(), sourceScope, collision.ID)
	if err != nil || collided.State != "blocked" || collided.Fence != 1 || collided.Attempts != 1 {
		t.Fatal("a foreign final name did not block before staging", err)
	}
	if json.Unmarshal(collided.Observation, &receipt) != nil || receipt["code"] != "reserved_destination_exists_or_unreadable" {
		t.Fatal("the foreign final name was not named", collided.Observation)
	}
	observed, err := sender.Reconcile(t.Context(), sourceScope, collision.ID)
	if !errors.Is(err, store.ErrState) || observed != nil {
		t.Fatal("a blocked collision was reconciled", err)
	}
	_, got = exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/"+finalName, nil, auth, nil, 200)
	if !bytes.Equal(got, old) {
		t.Fatal("the original destination was replaced")
	}
	stage := davRoot + "/stage/.freightctl-" + collision.ID + ".partial"
	exchangeAPIRequest(t, server, http.MethodGet, stage, nil, writerAuth, nil, 404)

	// A restored record: the database went back to a backup taken before
	// this delivery's publication while the receiver kept the file. Its
	// reserved final name already holds exactly its bytes, so the worker
	// records what the receiver shows (reconciled) instead of staging and
	// moving a second copy; the receiver's file keeps its revision.
	restored := queue("custody-restored-record")
	restoredName := restored.ID + "-input.dat"
	if _, _, err = receiver.AcceptAt(t.Context(), writerScope, "native-dav-restored-final", int64(len(data)), secure.Digest(data), bytes.NewReader(data), custody.UploadTarget{Path: "/inbox/" + restoredName}); err != nil {
		t.Fatal(err)
	}
	before, _ := exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/"+restoredName, nil, auth, nil, 200)
	reconciledWork, err := sender.Work(t.Context(), sourceScope, restored.ID)
	if err != nil || reconciledWork.State != "succeeded" || reconciledWork.Attempts != 1 {
		t.Fatal("a restored record was not reconciled", err)
	}
	if json.Unmarshal(reconciledWork.Observation, &receipt) != nil || receipt["reconciled"] != true || receipt["path"] != davRoot+"/inbox/"+restoredName && receipt["path"] != "/inbox/"+restoredName {
		t.Fatal("restored record receipt", string(reconciledWork.Observation))
	}
	after, got := exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/"+restoredName, nil, auth, nil, 200)
	if !bytes.Equal(got, data) || after.Header.Get("X-File-Revision-ID") != before.Header.Get("X-File-Revision-ID") {
		t.Fatal("the restored delivery wrote a second copy")
	}
	exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/stage/.freightctl-"+restored.ID+".partial", nil, writerAuth, nil, 404)

	occupied := queue("custody-occupied-stage")
	stagePath := "/stage/.freightctl-" + occupied.ID + ".partial"
	if _, _, err = receiver.AcceptAt(t.Context(), writerScope, "native-dav-existing-stage", int64(len(old)), secure.Digest(old), bytes.NewReader(old), custody.UploadTarget{Path: stagePath}); err != nil {
		t.Fatal(err)
	}
	blocked, err := sender.Work(t.Context(), sourceScope, occupied.ID)
	if err != nil || blocked.State != "blocked" || blocked.Attempts != 1 || blocked.Fence != 1 ||
		json.Unmarshal(blocked.Observation, &receipt) != nil || receipt["code"] != "dav_stage_occupied" {
		t.Fatal("occupied stage did not block the worker before remote write intent", err)
	}
	if again, err := sender.Work(t.Context(), sourceScope, occupied.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("blocked staging collision became writable on the same delivery", err)
	}
	_, got = exchangeAPIRequest(t, server, http.MethodGet, davRoot+stagePath, nil, writerAuth, nil, 200)
	if !bytes.Equal(got, old) {
		t.Fatal("occupied stage bytes changed")
	}
	exchangeAPIRequest(t, server, http.MethodGet, davRoot+"/"+occupied.ID+"-input.dat", nil, auth, nil, 404)
	return digest
}
