//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// Actual PostgreSQL and worker with a TLS protocol stand-in that drops the
// MOVE reply after retaining exact final bytes. This is not a vendor claim.
func TestDAVDeliveryLostMoveReplyOnLoopback(t *testing.T) {
	digest := proveDAVDeliveryLostMoveReplyReconcilesReadOnly(t)
	t.Logf("loopback DAV lost MOVE reply; source SHA-256 %s; one stage check and two writes; read-only reconciliation", digest)
}

func TestDAVDeliveryWorkerSlotSerializesConcurrentLivenessChecks(t *testing.T) {
	consumer, scope, _, _ := browserAPI(t, time.Minute)
	check, release, err := consumer.DB.DeliveryWorkerSlot(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			for range 8 {
				if err := check(); err != nil {
					results <- err
					return
				}
			}
			results <- nil
		}()
	}
	close(start)
	first, second := <-results, <-results
	if err = errors.Join(first, second); err != nil {
		t.Fatal("parallel liveness checks lost the shared PostgreSQL session", err)
	}
	release()
	if err = check(); !errors.Is(err, store.ErrState) {
		t.Fatal("released slot remained usable", err)
	}
}

func proveDAVDeliveryLostMoveReplyReconcilesReadOnly(t *testing.T) string {
	t.Helper()
	consumer, scope, _, _ := browserAPI(t, 10*time.Minute)
	data := bytes.Repeat([]byte("actual uncertain DAV publication;no automatic resend\n"), 1000)
	file, _, err := consumer.Accept(t.Context(), scope, "dav-recovery-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	tokenRef := filepath.Join(private, "receiver.token")
	if err = secure.WriteToken(tokenRef); err != nil {
		t.Fatal(err)
	}
	credential, err := secure.ReadSecret(tokenRef, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Close()
	var intent atomic.Pointer[store.Delivery]
	var mu sync.Mutex
	files := map[string][]byte{}
	writes, reads, stageChecks, finalChecks := 0, 0, 0, 0
	etag := `"stage-` + secure.Digest(data) + `"`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := intent.Load()
		if d == nil || r.Header.Get("Authorization") != "Bearer "+string(credential.Bytes) || r.TLS == nil || r.TLS.Version != 0x0304 {
			w.WriteHeader(403)
			return
		}
		stage, final := "/stage/.freightctl-"+d.ID+".partial", "/inbox/"+d.ID+"-input.dat"
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case "HEAD":
			if r.URL.Path == final {
				finalChecks++
			} else {
				stageChecks++
			}
			if (r.URL.Path != stage && r.URL.Path != final) || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
				w.WriteHeader(400)
				return
			}
			if files[r.URL.Path] != nil {
				w.WriteHeader(200)
				return
			}
			w.WriteHeader(404)
		case "PUT":
			tx, e := consumer.DB.Begin(r.Context(), scope)
			if e != nil {
				t.Error("independent intent observation unavailable")
				w.WriteHeader(500)
				return
			}
			observed, e := tx.Delivery(r.Context(), d.ID, false)
			tx.Tx.Rollback(r.Context())
			if e != nil || observed.State != "staging" || observed.Attempts != 1 || observed.Fence != 1 || observed.LeaseUntil == nil {
				t.Error("stage bytes left without a durable lease and fence")
				w.WriteHeader(500)
				return
			}
			if r.URL.Path != stage || r.Header.Get("If-None-Match") != "*" || files[stage] != nil {
				w.WriteHeader(412)
				return
			}
			body, e := io.ReadAll(io.LimitReader(r.Body, int64(len(data))+1))
			if e != nil || !bytes.Equal(body, data) {
				w.WriteHeader(400)
				return
			}
			files[stage] = body
			writes++
			w.WriteHeader(201)
		case "GET":
			reads++
			body, ok := files[r.URL.Path]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("ETag", etag)
			w.Write(body)
		case "MOVE":
			tx, e := consumer.DB.Begin(r.Context(), scope)
			if e != nil {
				t.Error("independent intent observation unavailable")
				w.WriteHeader(500)
				return
			}
			observed, e := tx.Delivery(r.Context(), d.ID, false)
			tx.Tx.Rollback(r.Context())
			if e != nil || observed.State != "publishing" || observed.Attempts != 1 || observed.Fence != 1 {
				t.Error("the file got its name before the durable publishing intent")
				w.WriteHeader(500)
				return
			}
			u, e := url.Parse(r.Header.Get("Destination"))
			if e != nil || u.Scheme != "https" || u.Host != r.Host || u.Path != final || r.URL.Path != stage || r.Header.Get("If-Match") != etag || r.Header.Get("Overwrite") != "F" || files[stage] == nil || files[final] != nil {
				w.WriteHeader(412)
				return
			}
			files[final] = files[stage]
			delete(files, stage)
			writes++
			connection, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error("actual response loss fixture failed")
				return
			}
			connection.Close()
		default:
			w.WriteHeader(405)
		}
	}))
	defer server.Close()
	ca, err := secure.NativeProofCertificatePEM(server.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	caRef := filepath.Join(private, "receiver-ca.pem")
	if err = os.WriteFile(caRef, ca, 0600); err != nil {
		t.Fatal(err)
	}
	definition := delivery.DAVDefinition{Destination: secure.HTTPSReadDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "example.com", CAFile: caRef, CASHA256: secure.Digest(ca), TokenFile: tokenRef, TokenSHA256: secure.Digest(credential.Bytes)}, StagingDirectory: "/stage", ReceiverContract: store.DAVReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("test-only stand-in private-stage/exclusive-create/source-ETag-no-overwrite/delivery-ID-deduplication/exact-readback contract")), StagingVisibility: "receiver-private", Put: "exclusive-create", Move: "source-etag-no-overwrite", Duplicates: "receiver-deduplicates-delivery-id", Receipt: "exact-readback"}}
	sender := &delivery.Service{Custody: consumer}
	created, err := sender.Create(t.Context(), scope, "dav-recovery-create", delivery.Request{FileID: file.ID, Directory: "/inbox", Filename: "input.dat", DAV: &definition})
	if err != nil {
		t.Fatal(err)
	}
	intent.Store(created.Delivery)
	queued, err := sender.Command(t.Context(), scope, created.Delivery.ID, "dav-recovery-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	worked, err := sender.Work(t.Context(), scope, queued.Delivery.ID)
	if err != nil || worked.State != "ambiguous" || worked.Attempts != 1 || worked.Fence != 1 {
		t.Fatal("lost actual MOVE reply did not preserve one ambiguous attempt", err)
	}
	var original struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(worked.Observation, &original) != nil || original.Code != "dav_move_outcome_uncertain" {
		t.Fatalf("the ambiguous attempt stopped at %q before the MOVE", original.Code)
	}
	snapshot := func() davRecoveryEvidence {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(t.Context())
		var metadata []byte
		if err = tx.Tx.QueryRow(t.Context(), `SELECT jsonb_build_object(
'intents',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY delivery_id),'[]'::jsonb) FROM delivery_intents d),
'events',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY happened_at,event_id),'[]'::jsonb) FROM events e),
'delivery_receipts',(SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY actor_id,request_key),'[]'::jsonb) FROM delivery_receipts r),
'workflow_receipts',(SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY actor_id,request_key),'[]'::jsonb) FROM workflow_receipts r),
'files',(SELECT coalesce(jsonb_agg(to_jsonb(f) ORDER BY file_id),'[]'::jsonb) FROM files f),
'ciphertexts',(SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY delivery_id),'[]'::jsonb) FROM delivery_ciphertexts c))`).Scan(&metadata); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		receiver, err := json.Marshal(files)
		if err != nil {
			t.Fatal(err)
		}
		return davRecoveryEvidence{MetadataHash: secure.Digest(metadata), ReceiverHash: secure.Digest(receiver), Writes: writes, Reads: reads, StageChecks: stageChecks}
	}
	beforeRepeat := snapshot()
	if beforeRepeat.Writes != 2 || beforeRepeat.Reads != 1 || beforeRepeat.StageChecks != 1 {
		t.Fatalf("original publication made %d writes, %d reads and %d stage checks",
			beforeRepeat.Writes, beforeRepeat.Reads, beforeRepeat.StageChecks)
	}
	again, err := sender.Work(t.Context(), scope, worked.ID)
	if !davAmbiguousRepeatWasRefused(again, err, beforeRepeat, snapshot()) {
		t.Fatal("ambiguous repeat lacked exact ErrState refusal or changed complete metadata/receiver state/activity")
	}
	reconciled, err := sender.Reconcile(t.Context(), scope, worked.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 || reconciled.Fence != 1 {
		t.Fatal("exact read-only reconciliation failed", err)
	}
	var receipt map[string]any
	if json.Unmarshal(reconciled.Observation, &receipt) != nil || receipt["reconciled"] != true || receipt["move_acknowledged"] != false || receipt["upload_completion_acknowledged"] != false || receipt["business_acceptance"] != "unknown" || receipt["file_fsync_acknowledged"] != false {
		t.Fatal("reconciliation invented lost acknowledgements or acceptance")
	}
	mu.Lock()
	defer mu.Unlock()
	if writes != 2 || reads != 2 || stageChecks != 1 || finalChecks != 1 || len(files) != 1 || !bytes.Equal(files["/inbox/"+worked.ID+"-input.dat"], data) {
		t.Fatal("reconciliation repeated effects or changed exact receiver bytes")
	}
	return secure.Digest(data)
}
