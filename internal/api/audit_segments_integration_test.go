//go:build integration

package api

import (
	"encoding/json"
	"fmt"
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

// TestAuditSegmentsOverHTTPS pages a partner's audit history through POST
// audit/export/segments, four events a segment, each request built from
// the previous answer. The segments, saved as audit-export-segments saves
// them, verify with stock OpenSSL against the separately kept key. A
// running count that disagrees with the recount is refused as
// audit_late_event (409); a request that does not continue the export, or
// is malformed, as invalid_audit_segment_request (400); an account without
// audit_read, as permission_denied.
func TestAuditSegmentsOverHTTPS(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	ctx := t.Context()
	private := t.TempDir()
	key, public := filepath.Join(private, "audit.key"), filepath.Join(private, "audit.pub")
	if err := secure.GenerateAuditIdentity(key, public); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB, KeyFile: key, MaxEvents: 4}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	for i := 0; i < 10; i++ {
		tx, err := service.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Append(ctx, "SegmentHTTPSRecorded", secure.NewID(), map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	post := func(token []byte, body any, want int) []byte {
		t.Helper()
		raw, ok := body.([]byte)
		if !ok {
			var err error
			if raw, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		_, answer := exchangeAPIRequest(t, server, "POST", prefix+"/audit/export/segments", nil, map[string]string{"Authorization": "Bearer " + string(token)}, raw, want)
		return answer
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	out := filepath.Join(private, "segments")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	exportID := secure.NewID()
	request := auditSegmentRequest{ExportID: exportID, Sequence: 1}
	type entry struct {
		File          string `json:"file"`
		Sequence      int    `json:"sequence"`
		EventCount    int    `json:"event_count"`
		PayloadSHA256 string `json:"payload_sha256"`
		Complete      bool   `json:"complete"`
	}
	var entries []entry
	var total int64
	var first auditSegmentAnswer
	for {
		var answer auditSegmentAnswer
		if err := json.Unmarshal(post(admin.Bytes, request, 200), &answer); err != nil || answer.Segment == nil {
			t.Fatal("segment answer", err)
		}
		if err := secure.VerifySignedAudit(answer.Segment, secure.AuditSegmentFormat); err != nil || answer.PayloadSHA256 != secure.Digest(answer.Segment.Payload) {
			t.Fatal("segment signature", err)
		}
		if request.Sequence == 1 {
			first = answer
		}
		name := fmt.Sprintf("audit-segment-%06d.json", request.Sequence)
		data, err := json.Marshal(answer.Segment)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(out, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry{File: name, Sequence: request.Sequence, EventCount: answer.EventCount, PayloadSHA256: answer.PayloadSHA256, Complete: answer.Complete})
		total += int64(answer.EventCount)
		if answer.Complete {
			break
		}
		if request.Sequence > 20 {
			t.Fatal("the export never completed")
		}
		request = auditSegmentRequest{ExportID: exportID, Sequence: request.Sequence + 1, After: answer.Last, PriorCount: total, Previous: answer.PayloadSHA256}
	}
	if len(entries) < 3 {
		t.Fatalf("%d segments for eleven or more events four at a time", len(entries))
	}
	index, err := json.Marshal(map[string]any{"profile": "freightctl-audit-segments-index-v1", "export_id": exportID, "tenant_id": scope.Tenant, "partner_id": scope.Partner,
		"event_count": total, "segments": entries})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(out, "audit-segments.json"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command("python3", "-I", "../../scripts/verify-audit-segments.py", "--segments-dir", out, "--trusted-key", public,
		"--tenant", scope.Tenant, "--partner", scope.Partner).Output()
	var verified map[string]any
	if err != nil || json.Unmarshal(raw, &verified) != nil || verified["verified"] != true || int64(verified["event_count"].(float64)) != total {
		t.Fatalf("the stock verifier refused the HTTPS segments: %v %s", err, raw)
	}

	// Refusals.
	refused(post(admin.Bytes, auditSegmentRequest{ExportID: exportID, Sequence: 2, After: first.Last, PriorCount: int64(first.EventCount) - 1, Previous: first.PayloadSHA256}, 409), "audit_late_event")
	refused(post(admin.Bytes, auditSegmentRequest{ExportID: exportID, Sequence: 2, PriorCount: 4, Previous: first.PayloadSHA256}, 400), "invalid_audit_segment_request")
	refused(post(admin.Bytes, []byte(`{}`), 400), "invalid_audit_segment_request")
	refused(post(admin.Bytes, []byte(`{"export_id":"`+exportID+`","sequence":1,"unknown":true}`), 400), "invalid_audit_segment_request")
	refused(post(admin.Bytes, []byte(`{"export_id":"`+exportID+`","sequence":"one"}`), 400), "invalid_audit_segment_request")
	reader := []byte(secure.Digest([]byte("segment reader " + secure.NewID())))
	if _, err = service.DB.ChangeAccount(ctx, scope, "segment-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(reader),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	refused(post(reader, auditSegmentRequest{ExportID: secure.NewID(), Sequence: 1}, 403), "permission_denied")
}
