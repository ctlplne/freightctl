//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/jackc/pgx/v5"
)

// A ticket carries its end in every answer: the ticket's JSON and, for tus,
// the expiration extension's Upload-Expires header. After it, stock curl is
// told 410 by both protocols, and the ticket reads as ended and expired.
func TestUploadTicketExpiryOverHTTPSWithStockCurl(t *testing.T) {
	_, scope, admin, server, references := browserAPIWithReferences(t, time.Minute)
	prefix := server.URL + "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	dir := t.TempDir()
	ca, bearer := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "bearer")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bearer, append([]byte("Authorization: Bearer "), admin.Bytes...), 0o600); err != nil {
		t.Fatal(err)
	}
	curl := func(args ...string) (int, http.Header, []byte) {
		t.Helper()
		headers, body := filepath.Join(dir, "headers"), filepath.Join(dir, "body")
		if err := os.WriteFile(body, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20", "-H", "@" + bearer, "--dump-header", headers, "--output", body, "--write-out", "%{http_code}"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("curl: %v %s", err, out)
		}
		raw, err := os.ReadFile(headers)
		if err != nil {
			t.Fatal(err)
		}
		got := http.Header{}
		for _, line := range strings.Split(string(raw), "\r\n") {
			if name, value, ok := strings.Cut(line, ": "); ok {
				got.Add(name, value)
			}
		}
		answer, err := os.ReadFile(body)
		if err != nil {
			t.Fatal(err)
		}
		status := 0
		for _, c := range string(out) {
			status = status*10 + int(c-'0')
		}
		return status, got, answer
	}
	data := bytes.Repeat([]byte("u"), 2*int(custody.MinUploadChunk))
	piece := filepath.Join(dir, "piece")
	if err := os.WriteFile(piece, data[:custody.MinUploadChunk], 0o600); err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]any{"path": "/expiring.bin", "expected_size": len(data), "expected_sha256": secure.Digest(data)})
	if err != nil {
		t.Fatal(err)
	}
	ticket := filepath.Join(dir, "ticket.json")
	if err = os.WriteFile(ticket, request, 0o600); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	status, _, answer := curl("-H", "Idempotency-Key: expiring-create", "-H", "Content-Type: application/json", "--data-binary", "@"+ticket, prefix+"/uploads")
	var created custody.UploadResult
	if status != 201 || json.Unmarshal(answer, &created) != nil || created.Upload.ExpiresAt == nil || created.Upload.ExpiresAt.Before(before.Add(custody.DefaultUploadExpiry-time.Minute)) {
		t.Fatalf("a new ticket: %d %s", status, answer)
	}
	upload, tus := prefix+"/uploads/"+created.Upload.ID, prefix+"/tus/uploads/"+created.Upload.ID
	want := created.Upload.ExpiresAt.UTC().Format(http.TimeFormat)
	status, headers, _ := curl("--head", "-H", "Tus-Resumable: 1.0.0", tus)
	if status != 200 || headers.Get("Upload-Expires") != want {
		t.Fatalf("tus HEAD: %d Upload-Expires %q, want %q", status, headers.Get("Upload-Expires"), want)
	}
	if status, headers, _ = curl("-X", "OPTIONS", tus); status != 204 || headers.Get("Tus-Extension") != "expiration" {
		t.Fatalf("tus OPTIONS: %d %v", status, headers["Tus-Extension"])
	}
	if status, headers, _ = curl("-X", "PATCH", "-H", "Tus-Resumable: 1.0.0", "-H", "Content-Type: application/offset+octet-stream", "-H", "Upload-Offset: 0", "--data-binary", "@"+piece, tus); status != 204 || headers.Get("Upload-Expires") != want {
		t.Fatalf("tus PATCH: %d Upload-Expires %q", status, headers.Get("Upload-Expires"))
	}

	admins, err := secure.ReadSecret(references.Admin, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer admins.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	db, err := pgx.Connect(ctx, string(admins.Bytes))
	if err != nil {
		t.Fatal("test administrator")
	}
	defer db.Close(ctx)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `UPDATE upload_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE upload_id=$1`, created.Upload.ID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("move the ticket's end into the past", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	var view custody.UploadView
	if status, _, answer = curl(upload); status != 200 || json.Unmarshal(answer, &view) != nil || view.State != "aborted" || !view.Expired || view.Offset != custody.MinUploadChunk {
		t.Fatalf("an ended ticket: %d %s", status, answer)
	}
	if status, headers, _ = curl("--head", "-H", "Tus-Resumable: 1.0.0", tus); status != 410 || headers.Get("Upload-Expires") != "" {
		t.Fatalf("tus HEAD after the end: %d %v", status, headers)
	}
	send := []string{"-X", "PATCH", "-H", "Idempotency-Key: expiring-piece-2", "-H", "Upload-Offset: 65536", "-H", "X-File-Size: 65536", "-H", "X-Content-SHA256: " + secure.Digest(data[:custody.MinUploadChunk]), "--data-binary", "@" + piece, upload}
	for range 2 {
		if status, _, answer = curl(send...); status != 410 || !strings.Contains(string(answer), `"upload_expired"`) {
			t.Fatalf("a piece after the end: %d %s", status, answer)
		}
	}
	if status, _, answer = curl("-X", "PATCH", "-H", "Tus-Resumable: 1.0.0", "-H", "Content-Type: application/offset+octet-stream", "-H", "Upload-Offset: 65536", "--data-binary", "@"+piece, tus); status != 410 || !strings.Contains(string(answer), `"upload_expired"`) {
		t.Fatalf("a tus piece after the end: %d %s", status, answer)
	}
	if status, _, answer = curl("-X", "POST", "-H", "Idempotency-Key: expiring-complete", upload+"/complete"); status != 410 || !strings.Contains(string(answer), `"upload_expired"`) {
		t.Fatalf("completing after the end: %d %s", status, answer)
	}
}
