//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAuditExportSegmentsVerifyWithStockOpenSSL records 20 events and runs
// audit-export-segments three events a segment into a new private
// directory. The independent verifier (Python and stock OpenSSL, with the
// separately kept public key) accepts the directory: every signature, the
// chain of digests, cursors and recounts, recorded order and the final
// completeness. It refuses a changed payload byte, two segments swapped,
// a segment removed from the end (the last remaining one does not say
// complete), an extra file, and another tenant's expected scope. A
// non-empty output directory is refused before anything is read.
func TestAuditExportSegmentsVerifyWithStockOpenSSL(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	token := filepath.Join(dir, "auditor.token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	for i := 0; i < 20; i++ {
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Append(ctx, "SegmentCLIRecorded", secure.NewID(), map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	key, public := filepath.Join(dir, "audit.key"), filepath.Join(dir, "audit.pub")
	if err = secure.GenerateAuditIdentity(key, public); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "segments")
	var printed bytes.Buffer
	if err = runAuditExportSegments(ctx, runtimeRef, token, scope.Tenant, scope.Partner, key, out, 3, 8<<20, &printed); err != nil {
		t.Fatal("audit-export-segments", err)
	}
	var summary struct {
		ExportID string `json:"export_id"`
		Segments int    `json:"segments"`
		Events   int64  `json:"event_count"`
	}
	// 21 events (the enrollment and 20 recorded) and the preparation
	// events of every segment but the last, three a segment.
	if err = json.Unmarshal(printed.Bytes(), &summary); err != nil || summary.Segments < 8 || summary.Events != 21+int64(summary.Segments-1) {
		t.Fatalf("audit-export-segments printed %s (%v)", printed.Bytes(), err)
	}
	verify := func(directory, tenant string) (map[string]any, error) {
		t.Helper()
		raw, err := exec.Command("python3", "-I", "../../scripts/verify-audit-segments.py", "--segments-dir", directory, "--trusted-key", public,
			"--tenant", tenant, "--partner", scope.Partner).Output()
		var result map[string]any
		if json.Unmarshal(raw, &result) != nil {
			t.Fatalf("verifier output %s", raw)
		}
		return result, err
	}
	result, err := verify(out, scope.Tenant)
	if err != nil || result["verified"] != true || int(result["segments"].(float64)) != summary.Segments || int64(result["event_count"].(float64)) != summary.Events {
		t.Fatalf("the stock verifier refused the export: %v %v", result, err)
	}
	// Each refusal works on its own copy of the export.
	variant := func(name string, change func(dir string)) string {
		t.Helper()
		target := filepath.Join(dir, name)
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(out, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(target, e.Name()), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		change(target)
		return target
	}
	segment := func(n int) string { return "audit-segment-00000" + string(rune('0'+n)) + ".json" }
	index := func(dir string) map[string]any {
		var v map[string]any
		data, err := os.ReadFile(filepath.Join(dir, "audit-segments.json"))
		if err != nil || json.Unmarshal(data, &v) != nil {
			t.Fatal("index", err)
		}
		return v
	}
	writeIndex := func(dir string, v map[string]any) {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "audit-segments.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refusals := map[string]string{
		"changed": variant("changed", func(d string) {
			path := filepath.Join(d, segment(2))
			var envelope map[string]any
			data, _ := os.ReadFile(path)
			if json.Unmarshal(data, &envelope) != nil {
				t.Fatal("envelope")
			}
			payload, _ := base64.StdEncoding.DecodeString(envelope["payload_base64"].(string))
			payload = bytes.Replace(payload, []byte("SegmentCLIRecorded"), []byte("SegmentCLIRecordeD"), 1)
			envelope["payload_base64"] = base64.StdEncoding.EncodeToString(payload)
			data, _ = json.Marshal(envelope)
			os.WriteFile(path, data, 0o600)
		}),
		// The index is not signed, so swapping two segments and their
		// index digests must still be caught by the signed chain.
		"swapped": variant("swapped", func(d string) {
			two, _ := os.ReadFile(filepath.Join(d, segment(2)))
			three, _ := os.ReadFile(filepath.Join(d, segment(3)))
			os.WriteFile(filepath.Join(d, segment(2)), three, 0o600)
			os.WriteFile(filepath.Join(d, segment(3)), two, 0o600)
			v := index(d)
			list := v["segments"].([]any)
			a, b := list[1].(map[string]any), list[2].(map[string]any)
			a["payload_sha256"], b["payload_sha256"] = b["payload_sha256"], a["payload_sha256"]
			a["event_count"], b["event_count"] = b["event_count"], a["event_count"]
			writeIndex(d, v)
		}),
		"truncated": variant("truncated", func(d string) {
			v := index(d)
			list := v["segments"].([]any)
			lastEntry := list[len(list)-1].(map[string]any)
			os.Remove(filepath.Join(d, lastEntry["file"].(string)))
			v["segments"] = list[:len(list)-1]
			v["event_count"] = v["event_count"].(float64) - lastEntry["event_count"].(float64)
			writeIndex(d, v)
		}),
		"extra": variant("extra", func(d string) {
			os.WriteFile(filepath.Join(d, "notes.txt"), []byte("not part of the export\n"), 0o600)
		}),
	}
	because := map[string]string{"changed": "OpenSSL verification", "swapped": "another export, place or scope",
		"truncated": "only the last segment may say the export is complete", "extra": "files the index does not list"}
	for name, target := range refusals {
		if result, err := verify(target, scope.Tenant); err == nil || result["verified"] != false || !strings.Contains(result["error"].(string), because[name]) {
			t.Errorf("the verifier did not refuse a %s export for that reason: %v", name, result)
		}
	}
	if result, err := verify(out, secure.NewID()); err == nil || result["verified"] != false || !strings.Contains(result["error"].(string), "scope") {
		t.Errorf("the verifier accepted another tenant's expected scope: %v", result)
	}
	if err = runAuditExportSegments(ctx, runtimeRef, token, scope.Tenant, scope.Partner, key, out, 3, 8<<20, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatal("a non-empty output directory was used", err)
	}
}
