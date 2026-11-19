//go:build integration && cmspeer

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNativeAS2DurablePreparation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL references required")
	}
	dir := privateCLIDirectory(t)
	tokenFile := func(name string) (string, string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := secure.WriteToken(path); err != nil {
			t.Fatal(err)
		}
		credential, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer credential.Close()
		return path, secure.Digest(credential.Bytes)
	}
	token, tokenHash := tokenFile("admin.token")
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: tokenHash}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20}
	original := []byte("durable AS2 synthetic private payload\x00\xff\r\n")
	source, _, err := service.Accept(ctx, scope, "synthetic-source", int64(len(original)), secure.Digest(original), bytes.NewReader(original))
	if err != nil {
		t.Fatal(err)
	}
	ssl := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, "openssl", args...)
		command.Dir = dir
		if err := command.Run(); err != nil {
			t.Fatalf("independent OpenSSL %s failed: %v", args[0], err)
		}
	}
	generateAS2PeerCertificate(ssl, "sender", "digitalSignature")
	generateAS2PeerCertificate(ssl, "recipient", "keyEncipherment")
	var request struct {
		delivery.AS2PreparationRequest
		Keys delivery.AS2KeyFiles `json:"key_files"`
	}
	request.AS2PreparationRequest = delivery.AS2PreparationRequest{
		Schema: 1, FileID: source.ID, From: "freightctl-sender", To: "stock-recipient", MediaType: "application/octet-stream",
		Target:       delivery.AS2Target{Address: "127.0.0.1:9443", ServerName: "recipient.example", Path: "/as2/inbox", CASHA256: secure.Digest([]byte("synthetic CA pin"))},
		SignerPin:    secure.Digest(readAS2Fixture(t, filepath.Join(dir, "sender.der"))),
		RecipientPin: secure.Digest(readAS2Fixture(t, filepath.Join(dir, "recipient.der"))),
	}
	request.Keys = delivery.AS2KeyFiles{
		SignerCertificate: filepath.Join(dir, "sender.der"), SignerKey: filepath.Join(dir, "sender.pkcs8"), Recipient: filepath.Join(dir, "recipient.der"),
	}
	saveRequest := func(name string) string {
		t.Helper()
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		input := filepath.Join(dir, name)
		writeProtectedCLIReference(t, input, data)
		return input
	}
	call := func(credential, command string, extra ...string) ([]byte, error) {
		args := []string{"-test.run=^TestAS2CommandProcess$", "--", command,
			"--dsn-file", runtimeRef, "--token-file", credential, "--storage", storage,
			"--tenant", scope.Tenant, "--partner", scope.Partner, "--max-file-bytes", "1048576", "--max-stored-bytes", "16777216"}
		return exec.CommandContext(ctx, os.Args[0], append(args, extra...)...).Output()
	}
	const command = "as2-outbound-prepare"
	prepare := func(input string) (*delivery.AS2PreparationResult, error) {
		body, callErr := call(token, command, "--request-file", input, "--idempotency-key", "prepare-original")
		if callErr != nil {
			return nil, callErr
		}
		var result delivery.AS2PreparationResult
		if err := json.Unmarshal(body, &result); err != nil || result.Preparation == nil ||
			bytes.Contains(body, []byte(dir)) || bytes.Contains(body, []byte("durable AS2 synthetic private payload")) {
			t.Fatal("preparation output leaked private input or lost its typed metadata", err)
		}
		return &result, nil
	}
	input := saveRequest("request.json")
	_, unlock, err := db.CustodyGenerationSlot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, blocked := prepare(input)
	unlock()
	if !as2CLIError(blocked, store.ErrLimit) {
		t.Fatal("preparation proceeded while another custody writer held the shared lock", blocked)
	}
	first, err := prepare(input)
	if err != nil || first.Replayed {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("initial CLI preparation failed: %s", exit.Stderr)
		}
		t.Fatal("initial CLI preparation failed", err)
	}
	record := first.Preparation
	entity := append([]byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n"), original...)
	if _, err = http.ParseTime(record.Date); err != nil || record.MessageID != "<"+record.ID+"@freightctl.invalid>" ||
		record.SignedEntitySHA256 != secure.Digest(entity) || record.DefinitionSHA256 != secure.Digest(record.Definition) {
		t.Fatal("exact source MIME, Message-ID, Date or definition digest changed", err)
	}
	export := func(credential, hash, filename string) ([]byte, error) {
		return call(credential, "as2-outbound-export", "--prepared-id", record.ID, "--definition-hash", hash, "--output", filepath.Join(dir, filename))
	}
	if _, err = export(token, record.DefinitionSHA256, "first.der"); err != nil {
		t.Fatal("committed AS2 export failed", err)
	}
	requireSealedCLIOutput(t, filepath.Join(dir, "first.der"))
	wire := readAS2Fixture(t, filepath.Join(dir, "first.der"))
	if int64(len(wire)) != record.EnvelopeSize || secure.Digest(wire) != record.EnvelopeSHA256 {
		t.Fatal("export did not match the committed ciphertext")
	}
	ssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "first.der", "-recip", "recipient.pem",
		"-inkey", "recipient.key", "-out", "signed.mime")
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "signed.mime", "-nointern",
		"-certfile", "sender.pem", "-CAfile", "sender.pem", "-out", "verified.mime")
	if !bytes.Equal(readAS2Fixture(t, filepath.Join(dir, "verified.mime")), entity) {
		t.Fatal("independent peer recovered different signed MIME")
	}

	request.Keys = delivery.AS2KeyFiles{SignerKey: filepath.Join(dir, "unavailable")}
	replay, err := prepare(saveRequest("replay.json"))
	if err != nil || !replay.Replayed || !bytes.Equal(replay.Preparation.Definition, record.Definition) {
		t.Fatal("fresh CLI failed to recover without signing references", err)
	}
	before, _ := json.Marshal(record)
	after, _ := json.Marshal(replay.Preparation)
	if !bytes.Equal(before, after) {
		t.Fatal("recovery changed the Message-ID, Date, definition or ciphertext")
	}
	if _, err = export(token, record.DefinitionSHA256, "replay.der"); err != nil ||
		!bytes.Equal(wire, readAS2Fixture(t, filepath.Join(dir, "replay.der"))) {
		t.Fatal("recovery did not export the identical sealed bytes", err)
	}
	request.Target.Path = "/different"
	if _, err = prepare(saveRequest("changed.json")); !as2CLIError(err, store.ErrConflict) {
		t.Fatal("changed route did not conflict with the committed meaning", err)
	}
	other, otherHash := tokenFile("other.token")
	if _, err = db.ChangeAccount(ctx, scope, "separate-manager", store.AccountCommand{
		Operation: "create", ID: secure.NewID(), CredentialHash: otherHash,
		Policy: &store.AccountPolicy{Label: "Other manager", Root: "/", Permissions: []string{"read", "deliver", "admin", "connections_manage", "inspect"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, refusal := range []struct {
		credential, hash, filename string
		want                       error
	}{
		{other, record.DefinitionSHA256, "unrelated.der", store.ErrNotFound},
		{token, secure.Digest([]byte("another definition")), "different.der", store.ErrRevision},
	} {
		out, err := export(refusal.credential, refusal.hash, refusal.filename)
		_, statErr := os.Lstat(filepath.Join(dir, refusal.filename))
		if !as2CLIError(err, refusal.want) || len(out) != 0 || !os.IsNotExist(statErr) {
			t.Fatal("refused export revealed success or published bytes", err, statErr)
		}
	}
	snapshot, err := service.Reconcile(ctx, scope)
	if err != nil || !snapshot.Consistent || snapshot.Counts["verified_ciphertext"] != 1 || snapshot.Counts["verified"] != 1 {
		t.Fatal("reconciliation did not observe one tracked AS2 envelope and one source", err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	var events int
	if err = tx.Tx.QueryRow(ctx, "SELECT count(*) FROM events WHERE kind='AS2MessagePrepared'").Scan(&events); err != nil || events != 1 {
		t.Fatal("initial preparation and recovery did not commit exactly one prepared event", events, err)
	}
	if _, err = tx.Append(ctx, "AS2MessagePrepared", secure.NewID(), map[string]string{"test": "missing sealed row"}); err != nil {
		t.Fatal(err)
	}
	var rejected *pgconn.PgError
	if err = tx.Tx.Commit(ctx); !errors.As(err, &rejected) || rejected.Code != "23514" || rejected.Message != "AS2 preparation event requires its matching record" {
		t.Fatal("PostgreSQL accepted an orphan AS2 journal event", err)
	}
	t.Log("independent OpenSSL recovered exact binary MIME from the durable ciphertext")
	t.Log("fresh CLI recovered identical bytes, Message-ID and Date; PostgreSQL and custody each kept one preparation")
}

func readAS2Fixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func as2CLIError(err, want error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && string(exit.Stderr) == want.Error()+"\n"
}
