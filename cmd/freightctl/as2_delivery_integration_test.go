//go:build integration && cmspeer

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

type as2HTTPAttempt struct {
	kind, deliveryID string
	original         *store.AS2Preparation
	fence            int64
}

func TestNativeAS2HTTPDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real task-owned PostgreSQL references required")
	}
	dir := privateCLIDirectory(t)
	owner, ownerHash := as2HTTPToken(t, dir, "owner")
	reviewer, reviewerHash := as2HTTPToken(t, dir, "reviewer")
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: ownerHash}
	reviewerScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: reviewerHash}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, owner); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	reviewerID := secure.NewID()
	_, err = db.ChangeAccount(ctx, scope, "add-as2-reviewer", store.AccountCommand{Operation: "create", ID: reviewerID, CredentialHash: reviewerHash,
		Policy: &store.AccountPolicy{Label: "Independent AS2 reviewer", Root: "/", Permissions: []string{"inspect", "workflow_approve"}}})
	if err != nil {
		t.Fatal(err)
	}
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	cust := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20}
	service := &delivery.Service{Custody: cust}
	if _, err = service.ChangeDispatchPolicy(ctx, scope, "as2-independent-policy", delivery.DispatchPolicyChange{Mode: "independent"}); err != nil {
		t.Fatal(err)
	}
	payload := []byte("independent AS2 HTTP binary payload\x00\xff\r\n")
	source, _, err := cust.Accept(ctx, scope, "as2-http-source", int64(len(payload)), secure.Digest(payload), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	entity := append([]byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n"), payload...)
	for _, role := range []struct{ name, usage string }{
		{"sender", "digitalSignature"}, {"recipient", "keyEncipherment"}, {"receipt", "digitalSignature"},
	} {
		generateAS2PeerCertificate(func(args ...string) {
			if err := as2HTTPSOpenSSL(ctx, dir, args...); err != nil {
				t.Fatal(err)
			}
		}, role.name, role.usage)
	}
	const from, to = "freightctl-sender", "independent-peer"
	var selected atomic.Pointer[as2HTTPAttempt]
	var posts atomic.Int32
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		attempt := selected.Load()
		if attempt == nil {
			t.Error("peer received an unselected or unapproved request")
			http.Error(w, "refused", 400)
			return
		}
		if err := receiveAS2HTTPSFixture(r, dir, service, scope, attempt, entity, from, to); err != nil {
			t.Error(err)
			http.Error(w, "refused", 400)
			return
		}
		switch attempt.kind {
		case "lost":
			connection, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error("independent peer could not close the committed reply", err)
				return
			}
			connection.Close()
		case "redirect":
			http.Redirect(w, r, "/forbidden-redirect", http.StatusTemporaryRedirect)
		default:
			contentType, mdn, err := signAS2HTTPSFixture(r.Context(), dir, attempt, to)
			if err != nil {
				t.Error(err)
				http.Error(w, "refused", 400)
				return
			}
			w.Header().Set("AS2-From", to)
			w.Header().Set("AS2-To", from)
			w.Header().Set("AS2-Version", "1.0")
			w.Header().Set("Content-Type", contentType)
			w.Write(mdn)
		}
	}))
	defer peer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})
	caRef := filepath.Join(dir, "https-ca.pem")
	writeProtectedCLIReference(t, caRef, ca)
	receiptRef := filepath.Join(dir, "receipt.der")
	receiptPin := secure.Digest(readAS2Fixture(t, receiptRef))
	requestPath := func(t *testing.T, name string, value any) string {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".json")
		writeProtectedCLIReference(t, path, body)
		return path
	}
	runCLI := func(credential, command string, extra ...string) ([]byte, error) {
		args := []string{"-test.run=^TestAS2CommandProcess$", "--", command, "--dsn-file", runtimeRef,
			"--token-file", credential, "--tenant", scope.Tenant, "--partner", scope.Partner, "--storage", storage,
			"--max-file-bytes", "1048576", "--max-stored-bytes", "16777216"}
		return exec.CommandContext(ctx, os.Args[0], append(args, extra...)...).Output()
	}
	cli := func(t *testing.T, command string, extra ...string) []byte {
		t.Helper()
		raw, err := runCLI(owner, command, extra...)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("%s refused the HTTP fixture: %s", command, exit.Stderr)
		}
		if err != nil {
			t.Fatal(command, err)
		}
		return raw
	}

	for _, kind := range []string{"positive", "trust-retry", "wrong-mic", "warning", "lost", "redirect"} {
		t.Run(kind, func(t *testing.T) {
			start := posts.Load()
			var req struct {
				delivery.AS2PreparationRequest
				Keys delivery.AS2KeyFiles `json:"key_files"`
			}
			req.AS2PreparationRequest = delivery.AS2PreparationRequest{Schema: 1, FileID: source.ID, From: from, To: to, MediaType: "application/octet-stream",
				Target:       delivery.AS2Target{Address: peer.Listener.Addr().String(), ServerName: "127.0.0.1", Path: "/as2/" + kind, CASHA256: secure.Digest(ca)},
				SignerPin:    secure.Digest(readAS2Fixture(t, filepath.Join(dir, "sender.der"))),
				RecipientPin: secure.Digest(readAS2Fixture(t, filepath.Join(dir, "recipient.der"))),
			}
			req.Keys = delivery.AS2KeyFiles{SignerCertificate: filepath.Join(dir, "sender.der"), SignerKey: filepath.Join(dir, "sender.pkcs8"), Recipient: filepath.Join(dir, "recipient.der")}
			var prepared delivery.AS2PreparationResult
			if json.Unmarshal(cli(t, "as2-outbound-prepare", "--request-file", requestPath(t, kind+"-prepare", req), "--idempotency-key", kind+"-prepare"), &prepared) != nil || prepared.Preparation == nil {
				t.Fatal("missing durable preparation")
			}
			record := prepared.Preparation
			draft := delivery.Request{FileID: source.ID, AS2: &delivery.AS2Selection{
				PreparedID: record.ID, PreparationSHA256: record.DefinitionSHA256, CAReference: caRef, ReceiptReference: receiptRef, ReceiptPin: receiptPin,
			}}
			input := requestPath(t, kind+"-draft", draft)
			var created delivery.Result
			if json.Unmarshal(cli(t, "delivery-create", "--request-file", input, "--idempotency-key", kind+"-draft"), &created) != nil || created.Delivery == nil {
				t.Fatal("missing AS2 delivery draft")
			}
			d := created.Delivery
			if kind == "positive" {
				var replay delivery.Result
				if json.Unmarshal(cli(t, "delivery-create", "--request-file", input, "--idempotency-key", kind+"-draft"), &replay) != nil ||
					!replay.Replayed || replay.Delivery == nil || d.ID != replay.Delivery.ID {
					t.Fatal("exact draft key did not recover the existing intent")
				}
				if _, err := runCLI(owner, "delivery-create", "--request-file", input, "--idempotency-key", "duplicate-message"); !as2CLIError(err, store.ErrConflict) {
					t.Fatal("another key minted a second delivery for the same Message-ID", err)
				}
			}
			selectReview := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewerID}
			preview, err := service.PreviewDispatchReview(ctx, scope, selectReview)
			if err != nil || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Schema != 4 ||
				preview.Definition.Effect.AS2 == nil || preview.Definition.Effect.AS2.Message.EnvelopeSHA256 != record.EnvelopeSHA256 {
				t.Fatal("dispatch preview lost the prepared envelope", err)
			}
			proposed, err := service.ProposeDispatchReview(ctx, scope, kind+"-propose", delivery.DispatchProposal{Selection: selectReview, Hash: preview.Hash})
			var review delivery.DispatchReviewResult
			if err != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
				t.Fatal("real database did not accept the exact AS2 review effect", err)
			}
			cli(t, "delivery-approve", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
				"--expected-revision", strconv.FormatInt(d.Revision, 10), "--idempotency-key", kind+"-queue")
			if _, err = runCLI(owner, "delivery-work", "--delivery-id", d.ID); !as2CLIError(err, store.ErrDispatchApproval) ||
				posts.Load() != start {
				t.Fatal("queued AS2 delivery got past independent approval", err)
			}
			if _, err = service.DecideDispatchReview(ctx, reviewerScope, review.Review.ID, "approve", kind+"-approve", delivery.DispatchDecision{
				Hash: review.Review.Hash, Revision: review.Review.Revision,
			}); err != nil {
				t.Fatal("independent reviewer could not approve the exact prepared effect", err)
			}
			fence := int64(1)
			if kind == "trust-retry" {
				if err = os.WriteFile(caRef, []byte("different trust material"), 0600); err != nil {
					t.Fatal(err)
				}
				var waiting store.Delivery
				if json.Unmarshal(cli(t, "delivery-work", "--delivery-id", d.ID), &waiting) != nil ||
					waiting.State != "retry" || waiting.Attempts != 1 || posts.Load() != start {
					t.Fatal("mutated trust material reached the peer or lost retry state")
				}
				if err = os.WriteFile(caRef, ca, 0600); err != nil {
					t.Fatal(err)
				}
				if remaining := time.Until(waiting.NextAt); remaining > 0 {
					timer := time.NewTimer(remaining + 50*time.Millisecond)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				}
				fence = 2
			}
			selected.Store(&as2HTTPAttempt{kind: kind, deliveryID: d.ID, original: record, fence: fence})
			var worked store.Delivery
			if json.Unmarshal(cli(t, "delivery-work", "--delivery-id", d.ID), &worked) != nil ||
				int64(worked.Attempts) != fence || worked.Fence != fence || posts.Load() != start+1 {
				t.Fatal("worker did not consume exactly one fenced AS2 request")
			}
			var observed struct {
				Code string `json:"code"`
				MDN  struct {
					Disposition string `json:"disposition"`
					MIC         string `json:"content_mic_sha256"`
					Durability  string `json:"receiver_durability"`
					Business    string `json:"business_acceptance"`
				} `json:"mdn"`
			}
			if json.Unmarshal(worked.Observation, &observed) != nil {
				t.Fatal("worker did not emit typed receipt evidence")
			}
			wantState, wantCode := "ambiguous", "as2_http_reply_unconfirmed"
			switch kind {
			case "positive", "trust-retry":
				wantState, wantCode = "succeeded", "as2_signed_mdn_observed"
				if observed.MDN.Disposition != "processed" || observed.MDN.MIC != record.SignedEntitySHA256 ||
					observed.MDN.Durability != "unknown" || observed.MDN.Business != "unknown" {
					t.Fatal("signed response overstated the outcome or lost the original MIC")
				}
				output := filepath.Join(dir, kind+"-as2-receipt-export.json")
				cli(t, "delivery-receipt-export", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash, "--expected-revision", strconv.FormatInt(worked.Revision, 10), "--output", output)
				requireSealedCLIOutput(t, output)
				var artifact delivery.PortableReceipt
				if json.Unmarshal(readAS2Fixture(t, output), &artifact) != nil || artifact.Protocol != "as2" || artifact.File != *source ||
					!store.ValidID(artifact.Event) || !bytes.Contains(artifact.Observation, []byte(record.SignedEntitySHA256)) {
					t.Fatal("portable receipt did not bind the exact committed MDN and acceptance")
				}
			case "wrong-mic":
				wantCode = "as2_signed_mdn_unconfirmed"
			case "warning":
				wantCode = "as2_signed_mdn_observed"
				if observed.MDN.Disposition != "processed/warning" || observed.MDN.MIC != "" {
					t.Fatal("signed warning was promoted to a positive receipt")
				}
			}
			if worked.State != wantState || observed.Code != wantCode {
				t.Fatalf("delivery recorded state %q and observation %q", worked.State, observed.Code)
			}
			if _, err = runCLI(reviewer, "delivery-status", "--delivery-id", d.ID); !as2CLIError(err, store.ErrForbidden) {
				t.Fatal("independent review granted exact delivery-read authority", err)
			}
			if _, err = runCLI(owner, "delivery-work", "--delivery-id", d.ID); !as2CLIError(err, store.ErrState) {
				t.Fatal("terminal or ambiguous outcome became resendable", err)
			}
			var recovered store.Delivery
			if json.Unmarshal(cli(t, "delivery-reconcile", "--delivery-id", d.ID), &recovered) != nil || recovered.State != wantState ||
				recovered.Revision != worked.Revision || posts.Load() != start+1 {
				t.Fatal("read-only recovery made another request or changed the disposition")
			}
			if kind == "lost" {
				tx, err := db.Begin(ctx, scope)
				if err != nil {
					t.Fatal(err)
				}
				recovered.State = "succeeded"
				recovered.Revision++
				recovered.Observation = json.RawMessage(`{"code":"remote_file_integrity_observed","reconciled":true}`)
				err = tx.SaveDelivery(ctx, &recovered, worked.Revision)
				tx.Tx.Rollback(ctx)
				var rejected *pgconn.PgError
				if !errors.As(err, &rejected) || rejected.Code != "23514" ||
					rejected.Message != "AS2 success requires a bound positive signed MDN after publication" {
					t.Fatal("PostgreSQL accepted a file-readback claim as an AS2 receipt", err)
				}
			}
		})
	}
}

func as2HTTPToken(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	ref := filepath.Join(dir, name+".token")
	if err := secure.WriteToken(ref); err != nil {
		t.Fatal(err)
	}
	proof, err := secure.ReadSecret(ref, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer proof.Close()
	return ref, secure.Digest(proof.Bytes)
}

func as2HTTPSOpenSSL(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, "openssl", args...)
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("independent OpenSSL %s failed: %w", args[0], err)
	}
	return nil
}

func receiveAS2HTTPSFixture(r *http.Request, dir string, service *delivery.Service, scope store.Scope, attempt *as2HTTPAttempt, entity []byte, from, to string) error {
	original := attempt.original
	d, err := service.Status(r.Context(), scope, attempt.deliveryID)
	if err != nil || d.State != "publishing" || int64(d.Attempts) != attempt.fence || d.Fence != attempt.fence ||
		!bytes.Contains(d.Observation, []byte("as2_post_intent_committed")) {
		return errors.New("AS2 peer saw contact before PostgreSQL committed its fenced POST")
	}
	if r.Method != http.MethodPost || r.ProtoMajor != 1 || r.TLS == nil || r.TLS.Version != secure.TLSConfig().MinVersion ||
		r.URL.Path != "/as2/"+attempt.kind || r.URL.RawQuery != "" ||
		r.Header.Get("AS2-From") != from || r.Header.Get("AS2-To") != to || r.Header.Get("Message-ID") != original.MessageID ||
		r.Header.Get("Date") != original.Date || r.Header.Get("Content-Type") != "application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m" ||
		r.Header.Get("Content-Transfer-Encoding") != "binary" || r.Header.Get("Receipt-Delivery-Option") != "" ||
		r.Header.Get("Disposition-Notification-Options") != "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256" ||
		r.Header.Get("Disposition-Notification-To") == "" || r.ContentLength != original.EnvelopeSize {
		return errors.New("AS2 peer received a different wire contract from the reviewed preparation")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, original.EnvelopeSize+1))
	if err != nil || int64(len(body)) != original.EnvelopeSize || secure.Digest(body) != original.EnvelopeSHA256 {
		return errors.New("AS2 peer packet differs from the exact sealed envelope")
	}
	if err = os.WriteFile(filepath.Join(dir, "http-incoming.der"), body, 0600); err != nil {
		return err
	}
	if err = as2HTTPSOpenSSL(r.Context(), dir, "cms", "-decrypt", "-binary", "-inform", "DER", "-in", "http-incoming.der",
		"-recip", "recipient.pem", "-inkey", "recipient.key", "-out", "http-signed.mime"); err != nil {
		return err
	}
	if err = as2HTTPSOpenSSL(r.Context(), dir, "cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "http-signed.mime",
		"-nointern", "-certfile", "sender.pem", "-CAfile", "sender.pem", "-out", "http-verified.mime"); err != nil {
		return err
	}
	verified, err := os.ReadFile(filepath.Join(dir, "http-verified.mime"))
	if err != nil || !bytes.Equal(verified, entity) || secure.Digest(verified) != original.SignedEntitySHA256 {
		return errors.New("independent OpenSSL did not verify the same original MIME bytes")
	}
	return nil
}

func signAS2HTTPSFixture(ctx context.Context, dir string, attempt *as2HTTPAttempt, to string) (string, []byte, error) {
	disposition := "processed"
	var mic []byte
	switch attempt.kind {
	case "warning":
		disposition = "processed/warning: duplicate-document"
	case "wrong-mic":
		mic = make([]byte, 32)
	default:
		if err := as2HTTPSOpenSSL(ctx, dir, "dgst", "-sha256", "-binary", "-out", "http-mic.bin", "http-verified.mime"); err != nil {
			return "", nil, err
		}
		var err error
		mic, err = os.ReadFile(filepath.Join(dir, "http-mic.bin"))
		if err != nil || len(mic) != 32 {
			return "", nil, errors.New("independent peer could not calculate the new receipt MIC")
		}
	}
	lines := []string{
		`Content-Type: multipart/report; report-type=disposition-notification; boundary="freightctl-http-mdn"`,
		"MIME-Version: 1.0", "", "--freightctl-http-mdn", "Content-Type: text/plain", "", "AS2 fixture peer response.",
		"--freightctl-http-mdn", "Content-Type: message/disposition-notification", "Content-Transfer-Encoding: 7bit", "",
		"Final-Recipient: rfc822; " + to, "Original-Message-ID: " + attempt.original.MessageID,
		"Disposition: automatic-action/MDN-sent-automatically; " + disposition,
	}
	if len(mic) != 0 {
		lines = append(lines, "Received-Content-MIC: "+base64.StdEncoding.EncodeToString(mic)+", sha-256")
	}
	report := strings.Join(append(lines, "", "--freightctl-http-mdn--", ""), "\r\n")
	if err := os.WriteFile(filepath.Join(dir, "http-mdn.mime"), []byte(report), 0600); err != nil {
		return "", nil, err
	}
	if err := as2HTTPSOpenSSL(ctx, dir, "cms", "-sign", "-binary", "-crlfeol", "-in", "http-mdn.mime",
		"-signer", "receipt.pem", "-inkey", "receipt.key", "-md", "sha256", "-outform", "SMIME", "-out", "http-mdn-signed.mime"); err != nil {
		return "", nil, err
	}
	capture, err := os.Open(filepath.Join(dir, "http-mdn-signed.mime"))
	if err != nil {
		return "", nil, err
	}
	defer capture.Close()
	message, err := mail.ReadMessage(capture)
	if err != nil {
		return "", nil, err
	}
	data, err := io.ReadAll(io.LimitReader(message.Body, 128<<10))
	return message.Header.Get("Content-Type"), data, err
}
