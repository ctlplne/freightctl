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
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/as2"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type as2HTTPAttempt struct {
	kind, deliveryID string
	original         *store.AS2Preparation
	fence            int64
	receiptURL       string
}

type as2MCPAuthTransport struct {
	next   http.RoundTripper
	token  *secure.Secret
	origin string
}

func (t as2MCPAuthTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.HasPrefix(request.URL.String(), t.origin+"/") {
		return nil, errors.New("MCP request left the test server")
	}
	copy := request.Clone(request.Context())
	copy.Header = request.Header.Clone()
	copy.Header.Set("Authorization", "Bearer "+string(t.token.Bytes))
	return t.next.RoundTrip(copy)
}

func TestNativeAS2HTTPDelivery(t *testing.T) {
	testNativeAS2HTTPDelivery(t, []string{"positive", "trust-retry", "wrong-mic", "warning", "lost", "redirect", "capture-full",
		"async", "async-warning", "async-error", "async-failure", "contracted-replay", "contracted-replay-lost-twice", "contracted-replay-expired"})
}

func TestNativeAS2BrowserReplay(t *testing.T) {
	testNativeAS2HTTPDelivery(t, []string{"contracted-replay-browser"})
}

func TestNativeAS2OutboundReceiptRollover(t *testing.T) {
	testNativeAS2HTTPDelivery(t, []string{"rollover-successor-sync", "rollover-previous-sync", "rollover-successor-early", "rollover-previous-expired",
		"async-rollover", "contracted-replay-rollover"})
}

func TestNativeAS2EnvelopedDataDelivery(t *testing.T) {
	testNativeAS2HTTPDelivery(t, []string{"enveloped-cbc"})
}

func TestNativeAS2CanonicalNegativeCallback(t *testing.T) {
	testNativeAS2HTTPDelivery(t, []string{"async-canonical-error"})
}

func testNativeAS2HTTPDelivery(t *testing.T, cases []string) {
	t.Helper()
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
	control := httptest.NewTLSServer(api.New(cust, &audit.Service{DB: db}))
	defer control.Close()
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
		{"sender", "digitalSignature"}, {"recipient", "keyEncipherment"}, {"receipt", "digitalSignature"}, {"successor", "digitalSignature"},
	} {
		generateAS2PeerCertificate(func(args ...string) {
			if err := as2HTTPSOpenSSL(ctx, dir, args...); err != nil {
				t.Fatal(err)
			}
		}, role.name, role.usage)
	}
	receiptRef := filepath.Join(dir, "receipt.der")
	receiptDER := readAS2Fixture(t, receiptRef)
	receiptPin := secure.Digest(receiptDER)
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
		if strings.HasPrefix(attempt.kind, "contracted-replay") {
			metadata := attempt.kind + "-content-type"
			capture := attempt.kind + "-receipt.mime"
			dropReply := func() {
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				connection.Close()
			}
			if attempt.fence == 1 {
				contentType, body, err := signAS2HTTPSFixture(r.Context(), dir, attempt, to)
				if err == nil {
					err = os.WriteFile(filepath.Join(dir, metadata), []byte(contentType), 0600)
				}
				if err == nil {
					err = os.WriteFile(filepath.Join(dir, capture), body, 0600)
				}
				if err != nil {
					t.Error(err)
					http.Error(w, "refused", http.StatusInternalServerError)
					return
				}
				dropReply()
				return
			}
			if attempt.kind == "contracted-replay-lost-twice" {
				dropReply()
				return
			}
			contentType, typeErr := os.ReadFile(filepath.Join(dir, metadata))
			body, captureErr := os.ReadFile(filepath.Join(dir, capture))
			if attempt.fence != 2 || typeErr != nil || captureErr != nil {
				t.Error("receiver could not replay its original signed receipt", typeErr, captureErr)
				http.Error(w, "refused", http.StatusInternalServerError)
				return
			}
			w.Header().Set("AS2-From", to)
			w.Header().Set("AS2-To", from)
			w.Header().Set("Content-Type", string(contentType))
			w.Write(body)
			return
		}
		switch attempt.kind {
		case "async", "async-warning", "async-error", "async-canonical-error", "async-failure", "async-rollover":
			w.Header().Set("AS2-From", to)
			w.Header().Set("AS2-To", from)
			w.WriteHeader(http.StatusAccepted)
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
			capture := append([]byte("Content-Type: "+contentType+"\r\n\r\n"), mdn...)
			if err = os.WriteFile(filepath.Join(dir, attempt.kind+"-peer-capture.mime"), capture, 0600); err != nil {
				t.Error(err)
				http.Error(w, "refused", 500)
				return
			}
			if attempt.kind == "positive" {
				if err = refuseAS2ReceiptCommit(r.Context(), db, scope, attempt, to, receiptDER, capture, "", time.Time{}); err != nil {
					t.Error(err)
					http.Error(w, "refused", 500)
					return
				}
				if err = storingElsewhere(r.Context(), db, 5*time.Second); err != nil {
					t.Error(err)
				}
			}
			w.Write(mdn)
		}
	}))
	defer peer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})
	caRef := filepath.Join(dir, "https-ca.pem")
	writeProtectedCLIReference(t, caRef, ca)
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

	verifiedCaptures := 0
	for _, kind := range cases {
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
			if kind == "enveloped-cbc" {
				req.EnvelopeProfile = secure.AS2EnvelopeAES256CBC
			}
			var prepared delivery.AS2PreparationResult
			if json.Unmarshal(cli(t, "as2-outbound-prepare", "--request-file", requestPath(t, kind+"-prepare", req), "--idempotency-key", kind+"-prepare"), &prepared) != nil || prepared.Preparation == nil {
				t.Fatal("missing durable preparation")
			}
			record := prepared.Preparation
			if kind == "enveloped-cbc" {
				changed := req
				changed.EnvelopeProfile = ""
				if _, err := runCLI(owner, "as2-outbound-prepare", "--request-file", requestPath(t, "changed-envelope", changed), "--idempotency-key", kind+"-prepare"); !as2CLIError(err, store.ErrConflict) || posts.Load() != start {
					t.Fatal("an existing preparation acquired a different envelope profile", err)
				}
			}
			draft := delivery.Request{FileID: source.ID, AS2: &delivery.AS2Selection{
				PreparedID: record.ID, PreparationSHA256: record.DefinitionSHA256, CAReference: caRef, ReceiptReference: receiptRef, ReceiptPin: receiptPin,
			}}
			var reservation net.Listener
			var receiptURL string
			if strings.HasPrefix(kind, "async") {
				var err error
				reservation, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer reservation.Close()
				receiptURL = "https://" + reservation.Addr().String() + as2.CallbackPath
				if kind == "async" {
					draft.AS2.ReceiptURL = receiptURL + "?unexpected=route"
					invalid := requestPath(t, "async-invalid-route", draft)
					if _, err = runCLI(owner, "delivery-create", "--request-file", invalid, "--idempotency-key", "async-invalid-route"); !as2CLIError(err, delivery.ErrInput) || posts.Load() != start {
						t.Fatal("invalid callback URL gained delivery or network authority", err)
					}
				}
				draft.AS2.ReceiptURL = receiptURL
				if kind == "async-canonical-error" {
					draft.AS2.ReceiptProfile = as2.CanonicalDispositionProfile
					invalid := draft
					selected := *draft.AS2
					selected.ReceiptURL = ""
					invalid.AS2 = &selected
					if _, err := runCLI(owner, "delivery-create", "--request-file", requestPath(t, "canonical-without-callback", invalid),
						"--idempotency-key", "canonical-without-callback"); !as2CLIError(err, delivery.ErrInput) || posts.Load() != start {
						t.Fatal("canonical receipt profile gained authority without a reviewed callback route", err)
					}
				}
			}
			if strings.HasPrefix(kind, "contracted-replay") {
				until := time.Now().Add(time.Hour)
				if kind == "contracted-replay-expired" {
					until = time.Now().Add(-time.Hour)
				}
				draft.AS2.ReceiverContract = &store.AS2ReceiverContract{
					Schema: 1, DocumentSHA256: secure.Digest([]byte("receiver replays the exact committed AS2 receipt")),
					ReplayUntil: until.UTC().Format(time.RFC3339), Duplicates: "exact-request-replays-committed-mdn",
				}
			}
			if strings.Contains(kind, "rollover") {
				now := time.Now()
				from, until := now.Add(-2*time.Hour), now.Add(time.Hour)
				switch kind {
				case "rollover-successor-early":
					from, until = now.Add(time.Hour), now.Add(2*time.Hour)
				case "rollover-previous-expired", "async-rollover", "rollover-successor-sync":
					until = now.Add(-time.Hour)
				}
				ref := filepath.Join(dir, "successor.der")
				draft.AS2.ReceiptRollover = &delivery.AS2ReceiptRollover{
					SuccessorReference: ref, SuccessorPin: secure.Digest(readAS2Fixture(t, ref)),
					AcceptFrom: from.UTC().Format(time.RFC3339), PreviousVerifyUntil: until.UTC().Format(time.RFC3339),
				}
			}
			input := requestPath(t, kind+"-draft", draft)
			var created delivery.Result
			if json.Unmarshal(cli(t, "delivery-create", "--request-file", input, "--idempotency-key", kind+"-draft"), &created) != nil || created.Delivery == nil {
				t.Fatal("missing AS2 delivery draft")
			}
			d := created.Delivery
			if kind == "enveloped-cbc" {
				tx, err := db.Begin(ctx, scope)
				if err != nil {
					t.Fatal(err)
				}
				var changed delivery.Definition
				if json.Unmarshal(d.Definition, &changed) != nil || changed.AS2 == nil {
					tx.Tx.Rollback(ctx)
					t.Fatal("missing AS2 definition for the profile binding proof")
				}
				changed.AS2.Message.EnvelopeProfile = ""
				wire, err := json.Marshal(changed)
				if err != nil {
					tx.Tx.Rollback(ctx)
					t.Fatal(err)
				}
				forged := *d
				forged.ID, forged.Definition, forged.DefinitionHash = secure.NewID(), wire, secure.Digest(wire)
				err = tx.SaveDelivery(ctx, &forged, 0)
				tx.Tx.Rollback(ctx)
				var refused *pgconn.PgError
				if !errors.As(err, &refused) || refused.Code != "23514" || refused.Message != "invalid exact AS2 delivery definition or authority" {
					t.Fatal("PostgreSQL allowed the delivery to relabel its sealed envelope", err)
				}
			}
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
			if preview.Definition.Effect.AS2.ReceiptURL != receiptURL {
				t.Fatal("the independent review did not bind the exact callback URL")
			}
			if kind == "async-canonical-error" && preview.Definition.Effect.AS2.Profile != "freightctl-as2-https-async-mdn-canonical-crlf-v1" {
				t.Fatal("the independent review did not bind the explicit canonical receipt profile")
			}
			if preview.Definition.Effect.AS2.Message.EnvelopeProfile != req.EnvelopeProfile {
				t.Fatal("dispatch review changed the sealed envelope profile")
			}
			if contract := draft.AS2.ReceiverContract; contract != nil &&
				(preview.Definition.Effect.AS2.ReceiverContract == nil || *preview.Definition.Effect.AS2.ReceiverContract != *contract) {
				t.Fatal("the independent review did not bind the receiver replay contract")
			}
			if rollover := draft.AS2.ReceiptRollover; rollover != nil {
				want := store.AS2ReceiptRollover{SuccessorPin: rollover.SuccessorPin, SuccessorReferenceHash: secure.Digest([]byte(rollover.SuccessorReference)),
					AcceptFrom: rollover.AcceptFrom, PreviousVerifyUntil: rollover.PreviousVerifyUntil}
				got := preview.Definition.Effect.AS2.ReceiptRollover
				if got == nil || *got != want {
					t.Fatal("the independent review did not bind the exact successor pin, reference digest and cutoff")
				}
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
			attempt := &as2HTTPAttempt{kind: kind, deliveryID: d.ID, original: record, fence: fence, receiptURL: receiptURL}
			selected.Store(attempt)
			args := []string{"--delivery-id", d.ID}
			if kind == "capture-full" {
				args = append(args, "--max-stored-bytes", "1")
			}
			var worked store.Delivery
			if kind == "rollover-successor-sync" {
				if err = os.Rename(receiptRef, receiptRef+".predecessor"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Rename(receiptRef+".predecessor", receiptRef) })
			}
			if json.Unmarshal(cli(t, "delivery-work", args...), &worked) != nil ||
				int64(worked.Attempts) != fence || worked.Fence != fence || posts.Load() != start+1 {
				t.Fatal("worker did not consume exactly one fenced AS2 request")
			}
			var observed struct {
				Code             string `json:"code"`
				ReceiverNotAfter string `json:"receiver_certificate_not_after"`
				MDN              struct {
					Disposition string `json:"disposition"`
					MIC         string `json:"content_mic_sha256"`
					Durability  string `json:"receiver_durability"`
					Business    string `json:"business_acceptance"`
					Signer      string `json:"signer_certificate_sha256"`
				} `json:"mdn"`
			}
			if json.Unmarshal(worked.Observation, &observed) != nil {
				t.Fatal("worker did not emit typed receipt evidence")
			}
			wantState, wantCode := "ambiguous", "as2_http_reply_unconfirmed"
			switch kind {
			case "positive", "trust-retry", "rollover-successor-sync", "rollover-previous-sync", "enveloped-cbc":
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
			case "wrong-mic", "rollover-successor-early", "rollover-previous-expired":
				wantCode = "as2_signed_mdn_unconfirmed"
			case "warning":
				wantCode = "as2_signed_mdn_observed"
				if observed.MDN.Disposition != "processed/warning" || observed.MDN.MIC != "" {
					t.Fatal("signed warning was promoted to a positive receipt")
				}
			case "capture-full":
				wantCode = "as2_receipt_retention_unavailable"
			case "async", "async-warning", "async-error", "async-canonical-error", "async-failure", "async-rollover":
				wantCode = "as2_async_receipt_pending"
			}
			if worked.State != wantState || observed.Code != wantCode {
				t.Fatalf("delivery recorded state %q and observation %q", worked.State, observed.Code)
			}
			// A signed receipt on the POST's own reply records when the
			// certificate the AS2 endpoint presented expires, so Attention can
			// warn before deliveries fail on it. Anything else (no verified
			// receipt, or one still to come by callback) records none.
			if observed.Code == "as2_signed_mdn_observed" {
				if want := peer.Certificate().NotAfter.UTC().Format(time.RFC3339); observed.ReceiverNotAfter != want {
					t.Fatalf("receiver certificate expiry %q, want %q", observed.ReceiverNotAfter, want)
				}
			} else if observed.ReceiverNotAfter != "" {
				t.Fatal("a delivery without a synchronous signed receipt recorded a receiver certificate", observed.ReceiverNotAfter)
			}
			if kind == "rollover-previous-expired" {
				capture := readAS2Fixture(t, filepath.Join(dir, kind+"-peer-capture.mime"))
				until, err := time.Parse(time.RFC3339, draft.AS2.ReceiptRollover.PreviousVerifyUntil)
				if err != nil {
					t.Fatal(err)
				}
				if err = refuseAS2ReceiptCommit(ctx, db, scope, attempt, to, receiptDER, capture, secure.Digest(capture), until.Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			exportArgs := []string{"--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
				"--expected-revision", strconv.FormatInt(worked.Revision, 10)}
			rawPath := filepath.Join(dir, kind+"-as2-signed-receipt.mime")
			if wantCode == "as2_signed_mdn_observed" {
				verifiedCaptures++
				// A newly invoked CLI can recover the original proof even
				// while the configured certificate reference is unavailable.
				signerName := as2FixtureReceiptSigner(kind)
				signerRef := filepath.Join(dir, signerName+".der")
				signerPin := secure.Digest(readAS2Fixture(t, signerRef))
				moved := signerRef + ".moved"
				if err = os.Rename(signerRef, moved); err != nil {
					t.Fatal(err)
				}
				raw, exportErr := runCLI(owner, "as2-mdn-export", append(exportArgs, "--output", rawPath)...)
				if err = os.Rename(moved, signerRef); err != nil {
					t.Fatal(err)
				}
				var exported delivery.AS2ReceiptExport
				if exportErr != nil || json.Unmarshal(raw, &exported) != nil ||
					exported.Receipt.Disposition != observed.MDN.Disposition || exported.Capture.CapturedRevision != worked.Revision ||
					exported.Capture.DefinitionHash != d.DefinitionHash || exported.Capture.SignerSHA256 != signerPin || observed.MDN.Signer != signerPin ||
					!store.ValidID(exported.Capture.ObjectID) || !store.ValidID(exported.Capture.TransitionEventID) ||
					bytes.Contains(raw, []byte("AS2 fixture peer response")) {
					t.Fatal("fresh CLI did not recover closed, exact capture evidence", exportErr)
				}
				requireSealedCLIOutput(t, rawPath)
				wire := readAS2Fixture(t, rawPath)
				if !bytes.Equal(wire, readAS2Fixture(t, filepath.Join(dir, kind+"-peer-capture.mime"))) ||
					int64(len(wire)) != exported.Capture.Size || secure.Digest(wire) != exported.Capture.SHA256 {
					t.Fatal("recovered the digest without the original signed receipt bytes")
				}
				if err = as2HTTPSOpenSSL(ctx, dir, "cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", rawPath,
					"-nointern", "-certfile", signerName+".pem", "-CAfile", signerName+".pem", "-out", "recovered-report.mime"); err != nil {
					t.Fatal(err)
				}
				if secure.Digest(readAS2Fixture(t, filepath.Join(dir, "recovered-report.mime"))) != exported.Receipt.ReportSHA256 {
					t.Fatal("independent OpenSSL recovered a different signed report")
				}
				if kind == "positive" {
					refused := filepath.Join(dir, "refused-as2-capture.mime")
					_, err = runCLI(reviewer, "as2-mdn-export", append(exportArgs, "--output", refused)...)
					if !as2CLIError(err, store.ErrForbidden) {
						t.Fatal("receiver detail escaped into the reviewer identity", err)
					}
					_, err = runCLI(owner, "as2-mdn-export", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash, "--expected-revision", "1", "--output", refused)
					if !as2CLIError(err, store.ErrRevision) {
						t.Fatal("a stale revision recovered the signed capture", err)
					}
					if _, err = os.Lstat(refused); !os.IsNotExist(err) {
						t.Fatal("a refused capture export published a file", err)
					}
					object := filepath.Join(storage, custody.Name(scope.Tenant, scope.Partner, exported.Capture.ObjectID))
					quarantine := filepath.Join(dir, "temporarily-unavailable-capture")
					if err = os.Rename(object, quarantine); err != nil {
						t.Fatal(err)
					}
					bad, refusedErr := runCLI(owner, "as2-mdn-export", append(exportArgs, "--output", refused)...)
					if err = os.Rename(quarantine, object); err != nil {
						t.Fatal(err)
					}
					_, statErr := os.Lstat(refused)
					if refusedErr == nil || len(bad) != 0 || !os.IsNotExist(statErr) {
						t.Fatal("export manufactured a missing capture from database digests", refusedErr, statErr)
					}
					checkAS2MDNEstate(t, ctx, as2MDNEstateCase{dir: dir, adminRef: adminRef, runtimeRef: runtimeRef, storage: storage, owner: owner, scope: scope,
						delivery: d, wire: wire, signerName: signerName, signerPin: signerPin, reportSHA256: exported.Receipt.ReportSHA256, runCLI: runCLI})
				}
			} else {
				raw, err := runCLI(owner, "as2-mdn-export", append(exportArgs, "--output", rawPath)...)
				_, statErr := os.Lstat(rawPath)
				if !as2CLIError(err, store.ErrNotFound) || len(raw) != 0 || !os.IsNotExist(statErr) {
					t.Fatal("delivery without a verified retained reply exported a raw capture", err, statErr)
				}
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
				if _, err := runCLI(owner, "delivery-retry", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
					"--expected-revision", strconv.FormatInt(worked.Revision, 10), "--idempotency-key", "uncontracted-retry"); !as2CLIError(err, store.ErrState) || posts.Load() != start+1 {
					t.Fatal("a lost reply without a receiver contract gained resend authority", err)
				}
				proof, err := secure.ReadSecret(owner, 64)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := json.Marshal(delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: worked.Revision})
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, control.URL+"/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+
					"/outbound-deliveries/"+d.ID+"/retry", bytes.NewReader(body))
				if err != nil {
					proof.Close()
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+string(proof.Bytes))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", "uncontracted-https-retry")
				response, err := control.Client().Do(req)
				proof.Close()
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != http.StatusConflict || posts.Load() != start+1 {
					t.Fatal("HTTPS gave an uncontracted ambiguous send replay authority", response.StatusCode)
				}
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
			if kind == "lost" || receiptURL != "" {
				listen := "127.0.0.1:0"
				if reservation != nil {
					listen = reservation.Addr().String()
					if err = reservation.Close(); err != nil {
						t.Fatal(err)
					}
				}
				testNativeAS2Callback(t, ctx, db, dir, runtimeRef, storage, owner, listen, scope, &worked, attempt, from, to, posts.Load, cli)
				verifiedCaptures++
			}
			if strings.HasPrefix(kind, "contracted-replay") {
				command := []string{"--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
					"--expected-revision", strconv.FormatInt(worked.Revision, 10), "--idempotency-key", kind + "-retry"}
				if kind == "contracted-replay-expired" {
					if _, err := runCLI(owner, "delivery-retry", command...); !as2CLIError(err, store.ErrState) || posts.Load() != start+1 {
						t.Fatal("the expired receiver contract gained resend authority", err)
					}
					return
				}
				var queued delivery.Result
				if kind == "contracted-replay-browser" {
					certificate := filepath.Join(dir, "control-certificate.pem")
					if err := os.WriteFile(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw}), 0600); err != nil {
						t.Fatal(err)
					}
					root, err := filepath.Abs("../..")
					if err != nil {
						t.Fatal(err)
					}
					output := filepath.Join(dir, "as2-retry-browser-result.json")
					config := requestPath(t, "as2-retry-browser-config", map[string]any{
						"root": root, "url": control.URL, "certificate": certificate, "token": owner,
						"tenant": scope.Tenant, "partner": scope.Partner, "delivery_id": d.ID,
						"definition_hash": d.DefinitionHash, "expected_revision": worked.Revision,
						"private_directory": dir, "output": output,
					})
					browser := exec.CommandContext(ctx, "node", filepath.Join(root, "scripts/as2-retry-browser.mjs"), config)
					browser.Dir = root
					if trace, err := browser.CombinedOutput(); err != nil {
						t.Fatalf("native browser did not recover the AS2 retry decision: %v\n%s", err, trace)
					}
					var result struct {
						State                   string `json:"state"`
						DeliveryID              string `json:"delivery_id"`
						Revision                int64  `json:"revision"`
						RequestKey              string `json:"request_key"`
						LostReplyRecovered      bool   `json:"lost_reply_recovered"`
						AccessibilityViolations int    `json:"accessibility_violations"`
						ExternalEgress          int    `json:"external_egress"`
						PageErrors              int    `json:"page_errors"`
					}
					wire, err := os.ReadFile(output)
					if err != nil || json.Unmarshal(wire, &result) != nil || result.State != "passed" || result.DeliveryID != d.ID ||
						result.Revision != worked.Revision+1 || !result.LostReplyRecovered || result.AccessibilityViolations != 0 || result.ExternalEgress != 0 || result.PageErrors != 0 || posts.Load() != start+1 {
						t.Fatalf("browser result did not bind the exact replay without contact: %v %s", err, wire)
					}
					command[len(command)-1] = result.RequestKey
					queued.Delivery, err = service.Status(ctx, scope, d.ID)
					if err != nil || queued.Delivery.State != "retry" {
						t.Fatal("browser failed to queue the exact delivery", err)
					}
				} else if kind == "contracted-replay" {
					proof, err := secure.ReadSecret(owner, 64)
					if err != nil {
						t.Fatal(err)
					}
					defer proof.Close()
					httpClient := *control.Client()
					httpClient.Timeout = 15 * time.Second
					httpClient.Transport = as2MCPAuthTransport{next: httpClient.Transport, token: proof, origin: control.URL}
					httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
					agent := mcp.NewClient(&mcp.Implementation{Name: "freightctl-as2-recovery-test", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
					endpoint := control.URL + "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
					session, err := agent.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint + "/mcp", HTTPClient: &httpClient, MaxRetries: -1},
						&mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
					if err != nil {
						t.Fatal(err)
					}
					defer session.Close()
					result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.retry_outbound_delivery", Arguments: map[string]any{
						"delivery_id": d.ID, "definition_hash": d.DefinitionHash, "expected_revision": worked.Revision, "request_key": kind + "-retry",
					}})
					if err != nil || result == nil || result.IsError {
						t.Fatalf("stock MCP client could not queue contracted AS2 replay: %+v %v", result, err)
					}
					wire, _ := json.Marshal(result.StructuredContent)
					var changed struct {
						ID       string `json:"id"`
						State    string `json:"state"`
						Revision int64  `json:"revision"`
						Replayed bool   `json:"replayed"`
					}
					if json.Unmarshal(wire, &changed) != nil || changed.ID != d.ID || changed.State != "retry" || changed.Revision != worked.Revision+1 || changed.Replayed ||
						bytes.Contains(wire, []byte(dir)) || bytes.Contains(wire, []byte(`"definition"`)) || posts.Load() != start+1 {
						t.Fatalf("MCP changed or disclosed the wrong AS2 delivery: %s", wire)
					}
					body, _ := json.Marshal(delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: worked.Revision})
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/outbound-deliveries/"+d.ID+"/retry", bytes.NewReader(body))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Authorization", "Bearer "+string(proof.Bytes))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Idempotency-Key", kind+"-retry")
					response, err := control.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					wire, err = io.ReadAll(io.LimitReader(response.Body, 4096))
					response.Body.Close()
					if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(wire, &changed) != nil || !changed.Replayed ||
						changed.ID != d.ID || changed.Revision != worked.Revision+1 || posts.Load() != start+1 {
						t.Fatalf("HTTPS did not recover the MCP retry command: %d %s %v", response.StatusCode, wire, err)
					}
					queued.Delivery, err = service.Status(ctx, scope, d.ID)
					if err != nil {
						t.Fatal(err)
					}
				} else if json.Unmarshal(cli(t, "delivery-retry", command...), &queued) != nil || queued.Delivery == nil || queued.Replayed ||
					queued.Delivery.ID != d.ID || queued.Delivery.DefinitionHash != d.DefinitionHash || posts.Load() != start+1 {
					t.Fatal("replay command did not preserve the exact reviewed intent or sent before the worker lease")
				}
				var repeated delivery.Result
				if json.Unmarshal(cli(t, "delivery-retry", command...), &repeated) != nil || !repeated.Replayed ||
					repeated.Delivery == nil || repeated.Delivery.Revision != queued.Delivery.Revision || posts.Load() != start+1 {
					t.Fatal("exact operator command did not recover the original replay authorization")
				}
				next := *attempt
				next.fence = 2
				selected.Store(&next)
				if kind == "contracted-replay-rollover" {
					if err = os.Rename(receiptRef, receiptRef+".predecessor"); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Rename(receiptRef+".predecessor", receiptRef) })
				}
				var settled store.Delivery
				if json.Unmarshal(cli(t, "delivery-work", "--delivery-id", d.ID), &settled) != nil ||
					settled.Fence != 2 || posts.Load() != start+2 || settled.DefinitionHash != d.DefinitionHash {
					t.Fatal("contracted retry did not use one new fenced POST")
				}
				if kind == "contracted-replay-lost-twice" {
					if settled.State != "ambiguous" {
						t.Fatalf("second lost reply produced state %q", settled.State)
					}
					if _, err := runCLI(owner, "delivery-retry", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
						"--expected-revision", strconv.FormatInt(settled.Revision, 10), "--idempotency-key", "forbidden-third-post"); !as2CLIError(err, store.ErrState) || posts.Load() != start+2 {
						t.Fatal("a second lost reply enabled a third POST", err)
					}
					tx, err := db.Begin(ctx, scope)
					if err != nil {
						t.Fatal(err)
					}
					defer tx.Tx.Rollback(ctx)
					forged := settled
					forged.Revision++
					forged.State = "retry"
					forged.Observation = json.RawMessage(`{"code":"as2_contracted_replay_queued"}`)
					err = tx.SaveDelivery(ctx, &forged, settled.Revision)
					var refused *pgconn.PgError
					if !errors.As(err, &refused) || refused.Code != "23514" || refused.Message != "invalid delivery state or fence" {
						t.Fatal("PostgreSQL accepted a second replay authorization", err)
					}
					return
				}
				if settled.State != "succeeded" {
					t.Fatalf("exact signed receipt did not settle the retry: %s", settled.State)
				}
				output := filepath.Join(dir, "contracted-original-capture.mime")
				cli(t, "as2-mdn-export", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
					"--expected-revision", strconv.FormatInt(settled.Revision, 10), "--output", output)
				contentType := readAS2Fixture(t, filepath.Join(dir, kind+"-content-type"))
				original := readAS2Fixture(t, filepath.Join(dir, kind+"-receipt.mime"))
				capture, err := as2.CaptureMDN(string(contentType), original)
				if err != nil || !bytes.Equal(capture, readAS2Fixture(t, output)) {
					t.Fatal("settled delivery recorded a different receipt from the first contact", err)
				}
				verifiedCaptures++
			}
		})
	}
	report, err := cust.Reconcile(ctx, scope)
	if err != nil || !report.Consistent || report.Counts["verified_receipt"] != verifiedCaptures {
		t.Fatal("reconciliation did not find exactly the verified receipt captures", err)
	}
	// Across every case: each delivery whose receiver signed an MDN files
	// it with the estate, only succeeded ones file a receipt, and an MDN
	// whose delivery never succeeded is filed on its own.
	archive := filepath.Join(dir, "as2-estate-all.tar")
	printed, err := runCLI(owner, "estate-receipts-export", "--output", archive)
	var filed estateReceiptsReceipt
	if err != nil || json.Unmarshal(printed, &filed) != nil || filed.Next != "" || filed.Skipped != 0 {
		t.Fatalf("estate-receipts-export across every case: %v %s", err, printed)
	}
	manifest := as2EstateManifest(t, archive)
	members := map[string]bool{}
	for _, m := range manifest.Members {
		members[m.Name] = true
	}
	page, err := service.Deliveries(ctx, scope, "", 100)
	if err != nil || page.Next != "" {
		t.Fatal(err)
	}
	alone := 0
	for _, listed := range page.Deliveries {
		current, err := service.Status(ctx, scope, listed.ID)
		if err != nil {
			t.Fatal(err)
		}
		var observed struct {
			Code string `json:"code"`
		}
		signedMDN := json.Unmarshal(current.Observation, &observed) == nil && observed.Code == "as2_signed_mdn_observed"
		hasMDN, hasReceipt := members["as2-mdns/"+listed.ID+".mime"], members["delivery-receipts/"+listed.ID+".json"]
		if hasMDN != signedMDN || hasReceipt != (listed.State == "succeeded") {
			t.Fatalf("delivery %s (%s, %s): MDN filed %t, receipt filed %t", listed.ID, listed.State, observed.Code, hasMDN, hasReceipt)
		}
		if hasMDN && !hasReceipt {
			alone++
		}
	}
	if filed.Kinds["as2_mdn"] < 1 || filed.Members != len(manifest.Members) || (slices.Contains(cases, "warning") && alone == 0) {
		t.Fatalf("estate across every case: %+v, %d MDNs without a receipt", filed, alone)
	}
	t.Logf("estate-receipts-export filed %d receipts and %d signed AS2 MDNs (%d without a receipt)", filed.Kinds["delivery_receipt"], filed.Kinds["as2_mdn"], alone)
}

// as2MDNEstateCase is one succeeded AS2 delivery whose receiver signed a
// positive MDN, with what as2-mdn-export said about it.
type as2MDNEstateCase struct {
	dir, adminRef, runtimeRef, storage, owner string
	scope                                     store.Scope
	delivery                                  *store.Delivery
	wire                                      []byte
	signerName, signerPin, reportSHA256       string
	runCLI                                    func(credential, command string, extra ...string) ([]byte, error)
}

func as2EstateManifest(t *testing.T, archive string) portability.EstateManifest {
	t.Helper()
	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report, err := portability.VerifyEstate(f)
	if err != nil {
		t.Fatal("estate archive", err)
	}
	return report.Manifest
}

// checkAS2MDNEstate files the delivery's signed MDN with the estate:
// estate-receipts-export with the custody storage writes it beside the
// delivery's receipt, byte-equal to as2-mdn-export; stock tar takes it out
// and stock OpenSSL verifies it with the receiver's certificate, recovering
// the same signed report; without the storage it is named as left out;
// and estate-restore keeps both in another workspace.
func checkAS2MDNEstate(t *testing.T, ctx context.Context, c as2MDNEstateCase) {
	t.Helper()
	d := c.delivery
	archive := filepath.Join(c.dir, "as2-estate-receipts.tar")
	printed, err := c.runCLI(c.owner, "estate-receipts-export", "--output", archive)
	var filed estateReceiptsReceipt
	if err != nil || json.Unmarshal(printed, &filed) != nil || filed.Kinds["as2_mdn"] != 1 || filed.Kinds["delivery_receipt"] != 1 || filed.Members != 2 || filed.Skipped != 0 {
		t.Fatalf("estate-receipts-export with the custody storage: %v %s", err, printed)
	}
	member, err := exec.CommandContext(ctx, "tar", "-xOf", archive, "as2-mdns/"+d.ID+".mime").Output()
	if err != nil || !bytes.Equal(member, c.wire) {
		t.Fatal("the estate's MDN is not the signed receipt as2-mdn-export writes", err)
	}
	if err = os.WriteFile(filepath.Join(c.dir, "estate-mdn.mime"), member, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = as2HTTPSOpenSSL(ctx, c.dir, "cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "estate-mdn.mime",
		"-nointern", "-certfile", c.signerName+".pem", "-CAfile", c.signerName+".pem", "-out", "estate-report.mime"); err != nil {
		t.Fatal("stock OpenSSL could not verify the estate's MDN", err)
	}
	if secure.Digest(readAS2Fixture(t, filepath.Join(c.dir, "estate-report.mime"))) != c.reportSHA256 {
		t.Fatal("the estate's MDN carries a different signed report")
	}
	manifest := as2EstateManifest(t, archive)
	var source estateMDNSource
	if len(manifest.Members) != 2 || manifest.Members[1].Name != "as2-mdns/"+d.ID+".mime" || json.Unmarshal(manifest.Members[1].Source, &source) != nil ||
		source.ID != d.ID || source.Hash != d.DefinitionHash || source.Signer != c.signerPin || source.Report != c.reportSHA256 || source.Disposition == "" {
		t.Fatalf("the MDN member's source %+v", manifest.Members)
	}
	// Without the custody storage the MDN is named as left out.
	bare := filepath.Join(c.dir, "as2-estate-receipts-bare.tar")
	if err = runEstateReceiptsExport(ctx, c.runtimeRef, c.owner, c.scope.Tenant, c.scope.Partner, bare, "", "", false, 1000, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	unfiled := as2EstateManifest(t, bare)
	if len(unfiled.Members) != 1 || unfiled.Members[0].Kind != "delivery_receipt" ||
		!slices.Equal(unfiled.Skipped, []portability.EstateSkip{{Kind: "as2_mdn", ID: d.ID, Reason: "no_storage"}}) {
		t.Fatalf("without the storage: %+v %+v", unfiled.Members, unfiled.Skipped)
	}
	// In another workspace both are kept as evidence and nothing is made.
	destinationToken, destinationHash := as2HTTPToken(t, c.dir, "estate-destination")
	destination := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: destinationHash}
	if err = store.Provision(ctx, c.adminRef, destination.Tenant, destination.Partner, destinationToken); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(estateBindings{Schema: 1, Estate: filed.SHA256, Members: map[string]map[string]json.RawMessage{}, References: map[string]workflow.Reference{}})
	if err != nil {
		t.Fatal(err)
	}
	bindings := filepath.Join(c.dir, "as2-estate-bindings.json")
	if err = os.WriteFile(bindings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = runEstateRestore([]string{"-tenant", destination.Tenant, "-partner", destination.Partner, "-token-file", destinationToken, "-dsn-file", c.runtimeRef,
		"-storage", c.storage, "-input", archive, "-bindings-file", bindings}, &out)
	var report estateRestoreReport
	if err != nil || json.Unmarshal(out.Bytes(), &report) != nil || report.Counts["kept"] != 2 || len(report.Counts) != 1 {
		t.Fatalf("estate-restore of the receipt and MDN: %v %s", err, out.Bytes())
	}
	for _, m := range report.Members {
		if m.Outcome != "kept" || m.Destination != nil || (m.Kind != "delivery_receipt" && m.Kind != "as2_mdn") {
			t.Fatalf("restored member %+v", m)
		}
	}
}

func testNativeAS2Callback(t *testing.T, ctx context.Context, db *store.Store, dir, runtimeRef, storage, credential, listen string, scope store.Scope,
	d *store.Delivery, attempt *as2HTTPAttempt, from, to string, posts func() int32, cli func(*testing.T, string, ...string) []byte) {
	t.Helper()
	if err := as2HTTPSOpenSSL(ctx, dir, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
		"-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "callback.key", "-out", "callback.pem"); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "callback.pem")
	args := []string{"-test.run=^TestAS2CommandProcess$", "--", "serve-as2-mdn", "--listen", listen,
		"--dsn-file", runtimeRef, "--token-file", credential, "--tenant", scope.Tenant, "--partner", scope.Partner,
		"--delivery-id", d.ID, "--definition-hash", d.DefinitionHash, "--cert", cert, "--key", filepath.Join(dir, "callback.key"),
		"--storage", storage, "--max-file-bytes", "1048576", "--max-stored-bytes", "16777216"}
	server, stop := startAS2NativeReceiver(t, ctx, args)
	before := posts()
	date := time.Now().UTC().Format(http.TimeFormat)
	send := func(contentType string, wire []byte, change func(http.Header), status int) {
		t.Helper()
		headers := http.Header{
			"As2-From": {to}, "As2-To": {from}, "As2-Version": {"1.0"}, "Mime-Version": {"1.0"},
			"Message-Id": {"<late-receipt@stock.example>"}, "Date": {date}, "Content-Type": {contentType},
			"Content-Length": {strconv.Itoa(len(wire))}, "Connection": {"close"},
		}
		if change != nil {
			change(headers)
		}
		response, data, err := as2OpenSSLTLS(ctx, server, cert, "/as2/mdn", headers, wire)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != status || (status == http.StatusNoContent && len(data) != 0) {
			t.Fatalf("AS2 callback status %d, want %d", response.StatusCode, status)
		}
	}
	bad := *attempt
	bad.kind = "wrong-mic"
	contentType, wire, err := signAS2HTTPSFixture(ctx, dir, &bad, to)
	if err != nil {
		t.Fatal(err)
	}
	send(contentType, wire, nil, http.StatusUnprocessableEntity)
	if attempt.kind == "async-error" || attempt.kind == "async-canonical-error" {
		bad.kind = "negative-wrong-mic"
		contentType, wire, err = signAS2HTTPSFixture(ctx, dir, &bad, to)
		if err != nil {
			t.Fatal(err)
		}
		send(contentType, wire, nil, http.StatusUnprocessableEntity)
	}
	bad.kind = "wrong-signer"
	contentType, wire, err = signAS2HTTPSFixture(ctx, dir, &bad, to)
	if err != nil {
		t.Fatal(err)
	}
	send(contentType, wire, nil, http.StatusUnprocessableEntity)
	wrongOriginal := *attempt.original
	wrongOriginal.MessageID = "<different-original@stock.example>"
	bad.original, bad.kind = &wrongOriginal, "lost"
	contentType, wire, err = signAS2HTTPSFixture(ctx, dir, &bad, to)
	if err != nil {
		t.Fatal(err)
	}
	send(contentType, wire, nil, http.StatusUnprocessableEntity)
	contentType, wire, err = signAS2HTTPSFixture(ctx, dir, attempt, to)
	if err != nil {
		t.Fatal(err)
	}
	capture := append([]byte("Content-Type: "+contentType+"\r\n\r\n"), wire...)
	if attempt.kind == "async-rollover" {
		old := *attempt
		old.kind = "positive"
		oldType, oldWire, err := signAS2HTTPSFixture(ctx, dir, &old, to)
		if err != nil {
			t.Fatal(err)
		}
		send(oldType, oldWire, nil, http.StatusUnprocessableEntity)
	}
	signerName := as2FixtureReceiptSigner(attempt.kind)
	signerFile := filepath.Join(dir, signerName+".der")
	wantState, wantDisposition, wantMIC, wantError := "succeeded", "processed", "matched", ""
	switch attempt.kind {
	case "async-warning":
		wantState, wantDisposition = "ambiguous", "processed/warning"
	case "async-error", "async-canonical-error":
		wantState, wantDisposition, wantMIC, wantError = "ambiguous", "processed/error", "absent", "decryption-failed"
	case "async-failure":
		wantState, wantDisposition, wantMIC = "ambiguous", "failed", "absent"
	}
	if err = refuseAS2ReceiptCommit(ctx, db, scope, attempt, to, readAS2Fixture(t, signerFile), capture, secure.Digest(capture), time.Time{}); err != nil {
		t.Fatal(err)
	}
	send(contentType, wire, func(h http.Header) { h.Set("AS2-From", "other-peer") }, http.StatusForbidden)
	send(contentType, wire, func(h http.Header) { h.Add("Message-ID", "<another-receipt@stock.example>") }, http.StatusBadRequest)
	send(contentType, bytes.Repeat([]byte("x"), 1+as2.MaxSignedMDN), nil, http.StatusRequestEntityTooLarge)
	send(contentType, wire, nil, http.StatusNoContent)
	stop()
	moved := signerFile + ".moved"
	if err = os.Rename(signerFile, moved); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(moved, signerFile) })
	server, stop = startAS2NativeReceiver(t, ctx, args)
	defer stop()
	send(contentType, wire, nil, http.StatusNoContent)
	send(contentType, wire, func(h http.Header) { h.Set("Date", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)) }, http.StatusNoContent)
	send(contentType, wire, func(h http.Header) { h.Set("Message-ID", "<different-receipt@stock.example>") }, http.StatusConflict)
	send(contentType, wire, func(h http.Header) { h.Set("AS2-Version", "1.1") }, http.StatusConflict)
	if wantState == "ambiguous" {
		positive := *attempt
		positive.kind = "positive"
		newType, newBody, err := signAS2HTTPSFixture(ctx, dir, &positive, to)
		if err != nil {
			t.Fatal(err)
		}
		send(newType, newBody, func(h http.Header) { h.Set("Message-ID", "<different-receipt@stock.example>") }, http.StatusConflict)
	}
	var resolved store.Delivery
	if json.Unmarshal(cli(t, "delivery-status", "--delivery-id", d.ID), &resolved) != nil ||
		resolved.State != wantState || resolved.Fence != d.Fence || resolved.Revision != d.Revision+1 || posts() != before {
		t.Fatal("callback did not record exactly the original delivery outcome without a resend")
	}
	raw := filepath.Join(dir, attempt.kind+"-callback-capture.mime")
	var exported delivery.AS2ReceiptExport
	output := cli(t, "as2-mdn-export", "--delivery-id", d.ID, "--definition-hash", d.DefinitionHash,
		"--expected-revision", strconv.FormatInt(resolved.Revision, 10), "--output", raw)
	if json.Unmarshal(output, &exported) != nil || exported.Capture.CapturedRevision != resolved.Revision ||
		exported.Capture.SignerSHA256 != secure.Digest(readAS2Fixture(t, moved)) ||
		exported.Capture.Fence != resolved.Fence || !bytes.Equal(readAS2Fixture(t, raw), capture) ||
		exported.Receipt.Disposition != wantDisposition || exported.Receipt.ContentMICStatus != wantMIC ||
		exported.Receipt.ErrorCode != wantError || exported.Receipt.BusinessAcceptance != "unknown" || exported.Receipt.ReceiverDurability != "unknown" {
		t.Fatal("callback export failed to recover the original signed capture")
	}
	report := filepath.Join(dir, attempt.kind+"-callback-report.mime")
	verifyArgs := []string{"cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", raw,
		"-nointern", "-certfile", signerName + ".pem", "-CAfile", signerName + ".pem", "-out", report}
	if attempt.kind == "async-canonical-error" {
		verifyArgs = append(verifyArgs[:2], verifyArgs[3:]...)
	}
	if err = as2HTTPSOpenSSL(ctx, dir, verifyArgs...); err != nil {
		t.Fatal(err)
	}
	if secure.Digest(readAS2Fixture(t, report)) != exported.Receipt.ReportSHA256 {
		t.Fatal("independent OpenSSL recovered a different signed callback report")
	}
	var observed store.Delivery
	if json.Unmarshal(cli(t, "delivery-reconcile", "--delivery-id", d.ID), &observed) != nil ||
		observed.State != wantState || observed.Revision != resolved.Revision || observed.Fence != d.Fence || posts() != before {
		t.Fatal("reconciliation changed a signed callback outcome or resent the file")
	}
	if err = os.Rename(moved, signerFile); err != nil {
		t.Fatal(err)
	}
	t.Logf("a separate stock OpenSSL POST retained the exact signed %s callback across restart with delivery %s", wantDisposition, wantState)
}

// A real signed receipt cannot settle a delivery without a capture. A
// historical verification time cannot authorize a fresh expired capture.
func refuseAS2ReceiptCommit(ctx context.Context, db *store.Store, scope store.Scope, attempt *as2HTTPAttempt, recipient string, signer, capture []byte, callbackHash string, backdate time.Time) error {
	p := attempt.original
	expectation := as2.ExpectedMDN{Schema: 1, OriginalMessageID: p.MessageID, FinalRecipient: recipient,
		ContentMIC: p.SignedEntitySHA256, SignerPin: secure.Digest(signer)}
	profile := as2.DispositionProfile
	if attempt.kind == "async-canonical-error" {
		profile = as2.CanonicalDispositionProfile
	}
	proof, err := as2.VerifyMDNCapture(profile, expectation, capture, signer, time.Now())
	if err != nil {
		return err
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer tx.Tx.Rollback(ctx)
	d, err := tx.Delivery(ctx, attempt.deliveryID, true)
	if err != nil {
		return err
	}
	d.State, d.LeaseOwner, d.LeaseUntil = "ambiguous", "", nil
	if proof.Disposition == "processed" {
		d.State = "succeeded"
	}
	d.Revision++
	observed := map[string]any{"code": "as2_signed_mdn_observed",
		"prepared_id": p.ID, "envelope_sha256": p.EnvelopeSHA256, "mdn": proof}
	if callbackHash != "" {
		observed["callback_request_sha256"] = callbackHash
	}
	d.Observation, err = json.Marshal(observed)
	if err != nil {
		return err
	}
	if err = tx.SaveDelivery(ctx, d, d.Revision-1); err != nil {
		return err
	}
	var rejected *pgconn.PgError
	if !backdate.IsZero() {
		err = tx.SaveAS2ReceiptCapture(ctx, &store.AS2ReceiptCapture{
			DeliveryID: d.ID, CapturedRevision: d.Revision, Fence: d.Fence, DefinitionHash: d.DefinitionHash,
			ObjectID: secure.NewID(), Size: int64(len(capture)), SHA256: secure.Digest(capture), SignerSHA256: proof.SignerSHA256, VerifiedAt: backdate,
		}, signer)
		if !errors.As(err, &rejected) || rejected.Code != "23514" || rejected.Message != "AS2 capture must match the exact signed receipt transition and event" {
			return fmt.Errorf("PostgreSQL allowed a new receipt capture to backdate the predecessor cutoff: %v", err)
		}
		return nil
	}
	if err = tx.Tx.Commit(ctx); !errors.As(err, &rejected) || rejected.Code != "23514" ||
		rejected.Message != "AS2 signed receipt transition requires retained capture" {
		return fmt.Errorf("PostgreSQL allowed a signed receipt transition to commit without a capture: %v", err)
	}
	return nil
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
	options := r.Header.Values("Receipt-Delivery-Option")
	if (attempt.receiptURL == "" && len(options) != 0) ||
		(attempt.receiptURL != "" && (len(options) != 1 || options[0] != attempt.receiptURL)) {
		return errors.New("AS2 peer observed a different receipt route from the reviewed delivery")
	}
	contentType := "application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m"
	if attempt.kind == "enveloped-cbc" {
		contentType = "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m"
	}
	if r.Method != http.MethodPost || r.ProtoMajor != 1 || r.TLS == nil || r.TLS.Version != secure.TLSConfig().MinVersion ||
		r.URL.Path != "/as2/"+attempt.kind || r.URL.RawQuery != "" ||
		r.Header.Get("AS2-From") != from || r.Header.Get("AS2-To") != to || r.Header.Get("Message-ID") != original.MessageID ||
		r.Header.Get("Date") != original.Date || r.Header.Get("Content-Type") != contentType ||
		r.Header.Get("Content-Transfer-Encoding") != "binary" ||
		r.Header.Get("Disposition-Notification-Options") != "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256" ||
		r.Header.Get("Disposition-Notification-To") == "" || r.ContentLength != original.EnvelopeSize || !validOutboundTraceparent(r) {
		return errors.New("AS2 peer received a different wire contract from the reviewed preparation")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, original.EnvelopeSize+1))
	if err != nil || int64(len(body)) != original.EnvelopeSize || secure.Digest(body) != original.EnvelopeSHA256 {
		return errors.New("AS2 peer packet differs from the exact sealed envelope")
	}
	if err = os.WriteFile(filepath.Join(dir, "http-incoming.der"), body, 0600); err != nil {
		return err
	}
	if attempt.kind == "enveloped-cbc" {
		if err = as2HTTPSOpenSSL(r.Context(), dir, "cms", "-cmsout", "-print", "-inform", "DER", "-in", "http-incoming.der", "-out", "http-cms-inspect.txt"); err != nil {
			return err
		}
		structure, err := os.ReadFile(filepath.Join(dir, "http-cms-inspect.txt"))
		if err != nil || !bytes.Contains(structure, []byte("1.2.840.113549.1.7.3")) ||
			!bytes.Contains(structure, []byte("2.16.840.1.101.3.4.1.42")) || !bytes.Contains(structure, []byte("1.2.840.113549.1.1.7")) {
			return errors.New("stock OpenSSL did not identify CMS EnvelopedData, AES-256-CBC and RSA-OAEP")
		}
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

func as2FixtureReceiptSigner(kind string) string {
	switch kind {
	case "wrong-signer":
		return "sender"
	case "rollover-successor-sync", "rollover-successor-early", "async-rollover", "contracted-replay-rollover":
		return "successor"
	default:
		return "receipt"
	}
}

func signAS2HTTPSFixture(ctx context.Context, dir string, attempt *as2HTTPAttempt, to string) (string, []byte, error) {
	disposition := "processed"
	var mic []byte
	switch attempt.kind {
	case "warning":
		disposition = "processed/warning: duplicate-document"
	case "async-error", "async-canonical-error":
		disposition = "processed/error: decryption-failed"
	case "async-failure":
		disposition = "failed/failure: unsupported format"
	case "wrong-mic", "negative-wrong-mic":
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
	if attempt.kind == "async-warning" {
		disposition = "processed/warning: duplicate-document"
	}
	if attempt.kind == "negative-wrong-mic" {
		disposition = "processed/error: decryption-failed"
	}
	human := "AS2 fixture peer response."
	if attempt.kind == "async-canonical-error" {
		human += "\r\nstock diagnostic"
	}
	lines := []string{
		`Content-Type: multipart/report; report-type=disposition-notification; boundary="freightctl-http-mdn"`,
		"MIME-Version: 1.0", "", "--freightctl-http-mdn", "Content-Type: text/plain", "", human,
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
	signer := as2FixtureReceiptSigner(attempt.kind)
	if err := as2HTTPSOpenSSL(ctx, dir, "cms", "-sign", "-binary", "-crlfeol", "-in", "http-mdn.mime",
		"-signer", signer+".pem", "-inkey", signer+".key", "-md", "sha256", "-outform", "SMIME", "-out", "http-mdn-signed.mime"); err != nil {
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
	if attempt.kind == "async-canonical-error" {
		if !bytes.Contains(data, []byte("\r\nstock diagnostic")) {
			return "", nil, errors.New("canonical signed report lost its human text line")
		}
		data = bytes.Replace(data, []byte("\r\nstock diagnostic"), []byte("\nstock diagnostic"), 1)
	}
	return message.Header.Get("Content-Type"), data, err
}

// Each outbound attempt sends exactly one W3C version-00 traceparent, so a
// receiver's logs can be matched with freightctl's. It is never required by
// the receiver and carries no identity.
func validOutboundTraceparent(r *http.Request) bool {
	values := r.Header.Values("traceparent")
	if len(values) != 1 || len(values[0]) != 55 || !strings.HasPrefix(values[0], "00-") {
		return false
	}
	_, _, _, ok := tracecontext.Parse(values[0])
	return ok
}

// storingElsewhere takes, for a while, the lock that everybody who stored a
// file used to take. A verified receipt that arrived meanwhile was thrown
// away and its delivery ended ambiguous, on a busy server time and again.
func storingElsewhere(ctx context.Context, db *store.Store, long time.Duration) error {
	c, err := db.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	if _, err = c.Exec(ctx, `SELECT pg_advisory_lock(721815034)`); err != nil {
		c.Release()
		return err
	}
	time.AfterFunc(long, func() {
		_, _ = c.Exec(context.Background(), `SELECT pg_advisory_unlock(721815034)`)
		c.Release()
	})
	return nil
}
