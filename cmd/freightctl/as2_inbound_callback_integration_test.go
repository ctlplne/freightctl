//go:build integration && cmspeer

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	"github.com/ctlplne/freightctl/internal/as2recv"
	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNativeAS2InboundCallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real task-owned PostgreSQL references required")
	}
	dir := privateCLIDirectory(t)
	admin, adminHash := as2HTTPToken(t, dir, "callback-admin")
	writer, writerHash := as2HTTPToken(t, dir, "callback-writer")
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: adminHash}
	writerScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: writerHash}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, admin); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	writerID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "make-callback-writer", store.AccountCommand{Operation: "create", ID: writerID,
		CredentialHash: writerHash, Policy: &store.AccountPolicy{Label: "AS2 receiver and receipt worker", Root: "/", Permissions: []string{"write", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) []byte { return readAS2Fixture(t, path(name)) }
	ssl := func(args ...string) {
		t.Helper()
		if err := as2HTTPSOpenSSL(ctx, dir, args...); err != nil {
			t.Fatal(err)
		}
	}
	generateAS2PeerCertificate(ssl, "request", "digitalSignature")
	generateAS2PeerCertificate(ssl, "decrypt", "keyEncipherment")
	generateAS2PeerCertificate(ssl, "receipt", "digitalSignature")
	generateAS2PeerCertificate(ssl, "successor", "digitalSignature")
	ssl("req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1", "-subj", "/CN=localhost",
		"-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "local.key", "-out", "local.pem")
	const from, to = "stock-async-sender", "freightctl-async-receiver"
	conf := as2recv.Config{Schema: 1, From: from, To: to, Directory: "/",
		SenderCert: path("request.der"), SenderPin: secure.Digest(read("request.der")),
		RecipientCert: path("decrypt.der"), RecipientKey: path("decrypt.pkcs8"), RecipientPin: secure.Digest(read("decrypt.der")),
		ReceiptCert: path("receipt.der"), ReceiptKey: path("receipt.pkcs8"), ReceiptPin: secure.Digest(read("receipt.der"))}
	type callbackCapture struct {
		headers http.Header
		body    []byte
	}
	result := make(chan callbackCapture, 4)
	var acknowledged atomic.Bool
	var redirect atomic.Bool
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !acknowledged.Load() || r.Method != http.MethodPost || r.URL.RequestURI() != "/as2/mdn" ||
			r.TLS == nil || r.TLS.Version != secure.TLSConfig().MinVersion || r.Header.Get("AS2-From") != to ||
			r.Header.Get("AS2-To") != from || !validOutboundTraceparent(r) {
			t.Error("invalid separate receipt request or POST preceded the transport acknowledgment")
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		wire, err := io.ReadAll(io.LimitReader(r.Body, as2.MaxSignedMDN+1))
		if err != nil || len(wire) < 1 || len(wire) > as2.MaxSignedMDN {
			t.Error("invalid separate receipt size", err)
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		tx, err := db.Begin(r.Context(), scope)
		if err != nil {
			t.Error(err)
			http.Error(w, "refused", http.StatusInternalServerError)
			return
		}
		defer tx.Tx.Rollback(r.Context())
		object := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("Message-ID"), "<"), "@freightctl.invalid>")
		var committed bool
		err = tx.Tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM as2_inbound_callbacks q JOIN events e
			USING(tenant_id,partner_id,event_id) WHERE q.state='publishing' AND q.lease_owner IS NOT NULL
			AND q.receipt->>'object_id'=$1 AND q.receipt->>'sha256'=$2
			AND e.kind='AS2InboundCallbackChanged' AND e.payload->'receipt'=q.receipt)`, object, secure.Digest(wire)).Scan(&committed)
		if err != nil || !committed {
			t.Error("receipt contacted peer before exact publication and lease were committed", err)
			http.Error(w, "refused", http.StatusInternalServerError)
			return
		}
		result <- callbackCapture{headers: r.Header.Clone(), body: wire}
		if redirect.Load() {
			http.Redirect(w, r, "/unapproved", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer peer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})
	writeProtectedCLIReference(t, path("upstream-ca.pem"), ca)
	callback := peer.URL + "/as2/mdn"
	conf.AsyncReceipt = &secure.AS2ReceiptDestination{URL: callback, Address: peer.Listener.Addr().String(), ServerName: "127.0.0.1",
		CARef: path("upstream-ca.pem"), CASHA256: secure.Digest(ca)}
	config, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("receive.json"), config)
	storage := path("storage")
	input := []string{"--dsn-file", runtimeRef, "--tenant", scope.Tenant, "--partner", scope.Partner, "--storage", storage,
		"--request-file", path("receive.json"), "--max-file-bytes", "1048576", "--max-stored-bytes", "16777216", "--namespace-max-entries", "100"}
	start := func() (string, func()) {
		return startAS2NativeReceiver(t, ctx, append([]string{"-test.run=^TestAS2CommandProcess$", "--", "serve-as2",
			"--listen", "127.0.0.1:0", "--cert", path("local.pem"), "--key", path("local.key"), "--token-file", writer}, input...))
	}
	server, stop := start()
	payload := []byte("independent asynchronous MIME\x00\xff\r\n")
	entity := append([]byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n"), payload...)
	writeProtectedCLIReference(t, path("original.mime"), entity)
	ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "original.mime", "-signer", "request.pem", "-inkey", "request.key", "-md", "sha256", "-outform", "SMIME", "-out", "signed.mime")
	encrypt := func(output string) []byte {
		ssl("cms", "-encrypt", "-binary", "-in", "signed.mime", "-outform", "DER", "-out", output, "-aes-256-gcm",
			"-recip", "decrypt.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
		return read(output)
	}
	date := time.Now().UTC().Format(http.TimeFormat)
	send := func(messageID, route string, wire []byte, want int) {
		t.Helper()
		headers := make(http.Header)
		headers.Set("AS2-From", from)
		headers.Set("AS2-To", to)
		headers.Set("AS2-Version", "1.0")
		headers.Set("MIME-Version", "1.0")
		headers.Set("Message-ID", messageID)
		headers.Set("Date", date)
		headers.Set("Content-Type", "application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m")
		headers.Set("Content-Transfer-Encoding", "binary")
		headers.Set("Disposition-Notification-To", "receipt@stock.example")
		headers.Set("Disposition-Notification-Options", "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256")
		headers.Set("Content-Length", fmt.Sprint(len(wire)))
		headers.Set("Connection", "close")
		if route != "" {
			headers.Set("Receipt-Delivery-Option", route)
		}
		response, body, err := as2OpenSSLTLS(ctx, server, path("local.pem"), "/as2", headers, wire)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want || (want == 202 && (len(body) != 0 || response.Header.Get("Content-Type") != "" ||
			response.Header.Get("AS2-From") != to || response.Header.Get("AS2-To") != from)) {
			t.Fatalf("expected status %d, got %d with body length %d", want, response.StatusCode, len(body))
		}
	}
	fileID := func(messageID string) string {
		t.Helper()
		id, _ := as2.MessageIDIdentity(messageID)
		b := store.AS2InboundBinding{From: from, To: to, MessageIDHash: secure.Digest([]byte(id))}
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var file string
		if err = tx.Tx.QueryRow(ctx, `SELECT m.file_id::text FROM as2_inbound_callbacks q JOIN as2_inbound_messages m USING(tenant_id,partner_id,outcome_id) WHERE q.request_key=$1`, b.Key()).Scan(&file); err != nil {
			t.Fatal("async status arrived before the committed file and callback intent", err)
		}
		return file
	}
	runJob := func(command, id, credential string, opts ...string) ([]byte, error) {
		base := append([]string{"-test.run=^TestAS2CommandProcess$", "--", command, "--file-id", id, "--token-file", credential}, input...)
		base = append(base, opts...)
		return exec.CommandContext(ctx, os.Args[0], base...).CombinedOutput()
	}
	runWork := func(id string) ([]byte, error) { return runJob("as2-inbound-mdn-work", id, writer) }
	state := func(id, want string) store.AS2InboundCallback {
		t.Helper()
		raw, err := runJob("as2-inbound-mdn-status", id, writer)
		var job store.AS2InboundCallback
		if err != nil || json.Unmarshal(raw, &job) != nil || job.FileID != id || job.State != want ||
			bytes.Contains(raw, []byte("stock.example")) || bytes.Contains(raw, []byte("upstream-ca.pem")) {
			t.Fatalf("receipt status %q did not bind the selected job or suppress private inputs: %v %s", want, err, raw)
		}
		return job
	}
	wire := encrypt("envelope.der")
	const id = "<async-first@stock.example>"
	send(id, "https://different.example/as2/mdn", wire, 400)
	if err = os.Rename(conf.ReceiptKey, path("receipt.unavailable")); err != nil {
		t.Fatal(err)
	}
	send(id, callback, wire, 202)
	acknowledged.Store(true)
	accepted := fileID(id)
	state(accepted, "ready")
	if raw, e := runWork(accepted); e == nil || len(result) != 0 || len(raw) == 0 {
		t.Fatal("missing signing key allowed callback to escape", e)
	}
	state(accepted, "ready")
	if raw, e := runJob("as2-inbound-mdn-work", accepted, admin); e == nil || len(result) != 0 || len(raw) == 0 {
		t.Fatal("another identity could dispatch the callback", e)
	}
	if err = os.Rename(path("receipt.unavailable"), conf.ReceiptKey); err != nil {
		t.Fatal(err)
	}
	send("<relabel@stock.example>", callback, wire, 409)
	send(id, "", wire, 409)
	stop()
	server, stop = start()
	defer stop()
	send(id, callback, wire, 202)
	if fileID(id) != accepted || len(result) != 0 {
		t.Fatal("exact admission replay minted a new callback or reached the remote peer")
	}
	writeProtectedCLIReference(t, path("different-ca.pem"), ca)
	altered := *conf.AsyncReceipt
	altered.CARef = path("different-ca.pem")
	alternateConfig := conf
	alternateConfig.AsyncReceipt = &altered
	cfg, err := json.Marshal(alternateConfig)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("different-receive.json"), cfg)
	if _, e := runJob("as2-inbound-mdn-work", accepted, writer, "--request-file", path("different-receive.json")); e == nil || len(result) != 0 {
		t.Fatal("a different trust reference could dispatch the committed intent", e)
	}
	type workResult struct {
		raw []byte
		err error
	}
	workers := make(chan workResult, 2)
	for range 2 {
		go func() {
			raw, err := runWork(accepted)
			workers <- workResult{raw, err}
		}()
	}
	var workerAcknowledged bool
	for range 2 {
		out := <-workers
		if out.err != nil || !(bytes.Contains(out.raw, []byte(`"state":"publishing"`)) || bytes.Contains(out.raw, []byte(`"state":"acknowledged"`))) {
			t.Fatalf("native callback worker lost successful or in-progress result: %v %s", out.err, out.raw)
		}
		workerAcknowledged = workerAcknowledged || bytes.Contains(out.raw, []byte(`"state":"acknowledged"`))
	}
	if !workerAcknowledged || len(result) != 1 {
		t.Fatal("concurrent workers did not produce one acknowledged callback")
	}
	captured := <-result
	if _, ok := as2.MessageIDIdentity(captured.headers.Get("Message-ID")); !ok || captured.headers.Get("Message-ID") == id {
		t.Fatal("callback absent or used the original Message-ID for its receipt")
	}
	capture, err := as2.CaptureMDN(captured.headers.Get("Content-Type"), captured.body)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("captured.mime"), capture)
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "captured.mime", "-nointern",
		"-certfile", "receipt.pem", "-CAfile", "receipt.pem", "-out", "verified.mime")
	proof, err := as2.VerifyMDNCapture(as2.VerificationProfile, as2.ExpectedMDN{Schema: 1, OriginalMessageID: id,
		FinalRecipient: to, ContentMIC: secure.Digest(entity), SignerPin: conf.ReceiptPin}, capture, read("receipt.der"), time.Now())
	if err != nil || proof.ReportSHA256 != secure.Digest(read("verified.mime")) {
		t.Fatal("callback signature or exact message binding failed independent verification", err)
	}
	if raw, e := runWork(accepted); e != nil || !bytes.Contains(raw, []byte(`"state":"acknowledged"`)) || len(result) != 0 {
		t.Fatal("recovery resubmitted a completed callback", e)
	}
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20}
	if _, _, err = service.Download(ctx, writerScope, accepted); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("receipt delivery permission granted artifact read", err)
	}
	gate := &checks.Service{Custody: service}
	if _, err = gate.Register(ctx, scope, "as2-async-required-csv", checks.PolicyRequest{Definition: checks.Policy{Schema: 1, Kind: "csv",
		Columns: []checks.Column{{Name: "record", Type: "text", Required: true}}}}); err != nil {
		t.Fatal(err)
	}
	const uncertainID = "<async-redirect@stock.example>"
	send(uncertainID, callback, encrypt("redirect.der"), 202)
	uncertain := fileID(uncertainID)
	if _, _, err = service.Download(ctx, scope, uncertain); !errors.Is(err, store.ErrState) {
		t.Fatal("asynchronous acceptance released the held file", err)
	}
	redirect.Store(true)
	if raw, e := runWork(uncertain); e != nil || !bytes.Contains(raw, []byte(`"state":"ambiguous"`)) || len(result) != 1 {
		t.Fatal("redirect became callback success or was followed", e)
	}
	if view := <-result; !bytes.Contains(view.body, []byte("pending intake checks and release")) || bytes.Contains(view.body, payload) {
		t.Fatal("a held artifact receipt disclosed bytes or omitted the hold")
	}
	if raw, e := runWork(uncertain); e != nil || !bytes.Contains(raw, []byte(`"state":"ambiguous"`)) || len(result) != 0 {
		t.Fatal("ambiguous callback became sendable again", e)
	}
	tx, err := db.Begin(ctx, writerScope)
	if err != nil {
		t.Fatal(err)
	}
	ambiguous, err := tx.AS2InboundCallback(ctx, uncertain, true)
	if err != nil {
		tx.Tx.Rollback(ctx)
		t.Fatal(err)
	}
	ambiguous.State, ambiguous.Receipt = "ready", nil
	err = tx.SaveAS2InboundCallback(ctx, ambiguous)
	tx.Tx.Rollback(ctx)
	var rejected *pgconn.PgError
	if !errors.As(err, &rejected) || rejected.Code != "23514" || rejected.Message != "invalid fenced AS2 callback transition" {
		t.Fatal("PostgreSQL let an ambiguous callback become sendable", err)
	}
	const cancelledID = "<async-cancel@stock.example>"
	cancelledEnvelope := encrypt("cancel.der")
	send(cancelledID, callback, cancelledEnvelope, 202)
	cancelled := fileID(cancelledID)
	ready := state(cancelled, "ready")
	cancelJob := "as2-inbound-mdn-cancel"
	if _, e := runJob(cancelJob, cancelled, writer, "--expected-revision", strconv.FormatInt(ready.Revision-1, 10)); e == nil {
		t.Fatal("a stale decision cancelled a receipt")
	}
	if _, e := runJob(cancelJob, cancelled, writer, "--expected-revision", strconv.FormatInt(ready.Revision, 10)); e != nil {
		t.Fatal("the exact cancellation was refused", e)
	}
	state(cancelled, "cancelled")
	send(cancelledID, callback, cancelledEnvelope, 409)
	if raw, e := runWork(cancelled); e != nil || !bytes.Contains(raw, []byte(`"state":"cancelled"`)) || len(result) != 0 {
		t.Fatal("cancelled callback was sent or reopened", e)
	}
	const rejectedID = "<async-rejected@stock.example>"
	unsupported := []byte("Content-Type: text/csv\r\nContent-Transfer-Encoding: base64\r\n\r\nY29sdW1uDQo=\r\n")
	writeProtectedCLIReference(t, path("rejected-input.mime"), unsupported)
	ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "rejected-input.mime", "-signer", "request.pem", "-inkey", "request.key",
		"-md", "sha256", "-outform", "SMIME", "-out", "rejected-signed.mime")
	ssl("cms", "-encrypt", "-binary", "-in", "rejected-signed.mime", "-outform", "DER", "-out", "rejected.der", "-aes-256-gcm",
		"-recip", "decrypt.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	rejectedEnvelope := read("rejected.der")
	redirect.Store(false)
	if err = os.Rename(conf.ReceiptKey, path("receipt-rejection.unavailable")); err != nil {
		t.Fatal(err)
	}
	send(rejectedID, callback, rejectedEnvelope, 202)
	runRejected := func(command, credential string) ([]byte, error) {
		return runJob(command, "", credential, "--as2-message-id", rejectedID)
	}
	raw, err := runRejected("as2-inbound-mdn-status", writer)
	var rejectionJob store.AS2InboundCallback
	if err != nil || json.Unmarshal(raw, &rejectionJob) != nil || rejectionJob.State != "ready" ||
		rejectionJob.FileID != "" || !store.ValidID(rejectionJob.RejectionID) || rejectionJob.Receipt != nil || len(result) != 0 {
		t.Fatalf("transport acceptance did not commit a file-free rejection job: %v %s", err, raw)
	}
	if _, err = runRejected("as2-inbound-mdn-work", writer); err == nil || len(result) != 0 {
		t.Fatal("rejection callback escaped while receipt signer was unavailable", err)
	}
	if _, err = runRejected("as2-inbound-mdn-work", admin); err == nil || len(result) != 0 {
		t.Fatal("another identity could dispatch the signed rejection", err)
	}
	if err = os.Rename(path("receipt-rejection.unavailable"), conf.ReceiptKey); err != nil {
		t.Fatal(err)
	}
	send(rejectedID, callback, rejectedEnvelope, 202)
	send("<relabelled-rejection@stock.example>", callback, rejectedEnvelope, 409)
	send(rejectedID, "", rejectedEnvelope, 409)
	if raw, err = runRejected("as2-inbound-mdn-work", writer); err != nil ||
		!bytes.Contains(raw, []byte(`"state":"acknowledged"`)) || len(result) != 1 {
		t.Fatalf("receiver did not dispatch exactly one scoped signed rejection: %v %s", err, raw)
	}
	rejectedWire := <-result
	rejectedCapture, err := as2.CaptureMDN(rejectedWire.headers.Get("Content-Type"), rejectedWire.body)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("callback-rejection.mime"), rejectedCapture)
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "callback-rejection.mime", "-nointern",
		"-certfile", "receipt.pem", "-CAfile", "receipt.pem", "-out", "rejected-verified.mime")
	neg, err := as2.VerifyMDNCapture(as2.DispositionProfile, as2.ExpectedMDN{Schema: 1, OriginalMessageID: rejectedID,
		FinalRecipient: to, ContentMIC: secure.Digest(unsupported), SignerPin: conf.ReceiptPin}, rejectedCapture, read("receipt.der"), time.Now())
	if err != nil || neg.Disposition != "processed/error" || neg.ErrorCode != "unexpected-processing-error" ||
		neg.ContentMICStatus != "matched" || neg.ReportSHA256 != secure.Digest(read("rejected-verified.mime")) {
		t.Fatal("callback did not authenticate the exact rejected MIME outcome", err)
	}
	if _, err = runRejected("as2-inbound-mdn-work", writer); err != nil || len(result) != 0 {
		t.Fatal("terminal rejected disposition was resubmitted", err)
	}
	tx, err = db.Begin(ctx, writerScope)
	if err != nil {
		t.Fatal(err)
	}
	rejectedOriginal, _ := as2.MessageIDIdentity(rejectedID)
	key := store.AS2InboundBinding{From: from, To: to, MessageIDHash: secure.Digest([]byte(rejectedOriginal))}
	record, err := tx.AS2Inbound(ctx, key.Key())
	if err != nil || record.Rejection == nil || record.Rejection.ID != rejectionJob.RejectionID || record.File.ID != "" {
		tx.Tx.Rollback(ctx)
		t.Fatal("async rejection was not bound to the durable file-free outcome", err)
	}
	// Exercise just the deferred pair guard with the runtime role. Use an
	// unused binding so the existing uniqueness checks can pass first.
	record.Rejection.ID = secure.NewID()
	record.Binding.MessageIDHash = secure.Digest([]byte("unpaired@stock.example"))
	record.Binding.EnvelopeHash = secure.Digest([]byte("unpaired fixture envelope"))
	record.Binding.Target = "/" + record.Binding.Key() + ".bin"
	if err = tx.SaveAS2Inbound(ctx, record); err != nil {
		tx.Tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); !errors.As(err, &rejected) || rejected.Code != "23514" ||
		rejected.Message != "AS2 asynchronous outcome requires its callback intent" {
		t.Fatal("PostgreSQL committed a rejection without its required callback job", err)
	}
	report, err := service.Reconcile(ctx, scope)
	if err != nil || !report.Consistent || report.Counts["verified_receipt"] != 3 || report.Counts["verified"] != 3 {
		t.Fatal("callback custody did not keep one exact MDN per published attempt", err)
	}
	if bytes.Contains(capture, payload) {
		t.Fatal("callback transported a source payload")
	}
	// Queue with the current receipt pin, then switch the receiver to a
	// successor certificate before either queued or fresh signing.
	const oldQueued = "<old-signer-job@stock.example>"
	oldWire := encrypt("old-signer.der")
	send(oldQueued, callback, oldWire, 202)
	oldFile := fileID(oldQueued)
	const inlineID = "<old-inline-rejection@stock.example>"
	ssl("cms", "-encrypt", "-binary", "-in", "rejected-signed.mime", "-outform", "DER", "-out", "old-inline.der", "-aes-256-gcm",
		"-recip", "decrypt.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	inline := read("old-inline.der")
	replayInline := func() []byte {
		t.Helper()
		headers := make(http.Header)
		headers.Set("AS2-From", from)
		headers.Set("AS2-To", to)
		headers.Set("Message-ID", inlineID)
		headers.Set("Date", date)
		headers.Set("Content-Type", "application/pkcs7-mime; smime-type=authEnveloped-data")
		headers.Set("Disposition-Notification-To", "receipt@stock.example")
		headers.Set("Disposition-Notification-Options", "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256")
		headers.Set("Content-Length", strconv.Itoa(len(inline)))
		headers.Set("Connection", "close")
		response, body, err := as2OpenSSLTLS(ctx, server, path("local.pem"), "/as2", headers, inline)
		if err != nil || response.StatusCode != 200 {
			t.Fatalf("historical inline rejection failed: %v", err)
		}
		return body
	}
	inlineBody := replayInline()
	stop()
	successor := conf
	successor.ReceiptCert, successor.ReceiptKey, successor.ReceiptPin = path("successor.der"), path("successor.pkcs8"), secure.Digest(read("successor.der"))
	setRollover := func(deadline *time.Time) {
		t.Helper()
		current := successor
		if deadline != nil {
			current.PreviousReceiptSigner = &as2recv.PreviousReceiptSigner{Certificate: conf.ReceiptCert, Key: conf.ReceiptKey,
				Pin: conf.ReceiptPin, SignUntil: deadline.UTC().Format(time.RFC3339)}
		}
		wire, err := json.Marshal(current)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path("receive.json"), wire, 0600); err != nil {
			t.Fatal(err)
		}
	}
	setRollover(nil)
	if raw, e := runWork(oldFile); e == nil || !bytes.Contains(raw, []byte(store.ErrRevision.Error())) || len(result) != 0 {
		t.Fatal("successor signed a queued job bound to the removed signer", e)
	}
	expired := time.Now().Add(-time.Minute)
	setRollover(&expired)
	if raw, e := runWork(oldFile); e == nil || !bytes.Contains(raw, []byte(store.ErrRevision.Error())) || len(result) != 0 {
		t.Fatal("previous signer was used after the configured signing deadline", e)
	}
	deadline := time.Now().Add(time.Hour)
	setRollover(&deadline)
	server, stop = start()
	defer stop()
	send(oldQueued, callback, oldWire, 202)
	if err = os.Rename(conf.ReceiptKey, path("old-retained-signing-key")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replayInline(), inlineBody) {
		t.Fatal("rotation changed the committed inline rejection")
	}
	if err = os.Rename(path("old-retained-signing-key"), conf.ReceiptKey); err != nil {
		t.Fatal(err)
	}
	verifyRollover := func(fileID, messageID, cert, pin string) {
		t.Helper()
		if raw, e := runWork(fileID); e != nil || !bytes.Contains(raw, []byte(`"state":"acknowledged"`)) || len(result) != 1 {
			t.Fatalf("rollover did not dispatch exactly one receipt: %v %s", e, raw)
		}
		captured := <-result
		wire, err := as2.CaptureMDN(captured.headers.Get("Content-Type"), captured.body)
		if err != nil {
			t.Fatal(err)
		}
		name := cert + "-rollover.mime"
		writeProtectedCLIReference(t, path(name), wire)
		ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", name, "-nointern",
			"-certfile", cert+".pem", "-CAfile", cert+".pem", "-out", cert+"-rollover-report.mime")
		expect := as2.ExpectedMDN{Schema: 1, OriginalMessageID: messageID, FinalRecipient: to, ContentMIC: secure.Digest(entity), SignerPin: pin}
		if _, err = as2.VerifyMDNCapture(as2.DispositionProfile, expect, wire, read(cert+".der"), time.Now()); err != nil {
			t.Fatal("rollover receipt failed the exact original message and certificate binding", err)
		}
	}
	verifyRollover(oldFile, oldQueued, "receipt", conf.ReceiptPin)
	const newQueued = "<successor-signer-job@stock.example>"
	send(newQueued, callback, encrypt("successor-job.der"), 202)
	verifyRollover(fileID(newQueued), newQueued, "successor", successor.ReceiptPin)
	t.Log("stock TLS and OpenSSL verified one deferred callback with exact original MIC, restart recovery, held intake, and no unsafe resend")
	t.Log("the same worker retained an exact signed asynchronous rejection without creating a file")
	t.Log("receipt signer rollover drained only exact authorized old jobs and assigned the successor to new work")
}
