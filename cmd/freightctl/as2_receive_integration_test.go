//go:build integration && cmspeer

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

func TestNativeAS2InboundCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	dir := privateCLIDirectory(t)
	admin, adminHash := as2HTTPToken(t, dir, "recipient-admin")
	writer, writerHash := as2HTTPToken(t, dir, "inbound-writer")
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
	if _, err = db.ChangeAccount(ctx, scope, "as2-inbound-writer", store.AccountCommand{Operation: "create", ID: writerID, CredentialHash: writerHash,
		Policy: &store.AccountPolicy{Label: "AS2 inbound actor", Root: "/", Permissions: []string{"write"}}}); err != nil {
		t.Fatal(err)
	}
	storage := filepath.Join(dir, "storage")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20, NamespaceMaxEntries: 100}
	ssl := func(args ...string) {
		t.Helper()
		if e := as2HTTPSOpenSSL(ctx, dir, args...); e != nil {
			t.Fatal(e)
		}
		// OpenSSL may create its output certificates with world-readable
		// defaults. The native receiver reads every configured certificate and
		// private key as a protected reference, independent of process umask.
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-out" || args[i] == "-keyout" {
				if err := os.Chmod(filepath.Join(dir, args[i+1]), 0600); err != nil {
					t.Fatal("protect independent OpenSSL fixture output", err)
				}
			}
		}
	}
	for _, cert := range []struct{ name, usage string }{
		{"upstream", "digitalSignature"}, {"receiver", "keyEncipherment"}, {"ack", "digitalSignature"}, {"other", "digitalSignature"},
	} {
		generateAS2PeerCertificate(ssl, cert.name, cert.usage)
	}
	ssl("req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1", "-subj", "/CN=localhost",
		"-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "server.key", "-out", "server.pem")
	path := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) []byte { return readAS2Fixture(t, path(name)) }
	conf := as2recv.Config{Schema: 1, From: "independent-sender", To: "freightctl-receiver", Directory: "/",
		SenderCert: path("upstream.der"), SenderPin: secure.Digest(read("upstream.der")),
		RecipientCert: path("receiver.der"), RecipientKey: path("receiver.pkcs8"), RecipientPin: secure.Digest(read("receiver.der")),
		ReceiptCert: path("ack.der"), ReceiptKey: path("ack.pkcs8"), ReceiptPin: secure.Digest(read("ack.der"))}
	config, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("receive.json"), config)
	args := []string{"-test.run=^TestAS2CommandProcess$", "--", "serve-as2", "--listen", "127.0.0.1:0",
		"--dsn-file", runtimeRef, "--token-file", writer, "--tenant", scope.Tenant, "--partner", scope.Partner,
		"--request-file", path("receive.json"), "--cert", path("server.pem"), "--key", path("server.key"), "--storage", storage,
		"--max-file-bytes", "1048576", "--max-stored-bytes", "16777216", "--namespace-max-entries", "100"}
	server, stop := startAS2NativeReceiver(t, ctx, args)
	payload := []byte("record\r\nvalue\r\n")
	entity := append([]byte("Content-Type: text/csv\r\nContent-Transfer-Encoding: binary\r\n\r\n"), payload...)
	writeProtectedCLIReference(t, path("input.mime"), entity)
	sign := func(identity, filename string) {
		ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "input.mime", "-signer", identity+".pem", "-inkey", identity+".key", "-md", "sha256",
			"-outform", "SMIME", "-out", filename)
	}
	encrypt := func(input, output string) {
		ssl("cms", "-encrypt", "-binary", "-in", input, "-outform", "DER", "-out", output, "-aes-256-gcm",
			"-recip", "receiver.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	}
	sign("upstream", "signed.mime")
	encrypt("signed.mime", "envelope.der")
	encrypt("signed.mime", "alternate.der")
	encrypt("signed.mime", "unconfirmed.der")
	encrypt("signed.mime", "held.der")
	sign("other", "wrong-signer.mime")
	encrypt("wrong-signer.mime", "wrong-signer.der")
	unsupported := []byte("Content-Type: text/csv\r\nContent-Transfer-Encoding: base64\r\n\r\nY29sdW1uDQo=\r\n")
	writeProtectedCLIReference(t, path("unsupported.mime"), unsupported)
	ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "unsupported.mime", "-signer", "upstream.pem", "-inkey", "upstream.key", "-md", "sha256",
		"-outform", "SMIME", "-out", "unsupported-signed.mime")
	encrypt("unsupported-signed.mime", "unsupported.der")
	encrypt("unsupported-signed.mime", "unsupported-retry.der")
	ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "unsupported.mime", "-signer", "other.pem", "-inkey", "other.key", "-md", "sha256",
		"-outform", "SMIME", "-out", "untrusted-unsupported.mime")
	encrypt("untrusted-unsupported.mime", "untrusted-unsupported.der")
	envelope := read("envelope.der")
	id := "<first@stock.example>"
	date := time.Now().UTC().Format(http.TimeFormat)
	headersFor := func(messageID string, size int) http.Header {
		headers := make(http.Header)
		headers.Set("AS2-From", conf.From)
		headers.Set("AS2-To", conf.To)
		headers.Set("AS2-Version", "1.0")
		headers.Set("MIME-Version", "1.0")
		headers.Set("Message-ID", messageID)
		headers.Set("Date", date)
		headers.Set("Content-Type", "application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m")
		headers.Set("Content-Transfer-Encoding", "binary")
		headers.Set("Disposition-Notification-To", "receipt@stock.example")
		headers.Set("Disposition-Notification-Options", "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256")
		headers.Set("Content-Length", fmt.Sprint(size))
		headers.Set("Connection", "close")
		return headers
	}
	send := func(messageID string, wire []byte, change func(http.Header)) (*http.Response, []byte) {
		t.Helper()
		headers := headersFor(messageID, len(wire))
		if change != nil {
			change(headers)
		}
		response, data, err := as2OpenSSLTLS(ctx, server, path("server.pem"), "/as2", headers, wire)
		if err != nil {
			t.Fatal(err)
		}
		return response, data
	}
	lookup := func(messageID string) *store.AS2Inbound {
		t.Helper()
		value, ok := as2.MessageIDIdentity(messageID)
		if !ok {
			t.Fatal("fixture has invalid message identity")
		}
		binding := store.AS2InboundBinding{From: conf.From, To: conf.To, MessageIDHash: secure.Digest([]byte(value))}
		tx, err := db.Begin(ctx, writerScope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		record, err := tx.AS2Inbound(ctx, binding.Key())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	verify := func(name, messageID string, response *http.Response, mdn []byte, held bool) {
		t.Helper()
		if response.StatusCode != 200 || response.Header.Get("AS2-From") != conf.To || response.Header.Get("AS2-To") != conf.From {
			t.Fatalf("expected committed AS2 response, got %d", response.StatusCode)
		}
		capture, err := as2.CaptureMDN(response.Header.Get("Content-Type"), mdn)
		if err != nil {
			t.Fatal(err)
		}
		writeProtectedCLIReference(t, path(name+".mime"), capture)
		ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", name+".mime", "-nointern", "-certfile", "ack.pem",
			"-CAfile", "ack.pem", "-out", name+"-report.mime")
		expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: messageID, FinalRecipient: conf.To, ContentMIC: secure.Digest(entity), SignerPin: conf.ReceiptPin}
		proof, err := as2.VerifyMDNCapture(as2.VerificationProfile, expected, capture, read("ack.der"), time.Now())
		if err != nil || proof.ReportSHA256 != secure.Digest(read(name+"-report.mime")) || proof.BusinessAcceptance != "unknown" {
			t.Fatal("independent signed MDN does not match exact original MIME, receipt identity, or report", err)
		}
		record := lookup(messageID)
		if record == nil || record.Held != held || record.File.Size != int64(len(payload)) || record.File.SHA256 != secure.Digest(payload) ||
			record.Binding.MIChash != secure.Digest(entity) || record.Receipt.SHA256 != secure.Digest(mdn) ||
			response.Header.Get("Message-ID") != "<"+record.Receipt.ObjectID+"@freightctl.invalid>" || response.Header.Get("Date") != record.Receipt.Date {
			t.Fatal("successful reply preceded its exact committed file and receipt")
		}
	}
	type outcome struct {
		response *http.Response
		body     []byte
		err      error
	}
	same := make(chan outcome, 2)
	for range 2 {
		go func() {
			response, body, err := as2OpenSSLTLS(ctx, server, path("server.pem"), "/as2", headersFor(id, len(envelope)), envelope)
			same <- outcome{response, body, err}
		}()
	}
	a, b := <-same, <-same
	if a.err != nil || b.err != nil {
		t.Fatal("parallel stock clients did not complete their exact request", a.err, b.err)
	}
	if a.response.StatusCode != http.StatusOK || b.response.StatusCode != http.StatusOK {
		category := func(body []byte) string {
			switch string(bytes.TrimSpace(body)) {
			case "AS2 receiver busy", "AS2 verification unavailable", "AS2 durable acceptance unavailable":
				return string(bytes.TrimSpace(body))
			default:
				return "other"
			}
		}
		t.Logf("parallel exact AS2 statuses: %d %d, categories: %s, %s", a.response.StatusCode, b.response.StatusCode, category(a.body), category(b.body))
	}
	first, firstBody := a.response, a.body
	verify("first-receipt", id, first, firstBody, false)
	if b.response.StatusCode != 200 || !bytes.Equal(b.body, firstBody) || b.response.Header.Get("Message-ID") != first.Header.Get("Message-ID") {
		t.Fatal("parallel exact requests did not receive one committed receipt")
	}
	record := lookup(id)
	if _, _, err = service.Download(ctx, writerScope, record.File.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("ingress granted its write-only identity read authority", err)
	}
	_, data, err := service.Download(ctx, scope, record.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := io.ReadAll(data)
	data.Close()
	if err != nil || !bytes.Equal(exact, payload) {
		t.Fatal("ordinary custody returned bytes other than the signed payload", err)
	}
	// Slow TLS senders that stop after one byte take only their address's
	// share of the receiver. With three of them there, more than it works on
	// at once, an ordinary message is answered with its receipt. Only a
	// sender beyond the share gets an immediate, unsigned busy response;
	// when the slow ones leave, service is restored.
	var slow []net.Conn
	stopHalfWay := func(n int) {
		t.Helper()
		for range n {
			conn, err := secure.NativeProofDialTLS(ctx, server, path("server.pem"))
			if err != nil {
				t.Fatal("slow sender could not authenticate the AS2 listener", err)
			}
			t.Cleanup(func() { conn.Close() })
			slow = append(slow, conn)
			request := new(bytes.Buffer)
			fmt.Fprintf(request, "POST /as2 HTTP/1.1\r\nHost: %s\r\n", server)
			if err := headersFor("<slow@stock.example>", len(envelope)).Write(request); err != nil {
				t.Fatal(err)
			}
			request.WriteString("\r\n")
			request.WriteByte(envelope[0])
			if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(conn, request); err != nil {
				t.Fatal("slow sender could not write its incomplete request", err)
			}
		}
	}
	stopHalfWay(3)
	time.Sleep(300 * time.Millisecond)
	if beside, besideBody := send(id, envelope, nil); beside.StatusCode != http.StatusOK || !bytes.Equal(besideBody, firstBody) {
		t.Fatal("an ordinary message had to wait for slow senders:", beside.StatusCode)
	}
	stopHalfWay(32/4 - 3)
	busy := false
	probeCtx, finishProbe := context.WithTimeout(ctx, 3*time.Second)
	defer finishProbe()
	probeStart := time.Now()
	probes := 0
	deadline := time.Now().Add(3 * time.Second)
	for !busy && time.Now().Before(deadline) {
		probes++
		probe, body, err := as2OpenSSLTLS(probeCtx, server, path("server.pem"), "/as2", headersFor("<busy-probe@stock.example>", 1), []byte{0})
		if err != nil {
			t.Fatal("stock TLS client did not receive an admission result", err)
		}
		busy = probe.StatusCode == http.StatusServiceUnavailable && string(bytes.TrimSpace(body)) == "AS2 receiver busy"
		if probe.Header.Get("Message-ID") != "" || strings.Contains(probe.Header.Get("Content-Type"), "multipart/signed") {
			t.Fatal("an invalid admission probe obtained a signed receipt")
		}
	}
	if !busy || lookup("<busy-probe@stock.example>") != nil {
		t.Fatal("slow senders did not bound their address's share without creating an inbound receipt")
	}
	t.Logf("stock TLS client saw AS2 busy after %d probe(s) in %s", probes, time.Since(probeStart))
	for _, conn := range slow {
		conn.Close()
	}
	if lookup("<slow@stock.example>") != nil {
		t.Fatal("an incomplete slow request created an inbound receipt")
	}
	var resumed *http.Response
	var resumedBody []byte
	for deadline = time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		resumed, resumedBody = send(id, envelope, nil)
		if resumed.StatusCode != http.StatusServiceUnavailable || string(bytes.TrimSpace(resumedBody)) != "AS2 receiver busy" {
			break
		}
	}
	if resumed == nil || resumed.StatusCode != http.StatusOK || !bytes.Equal(resumedBody, firstBody) ||
		resumed.Header.Get("Message-ID") != first.Header.Get("Message-ID") {
		t.Fatal("AS2 listener did not restore exact committed retry after slow senders left")
	}
	rejectedID := "<unsupported@stock.example>"
	rejectedEnvelope := read("unsupported.der")
	rejectedResponse, rejectedBody := send(rejectedID, rejectedEnvelope, nil)
	if rejectedResponse.StatusCode != http.StatusOK || rejectedResponse.Header.Get("AS2-From") != conf.To ||
		rejectedResponse.Header.Get("AS2-To") != conf.From {
		t.Fatalf("authenticated unsupported MIME returned HTTP %d instead of a signed MDN", rejectedResponse.StatusCode)
	}
	rejection, err := as2.CaptureMDN(rejectedResponse.Header.Get("Content-Type"), rejectedBody)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("rejection.mime"), rejection)
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "rejection.mime", "-nointern", "-certfile", "ack.pem",
		"-CAfile", "ack.pem", "-out", "rejection-report.mime")
	expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: rejectedID, FinalRecipient: conf.To, ContentMIC: secure.Digest(unsupported), SignerPin: conf.ReceiptPin}
	proof, err := as2.VerifyMDNCapture(as2.DispositionProfile, expected, rejection, read("ack.der"), time.Now())
	rejected := lookup(rejectedID)
	if err != nil || proof.Disposition != "processed/error" || proof.ErrorCode != "unexpected-processing-error" ||
		proof.ContentMICStatus != "matched" || proof.ReportSHA256 != secure.Digest(read("rejection-report.mime")) ||
		rejected == nil || rejected.File.ID != "" || rejected.Receipt.SHA256 != secure.Digest(rejectedBody) ||
		rejected.Rejection == nil || !store.ValidID(rejected.Rejection.ID) || rejected.Rejection.ErrorCode != proof.ErrorCode ||
		rejectedResponse.Header.Get("Message-ID") != "<"+rejected.Receipt.ObjectID+"@freightctl.invalid>" {
		t.Fatal("signed rejection did not retain exact authenticated evidence without admitting a file", err)
	}
	stop()
	if err = os.Rename(conf.ReceiptKey, path("ack.unavailable")); err != nil {
		t.Fatal(err)
	}
	server, stop = startAS2NativeReceiver(t, ctx, args)
	replayed, replayBody := send(id, envelope, nil)
	if replayed.StatusCode != 200 || !bytes.Equal(replayBody, firstBody) ||
		replayed.Header.Get("Content-Type") != first.Header.Get("Content-Type") || replayed.Header.Get("Message-ID") != first.Header.Get("Message-ID") ||
		replayed.Header.Get("Date") != first.Header.Get("Date") {
		t.Fatal("fresh process did not recover exact committed reply with signer key unavailable")
	}
	replayed, replayBody = send(rejectedID, rejectedEnvelope, nil)
	if replayed.StatusCode != http.StatusOK || !bytes.Equal(replayBody, rejectedBody) ||
		replayed.Header.Get("Content-Type") != rejectedResponse.Header.Get("Content-Type") ||
		replayed.Header.Get("Message-ID") != rejectedResponse.Header.Get("Message-ID") ||
		replayed.Header.Get("Date") != rejectedResponse.Header.Get("Date") {
		t.Fatal("native restart did not recover exact committed rejection with the signer key unavailable")
	}
	for _, test := range []struct {
		name string
		id   string
		body []byte
		edit func(http.Header)
		want int
	}{
		{"changed-envelope", id, read("alternate.der"), nil, 409},
		{"changed-date", id, envelope, func(h http.Header) { h.Set("Date", time.Now().UTC().Add(-time.Hour).Format(http.TimeFormat)) }, 409},
		{"changed-message-id-framing", strings.Trim(id, "<>"), envelope, nil, 409},
		{"relabeled-ciphertext", "<different@stock.example>", envelope, nil, 409},
		{"alternate-sender", "<wrong@stock.example>", read("wrong-signer.der"), nil, 403},
		{"untrusted-unsupported-sender", "<untrusted-format@stock.example>", read("untrusted-unsupported.der"), nil, 403},
		{"unknown-partner", "<scope@stock.example>", envelope, func(h http.Header) { h.Set("AS2-To", "different-receiver") }, 403},
		{"async-route", "<async@stock.example>", envelope, func(h http.Header) { h.Set("Receipt-Delivery-Option", "https://invalid.example/as2") }, 400},
		{"duplicate-header", id, envelope, func(h http.Header) { h.Add("AS2-From", conf.From) }, 400},
		{"new-without-receipt-key", "<unconfirmed@stock.example>", read("unconfirmed.der"), nil, 503},
		{"changed-rejection-ciphertext", rejectedID, read("unsupported-retry.der"), nil, 409},
		{"rejected-ciphertext-relabelled", "<relabelled-reject@stock.example>", rejectedEnvelope, nil, 409},
		{"replacement-for-rejected-message", rejectedID, read("unconfirmed.der"), nil, 409},
		{"replace-accepted-with-rejection", id, read("unsupported-retry.der"), nil, 409},
		{"new-rejection-without-receipt-key", "<restart-rejected@stock.example>", read("unsupported-retry.der"), nil, 503},
	} {
		response, _ := send(test.id, test.body, test.edit)
		if response.StatusCode != test.want || response.Header.Get("Message-ID") != "" || strings.Contains(response.Header.Get("Content-Type"), "multipart/signed") {
			t.Fatalf("%s returned %d or emitted a receipt", test.name, response.StatusCode)
		}
		if test.id != rejectedID && strings.Trim(test.id, "<>") != strings.Trim(id, "<>") && lookup(test.id) != nil {
			t.Fatalf("%s created durable acceptance", test.name)
		}
	}
	if err = os.Rename(path("ack.unavailable"), conf.ReceiptKey); err != nil {
		t.Fatal(err)
	}
	gate := &checks.Service{Custody: service}
	if _, err = gate.Register(ctx, scope, "as2-required-csv", checks.PolicyRequest{Definition: checks.Policy{Schema: 1, Kind: "csv",
		Columns: []checks.Column{{Name: "record", Type: "text", Required: true}}}}); err != nil {
		t.Fatal(err)
	}
	heldID := "<held@stock.example>"
	heldEnvelope := read("held.der")
	response, mdn := send(heldID, heldEnvelope, nil)
	verify("held-receipt", heldID, response, mdn, true)
	held := lookup(heldID)
	if _, _, err = service.Download(ctx, scope, held.File.ID); !errors.Is(err, store.ErrState) {
		t.Fatal("AS2 made a held revision readable before release", err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var files, receipts, rejectionEvents int
	err = tx.Tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM files),(SELECT count(*) FROM as2_inbound_messages),
		(SELECT count(*) FROM events e JOIN as2_inbound_messages m USING(tenant_id,partner_id,event_id)
		 WHERE e.kind='AS2InboundRejected' AND e.resource_id=$1 AND m.rejection_id=e.resource_id AND m.file_id IS NULL AND m.evidence=e.payload)`,
		rejected.Rejection.ID).Scan(&files, &receipts, &rejectionEvents)
	tx.Tx.Rollback(ctx)
	if err != nil || files != 2 || receipts != 3 || rejectionEvents != 1 {
		t.Fatal("replay, conflict, or retention failure changed committed cardinality", files, receipts, err)
	}
	tx, err = db.Begin(ctx, writerScope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Append(ctx, "AS2InboundRejected", secure.NewID(), rejected)
	if err != nil {
		tx.Tx.Rollback(ctx)
		t.Fatal(err)
	}
	var refusedWrite *pgconn.PgError
	if err = tx.Tx.Commit(ctx); !errors.As(err, &refusedWrite) || refusedWrite.Code != "23514" ||
		refusedWrite.Message != "AS2 inbound rejection requires its matching receipt" {
		t.Fatal("PostgreSQL committed a signed rejection event without its paired receipt", err)
	}
	inspection, err := service.Reconcile(ctx, scope)
	if err != nil || inspection.Counts["verified_receipt"] != 3 || inspection.Counts["verified"] != 2 || inspection.Counts["not_recorded_yet"] != 1 {
		t.Fatal("reconciliation did not distinguish two files, three receipts and the unreferenced stage", err)
	}
	// The same Message-ID with different ciphertext has different meaning,
	// even when both verified senders arrive before either response returns.
	// Exactly one request may win. The loser must not get the winner's signed
	// receipt, and later retries must preserve each request's outcome.
	competingID := "<competing@stock.example>"
	type competingOutcome struct {
		outcome
		wire []byte
	}
	competing := make(chan competingOutcome, 2)
	for _, wire := range [][]byte{envelope, read("alternate.der")} {
		wire := wire
		go func() {
			response, body, err := as2OpenSSLTLS(ctx, server, path("server.pem"), "/as2", headersFor(competingID, len(wire)), wire)
			competing <- competingOutcome{outcome{response, body, err}, wire}
		}()
	}
	left, right := <-competing, <-competing
	if left.err != nil || right.err != nil {
		t.Fatal("competing stock TLS requests did not finish", left.err, right.err)
	}
	winner, loser := left, right
	if winner.response.StatusCode != http.StatusOK {
		winner, loser = loser, winner
	}
	if winner.response.StatusCode != http.StatusOK || loser.response.StatusCode != http.StatusConflict ||
		loser.response.Header.Get("Message-ID") != "" || strings.Contains(loser.response.Header.Get("Content-Type"), "multipart/signed") {
		t.Fatal("changed ciphertext reused a signed receipt or both competing requests were accepted", left.response.StatusCode, right.response.StatusCode)
	}
	verify("competing-receipt", competingID, winner.response, winner.body, true)
	if _, _, err = service.Download(ctx, scope, lookup(competingID).File.ID); !errors.Is(err, store.ErrState) {
		t.Fatal("competing request bypassed the active intake hold", err)
	}
	winningReplay, winningBody := send(competingID, winner.wire, nil)
	if winningReplay.StatusCode != http.StatusOK || !bytes.Equal(winningBody, winner.body) ||
		winningReplay.Header.Get("Message-ID") != winner.response.Header.Get("Message-ID") ||
		winningReplay.Header.Get("Date") != winner.response.Header.Get("Date") ||
		winningReplay.Header.Get("Content-Type") != winner.response.Header.Get("Content-Type") {
		t.Fatal("winning concurrent request did not replay its exact committed receipt")
	}
	losingReplay, _ := send(competingID, loser.wire, nil)
	if losingReplay.StatusCode != http.StatusConflict || losingReplay.Header.Get("Message-ID") != "" {
		t.Fatal("losing concurrent request later obtained a signed receipt")
	}
	tx, err = db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	err = tx.Tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM files),(SELECT count(*) FROM as2_inbound_messages)`).Scan(&files, &receipts)
	tx.Tx.Rollback(ctx)
	if err != nil || files != 3 || receipts != 4 {
		t.Fatal("competing ciphertext created a second acceptance or changed retained cardinality", files, receipts, err)
	}
	stop()
	conf.EnvelopeProfile = secure.AS2EnvelopeAES256CBC
	config, err = json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("receive-cbc.json"), config)
	for i, arg := range args {
		if arg == "--request-file" {
			args[i+1] = path("receive-cbc.json")
		}
	}
	server, stop = startAS2NativeReceiver(t, ctx, args)
	cbcID := "<cbc@stock.example>"
	ssl("cms", "-encrypt", "-binary", "-in", "signed.mime", "-outform", "DER", "-out", "cbc.der", "-aes-256-cbc",
		"-recip", "receiver.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	cbc := read("cbc.der")
	response, _ = send("<cbc-wrong-profile@stock.example>", envelope, nil)
	if response.StatusCode != http.StatusBadRequest || lookup("<cbc-wrong-profile@stock.example>") != nil {
		t.Fatal("the CBC route admitted an authenticated envelope from another profile")
	}
	// smime-type is optional in RFC 8551 and OpenSSL 3.0 omits it. Without it
	// the envelope itself must still be the agreed kind.
	unlabelled := func(h http.Header) { h.Set("Content-Type", `application/pkcs7-mime; name="smime.p7m"`) }
	response, _ = send("<unlabelled-wrong-profile@stock.example>", envelope, unlabelled)
	if response.StatusCode != http.StatusForbidden || lookup("<unlabelled-wrong-profile@stock.example>") != nil {
		t.Fatal("the CBC route admitted an unlabelled envelope from another profile", response.StatusCode)
	}
	unlabelledID := "<unlabelled-cbc@stock.example>"
	// Its own ciphertext: the same one under two Message-IDs is a conflict.
	ssl("cms", "-encrypt", "-binary", "-in", "signed.mime", "-outform", "DER", "-out", "unlabelled.der", "-aes-256-cbc",
		"-recip", "receiver.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	response, mdn = send(unlabelledID, read("unlabelled.der"), unlabelled)
	verify("unlabelled-receipt", unlabelledID, response, mdn, true)
	response, mdn = send(cbcID, cbc, func(h http.Header) {
		h.Set("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m")
	})
	verify("cbc-receipt", cbcID, response, mdn, true)
	cbcFile := lookup(cbcID).File
	verified, err := disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, cbcFile.ID), cbcFile.Size, cbcFile.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	cbcBytes, err := io.ReadAll(verified)
	verified.Close()
	if err != nil || !bytes.Equal(cbcBytes, payload) {
		t.Fatal("the held CBC file differed from the authenticated binary payload", err)
	}
	changedCBC := bytes.Clone(cbc)
	changedCBC[len(changedCBC)-1] ^= 1
	response, _ = send("<cbc-bad-padding@stock.example>", changedCBC, func(h http.Header) {
		h.Set("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m")
	})
	if response.StatusCode != http.StatusForbidden || lookup("<cbc-bad-padding@stock.example>") != nil {
		t.Fatal("changed CBC ciphertext entered custody or produced a receipt")
	}
	stop()
	conf.EnvelopeProfile = ""
	for i, arg := range args {
		if arg == "--request-file" {
			args[i+1] = path("receive.json")
		}
	}
	server, stop = startAS2NativeReceiver(t, ctx, args)
	if _, err = db.ChangeAccount(ctx, scope, "as2-revoke-writer", store.AccountCommand{Operation: "revoke", ID: writerID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	refused, _ := send(heldID, heldEnvelope, nil)
	if refused.StatusCode != 403 || refused.Header.Get("Message-ID") != "" {
		t.Fatal("revoked actor could replay an existing receipt")
	}
	refused, _ = send(rejectedID, rejectedEnvelope, nil)
	if refused.StatusCode != 403 || refused.Header.Get("Message-ID") != "" {
		t.Fatal("revoked actor could replay a persisted rejection")
	}
	t.Log("stock OpenSSL verified and replayed a signed processing rejection without creating a file")
	stop()
}

func as2OpenSSLTLS(ctx context.Context, address, ca, path string, headers http.Header, wire []byte) (*http.Response, []byte, error) {
	request := new(bytes.Buffer)
	fmt.Fprintf(request, "POST %s HTTP/1.1\r\nHost: %s\r\n", path, address)
	if err := headers.Write(request); err != nil {
		return nil, nil, err
	}
	request.WriteString("\r\n")
	request.Write(wire)
	c := exec.CommandContext(ctx, "openssl", "s_client", "-quiet", "-tls1_3", "-connect", address, "-verify_ip", "127.0.0.1",
		"-verify_return_error", "-CAfile", ca)
	c.Stdin = request
	raw, err := c.Output()
	if err != nil {
		var said []byte
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			said = exit.Stderr[max(0, len(exit.Stderr)-600):]
		}
		return nil, nil, fmt.Errorf("stock TLS client did not complete the request: %w; it had read %d bytes and said %q", err, len(raw), said)
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), &http.Request{Method: http.MethodPost})
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, as2.MaxSignedMDN+1))
	if err != nil || len(data) > as2.MaxSignedMDN {
		return nil, nil, errors.New("reply exceeded the bounded MDN profile")
	}
	return response, data, nil
}

func startAS2NativeReceiver(t *testing.T, ctx context.Context, args []string) (string, func()) {
	t.Helper()
	child := exec.CommandContext(ctx, os.Args[0], args...)
	stderr := new(bytes.Buffer)
	child.Stderr = stderr
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = child.Process.Kill(); _ = child.Wait() }) }
	t.Cleanup(stop)
	line := make(chan string, 1)
	go func() {
		input := bufio.NewScanner(output)
		if input.Scan() {
			line <- input.Text()
		} else {
			line <- ""
		}
	}()
	select {
	case ready := <-line:
		address, ok := strings.CutPrefix(ready, "freightctl AS2 receiver listening on ")
		host, _, err := net.SplitHostPort(address)
		if !ok || err != nil || host != "127.0.0.1" {
			stop()
			t.Fatalf("native AS2 receiver did not open its loopback listener: %s", stderr.Bytes())
		}
		return address, stop
	case <-ctx.Done():
		t.Fatal("native AS2 listener did not become ready", ctx.Err())
		return "", nil
	}
}
