//go:build integration && cmspeer

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	"github.com/ctlplne/freightctl/internal/as2recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestNativeAS2MessageCertificateRollover(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real task-owned PostgreSQL references required")
	}
	dir := privateCLIDirectory(t)
	operator, operatorHash := as2HTTPToken(t, dir, "rotation-owner")
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: operatorHash}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, operator); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	path := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) []byte { return readAS2Fixture(t, path(name)) }
	pin := func(cert string) string { return secure.Digest(read(cert + ".der")) }
	ssl := func(args ...string) {
		t.Helper()
		if err := as2HTTPSOpenSSL(ctx, dir, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"old-sender", "new-sender", "receipt"} {
		generateAS2PeerCertificate(ssl, name, "digitalSignature")
	}
	for _, name := range []string{"old-recipient", "new-recipient"} {
		generateAS2PeerCertificate(ssl, name, "keyEncipherment")
	}
	ssl("req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1", "-subj", "/CN=localhost",
		"-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "tls.key", "-out", "tls.pem")
	const from, to = "stock-rotation-sender", "freightctl-rotation-receiver"
	old := as2recv.Config{Schema: 1, From: from, To: to, Directory: "/",
		SenderCert: path("old-sender.der"), SenderPin: pin("old-sender"),
		RecipientCert: path("old-recipient.der"), RecipientKey: path("old-recipient.pkcs8"), RecipientPin: pin("old-recipient"),
		ReceiptCert: path("receipt.der"), ReceiptKey: path("receipt.pkcs8"), ReceiptPin: pin("receipt")}
	current := old
	current.SenderCert, current.SenderPin = path("new-sender.der"), pin("new-sender")
	current.RecipientCert, current.RecipientKey, current.RecipientPin = path("new-recipient.der"), path("new-recipient.pkcs8"), pin("new-recipient")
	start := func(conf as2recv.Config, previousUntil *time.Time) (string, func()) {
		t.Helper()
		if previousUntil != nil {
			conf.PreviousMessageCertificates = &as2recv.PreviousMessageCertificates{
				MessageCertificates: as2recv.MessageCertificates{SenderCert: old.SenderCert, SenderPin: old.SenderPin,
					RecipientCert: old.RecipientCert, RecipientKey: old.RecipientKey, RecipientPin: old.RecipientPin},
				ReceiveUntil: previousUntil.UTC().Format(time.RFC3339),
			}
		}
		config, err := json.Marshal(conf)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path("receive.json"), config, 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"-test.run=^TestAS2CommandProcess$", "--", "serve-as2", "--listen", "127.0.0.1:0",
			"--dsn-file", runtimeRef, "--tenant", scope.Tenant, "--partner", scope.Partner,
			"--request-file", path("receive.json"), "--storage", path("storage"), "--cert", path("tls.pem"), "--key", path("tls.key"),
			"--max-file-bytes", "1048576", "--max-stored-bytes", "16777216", "--namespace-max-entries", "100"}
		args = append(args, "--token-file", operator)
		return startAS2NativeReceiver(t, ctx, args)
	}
	entity := []byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\noriginal rotation payload\x00\xff\r\n")
	writeProtectedCLIReference(t, path("entity.mime"), entity)
	for _, name := range []string{"old-sender", "new-sender"} {
		ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "entity.mime", "-signer", name+".pem", "-inkey", name+".key",
			"-md", "sha256", "-outform", "SMIME", "-out", name+".mime")
	}
	wrap := func(sender, recipient, name string) []byte {
		t.Helper()
		ssl("cms", "-encrypt", "-binary", "-in", sender+".mime", "-outform", "DER", "-out", name+".der", "-aes-256-gcm",
			"-recip", recipient+".pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
		return read(name + ".der")
	}
	date := time.Now().UTC().Format(http.TimeFormat)
	headersFor := func(id string, wire []byte) http.Header {
		headers := make(http.Header)
		for name, value := range map[string]string{
			"AS2-From": from, "AS2-To": to, "Message-ID": id, "Date": date, "Connection": "close",
			"Content-Type":              "application/pkcs7-mime; smime-type=authEnveloped-data",
			"Content-Transfer-Encoding": "binary", "Content-Length": strconv.Itoa(len(wire)),
			"Disposition-Notification-To":      "receipt@stock.example",
			"Disposition-Notification-Options": "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256",
		} {
			headers.Set(name, value)
		}
		return headers
	}
	send := func(server, id string, wire []byte, status int) (*http.Response, []byte) {
		t.Helper()
		response, body, err := as2OpenSSLTLS(ctx, server, path("tls.pem"), "/as2", headersFor(id, wire), wire)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != status {
			t.Fatalf("AS2 response for %s got status %d, want %d", id, response.StatusCode, status)
		}
		if status != 200 && response.Header.Get("Message-ID") != "" {
			t.Fatal("refused message got a receipt")
		}
		return response, body
	}
	outcome := func(id string) *store.AS2Inbound {
		t.Helper()
		identity, _ := as2.MessageIDIdentity(id)
		b := store.AS2InboundBinding{From: from, To: to, MessageIDHash: secure.Digest([]byte(identity))}
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		record, err := tx.AS2Inbound(ctx, b.Key())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	verify := func(id string, config as2recv.Config, response *http.Response, body []byte) {
		t.Helper()
		capture, err := as2.CaptureMDN(response.Header.Get("Content-Type"), body)
		if err != nil {
			t.Fatal(err)
		}
		name := "receipt-" + secure.Digest([]byte(id))
		writeProtectedCLIReference(t, path(name+".mime"), capture)
		ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", name+".mime", "-nointern",
			"-certfile", "receipt.pem", "-CAfile", "receipt.pem", "-out", name+"-report.mime")
		expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: id, FinalRecipient: to, ContentMIC: secure.Digest(entity), SignerPin: old.ReceiptPin}
		proof, err := as2.VerifyMDNCapture(as2.DispositionProfile, expected, capture, read("receipt.der"), time.Now())
		if err != nil || proof.ReportSHA256 != secure.Digest(read(name+"-report.mime")) {
			t.Fatal("receipt did not bind the authorized MIME and original Message-ID", err)
		}
		record := outcome(id)
		if record == nil || record.File.ID == "" || record.Binding.SenderPin != config.SenderPin ||
			record.Binding.RecipientPin != config.RecipientPin || record.Receipt.SHA256 != secure.Digest(body) {
			t.Fatal("durable outcome did not identify the sender and recipient pair actually used")
		}
	}
	server, stop := start(old, nil)
	const firstID = "<before-key-rotation@stock.example>"
	before := wrap("old-sender", "old-recipient", "old-first")
	firstResponse, firstBody := send(server, firstID, before, 200)
	verify(firstID, old, firstResponse, firstBody)
	firstFile := outcome(firstID).File.ID
	stop()

	until := time.Now().Add(time.Hour)
	server, stop = start(current, &until)
	response, body := send(server, firstID, before, 200)
	if !bytes.Equal(firstBody, body) || response.Header.Get("Message-ID") != firstResponse.Header.Get("Message-ID") ||
		outcome(firstID).File.ID != firstFile {
		t.Fatal("overlap replay changed the previously committed outcome")
	}
	for _, input := range []struct {
		name, sender, recipient string
		cfg                     as2recv.Config
	}{
		{"old-during-overlap", "old-sender", "old-recipient", old},
		{"new-during-overlap", "new-sender", "new-recipient", current},
		{"old-sender-new-recipient", "old-sender", "new-recipient", as2recv.Config{}},
		{"new-sender-old-recipient", "new-sender", "old-recipient", as2recv.Config{}},
	} {
		id := "<" + input.name + "@stock.example>"
		wire := wrap(input.sender, input.recipient, input.name)
		if input.cfg.SenderPin == "" {
			send(server, id, wire, 403)
			if outcome(id) != nil {
				t.Fatal("mixed certificate pair reached durable custody")
			}
			continue
		}
		response, body := send(server, id, wire, 200)
		verify(id, input.cfg, response, body)
	}
	if err := os.Rename(old.RecipientKey, path("old-private-unavailable")); err != nil {
		t.Fatal(err)
	}
	const independentID = "<new-key-independent@stock.example>"
	response, body = send(server, independentID, wrap("new-sender", "new-recipient", "new-independent"), 200)
	verify(independentID, current, response, body)
	if err := os.Rename(path("old-private-unavailable"), old.RecipientKey); err != nil {
		t.Fatal(err)
	}
	stop()

	t.Run("cutoff while waiting for custody", func(t *testing.T) {
		const id = "<pending-at-key-cutoff@stock.example>"
		wire := wrap("old-sender", "old-recipient", "pending-cutoff")
		blocker, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Tx.Rollback(ctx)
		if err = blocker.TryCustodyGeneration(ctx); err != nil {
			t.Fatal(err)
		}
		now, err := blocker.DatabaseTime(ctx)
		if err != nil {
			t.Fatal(err)
		}
		cutoff := now.Add(8 * time.Second).UTC().Truncate(time.Second)
		address, stop := start(current, &cutoff)
		defer stop()
		replies := make(chan error, 1)
		go func() {
			res, _, err := as2OpenSSLTLS(ctx, address, path("tls.pem"), "/as2", headersFor(id, wire), wire)
			if err == nil && (res.StatusCode != 403 || res.Header.Get("Message-ID") != "") {
				err = fmt.Errorf("expired in-flight message returned status %d with receipt present %t", res.StatusCode, res.Header.Get("Message-ID") != "")
			}
			replies <- err
		}()
		var waiting bool
		for now.Before(cutoff) && !waiting {
			err = blocker.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
				WHERE locktype='advisory' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
			if err != nil {
				t.Fatal(err)
			}
			now, err = blocker.DatabaseTime(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !waiting {
				time.Sleep(25 * time.Millisecond)
			}
		}
		if !waiting || !now.Before(cutoff) {
			t.Fatal("old certificate pair did not reach the custody lock before its deadline")
		}
		for now.Before(cutoff) {
			time.Sleep(cutoff.Sub(now))
			now, err = blocker.DatabaseTime(ctx)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err = blocker.Tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err = <-replies; err != nil {
			t.Fatal(err)
		}
		if outcome(id) != nil {
			t.Fatal("an expired in-flight certificate pair created a durable outcome")
		}
	})

	expired := time.Now().Add(-time.Minute)
	server, stop = start(current, &expired)
	const expiredID = "<expired-old-message@stock.example>"
	send(server, expiredID, wrap("old-sender", "old-recipient", "expired-old"), 403)
	send(server, firstID, before, 403)
	if outcome(expiredID) != nil || outcome(firstID).File.ID != firstFile {
		t.Fatal("expired overlap mutated the committed outcomes")
	}
	stop()
	server, stop = start(current, nil)
	defer stop()
	const removedID = "<removed-old-message@stock.example>"
	send(server, removedID, wrap("old-sender", "old-recipient", "removed-old"), 403)
	if outcome(removedID) != nil {
		t.Fatal("removed certificate pair created an acceptance")
	}
	t.Log("stock OpenSSL proved pair-bound receive overlap, durable pin evidence, exact replay, cutoff and removal")
}
