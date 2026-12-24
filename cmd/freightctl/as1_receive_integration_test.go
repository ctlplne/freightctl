//go:build integration && cmspeer

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestNativeAS1MailDropReceive proves AS1 (RFC 3335) receiving with stock,
// independent tools on both sides. OpenSSL plays the trading partner: it
// signs the file and encrypts it to our pinned certificate. Stock curl and
// Python smtplib carry it over implicit TLS. OpenSSL then checks the signed
// receipt freightctl kept in custody.
func TestNativeAS1MailDropReceive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl required")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("stock python3 required")
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) {
		t.Helper()
		os.Remove(path(name))
		writeProtectedCLIReference(t, path(name), data)
	}
	sslErr := func(args ...string) error {
		command := exec.CommandContext(ctx, "openssl", args...)
		command.Dir = dir
		return command.Run()
	}
	ssl := func(args ...string) {
		t.Helper()
		if err := sslErr(args...); err != nil {
			t.Fatalf("independent OpenSSL %s failed: %v", args[0], err)
		}
	}

	// The partner's signing certificate, our decryption certificate, our
	// receipt signing certificate, and a stranger's certificate.
	for name, usage := range map[string]string{"sender": "digitalSignature", "recipient": "keyEncipherment", "receipt": "digitalSignature", "other": "digitalSignature,keyEncipherment"} {
		generateAS2PeerCertificate(ssl, name, usage)
		for _, ext := range []string{".der", ".pkcs8", ".pem", ".key"} {
			if err := os.Chmod(path(name+ext), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokenFile := path("writer.token")
	if err := secure.WriteToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokenFile); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	scope.TokenHash = secure.Digest(token.Bytes)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := path("custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	for i, folder := range []string{"/inbound", "/inbound/edi"} {
		if _, err := service.PathCommand(ctx, scope, "as1-route-"+string(rune('a'+i)), store.PathCommand{Operation: "mkdir", Path: folder}); err != nil {
			t.Fatal(err)
		}
	}

	cert, key := path("smtps.crt"), path("smtps.key")
	if err := secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	route := map[string]any{
		"sender":                               "sender@partner.example",
		"sender_certificate_reference":         path("sender.der"),
		"sender_certificate_sha256":            secure.Digest(read("sender.der")),
		"recipient_certificate_reference":      path("recipient.der"),
		"recipient_certificate_sha256":         secure.Digest(read("recipient.der")),
		"recipient_key_reference":              path("recipient.pkcs8"),
		"receipt_signer_certificate_reference": path("receipt.der"),
		"receipt_signer_certificate_sha256":    secure.Digest(read("receipt.der")),
		"receipt_signer_key_reference":         path("receipt.pkcs8"),
	}
	config, _ := json.Marshal(map[string]any{"schema_version": 1, "domain": "files.example.net", "max_message_bytes": 2 << 20,
		"routes": []any{map[string]any{"name": "edi", "directory": "/inbound/edi", "as1": route}}})
	write("mail.json", config)
	logPath := path("smtps.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	daemon := exec.Command(binary, "serve-smtps", "--dsn-file", runtimeRef, "--storage", storage, "--listen", "127.0.0.1:0",
		"--cert", cert, "--key", key, "--request-file", path("mail.json"), "--max-file-bytes", "1048576", "--max-stored-bytes", "67108864")
	daemon.Stderr = logFile
	stdout, _ := daemon.StdoutPipe()
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	t.Cleanup(func() {
		daemon.Process.Kill()
		<-exited
	})
	lines := bufio.NewScanner(stdout)
	listening := lines.Scan() && strings.Contains(lines.Text(), "listening on")
	// Start the exit waiter before any failure: the cleanup above waits for
	// it, so failing first would leave the test hung instead of failed.
	go func() { io.Copy(io.Discard, stdout); exited <- daemon.Wait() }()
	if !listening {
		t.Fatalf("daemon did not report its listener: %q", lines.Text())
	}
	address := strings.Fields(lines.Text())[6]
	host, port, _ := strings.Cut(address, ":")
	user := scope.Tenant + "/" + scope.Partner
	if err := os.WriteFile(path("netrc"), []byte("machine "+host+" login "+user+" password "+string(token.Bytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	curlSend := func(message []byte) (string, error) {
		t.Helper()
		name := secure.NewID() + ".eml"
		write(name, message)
		out, err := exec.CommandContext(ctx, curl, "--silent", "--show-error", "--ssl-reqd", "--cacert", cert, "--netrc-file", path("netrc"),
			"--login-options", "AUTH=PLAIN", "--mail-from", "sender@partner.example", "--mail-rcpt", "edi@files.example.net",
			"--upload-file", path(name), "smtps://"+address).CombinedOutput()
		return string(out), err
	}
	write("smtp_client.py", []byte(smtpClientScript))
	pythonSend := func(message []byte) (int, string) {
		t.Helper()
		name := secure.NewID() + ".eml"
		write(name, message)
		cmd := exec.CommandContext(ctx, python, "-I", path("smtp_client.py"), "send", host, port, cert, user, "edi@files.example.net", path(name))
		cmd.Stdin = bytes.NewReader(append(append([]byte{}, token.Bytes...), '\n'))
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("python send: %v %s", err, out)
		}
		var r struct {
			Code  int
			Reply string
		}
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatal(err)
		}
		return r.Code, r.Reply
	}
	folderOf := func(id string) string { return "/inbound/edi/mail-" + secure.Digest([]byte("edi\n" + id))[:24] }
	custodyRead := func(virtual string) ([]byte, *store.File) {
		t.Helper()
		f, r, err := service.OpenPathReader(ctx, scope, virtual)
		if err != nil {
			t.Fatalf("read %s: %v", virtual, err)
		}
		defer r.Close()
		b, err := io.ReadAll(io.NewSectionReader(r, 0, f.Size))
		if err != nil {
			t.Fatal(err)
		}
		return b, f
	}
	listing := func(folder string) []string {
		t.Helper()
		page, err := service.ListPath(ctx, scope, folder, "", 100)
		if err != nil {
			t.Fatalf("list %s: %v", folder, err)
		}
		var names []string
		for _, e := range page.Entries {
			names = append(names, filepath.Base(e.Path))
		}
		return names
	}

	// The partner's side, entirely in OpenSSL: sign the MIME file part, then
	// encrypt the signed multipart to a recipient certificate.
	payload := make([]byte, 96<<10)
	secure.FillRandom(payload)
	entity := []byte("Content-Type: application/edi-x12\r\nContent-Disposition: attachment; filename=\"invoice-850.x12\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		wrap76(base64.StdEncoding.EncodeToString(payload)) + "\r\n")
	write("entity.mime", entity)
	seal := func(signer, recipient, cipher string) []byte {
		t.Helper()
		ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "entity.mime", "-signer", signer+".pem", "-inkey", signer+".key",
			"-md", "sha256", "-outform", "SMIME", "-out", "signed.mime")
		os.Remove(path("envelope.smime"))
		ssl("cms", "-encrypt", "-binary", "-crlfeol", "-in", "signed.mime", "-outform", "SMIME", "-out", "envelope.smime", cipher,
			"-recip", recipient+".pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
		// OpenSSL wraps the base64 body with bare LF. SMTP carries CRLF lines,
		// so the partner's mail agent converts them, as this does; base64
		// line breaks never change the decoded envelope.
		return bytes.ReplaceAll(bytes.ReplaceAll(read("envelope.smime"), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	}
	headers := func(id, from string, receipt ...string) string {
		h := "Message-ID: " + id + "\r\nFrom: Partner EDI <" + from + ">\r\nTo: edi@files.example.net\r\nSubject: AS1 " + id + "\r\n"
		if len(receipt) == 2 {
			h += "Disposition-Notification-To: " + receipt[0] + "\r\nDisposition-Notification-Options: " + receipt[1] + "\r\n"
		}
		return h
	}
	const options = "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256"
	envelope := seal("sender", "recipient", "-aes-256-gcm")
	// RFC 8551 makes smime-type optional. OpenSSL 3.6 writes it for
	// AuthEnvelopedData and OpenSSL 3.0 does not, so both forms are sent.
	const label = "smime-type=authEnveloped-data; "
	labelled, unlabelled := envelope, bytes.Replace(envelope, []byte(label), nil, 1)
	if !bytes.Contains(envelope, []byte(label)) {
		labelled = bytes.Replace(envelope, []byte("application/pkcs7-mime; "), []byte("application/pkcs7-mime; "+label), 1)
	}
	if !bytes.Contains(labelled, []byte(label)) || bytes.Contains(unlabelled, []byte("smime-type")) ||
		bytes.Contains(bytes.ReplaceAll(envelope, []byte("\r\n"), nil), []byte("\n")) {
		t.Fatalf("OpenSSL did not produce a CRLF AuthEnvelopedData S/MIME entity:\n%.300s", envelope)
	}
	envelopeDER := smimeBody(t, envelope)

	// 1. Stock curl delivers a signed, encrypted AS1 message that asks for a
	// signed receipt. The file, a verification record and the receipt land
	// in one message folder, then the ready manifest.
	id := "<as1-" + secure.NewID() + "@partner.example>"
	message := append([]byte(headers(id, "sender@partner.example", "sender@partner.example", options)), envelope...)
	if out, err := curlSend(message); err != nil {
		text, _ := os.ReadFile(logPath)
		t.Fatalf("stock curl AS1 send: %v %s\n%s", err, out, text)
	}
	folder := folderOf(id)
	if names := listing(folder); strings.Join(names, ",") != "as1-mdn.mime,as1-receipt.json,invoice-850.x12,ready.json" {
		t.Fatalf("AS1 message folder: %v", names)
	}
	got, first := custodyRead(folder + "/invoice-850.x12")
	if !bytes.Equal(got, payload) {
		t.Fatal("AS1 payload differs from the bytes OpenSSL signed")
	}
	mdn, firstMDN := custodyRead(folder + "/as1-mdn.mime")
	recordBytes, _ := custodyRead(folder + "/as1-receipt.json")
	var record map[string]any
	if err := json.Unmarshal(recordBytes, &record); err != nil {
		t.Fatal(err)
	}
	signed := secure.Digest(entity)
	for k, want := range map[string]any{
		"profile": "as1-smime-email-signed-mdn-sha256-v1", "message_id": id, "sender": "sender@partner.example",
		"final_recipient": "edi@files.example.net", "envelope_profile": "as2-authentically-enveloped-signed-mime-v1",
		"envelope_sha256": secure.Digest(envelopeDER), "signed_entity_sha256": signed,
		"signer_certificate_sha256": secure.Digest(read("sender.der")), "recipient_certificate_sha256": secure.Digest(read("recipient.der")),
		"payload_name": "invoice-850.x12", "payload_size_bytes": float64(len(payload)), "payload_sha256": secure.Digest(payload),
		"receipt_requested": true, "receipt_sha256": secure.Digest(mdn), "receipt_signer_certificate_sha256": secure.Digest(read("receipt.der")),
		"receipt_transmission": "not sent by the mail drop", "business_acceptance": "unknown",
	} {
		if record[k] != want {
			t.Fatalf("AS1 record %s = %v, want %v", k, record[k], want)
		}
	}
	// OpenSSL verifies the receipt against our receipt certificate alone,
	// and the report names the original message and the exact signed bytes.
	write("mdn.mime", mdn)
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "mdn.mime", "-nointern", "-certfile", "receipt.pem",
		"-CAfile", "receipt.pem", "-out", "mdn-report.mime")
	report := string(read("mdn-report.mime"))
	sum, _ := hex.DecodeString(signed)
	for _, want := range []string{"Final-Recipient: rfc822; edi@files.example.net", "Original-Message-ID: " + id,
		"Disposition: automatic-action/MDN-sent-automatically; processed", "Received-Content-MIC: " + base64.StdEncoding.EncodeToString(sum) + ", sha-256"} {
		if !strings.Contains(report, want) {
			t.Fatalf("independently verified receipt lacks %q:\n%s", want, report)
		}
	}
	if sslErr("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "mdn.mime", "-nointern", "-certfile", "other.pem",
		"-CAfile", "other.pem", "-out", "mdn-other.mime") == nil {
		t.Fatal("OpenSSL accepted the receipt under a stranger's certificate")
	}

	// 2. A resend after a lost reply replays: the same revisions, and a
	// receipt rebuilt to the identical bytes.
	if out, err := curlSend(message); err != nil {
		t.Fatalf("AS1 resend: %v %s", err, out)
	}
	if _, again := custodyRead(folder + "/invoice-850.x12"); again.ID != first.ID {
		t.Fatal("resend created a new payload revision")
	}
	if again, f := custodyRead(folder + "/as1-mdn.mime"); f.ID != firstMDN.ID || !bytes.Equal(again, mdn) {
		t.Fatal("resend changed the signed receipt")
	}

	// 3. Python smtplib: a message without a receipt request is accepted with
	// a record and no receipt; the 250 names its batch.
	plainID := "<as1-noreceipt-" + secure.NewID() + "@partner.example>"
	if code, reply := pythonSend(append([]byte(headers(plainID, "sender@partner.example")), envelope...)); code != 250 ||
		reply != "2.0.0 accepted verified AS1 message as "+filepath.Base(folderOf(plainID)) {
		t.Fatalf("AS1 without receipt: %d %s", code, reply)
	}
	if names := listing(folderOf(plainID)); strings.Join(names, ",") != "as1-receipt.json,invoice-850.x12,ready.json" {
		t.Fatalf("AS1 without receipt folder: %v", names)
	}
	for form, message := range map[string][]byte{"with": labelled, "without": unlabelled} {
		id := "<as1-" + form + "-label-" + secure.NewID() + "@partner.example>"
		if code, reply := pythonSend(append([]byte(headers(id, "sender@partner.example")), message...)); code != 250 {
			t.Fatalf("AS1 %s smime-type: %d %s", form, code, reply)
		}
		if got, _ := custodyRead(folderOf(id) + "/invoice-850.x12"); !bytes.Equal(got, payload) {
			t.Fatalf("AS1 %s smime-type: payload differs", form)
		}
	}

	// 4. Refusals a partner can act on. Each leaves nothing behind.
	fresh := func() string { return "<as1-refused-" + secure.NewID() + "@partner.example>" }
	tampered := append([]byte{}, envelopeDER...)
	tampered[len(tampered)/2] ^= 1
	tamperedSMIME := smimeWith(envelope, tampered)
	strangerSigned := seal("other", "recipient", "-aes-256-gcm")
	strangerRecipient := seal("sender", "other", "-aes-256-gcm")
	cbc := seal("sender", "recipient", "-aes-256-cbc")
	if !bytes.Equal(smimeBody(t, envelope), envelopeDER) {
		t.Fatal("building refusal variants changed the accepted envelope")
	}
	for _, c := range []struct {
		name    string
		message []byte
		code    int
		status  string
	}{
		{"From differs from the agreement", append([]byte(headers(fresh(), "other@partner.example", "sender@partner.example", options)), envelope...), 550, "5.7.1"},
		{"receipt addressed elsewhere", append([]byte(headers(fresh(), "sender@partner.example", "audit@partner.example", options)), envelope...), 550, "5.7.1"},
		{"SHA-1 receipt requested", append([]byte(headers(fresh(), "sender@partner.example", "sender@partner.example",
			"signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha1")), envelope...), 550, "5.7.1"},
		{"signed by a stranger", append([]byte(headers(fresh(), "sender@partner.example", "sender@partner.example", options)), strangerSigned...), 554, "5.7.5"},
		{"encrypted to another certificate", append([]byte(headers(fresh(), "sender@partner.example", "sender@partner.example", options)), strangerRecipient...), 554, "5.7.5"},
		{"one flipped ciphertext bit", append([]byte(headers(fresh(), "sender@partner.example", "sender@partner.example", options)), tamperedSMIME...), 554, "5.7.5"},
		{"CBC instead of the agreed GCM", append([]byte(headers(fresh(), "sender@partner.example", "sender@partner.example", options)), cbc...), 550, "5.6.0"},
		// Without the label only the envelope itself tells the two apart.
		{"unlabelled CBC instead of the agreed GCM", append([]byte(headers(fresh(), "sender@partner.example", "sender@partner.example", options)),
			bytes.Replace(cbc, []byte("smime-type=enveloped-data; "), nil, 1)...), 554, "5.7.5"},
		{"ordinary unencrypted attachment", buildMail(fresh(), plainAttachment("invoice.x12", "ISA*00*")), 550, "5.6.0"},
	} {
		if code, reply := pythonSend(c.message); code != c.code || !strings.HasPrefix(reply, c.status) {
			t.Fatalf("%s: %d %s", c.name, code, reply)
		}
	}
	if names := listing("/inbound/edi"); len(names) != 4 {
		t.Fatalf("refused AS1 messages left folders: %v", names)
	}

	// 5. SIGTERM ends the daemon; the log names outcomes, never key material.
	daemon.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not stop")
	}
	exited <- nil
	text, _ := os.ReadFile(logPath)
	for _, want := range []string{`"as1":true`, `"reason":"as1_sender"`, `"reason":"as1_receipt_request"`, `"reason":"as1_security"`, `"reason":"as1_format"`} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("log lacks %s:\n%s", want, text)
		}
	}
	for _, secret := range [][]byte{token.Bytes, read("recipient.pkcs8")[40:72], read("receipt.pkcs8")[40:72]} {
		if bytes.Contains(text, secret) {
			t.Fatal("log contains secret material")
		}
	}
}

func wrap76(s string) string {
	var lines []string
	for len(s) > 76 {
		lines = append(lines, s[:76])
		s = s[76:]
	}
	return strings.Join(append(lines, s), "\r\n")
}

// smimeBody returns the DER envelope inside an S/MIME entity.
func smimeBody(t *testing.T, smime []byte) []byte {
	t.Helper()
	_, body, ok := bytes.Cut(smime, []byte("\r\n\r\n"))
	der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(body), "\r\n", ""))
	if !ok || err != nil || len(der) == 0 {
		t.Fatal("unreadable S/MIME entity", err)
	}
	return der
}

func smimeWith(smime, der []byte) []byte {
	head, _, _ := bytes.Cut(smime, []byte("\r\n\r\n"))
	return []byte(string(head) + "\r\n\r\n" + wrap76(base64.StdEncoding.EncodeToString(der)) + "\r\n")
}
