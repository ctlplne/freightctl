//go:build integration && cmspeer

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestNativeAS3FTPSReceive proves AS3 (RFC 4823) receiving with stock,
// independent tools. OpenSSL plays the trading partner's AS3 system: it
// signs the file and encrypts it to our pinned certificate. Stock curl is
// the partner's FTP client: it uploads over AUTH TLS with a credential
// confined to the route folder, then fetches our signed receipt from there.
// OpenSSL verifies that receipt with our receipt certificate alone.
func TestNativeAS3FTPSReceive(t *testing.T) {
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
	tokenFile := path("owner.token")
	if err := secure.WriteToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokenFile); err != nil {
		t.Fatal(err)
	}
	owner, err := secure.ReadSecret(tokenFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	scope.TokenHash = secure.Digest(owner.Bytes)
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
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	for i, folder := range []string{"/inbound", "/inbound/acme"} {
		mode := uint32(0o777)
		if _, err := service.PathCommand(ctx, scope, "as3-route-"+strconv.Itoa(i), store.PathCommand{Operation: "mkdir", Path: folder, Mode: &mode}); err != nil {
			t.Fatal(err)
		}
	}
	// The partner's credential sees only the route folder, as "/".
	partnerFile := path("partner.token")
	if err := secure.WriteToken(partnerFile); err != nil {
		t.Fatal(err)
	}
	partner, err := secure.ReadSecret(partnerFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer partner.Close()
	if _, err := db.ChangeAccount(ctx, scope, "as3-partner", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(partner.Bytes),
		Policy: &store.AccountPolicy{Label: "acme-as3", Root: "/inbound/acme", Permissions: []string{"read", "list", "write", "manage_paths"}}}); err != nil {
		t.Fatal(err)
	}

	cert, key := path("ftps.crt"), path("ftps.key")
	if err := secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	route := map[string]any{
		"name": "acme", "directory": "/inbound/acme", "sender": "ACME-EDI", "recipient": "freightctl-files",
		"sender_certificate_reference":         path("sender.der"),
		"sender_certificate_sha256":            secure.Digest(read("sender.der")),
		"recipient_certificate_reference":      path("recipient.der"),
		"recipient_certificate_sha256":         secure.Digest(read("recipient.der")),
		"recipient_key_reference":              path("recipient.pkcs8"),
		"receipt_signer_certificate_reference": path("receipt.der"),
		"receipt_signer_certificate_sha256":    secure.Digest(read("receipt.der")),
		"receipt_signer_key_reference":         path("receipt.pkcs8"),
	}
	config, _ := json.Marshal(map[string]any{"schema_version": 1, "as3_routes": []any{route}})
	write("as3.json", config)
	logPath := path("ftps.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	daemon := exec.Command(binary, "serve-ftps", "--dsn-file", runtimeRef, "--storage", storage, "--listen", "127.0.0.1:0",
		"--cert", cert, "--key", key, "--request-file", path("as3.json"), "--max-file-bytes", "1048576", "--max-stored-bytes", "67108864")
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
	address := strings.Fields(lines.Text())[5]

	// The partner's FTP client. Stock curl built on OpenSSL resumes the
	// control session's TLS 1.3 session on each data connection, which
	// freightctl requires. macOS curl (SecureTransport) does not, so there the
	// journey uses Python's standard ftplib with only that session reuse
	// added: a local stand-in, not stock-client proof; CI runs stock curl.
	version, _ := exec.CommandContext(ctx, curl, "--version").Output()
	stockCurl := strings.Contains(strings.SplitN(string(version), "\n", 2)[0], "OpenSSL/")
	t.Logf("AS3 partner FTP client: stock curl %v", stockCurl)
	if os.Getenv("FREIGHTCTL_AS3_REQUIRE_STOCK_CURL") == "1" && !stockCurl {
		t.Fatalf("stock curl built on OpenSSL is required here; found %q", strings.SplitN(string(version), "\n", 2)[0])
	}
	partnerConfig := path("partner.curl")
	write("partner.curl", []byte("user = "+strconv.Quote(scope.Tenant+"/"+scope.Partner+":"+string(partner.Bytes))+"\ncacert = "+strconv.Quote(cert)+
		"\nssl-reqd\ntls-max = \"1.3\"\nconnect-timeout = 3\nmax-time = 20\nnoproxy = \"*\"\nproto = \"=ftp,ftps\"\nshow-error\n"))
	write("ftp_client.py", []byte(as3FTPClientScript))
	host, port, _ := strings.Cut(address, ":")
	// client runs one partner operation and returns its exit code and the
	// server's replies as "< NNN text" lines, never the USER/PASS lines.
	client := func(op string, args ...string) (int, string) {
		t.Helper()
		var cmd *exec.Cmd
		if stockCurl {
			curlArgs := []string{"-q", "--silent", "--verbose", "--config", partnerConfig}
			switch op {
			case "stor", "appe":
				if op == "appe" {
					curlArgs = append(curlArgs, "--append")
				}
				curlArgs = append(curlArgs, "--upload-file", args[0], "ftp://"+address+"/"+args[1])
			case "retr":
				curlArgs = append(curlArgs, "--output", args[1], "ftp://"+address+"/"+args[0])
			case "cmd":
				for _, c := range args {
					curlArgs = append(curlArgs, "--quote", c)
				}
				curlArgs = append(curlArgs, "ftp://"+address+"/")
			}
			cmd = exec.CommandContext(ctx, curl, curlArgs...)
		} else {
			cmd = exec.CommandContext(ctx, "python3", append([]string{"-I", path("ftp_client.py"), host, port, cert, scope.Tenant + "/" + scope.Partner, op}, args...)...)
			cmd.Stdin = bytes.NewReader(append(append([]byte{}, partner.Bytes...), '\n'))
		}
		var diagnostic bytes.Buffer
		cmd.Stdout, cmd.Stderr = &diagnostic, &diagnostic
		err := cmd.Run()
		var replies []string
		for _, line := range strings.Split(diagnostic.String(), "\n") {
			if strings.HasPrefix(line, "< ") || strings.HasPrefix(line, "curl: ") {
				replies = append(replies, strings.TrimSpace(line))
			}
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), strings.Join(replies, "\n")
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, strings.Join(replies, "\n")
	}
	upload := func(message []byte, remote string) (int, string) {
		t.Helper()
		name := secure.NewID() + ".as3"
		write(name, message)
		return client("stor", path(name), remote)
	}
	folderOf := func(id string) string { return "/inbound/acme/as3-" + secure.Digest([]byte("acme\n" + id))[:24] }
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

	// The partner's AS3 system, entirely in OpenSSL: sign the MIME file part,
	// then encrypt the signed multipart to a recipient certificate as binary
	// DER (RFC 4823 carries the CMS body unencoded).
	payload := make([]byte, 96<<10)
	secure.FillRandom(payload)
	entity := []byte("Content-Type: application/edi-x12\r\nContent-Disposition: attachment; filename=\"invoice-850.x12\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		wrap76(base64.StdEncoding.EncodeToString(payload)) + "\r\n")
	write("entity.mime", entity)
	seal := func(signer, recipient, cipher string) []byte {
		t.Helper()
		ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "entity.mime", "-signer", signer+".pem", "-inkey", signer+".key",
			"-md", "sha256", "-outform", "SMIME", "-out", "signed.mime")
		os.Remove(path("envelope.der"))
		ssl("cms", "-encrypt", "-binary", "-in", "signed.mime", "-outform", "DER", "-out", "envelope.der", cipher,
			"-recip", recipient+".pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
		return read("envelope.der")
	}
	const options = "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256"
	type headers struct {
		id, from, to, receiptTo, options, smime, extra string
	}
	message := func(h headers, envelope []byte) []byte {
		if h.from == "" {
			h.from = "ACME-EDI"
		}
		if h.to == "" {
			h.to = "freightctl-files"
		}
		if h.smime == "" {
			h.smime = "authEnveloped-data"
		}
		text := "AS3-From: " + h.from + "\r\nAS3-To: " + h.to + "\r\nAS3-Version: 1.0\r\nMessage-ID: " + h.id +
			"\r\nDate: Fri, 04 Dec 2026 06:00:00 +0000\r\nSubject: AS3 invoice\r\nMIME-Version: 1.0\r\n"
		if h.receiptTo != "" {
			text += "Disposition-Notification-To: " + h.receiptTo + "\r\nDisposition-Notification-Options: " + h.options + "\r\n"
		}
		label := "smime-type=" + h.smime + "; "
		if h.smime == "none" { // optional in RFC 8551; OpenSSL 3.0 omits it
			label = ""
		}
		text += "Content-Type: application/pkcs7-mime; " + label + "name=\"smime.p7m\"\r\n" + h.extra + "\r\n"
		return append([]byte(text), envelope...)
	}
	envelope := seal("sender", "recipient", "-aes-256-gcm")

	// 1. Stock curl uploads a signed, encrypted AS3 message that asks for a
	// signed receipt. 226 comes only after the file, record and receipt are
	// filed in one folder with the ready manifest. Nothing is kept under the
	// uploaded name.
	id := "<as3-" + secure.NewID() + "@acme.example>"
	original := message(headers{id: id, receiptTo: "ftp://edi.acme.example/receipts", options: options}, envelope)
	if code, replies := upload(original, "850-batch.as3"); code != 0 || !strings.Contains(replies, "< 226 ") {
		text, _ := os.ReadFile(logPath)
		t.Fatalf("stock curl AS3 upload: %d\n%s\n%s", code, replies, text)
	}
	folder := folderOf(id)
	batch := filepath.Base(folder)
	if names := listing("/inbound/acme"); strings.Join(names, ",") != batch {
		t.Fatalf("route folder: %v", names)
	}
	if names := listing(folder); strings.Join(names, ",") != "as3-mdn.mime,as3-receipt.json,invoice-850.x12,ready.json" {
		t.Fatalf("AS3 message folder: %v", names)
	}
	got, first := custodyRead(folder + "/invoice-850.x12")
	if !bytes.Equal(got, payload) {
		t.Fatal("AS3 payload differs from the bytes OpenSSL signed")
	}
	mdn, firstMDN := custodyRead(folder + "/as3-mdn.mime")
	recordBytes, _ := custodyRead(folder + "/as3-receipt.json")
	var record map[string]any
	if err := json.Unmarshal(recordBytes, &record); err != nil {
		t.Fatal(err)
	}
	signed := secure.Digest(entity)
	for k, want := range map[string]any{
		"profile": "as3-ftps-smime-signed-mdn-sha256-v1", "route": "acme", "message_id": id, "as3_from": "ACME-EDI", "as3_to": "freightctl-files",
		"disposition_notification_to": "ftp://edi.acme.example/receipts", "envelope_profile": "as2-authentically-enveloped-signed-mime-v1",
		"envelope_sha256": secure.Digest(envelope), "signed_entity_sha256": signed,
		"signer_certificate_sha256": secure.Digest(read("sender.der")), "recipient_certificate_sha256": secure.Digest(read("recipient.der")),
		"payload_name": "invoice-850.x12", "payload_size_bytes": float64(len(payload)), "payload_sha256": secure.Digest(payload),
		"receipt_requested": true, "receipt_sha256": secure.Digest(mdn), "receipt_signer_certificate_sha256": secure.Digest(read("receipt.der")),
		"receipt_transmission": "fetched by the partner from the route folder", "business_acceptance": "unknown",
	} {
		if record[k] != want {
			t.Fatalf("AS3 record %s = %v, want %v", k, record[k], want)
		}
	}

	// 2. The partner fetches the receipt with stock curl from its own view of
	// the folder. OpenSSL verifies it against our receipt certificate alone.
	fetched := path("fetched-mdn.mime")
	if code, replies := client("retr", batch+"/as3-mdn.mime", fetched); code != 0 {
		t.Fatalf("partner receipt fetch: %d\n%s", code, replies)
	}
	if !bytes.Equal(read("fetched-mdn.mime"), mdn) {
		t.Fatal("the partner fetched different receipt bytes")
	}
	for _, want := range []string{"AS3-From: freightctl-files\r\n", "AS3-To: ACME-EDI\r\n", "AS3-Version: 1.0\r\n", "Date: Fri, 04 Dec 2026 06:00:00 +0000\r\n"} {
		if !bytes.Contains(mdn, []byte(want)) {
			t.Fatalf("receipt lacks %q", want)
		}
	}
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "fetched-mdn.mime", "-nointern", "-certfile", "receipt.pem",
		"-CAfile", "receipt.pem", "-out", "mdn-report.mime")
	report := string(read("mdn-report.mime"))
	sum, _ := hex.DecodeString(signed)
	for _, want := range []string{"Final-Recipient: rfc822; freightctl-files", "Original-Message-ID: " + id,
		"Disposition: automatic-action/MDN-sent-automatically; processed", "Received-Content-MIC: " + base64.StdEncoding.EncodeToString(sum) + ", sha-256"} {
		if !strings.Contains(report, want) {
			t.Fatalf("independently verified receipt lacks %q:\n%s", want, report)
		}
	}
	if sslErr("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "fetched-mdn.mime", "-nointern", "-certfile", "other.pem",
		"-CAfile", "other.pem", "-out", "mdn-other.mime") == nil {
		t.Fatal("OpenSSL accepted the receipt under a stranger's certificate")
	}

	// 3. A resend after a lost 226, under another file name, replays: the same
	// revisions and a receipt rebuilt to identical bytes.
	if code, replies := upload(original, "850-batch-again.as3"); code != 0 {
		t.Fatalf("AS3 resend: %d\n%s", code, replies)
	}
	if _, again := custodyRead(folder + "/invoice-850.x12"); again.ID != first.ID {
		t.Fatal("resend created a new payload revision")
	}
	if again, f := custodyRead(folder + "/as3-mdn.mime"); f.ID != firstMDN.ID || !bytes.Equal(again, mdn) {
		t.Fatal("resend changed the signed receipt")
	}
	// A different message that reuses the Message-ID is refused.
	if code, replies := upload(message(headers{id: id}, envelope), "reuse.as3"); code == 0 || !strings.Contains(replies, "as3_message_id_conflict") {
		t.Fatalf("Message-ID reuse: %d\n%s", code, replies)
	}

	// 4. A message without a receipt request is filed with a record only.
	plainID := "<as3-noreceipt-" + secure.NewID() + "@acme.example>"
	if code, replies := upload(message(headers{id: plainID}, envelope), "no-receipt.as3"); code != 0 {
		t.Fatalf("AS3 without receipt: %d\n%s", code, replies)
	}
	if names := listing(folderOf(plainID)); strings.Join(names, ",") != "as3-receipt.json,invoice-850.x12,ready.json" {
		t.Fatalf("AS3 without receipt folder: %v", names)
	}
	unlabelledID := "<as3-unlabelled-" + secure.NewID() + "@acme.example>"
	if code, replies := upload(message(headers{id: unlabelledID, smime: "none"}, envelope), "no-label.as3"); code != 0 {
		t.Fatalf("AS3 without smime-type: %d\n%s", code, replies)
	}
	if got, _ := custodyRead(folderOf(unlabelledID) + "/invoice-850.x12"); !bytes.Equal(got, payload) {
		t.Fatal("AS3 without smime-type: payload differs")
	}

	// 5. Refusals the partner can act on, each with its reason in the 550
	// reply. Each leaves nothing behind.
	fresh := func() string { return "<as3-refused-" + secure.NewID() + "@acme.example>" }
	tampered := append([]byte{}, envelope...)
	tampered[len(tampered)/2] ^= 1
	strangerSigned := seal("other", "recipient", "-aes-256-gcm")
	strangerRecipient := seal("sender", "other", "-aes-256-gcm")
	cbc := seal("sender", "recipient", "-aes-256-cbc")
	receipt := func(h headers) headers { h.receiptTo, h.options = "ftp://edi.acme.example/receipts", options; return h }
	for _, c := range []struct {
		name, reason string
		message      []byte
	}{
		{"AS3-From differs from the agreement", "as3_sender", message(receipt(headers{id: fresh(), from: "OTHER-EDI"}), envelope)},
		{"AS3-From differs only in case", "as3_sender", message(receipt(headers{id: fresh(), from: "acme-edi"}), envelope)},
		{"AS3-To names someone else", "as3_recipient", message(receipt(headers{id: fresh(), to: "someone-else"}), envelope)},
		{"SHA-1 receipt requested", "as3_receipt_request", message(headers{id: fresh(), receiptTo: "ftp://edi.acme.example/r",
			options: "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha1"}, envelope)},
		{"receipt to a mail address", "as3_receipt_request", message(headers{id: fresh(), receiptTo: "edi@acme.example", options: options}, envelope)},
		{"signed by a stranger", "as3_security", message(receipt(headers{id: fresh()}), strangerSigned)},
		{"encrypted to another certificate", "as3_security", message(receipt(headers{id: fresh()}), strangerRecipient)},
		{"one flipped ciphertext bit", "as3_security", message(receipt(headers{id: fresh()}), tampered)},
		{"CBC labelled as the agreed GCM", "as3_security", message(receipt(headers{id: fresh()}), cbc)},
		{"CBC without a label under a GCM agreement", "as3_security", message(receipt(headers{id: fresh(), smime: "none"}), cbc)},
		{"CBC under a GCM agreement", "as3_format", message(receipt(headers{id: fresh(), smime: "enveloped-data"}), cbc)},
		{"base64 transfer encoding", "as3_format", message(receipt(headers{id: fresh(), extra: "Content-Transfer-Encoding: base64\r\n"}), envelope)},
		{"ordinary unencrypted file", "as3_malformed", []byte("ISA*00*          *00*\n")},
	} {
		if code, replies := upload(c.message, "refused.as3"); code == 0 || !strings.Contains(replies, "< 550 ") || !strings.Contains(replies, "("+c.reason+")") {
			t.Fatalf("%s: %d\n%s", c.name, code, replies)
		}
	}
	if names := listing("/inbound/acme"); len(names) != 3 {
		t.Fatalf("refused AS3 messages left something behind: %v", names)
	}

	// 6. Nothing else may write in the route folder: no appended message, no
	// file beside the receipt, no folder, rename or removal.
	readyBefore, _ := custodyRead(folder + "/ready.json")
	// A valid message, so only the APPE rule can refuse the append.
	write("appended.as3", message(headers{id: "<as3-append-" + secure.NewID() + "@acme.example>"}, envelope))
	for name, op := range map[string][]string{
		"append":            {"appe", path("appended.as3"), "appended.as3"},
		"overwrite ready":   {"stor", path("entity.mime"), batch + "/ready.json"},
		"forged record":     {"stor", path("entity.mime"), batch + "/as3-receipt-2.json"},
		"make folder":       {"cmd", "MKD forged"},
		"rename receipt":    {"cmd", "RNFR " + batch + "/as3-mdn.mime", "RNTO " + batch + "/old.mime"},
		"delete receipt":    {"cmd", "DELE " + batch + "/as3-mdn.mime"},
		"remove the folder": {"cmd", "RMD " + batch},
	} {
		if code, replies := client(op[0], op[1:]...); code == 0 {
			t.Fatalf("%s admitted in the route folder:\n%s", name, replies)
		}
	}
	if names := listing(folder); strings.Join(names, ",") != "as3-mdn.mime,as3-receipt.json,invoice-850.x12,ready.json" {
		t.Fatalf("route folder changed: %v", names)
	}
	if after, _ := custodyRead(folder + "/ready.json"); !bytes.Equal(after, readyBefore) {
		t.Fatal("ready manifest changed")
	}

	// 7. Unreadable key material is temporary: 451, nothing stored, and the
	// same upload succeeds once the material is back.
	if err := os.Chmod(path("recipient.pkcs8"), 0o644); err != nil {
		t.Fatal(err)
	}
	retryID := "<as3-retry-" + secure.NewID() + "@acme.example>"
	retry := message(headers{id: retryID}, envelope)
	if code, replies := upload(retry, "retry.as3"); code == 0 || !strings.Contains(replies, "< 451 ") || !strings.Contains(replies, "(as3_material_unavailable)") {
		t.Fatalf("unreadable key material: %d\n%s", code, replies)
	}
	if err := os.Chmod(path("recipient.pkcs8"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, replies := upload(retry, "retry.as3"); code != 0 {
		t.Fatalf("retry after material restored: %d\n%s", code, replies)
	}
	if names := listing("/inbound/acme"); len(names) != 4 {
		t.Fatalf("route folder after retry: %v", names)
	}

	// 8. SIGTERM ends the daemon; its output holds no credential or key.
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
	for _, secret := range [][]byte{owner.Bytes, partner.Bytes, read("recipient.pkcs8")[40:72], read("receipt.pkcs8")[40:72]} {
		if bytes.Contains(text, secret) {
			t.Fatal("daemon output contains secret material")
		}
	}
}

// as3FTPClientScript is Python's standard ftplib FTP_TLS with one addition:
// each data connection resumes the control connection's TLS 1.3 session.
// The password arrives on stdin and is never printed.
const as3FTPClientScript = `import ftplib, ssl, sys
host, port, cafile, user, op = sys.argv[1:6]
args = sys.argv[6:]
class Bound(ftplib.FTP_TLS):
    def ntransfercmd(self, cmd, rest=None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        conn = self.context.wrap_socket(conn, server_hostname=self.host, session=self.sock.session)
        return conn, size
    def makepasv(self):
        return ftplib.parse229(self.sendcmd("EPSV"), self.sock.getpeername())
ctx = ssl.create_default_context(cafile=cafile)
ctx.check_hostname = False
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
c = Bound(context=ctx, timeout=20)
code = 0
try:
    c.connect(host, int(port))
    c.auth()
    c.login(user, sys.stdin.readline().strip())
    c.prot_p()
    if op in ("stor", "appe"):
        with open(args[0], "rb") as f:
            print("< " + c.storbinary(("STOR " if op == "stor" else "APPE ") + args[1], f))
    elif op == "retr":
        with open(args[1], "wb") as f:
            print("< " + c.retrbinary("RETR " + args[0], f.write))
    elif op == "cmd":
        for line in args:
            print("< " + c.sendcmd(line))
except ftplib.all_errors as e:
    print("< " + str(e).replace("\n", " "))
    code = 1
finally:
    try:
        c.quit()
    except Exception:
        c.close()
sys.exit(code)
`
