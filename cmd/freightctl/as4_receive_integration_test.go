//go:build integration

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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAS4CommandProcess runs serve-as4 as its own process when the test
// binary is started with "-- serve-as4 ...".
func TestAS4CommandProcess(t *testing.T) {
	index := slices.Index(os.Args, "--")
	if index < 0 || index+1 >= len(os.Args) || os.Args[index+1] != "serve-as4" {
		return
	}
	if err := run(os.Args[index+1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// The real serve-as4 process (TLS 1.3 only), real PostgreSQL and custody, and stock curl
// as the HTTP client: a signed message is stored and acknowledged with a
// receipt the sender verifies, a resend gets a second receipt, another
// action is refused, and a bad agreement file stops the command.
func TestNativeAS4ReceiveThroughCurl(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	for _, tool := range []string{"openssl", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(tool, "is required")
		}
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	token := func(name string) (string, string) {
		ref := path(name + ".token")
		if err := secure.WriteToken(ref); err != nil {
			t.Fatal(err)
		}
		value, err := secure.ReadSecret(ref, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer value.Close()
		return ref, secure.Digest(value.Bytes)
	}
	admin, adminHash := token("admin")
	writer, writerHash := token("writer")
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
	if _, err = db.ChangeAccount(ctx, scope, "as4-cli-writer", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: writerHash,
		Policy: &store.AccountPolicy{Label: "AS4 inbound actor", Root: "/", Permissions: []string{"write"}}}); err != nil {
		t.Fatal(err)
	}
	storage := path("storage")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20, NamespaceMaxEntries: 100}
	if _, err = service.PathCommand(ctx, writerScope, "mkdir-inbound", store.PathCommand{Operation: "mkdir", Path: "/inbound"}); err != nil {
		t.Fatal(err)
	}

	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, name := range []string{"partner", "receipt"} {
		ssl("req", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1", "-subj", "/CN="+name, "-addext", "keyUsage=critical,digitalSignature",
			"-addext", "basicConstraints=critical,CA:FALSE", "-keyout", name+".key", "-outform", "DER", "-out", name+".der")
		ssl("pkcs8", "-topk8", "-nocrypt", "-in", name+".key", "-outform", "DER", "-out", name+".p8")
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=localhost",
		"-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "server.key", "-out", "server.pem")
	for _, name := range []string{"partner.key", "partner.der", "partner.p8", "receipt.key", "receipt.der", "receipt.p8", "server.key", "server.pem"} {
		if err := os.Chmod(path(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	partnerPin, receiptPin := secure.Digest(read("partner.der")), secure.Digest(read("receipt.der"))
	conf := as4recv.Config{Schema: 1, From: secure.AS4Party{ID: "urn:partner:sender", Role: "Sender"}, To: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", Directory: "/inbound",
		SenderCert: path("partner.der"), SenderPin: partnerPin, ReceiptCert: path("receipt.der"), ReceiptKey: path("receipt.p8"), ReceiptPin: receiptPin}
	writeConfig := func(name string, c as4recv.Config) string {
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		writeProtectedCLIReference(t, path(name), data)
		return path(name)
	}
	args := func(config string) []string {
		return []string{"serve-as4", "--listen", "127.0.0.1:0", "--dsn-file", runtimeRef, "--token-file", writer,
			"--tenant", scope.Tenant, "--partner", scope.Partner, "--request-file", config,
			"--cert", path("server.pem"), "--key", path("server.key"), "--storage", storage,
			"--max-file-bytes", "1048576", "--max-stored-bytes", "16777216", "--namespace-max-entries", "100"}
	}

	// A bad agreement (the receipt pin equals the sender pin) stops the
	// command before it listens.
	bad := conf
	bad.ReceiptPin = bad.SenderPin
	if err := run(args(writeConfig("bad.json", bad))); !errors.Is(err, as4recv.ErrConfiguration) {
		t.Fatal("a bad agreement was served:", err)
	}

	child := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestAS4CommandProcess$", "--"}, args(writeConfig("receive.json", conf))...)...)
	stderr := new(bytes.Buffer)
	child.Stderr = stderr
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	ready := make(chan string, 1)
	go func() {
		lines := bufio.NewScanner(output)
		if lines.Scan() {
			ready <- lines.Text()
		} else {
			ready <- ""
		}
		_, _ = io.Copy(io.Discard, output)
	}()
	var address string
	select {
	case line := <-ready:
		var ok bool
		address, ok = strings.CutPrefix(line, "freightctl AS4 receiver listening on ")
		if host, _, err := net.SplitHostPort(address); !ok || err != nil || host != "127.0.0.1" {
			t.Fatalf("serve-as4 did not open its loopback listener: %q %s", line, stderr.Bytes())
		}
	case <-ctx.Done():
		t.Fatal("serve-as4 did not become ready", stderr.String())
	}

	type sent struct {
		m        secure.AS4UserMessage
		prepared *secure.AS4Prepared
	}
	message := func(id string, payload []byte, action string) (sent, string) {
		t.Helper()
		m := secure.AS4UserMessage{MessageID: id, Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			From: conf.From, To: conf.To, Agreement: conf.Agreement, Service: conf.Service, ServiceType: conf.ServiceType, Action: action,
			ConversationID: "conversation-cli", PayloadID: "p-" + strings.TrimPrefix(id, "m-"), PayloadMIME: "text/csv",
			PayloadSHA256: secure.Digest(payload), PayloadSize: int64(len(payload))}
		prepared, err := secure.PrepareAS4UserMessage(m, read("partner.der"), read("partner.p8"), partnerPin, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		before, after := secure.AS4MIMEFraming(m, prepared)
		_, contentType := secure.AS4MIME(m)
		writeProtectedCLIReference(t, path(strings.NewReplacer("@", "_", ".", "_").Replace(id)+".mime"), append(append(append([]byte(nil), before...), payload...), after...))
		return sent{m, prepared}, contentType
	}
	post := func(s sent, contentType string) (string, []byte) {
		t.Helper()
		name := strings.NewReplacer("@", "_", ".", "_").Replace(s.m.MessageID)
		out := path(name + "." + secure.NewID()[:8] + ".answer")
		cmd := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--noproxy", "*", "--proto", "=https", "--max-time", "30", "--cacert", path("server.pem"),
			"--header", "Content-Type: "+contentType, "--data-binary", "@"+path(name+".mime"),
			"--output", out, "--write-out", "%{http_code}", "https://"+address+as4recv.ReceivePath)
		code, err := cmd.Output()
		if err != nil {
			t.Fatalf("curl: %v %s", err, stderr.Bytes())
		}
		answer, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(code), answer
	}

	payload := []byte("id,amount\r\n1,10\n")
	first, contentType := message("m-cli@freightctl.invalid", payload, "Deliver")
	var receipts []string
	for attempt := range 2 {
		code, answer := post(first, contentType)
		if code != "200" {
			t.Fatalf("attempt %d: HTTP %s %.300s", attempt, code, answer)
		}
		r, err := secure.VerifyAS4Receipt(answer, first.m, first.prepared, read("receipt.der"), receiptPin, time.Now())
		if err != nil {
			t.Fatalf("attempt %d receipt: %v %.300s", attempt, err, answer)
		}
		receipts = append(receipts, r.MessageID)
	}
	if receipts[0] == receipts[1] {
		t.Fatal("the resend reused the first receipt")
	}
	key := store.AS4InboundBinding{From: conf.From.ID, To: conf.To.ID, MessageID: first.m.MessageID}.Key()
	_, file, err := service.Download(ctx, scope, store.AS4InboundFileID(writerScope, key))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := io.ReadAll(file)
	file.Close()
	if err != nil || !bytes.Equal(stored, payload) {
		t.Fatalf("stored %q %v", stored, err)
	}
	x, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var messages, signed int
	err = x.Tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM as4_inbound_messages WHERE request_key=$1), (SELECT count(*) FROM as4_inbound_receipts WHERE request_key=$1)`, key).Scan(&messages, &signed)
	x.Tx.Rollback(ctx)
	if err != nil || messages != 1 || signed != 2 {
		t.Fatalf("records: %d messages %d receipts %v", messages, signed, err)
	}

	other, contentType := message("m-cli-cancel@freightctl.invalid", payload, "Cancel")
	if code, answer := post(other, contentType); code != "200" || !bytes.Contains(answer, []byte(`errorCode="EBMS:0010"`)) || bytes.Contains(answer, []byte("Receipt")) {
		t.Fatalf("other action: HTTP %s %.300s", code, answer)
	}
}
