//go:build integration && as3peer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/store"
)

// as3Partner is the partner's side of AS3: a stock pure-ftpd server (the
// unmodified upstream release, built non-root by
// scripts/install-pureftpd-nonroot.sh) with one virtual account confined to
// its home folder, TLS 1.3 required on control and data connections.
type as3Partner struct {
	home, address string
	caPEM         []byte
	process       *exec.Cmd
	args          []string
	log           string
}

func pureFTPD(t *testing.T) (string, string) {
	t.Helper()
	dir := os.Getenv("FREIGHTCTL_AS3_PARTNER_FTPD_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", ".cache", "freightctl-pureftpd-1.0.54-nonroot")
	}
	server, pw := filepath.Join(dir, "sbin", "pure-ftpd"), filepath.Join(dir, "bin", "pure-pw")
	for _, p := range []string{server, pw} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("stock pure-ftpd required (run scripts/install-pureftpd-nonroot.sh): %v", err)
		}
	}
	return server, pw
}

func (p *as3Partner) start(t *testing.T) {
	t.Helper()
	log, err := os.OpenFile(p.log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	p.process = exec.Command(p.args[0], p.args[1:]...)
	p.process.Stdout, p.process.Stderr = log, log
	// pure-ftpd forks one child per session; a process group lets the test
	// stop the whole server, sessions included.
	p.process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.process.Start(); err != nil {
		t.Fatal(err)
	}
	log.Close()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", p.address)
		if err == nil {
			c.Close()
			return
		}
		if i > 100 {
			out, _ := os.ReadFile(p.log)
			t.Fatalf("stock pure-ftpd did not listen: %s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (p *as3Partner) stop() {
	if p.process != nil && p.process.Process != nil {
		syscall.Kill(-p.process.Process.Pid, syscall.SIGKILL)
		p.process.Wait()
		p.process = nil
	}
}

func startAS3Partner(t *testing.T, ssl func(...string), dir, password string, extra ...string) *as3Partner {
	t.Helper()
	server, pw := pureFTPD(t)
	name := "partner-" + fmt.Sprint(len(extra))
	home := filepath.Join(dir, name+"-home")
	for _, d := range []string{home, filepath.Join(home, "inbox")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The partner's server certificate, issued by the partner's own CA.
	ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-AS3-partner-CA",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", name+"-ca.key", "-out", name+"-ca.pem")
	ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-subj", "/CN=127.0.0.1", "-keyout", name+".key", "-out", name+".csr")
	os.WriteFile(filepath.Join(dir, name+".ext"), []byte("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"), 0o600)
	ssl("x509", "-req", "-in", name+".csr", "-CA", name+"-ca.pem", "-CAkey", name+"-ca.key", "-days", "1", "-sha256", "-extfile", name+".ext", "-out", name+".pem")
	add := exec.Command(pw, "useradd", "freightctl-edi", "-u", fmt.Sprint(os.Getuid()), "-g", fmt.Sprint(os.Getgid()), "-d", home,
		"-f", filepath.Join(dir, name+".passwd"), "-m", "-F", filepath.Join(dir, name+".pdb"))
	add.Stdin = strings.NewReader(password + "\n" + password + "\n")
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("pure-pw: %v %s", err, out)
	}
	port := freePort(t)
	passive := 40000 + port%20000
	args := append([]string{server, "-S", fmt.Sprintf("127.0.0.1,%d", port), "-4", "-H", "-E", "-A", "-l", "puredb:" + filepath.Join(dir, name+".pdb"),
		"-Y", "3", "-2", filepath.Join(dir, name+".pem") + "," + filepath.Join(dir, name+".key"), "-p", fmt.Sprintf("%d:%d", passive, passive+20),
		"-P", "127.0.0.1", "-c", "8", "-C", "8", "-I", "30", "-U", "077:077"}, extra...)
	ca, _ := os.ReadFile(filepath.Join(dir, name+"-ca.pem"))
	p := &as3Partner{home: home, address: fmt.Sprintf("127.0.0.1:%d", port), caPEM: ca, args: args, log: filepath.Join(dir, name+".log")}
	p.start(t)
	t.Cleanup(p.stop)
	return p
}

func TestAS3DeliveryStockPureFTPDPartnerPulledSignedReceipt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	private := filepath.Join(t.TempDir(), "freightctl-as3")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(private, name) }
	ssl := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "openssl", args...)
		c.Dir = private
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("independent OpenSSL %s: %v %s", args[0], err, out)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Our signing pair, the partner's decryption pair, the partner's receipt
	// pair and a stranger's pair. Certificates are DER and keys PKCS#8 DER
	// for freightctl; OpenSSL keeps PEM copies.
	for name, usage := range map[string]string{"ours": "digitalSignature", "partner": "keyEncipherment", "partner-receipt": "digitalSignature", "stranger": "digitalSignature"} {
		ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-AS3-"+name,
			"-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,"+usage, "-addext", "extendedKeyUsage=emailProtection",
			"-keyout", name+".key", "-out", name+".pem")
		ssl("x509", "-in", name+".pem", "-outform", "DER", "-out", name+".der")
		ssl("pkcs8", "-topk8", "-nocrypt", "-in", name+".key", "-outform", "DER", "-out", name+".pkcs8")
		for _, ext := range []string{".der", ".pkcs8", ".key", ".pem"} {
			os.Chmod(path(name+ext), 0o600)
		}
	}
	random := make([]byte, 32)
	secure.FillRandom(random)
	password := secure.Digest(random)
	write("partner-ftp.password", []byte(password))
	partner := startAS3Partner(t, ssl, private, password)
	// A second account on a deliberately slow server, used to cut a STOR in
	// the middle: 512 KiB/s upload.
	slow := startAS3Partner(t, ssl, private, password, "-T", "512:")
	write("partner-ca-pinned.pem", partner.caPEM)
	write("slow-ca-pinned.pem", slow.caPEM)
	// A folder the partner's server will not let us write.
	if err := os.Mkdir(filepath.Join(partner.home, "readonly"), 0o500); err != nil {
		t.Fatal(err)
	}

	const ours, theirs, route = "FREIGHTCTL-EDI", "ACME-AS3", "freightctl"
	contract := store.AS3ReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock pure-ftpd fixture: 226 means stored; signed SHA-256 MDN left in the route-named folder for pickup; not enterprise qualification")),
		Acceptance: "ftp-226-stored", Receipt: "signed-mdn-sha256-pull"}
	definition := func(p *as3Partner, ca, directory string) *delivery.AS3Definition {
		return &delivery.AS3Definition{
			Destination: secure.FTPSDestination{Address: p.address, ServerName: "127.0.0.1", Mode: "explicit", User: "freightctl-edi",
				CAFile: path(ca), CASHA256: secure.Digest(p.caPEM), PasswordFile: path("partner-ftp.password"), PasswordSHA256: secure.Digest([]byte(password))},
			Directory: directory, PartnerRoute: route, From: ours, To: theirs,
			SignerCertificate: path("ours.der"), SignerCertificateSHA256: secure.Digest(read("ours.der")), SignerKey: path("ours.pkcs8"),
			RecipientCertificate: path("partner.der"), RecipientCertificateSHA256: secure.Digest(read("partner.der")),
			ReceiptSignerCertificate: path("partner-receipt.der"), ReceiptSignerCertificateSHA256: secure.Digest(read("partner-receipt.der")),
			ReceiverContract: contract}
	}
	accept := func(name string, data []byte) *store.File {
		t.Helper()
		file, _, err := consumer.Accept(ctx, scope, name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	cookie, csrf := loginBrowser(t, server, scope, token)
	reviewerToken, reviewer := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"inspect", "workflow_approve"})
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "as3-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	id := func(d *store.Delivery) string { return "<" + d.ID + "@freightctl.as3>" }
	receiptFolder := func(p *as3Partner, d *store.Delivery, directory string) string {
		return filepath.Join(p.home, directory, "as3-"+secure.Digest([]byte(route + "\n" + id(d)))[:24])
	}
	step := 0
	approve := func(d *store.Delivery, p *as3Partner, directory string, user ...string) {
		t.Helper()
		step++
		if _, err := engine.Work(ctx, scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block sending", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("as3-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil {
			t.Fatal("preview")
		}
		e := preview.Definition.Effect
		account := "freightctl-edi"
		if len(user) == 1 {
			account = user[0]
		}
		wantReceipt := strings.TrimSuffix(directory, "/") + "/as3-" + secure.Digest([]byte(route + "\n" + id(d)))[:24] + "/as3-mdn.mime"
		if preview.Definition.Schema != 7 || e.Protocol != "as3-ftps" || e.AS3 == nil || e.Address != p.address || e.User != account ||
			e.FinalPath != strings.TrimSuffix(directory, "/")+"/"+d.ID+".as3" || e.AS3.MessageID != id(d) || e.AS3.ReceiptPath != wantReceipt ||
			e.AS3.From != ours || e.AS3.To != theirs || bytes.Contains(previewRaw, []byte(private)) || bytes.Contains(previewRaw, []byte(password)) {
			t.Fatalf("reviewed AS3 meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(e)
		err = tx.Tx.QueryRow(ctx, `SELECT freightctl_as3_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(ctx)
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err, string(expected))
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("as3-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("as3-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(ctx, scope, d.ID, fmt.Sprintf("as3-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		return o.Code
	}
	create := func(n int, data []byte, a *delivery.AS3Definition) *store.Delivery {
		t.Helper()
		created, err := engine.Create(ctx, scope, fmt.Sprintf("as3-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("as3-%d", n), data).ID, Filename: fmt.Sprintf("invoice-%d.x12", n), AS3: a})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery
	}
	// stored returns the exact bytes the partner's server holds for d.
	stored := func(p *as3Partner, directory string, d *store.Delivery) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(p.home, directory, d.ID+".as3"))
		if err != nil {
			t.Fatal("partner server lacks the message:", err)
		}
		return b
	}
	inbox := func(p *as3Partner, directory string) []string {
		entries, _ := os.ReadDir(filepath.Join(p.home, directory))
		var names []string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".as3") {
				names = append(names, e.Name())
			}
		}
		return names
	}

	// The partner's AS3 system is stock OpenSSL: it checks the AS3 headers,
	// decrypts with the partner key, verifies our signature with our
	// certificate alone, and returns the signed entity.
	partnerOpen := func(message []byte, d *store.Delivery, p *as3Partner) []byte {
		t.Helper()
		m, err := mail.ReadMessage(bytes.NewReader(message))
		if err != nil {
			t.Fatal(err)
		}
		for header, want := range map[string]string{"AS3-From": ours, "AS3-To": theirs, "AS3-Version": "1.0", "Message-Id": id(d),
			"Disposition-Notification-To": "ftp://127.0.0.1:" + p.address[strings.LastIndex(p.address, ":")+1:] + "/inbox", "Content-Transfer-Encoding": "binary"} {
			if got := m.Header.Get(header); got != want {
				t.Fatalf("partner saw %s %q, want %q", header, got, want)
			}
		}
		body, _ := io.ReadAll(m.Body)
		write("received.der", body)
		ssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "received.der", "-recip", "partner.pem", "-inkey", "partner.key", "-out", "received-signed.mime")
		ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "received-signed.mime", "-nointern", "-certfile", "ours.pem", "-CAfile", "ours.pem", "-out", "received-entity.mime")
		return read("received-entity.mime")
	}
	// partnerReceipt has OpenSSL sign an RFC 3798 disposition report and
	// leaves it, with AS3 headers, where the partner's route keeps receipts.
	partnerReceipt := func(p *as3Partner, d *store.Delivery, entity []byte, disposition, signer, from, to string) {
		t.Helper()
		report := "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"partner-report\"\r\n\r\n--partner-report\r\nContent-Type: text/plain\r\n\r\nThe message was received.\r\n" +
			"--partner-report\r\nContent-Type: message/disposition-notification\r\nContent-Transfer-Encoding: 7bit\r\n\r\nReporting-UA: partner-as3; OpenSSL\r\nFinal-Recipient: rfc822; " + theirs + "\r\n" +
			"Original-Message-ID: " + id(d) + "\r\nDisposition: automatic-action/MDN-sent-automatically; " + disposition + "\r\nReceived-Content-MIC: " + sha256Base64(entity) + ", sha-256\r\n\r\n--partner-report--\r\n"
		write("report.mime", []byte(report))
		os.Remove(path("report.smime"))
		ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "report.mime", "-signer", signer+".pem", "-inkey", signer+".key", "-md", "sha256", "-outform", "SMIME", "-out", "report.smime")
		smime := bytes.ReplaceAll(bytes.ReplaceAll(read("report.smime"), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
		head := "AS3-From: " + from + "\r\nAS3-To: " + to + "\r\nAS3-Version: 1.0\r\nMessage-ID: <mdn-" + secure.NewID() + "@acme.example>\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nSubject: AS3 receipt\r\n"
		folder := receiptFolder(p, d, "inbox")
		os.MkdirAll(folder, 0o700)
		if err := os.WriteFile(filepath.Join(folder, "as3-mdn.mime"), append([]byte(head), smime...), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Ordinary send: the partner's server stores the message, the
	// partner's system opens and verifies it, and the signed receipt it
	// leaves in the route folder completes the delivery when collected.
	first := []byte(strings.Repeat("ISA*00*          *00*          *ZZ*FREIGHTCTL     *ZZ*ACME           ~", 500))
	d1 := create(1, first, definition(partner, "partner-ca-pinned.pem", "/inbox"))
	approve(d1, partner, "/inbox")
	worked, err := engine.Work(ctx, scope, d1.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "as3_receipt_pending" || worked.Attempts != 1 {
		t.Fatalf("send: %+v %v", worked, err)
	}
	if got := inbox(partner, "inbox"); len(got) != 1 || got[0] != d1.ID+".as3" {
		t.Fatalf("partner server holds %v", got)
	}
	entity := partnerOpen(stored(partner, "inbox", d1), d1, partner)
	if !bytes.Contains(entity, []byte("filename=\"invoice-1.x12\"")) || !bytes.Equal(decodeEntity(t, entity), first) {
		t.Fatal("partner decrypted different bytes")
	}
	// Before the receipt exists, reconcile only records that nothing was found.
	if r, err := engine.Reconcile(ctx, scope, d1.ID); err != nil || r.State != "ambiguous" {
		t.Fatalf("reconcile without a receipt: %+v %v", r, err)
	}
	partnerReceipt(partner, d1, entity, "processed", "partner-receipt", theirs, ours)
	if r, err := engine.Reconcile(ctx, scope, d1.ID); err != nil || r.State != "succeeded" {
		t.Fatalf("reconcile with the signed receipt: %+v %v", r, err)
	}
	// Compare the stored record: PostgreSQL keeps the observation as JSONB.
	done, err := engine.Status(ctx, scope, d1.ID)
	if err != nil || done.State != "succeeded" {
		t.Fatalf("status after the signed receipt: %+v %v", done, err)
	}
	if again, err := engine.Reconcile(ctx, scope, d1.ID); err != nil || again.State != "succeeded" || !bytes.Equal(again.Observation, done.Observation) {
		t.Fatalf("a later reconcile changed the completed delivery: %+v %v", again, err)
	}
	var receipt map[string]any
	json.Unmarshal(done.Observation, &receipt)
	mdn, _ := receipt["mdn"].(map[string]any)
	capture, _ := os.ReadFile(filepath.Join(receiptFolder(partner, d1, "inbox"), "as3-mdn.mime"))
	if receipt["code"] != "as3_signed_mdn_observed" || receipt["protocol"] != "as3-ftps" || receipt["message_id"] != id(d1) || receipt["sha256"] != secure.Digest(first) ||
		receipt["mdn_capture_sha256"] != secure.Digest(capture) || mdn["content_mic_sha256"] != secure.Digest(entity) || mdn["disposition"] != "processed" ||
		mdn["business_acceptance"] != "unknown" || mdn["signer_certificate_sha256"] != secure.Digest(read("partner-receipt.der")) {
		t.Fatalf("receipt: %s", done.Observation)
	}
	// Reconciliation read the receipt back in a later session rather than
	// the one that stored the message, so it records no certificate expiry.
	if receipt["receiver_certificate_not_after"] != nil {
		t.Fatalf("a reconciled AS3 receipt recorded a partner certificate expiry: %v", receipt["receiver_certificate_not_after"])
	}

	// 2. Receipts that must not complete a delivery, then the genuine one.
	second := bytes.Repeat([]byte("ST*850*0001~BEG*00*SA*PO-2002**20261204~"), 1500)
	d2 := create(2, second, definition(partner, "partner-ca-pinned.pem", "/inbox"))
	approve(d2, partner, "/inbox")
	if worked, err = engine.Work(ctx, scope, d2.ID); err != nil || code(worked) != "as3_receipt_pending" {
		t.Fatal("second send", worked, err)
	}
	entity2 := partnerOpen(stored(partner, "inbox", d2), d2, partner)
	for name, leave := range map[string]func(){
		"stranger signature": func() { partnerReceipt(partner, d2, entity2, "processed", "stranger", theirs, ours) },
		"wrong MIC": func() {
			partnerReceipt(partner, d2, append(append([]byte{}, entity2...), 'x'), "processed", "partner-receipt", theirs, ours)
		},
		"error disposition": func() {
			partnerReceipt(partner, d2, entity2, "processed/error: decryption-failed", "partner-receipt", theirs, ours)
		},
		"AS3 names not reversed": func() { partnerReceipt(partner, d2, entity2, "processed", "partner-receipt", ours, theirs) },
		"another partner's name": func() { partnerReceipt(partner, d2, entity2, "processed", "partner-receipt", "OTHER-AS3", ours) },
	} {
		leave()
		if r, err := engine.Reconcile(ctx, scope, d2.ID); err != nil || r.State != "ambiguous" {
			t.Fatalf("%s completed the delivery: %+v %v", name, r, err)
		}
	}
	partnerReceipt(partner, d2, entity2, "processed", "partner-receipt", theirs, ours)
	if done2, err := engine.Reconcile(ctx, scope, d2.ID); err != nil || done2.State != "succeeded" {
		t.Fatalf("genuine receipt after refusals: %+v %v", done2, err)
	}

	// 3. The connection dies in the middle of STOR. Bytes may have reached the
	// partner, so the delivery is ambiguous and never resent.
	third := bytes.Repeat([]byte("N1*ST*ACME DISTRIBUTION*92*0042~"), 3<<20/32)
	d3 := create(3, third, definition(slow, "slow-ca-pinned.pem", "/inbox"))
	approve(d3, slow, "/inbox")
	cut := make(chan struct{})
	go func() {
		defer close(cut)
		// Stop the server once a quarter MiB of the upload has landed,
		// whatever name pure-ftpd writes it under while it is in flight.
		for i := 0; i < 1000; i++ {
			entries, _ := os.ReadDir(filepath.Join(slow.home, "inbox"))
			for _, e := range entries {
				if info, err := e.Info(); err == nil && info.Mode().IsRegular() && info.Size() > 256<<10 {
					slow.stop()
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	worked, err = engine.Work(ctx, scope, d3.ID)
	<-cut
	if err != nil || worked.State != "ambiguous" || code(worked) != "as3_store_outcome_uncertain" {
		t.Fatalf("cut STOR: %+v %v", worked, err)
	}
	slow.start(t)
	before, _ := os.ReadDir(filepath.Join(slow.home, "inbox"))
	if _, err = engine.Work(ctx, scope, d3.ID); err != store.ErrState {
		t.Fatal("an ambiguous AS3 send was attempted again", err)
	}
	if r, err := engine.Reconcile(ctx, scope, d3.ID); err != nil || r.State != "ambiguous" {
		t.Fatalf("a cut upload completed without a receipt: %+v %v", r, err)
	}
	if after, _ := os.ReadDir(filepath.Join(slow.home, "inbox")); len(after) != len(before) {
		t.Fatal("the ambiguous send wrote to the partner again")
	}

	// 4. The partner's server refuses the upload after the intent: ambiguous,
	// never retried on its own.
	d4 := create(4, []byte("ISA*04~"), definition(partner, "partner-ca-pinned.pem", "/readonly"))
	approve(d4, partner, "/readonly")
	if worked, err = engine.Work(ctx, scope, d4.ID); err != nil || worked.State != "ambiguous" || code(worked) != "as3_message_refused_by_receiver" {
		t.Fatalf("refused STOR: %+v %v", worked, err)
	}
	if _, err = engine.Work(ctx, scope, d4.ID); err != store.ErrState {
		t.Fatal("a refused AS3 send was attempted again", err)
	}

	// 5. A changed signing key or partner receipt certificate blocks before
	// any connection; a changed CA pin stops at the TLS login with nothing sent.
	for n, swap := range []struct{ file, with, state, want string }{
		{"ours.pkcs8", "stranger.pkcs8", "blocked", "as3_signing_material_changed"},
		{"partner-receipt.der", "stranger.der", "blocked", "as3_receipt_certificate_changed"},
		{"partner-ca-pinned.pem", "stranger.pem", "retry", "as3_receiver_unavailable"},
	} {
		d := create(5+n, []byte(fmt.Sprintf("ISA*0%d~", 5+n)), definition(partner, "partner-ca-pinned.pem", "/inbox"))
		approve(d, partner, "/inbox")
		original := read(swap.file)
		os.Remove(path(swap.file))
		write(swap.file, read(swap.with))
		worked, err = engine.Work(ctx, scope, d.ID)
		os.Remove(path(swap.file))
		write(swap.file, original)
		if err != nil || worked.State != swap.state || code(worked) != swap.want {
			t.Fatalf("%s: %+v %v", swap.file, worked, err)
		}
	}
	if got := inbox(partner, "inbox"); len(got) != 2 {
		t.Fatalf("a blocked delivery reached the partner: %v", got)
	}

	// 6. PostgreSQL refuses weaker definitions and invented receipts, and the
	// delivery guard refuses a forged success.
	definitionOf := func(d *store.Delivery) []byte {
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var raw []byte
		if err = tx.Tx.QueryRow(ctx, `SELECT definition FROM delivery_intents WHERE delivery_id=$1`, d.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	sqlCheck := func(fn string, args ...any) bool {
		t.Helper()
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var ok bool
		if err = tx.Tx.QueryRow(ctx, fn, args...).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	mutate := func(raw []byte, change func(map[string]any)) string {
		var v map[string]any
		json.Unmarshal(raw, &v)
		change(v)
		b, _ := json.Marshal(v)
		return string(b)
	}
	stored1 := definitionOf(d1)
	if !sqlCheck(`SELECT freightctl_as3_delivery_definition($1::jsonb)`, string(stored1)) {
		t.Fatal("PostgreSQL refused the genuine definition")
	}
	as3 := func(v map[string]any) map[string]any { return v["as3"].(map[string]any) }
	dest := func(v map[string]any) map[string]any { return as3(v)["destination"].(map[string]any) }
	for name, change := range map[string]func(map[string]any){
		"remote server":       func(v map[string]any) { dest(v)["address"] = "192.0.2.10:21" },
		"plain FTP":           func(v map[string]any) { dest(v)["mode"] = "plain" },
		"unpinned CA":         func(v map[string]any) { dest(v)["ca_sha256"] = "" },
		"unpinned password":   func(v map[string]any) { dest(v)["password_sha256"] = "" },
		"relative password":   func(v map[string]any) { dest(v)["password_reference"] = "partner.password" },
		"spaced AS3 name":     func(v map[string]any) { as3(v)["to"] = "ACME AS3" },
		"quoted AS3 name":     func(v map[string]any) { as3(v)["from"] = `"FREIGHTCTL"` },
		"route case":          func(v map[string]any) { as3(v)["partner_route"] = "Freightctl" },
		"dotted folder":       func(v map[string]any) { as3(v)["directory"] = "/inbox/../x" },
		"relative key":        func(v map[string]any) { as3(v)["signer_key_reference"] = "ours.pkcs8" },
		"weak envelope":       func(v map[string]any) { as3(v)["envelope_profile"] = "des-ede3-cbc" },
		"pushed receipts":     func(v map[string]any) { as3(v)["receiver_contract"].(map[string]any)["receipt"] = "signed-mdn-sha256" },
		"missing entity hash": func(v map[string]any) { delete(as3(v), "signed_entity_sha256") },
		"extra authority":     func(v map[string]any) { as3(v)["receipt_directory"] = "/inbound" },
		"directory mixed in":  func(v map[string]any) { v["directory"] = "/outbox" },
		"as1 mixed in":        func(v map[string]any) { v["as1"] = map[string]any{} },
	} {
		if sqlCheck(`SELECT freightctl_as3_delivery_definition($1::jsonb)`, mutate(stored1, change)) {
			t.Error("PostgreSQL admitted definition:", name)
		}
	}
	if !sqlCheck(`SELECT freightctl_as3_receipt($1::jsonb,$2::uuid,$3::jsonb)`, string(stored1), d1.ID, string(done.Observation)) {
		t.Fatal("PostgreSQL refused the genuine receipt")
	}
	mdnOf := func(v map[string]any) map[string]any { return v["mdn"].(map[string]any) }
	forgeries := map[string]func(map[string]any){
		"business accepted": func(v map[string]any) { mdnOf(v)["business_acceptance"] = "accepted" },
		"other MIC":         func(v map[string]any) { mdnOf(v)["content_mic_sha256"] = secure.Digest([]byte("other")) },
		"MIC unchecked":     func(v map[string]any) { mdnOf(v)["content_mic_status"] = "absent" },
		"other signer":      func(v map[string]any) { mdnOf(v)["signer_certificate_sha256"] = secure.Digest(read("stranger.der")) },
		"failed":            func(v map[string]any) { mdnOf(v)["disposition"] = "failed" },
		"other message":     func(v map[string]any) { v["message_id"] = id(d2) },
		"other receipt":     func(v map[string]any) { v["receipt_path"] = "/inbox/as3-forged/as3-mdn.mime" },
		"other bytes":       func(v map[string]any) { v["sha256"] = secure.Digest([]byte("other")) },
		"extra claim":       func(v map[string]any) { v["consumer_processing"] = "done" },
	}
	for name, change := range forgeries {
		if sqlCheck(`SELECT freightctl_as3_receipt($1::jsonb,$2::uuid,$3::jsonb)`, string(stored1), d1.ID, mutate(done.Observation, change)) {
			t.Error("PostgreSQL admitted receipt:", name)
		}
	}
	// d3 is ambiguous: forge success through the store's own journaled write.
	forge := func(observation string) error {
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		d, err := tx.Delivery(ctx, d3.ID, true)
		if err != nil {
			return err
		}
		if d.State != "ambiguous" {
			return fmt.Errorf("d3 is %s", d.State)
		}
		previous := d.Revision
		d.Revision++
		d.State = "succeeded"
		d.Observation = json.RawMessage(observation)
		return tx.SaveDelivery(ctx, d, previous) // rolled back: proof of acceptance only
	}
	var spec3 struct {
		AS3 struct {
			SignedEntity string `json:"signed_entity_sha256"`
		} `json:"as3"`
	}
	json.Unmarshal(definitionOf(d3), &spec3)
	honest3 := mutate(done.Observation, func(v map[string]any) {
		v["message_id"], v["sha256"], v["size_bytes"], v["signed_entity_sha256"] = id(d3), secure.Digest(third), len(third), spec3.AS3.SignedEntity
		v["receipt_path"] = "/inbox/as3-" + secure.Digest([]byte(route + "\n" + id(d3)))[:24] + "/as3-mdn.mime"
		mdnOf(v)["content_mic_sha256"], mdnOf(v)["original_message_id_sha256"] = spec3.AS3.SignedEntity, secure.Digest([]byte(id(d3)))
	})
	if err = forge(honest3); err != nil {
		t.Fatal("honest-shape receipt refused by the delivery guard", err)
	}
	for name, change := range forgeries {
		if err = forge(mutate([]byte(honest3), change)); err == nil {
			t.Error("delivery guard admitted forged success:", name)
		}
	}
	// 7. freightctl to freightctl: the partner runs freightctl's own FTPS AS3
	// route, which verifies the message and files its signed receipt before
	// answering 226. The sender collects that receipt in the same session and
	// the delivery completes at once, with no reconcile.
	for i, folder := range []string{"/inbound", "/inbound/acme"} {
		mode := uint32(0o777)
		if _, err := consumer.PathCommand(ctx, scope, fmt.Sprintf("as3-route-%d", i), store.PathCommand{Operation: "mkdir", Path: folder, Mode: &mode}); err != nil {
			t.Fatal(err)
		}
	}
	if err = secure.WriteToken(path("route.token")); err != nil {
		t.Fatal(err)
	}
	routeToken := read("route.token")
	if _, err = consumer.DB.ChangeAccount(ctx, scope, "as3-route-account", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(routeToken),
		Policy: &store.AccountPolicy{Label: "freightctl-as3", Root: "/inbound/acme", Permissions: []string{"read", "list", "write", "manage_paths"}}}); err != nil {
		t.Fatal(err)
	}
	if err = secure.DevCertificate(path("route.crt"), path("route.key")); err != nil {
		t.Fatal(err)
	}
	identity, err := secure.LoadFTPSIdentity(path("route.crt"), path("route.key"))
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := ftpsd.New(consumer, ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: 30 * time.Second, IdleLimit: 5 * time.Second,
		AS3: []ftpsd.AS3Route{{Name: route, Directory: "/inbound/acme", Sender: ours, Recipient: theirs,
			SenderCertificate: path("ours.der"), SenderCertificateSHA256: secure.Digest(read("ours.der")),
			RecipientCertificate: path("partner.der"), RecipientCertificateSHA256: secure.Digest(read("partner.der")), RecipientKey: path("partner.pkcs8"),
			ReceiptSignerCertificate: path("partner-receipt.der"), ReceiptSignerCertificateSHA256: secure.Digest(read("partner-receipt.der")), ReceiptSignerKey: path("partner-receipt.pkcs8")}}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	receiverCtx, stopReceiver := context.WithCancel(ctx)
	receiverDone := make(chan error, 1)
	go func() { receiverDone <- receiver.Serve(receiverCtx, listener) }()
	defer func() { stopReceiver(); <-receiverDone }()
	routeCA := read("route.crt")
	self := &as3Partner{address: listener.Addr().String()}
	toSelf := definition(self, "route.crt", "/")
	toSelf.Destination.ServerName, toSelf.Destination.CASHA256 = "localhost", secure.Digest(routeCA)
	toSelf.Destination.User = scope.Tenant + "/" + scope.Partner
	toSelf.Destination.PasswordFile, toSelf.Destination.PasswordSHA256 = path("route.token"), secure.Digest(routeToken)
	seventh := []byte(strings.Repeat("ISA*00*FREIGHTCTL-TO-FREIGHTCTL~", 300))
	d7 := create(10, seventh, toSelf)
	approve(d7, self, "/", toSelf.Destination.User)
	if worked, err = engine.Work(ctx, scope, d7.ID); err != nil || worked.State != "succeeded" || code(worked) != "as3_signed_mdn_observed" || worked.Attempts != 1 {
		t.Fatalf("send to a freightctl AS3 route: %+v %v", worked, err)
	}
	// The receipt was read in the session that stored the message, so it
	// records when the route's FTPS certificate expires (a week out), and
	// Attention warns about that partner address before deliveries fail.
	var routed map[string]any
	if json.Unmarshal(worked.Observation, &routed) != nil || routed["receiver_certificate_not_after"] != certificateNotAfter(t, path("route.crt")) {
		t.Fatalf("AS3 partner certificate expiry %v, want %s", routed["receiver_certificate_not_after"], certificateNotAfter(t, path("route.crt")))
	}
	if !attentionWarnsOfCertificate(t, consumer.DB, scope, self.address) {
		t.Fatal("Attention did not warn about the AS3 route's certificate")
	}
	folder := "/inbound/acme/as3-" + secure.Digest([]byte(route + "\n" + id(d7)))[:24]
	page, err := consumer.ListPath(ctx, scope, folder, "", 10)
	if err != nil {
		t.Fatal("the receiving route filed nothing:", err)
	}
	filed := map[string]bool{}
	for _, e := range page.Entries {
		filed[filepath.Base(e.Path)] = true
	}
	if !filed["invoice-10.x12"] || !filed["as3-receipt.json"] || !filed["as3-mdn.mime"] || !filed["ready.json"] {
		t.Fatalf("receiving route folder holds %v", filed)
	}
	payloadFile, payload, err := consumer.OpenPathReader(ctx, scope, folder+"/invoice-10.x12")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(io.NewSectionReader(payload, 0, payloadFile.Size))
	payload.Close()
	if !bytes.Equal(got, seventh) {
		t.Fatal("the receiving route filed different bytes")
	}
	mdnFile, mdnReader, err := consumer.OpenPathReader(ctx, scope, folder+"/as3-mdn.mime")
	if err != nil {
		t.Fatal(err)
	}
	mdnReader.Close()
	var selfReceipt map[string]any
	json.Unmarshal(worked.Observation, &selfReceipt)
	if selfReceipt["mdn_capture_sha256"] != mdnFile.SHA256 || selfReceipt["receipt_path"] != "/as3-"+secure.Digest([]byte(route + "\n" + id(d7)))[:24]+"/as3-mdn.mime" {
		t.Fatalf("the collected receipt is not the one the route filed: %s", worked.Observation)
	}
	if again, err := engine.Reconcile(ctx, scope, d7.ID); err != nil || again.State != "succeeded" {
		t.Fatalf("reconcile after an immediate receipt: %+v %v", again, err)
	}

	// The password never appeared in the partner server's own output.
	for _, p := range []*as3Partner{partner, slow} {
		if out, _ := os.ReadFile(p.log); bytes.Contains(out, []byte(password)) {
			t.Fatal("partner server output contains the password")
		}
	}
}
