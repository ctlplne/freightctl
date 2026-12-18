//go:build integration && oftppeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent receiver is the stock mendelson opensource OFTP2
// station 1.1 build 53 (scripts/peers/mendelson-oftp2) in its receive
// role, in a task-owned container capped at 1 GiB and one CPU. It listens
// for OFTP2 over TLS 1.3 only, with its own fresh TLS and EERP signing
// keys, and keeps what it receives in its inbox. freightctl calls it
// directly, or through a TCP fault proxy that can only cut encrypted
// bytes. The receiver's operator reads its inbox.

const (
	oftp2PeerImage   = "freightctl-oftp2-peer:mendelson-1.1b53"
	oftp2ServerName  = "oftp.partner.test"
	oftp2StationCode = "O0013FREIGHTCTL"
	oftp2PartnerCode = "O0013PARTNER"
)

type oftp2Peer struct {
	t                  *testing.T
	container, address string
	caPEM, signDER     []byte
	// notAfter is when mendelson's TLS certificate expires, as OpenSSL
	// reads it (RFC 3339, UTC): two days out.
	notAfter string
}

func oftp2Docker(args ...string) ([]byte, error) {
	cmd := exec.Command("docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("docker %s: %v: %s", args[0], err, stderr.Bytes())
	}
	return stdout.Bytes(), nil
}

func startOFTP2Peer(t *testing.T, dir string, senderSign []byte, env ...string) *oftp2Peer {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the mendelson peer")
	}
	if _, err := oftp2Docker("image", "inspect", oftp2PeerImage); err != nil {
		t.Fatalf("build the stock mendelson peer first: docker build --tag %s scripts/peers/mendelson-oftp2 (%v)", oftp2PeerImage, err)
	}
	p := &oftp2Peer{t: t, container: "freightctl-oftp2-recv-" + secure.NewID()[:8]}
	args := []string{"run", "-d", "--name", p.container, "--memory", "1g", "--cpus", "1", "--pids-limit", "512",
		"--label", "freightctl.purpose=oftp2-interoperability", "-p", "127.0.0.1::6619",
		"-e", "FREIGHTCTL_ROLE=receive", "-e", "FREIGHTCTL_STATION=" + oftp2StationCode, "-e", "FREIGHTCTL_PARTNER=" + oftp2PartnerCode,
		"-e", "FREIGHTCTL_PASSWORD=PARTNER1", "-e", "FREIGHTCTL_TLS_NAME=" + oftp2ServerName, "-e", "FREIGHTCTL_WAIT=1800"}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	if _, err := oftp2Docker(append(args, oftp2PeerImage)...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			if log, err := oftp2Docker("exec", p.container, "sh", "-c", "tail -c 8000 /opt/oftp2/log/*/oftp2.log 2>/dev/null; tail -c 3000 /out/mendelson.log"); err == nil {
				t.Logf("mendelson log:\n%s", log)
			}
		}
		_, _ = oftp2Docker("rm", "-f", p.container)
	})
	if senderSign != nil {
		// freightctl's file-signing certificate, trusted for signed files.
		put := exec.Command("docker", "exec", "-i", p.container, "sh", "-c", "cat > /work/sender-sign.der")
		put.Stdin = bytes.NewReader(senderSign)
		if out, err := put.CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
	}
	if _, err := oftp2Docker("exec", p.container, "sh", "-c", "mkdir -p /work/files && touch /work/ready"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(240 * time.Second)
	for {
		if _, err := oftp2Docker("exec", p.container, "test", "-f", "/out/listening"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mendelson never listened")
		}
		time.Sleep(time.Second)
	}
	read := func(name string) []byte {
		out, err := oftp2Docker("exec", p.container, "cat", "/out/"+name)
		if err != nil || len(out) == 0 {
			t.Fatal("mendelson certificate", name, err)
		}
		return out
	}
	p.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: read("partner-tls.der")})
	enddate := exec.Command("openssl", "x509", "-noout", "-enddate")
	enddate.Stdin = bytes.NewReader(p.caPEM)
	end, err := enddate.Output()
	if err != nil {
		t.Fatal(err)
	}
	notAfter, err := time.Parse("Jan _2 15:04:05 2006 MST", strings.TrimSpace(strings.TrimPrefix(string(end), "notAfter=")))
	if err != nil {
		t.Fatalf("mendelson certificate end date %q: %v", end, err)
	}
	p.notAfter = notAfter.UTC().Format(time.RFC3339)
	p.signDER = read("partner-sign.der")
	out, err := oftp2Docker("port", p.container, "6619/tcp")
	if err != nil {
		t.Fatal(err)
	}
	p.address = strings.TrimSpace(strings.Split(string(out), "\n")[0])
	return p
}

// held is the receiver operator's view: how many files in mendelson's
// inbox have exactly these octets, and how many files it holds in all.
func (p *oftp2Peer) held(data []byte) (copies, total int) {
	p.t.Helper()
	out, err := oftp2Docker("exec", p.container, "sh", "-c", `cd /opt/oftp2 && find messages -type f -path '*inbox*' -exec sha256sum {} +`)
	if err != nil {
		p.t.Fatal(err)
	}
	want := secure.Digest(data)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		total++
		if strings.HasPrefix(line, want+" ") {
			copies++
		}
	}
	return copies, total
}

func TestOFTP2DeliveryStockMendelsonSignedEERPDuplicateRefusalAndCutSession(t *testing.T) {
	dir, err := os.MkdirTemp("", "fc-oftp2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	keys := filepath.Join(dir, "keys")
	if err = os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	s3OpenSSL(t, keys, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "2", "-subj", "/CN=freightctl-stranger",
		"-addext", "keyUsage=critical,digitalSignature", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "stranger.key", "-outform", "DER", "-out", "stranger.der")
	strangerDER, err := os.ReadFile(filepath.Join(keys, "stranger.der"))
	if err != nil {
		t.Fatal(err)
	}
	// freightctl's own file-signing identity for signed sends.
	// It also allows key encipherment: it is this station's secure
	// authentication identity too.
	s3OpenSSL(t, keys, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "2", "-subj", "/CN=freightctl-file-signing",
		"-addext", "keyUsage=critical,digitalSignature,keyEncipherment", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "sender.key", "-outform", "DER", "-out", "sender.der")
	s3OpenSSL(t, keys, "pkcs8", "-topk8", "-nocrypt", "-in", "sender.key", "-outform", "DER", "-out", "sender.p8")
	senderDER, err := os.ReadFile(filepath.Join(keys, "sender.der"))
	if err != nil {
		t.Fatal(err)
	}
	senderKey, err := os.ReadFile(filepath.Join(keys, "sender.p8"))
	if err != nil {
		t.Fatal(err)
	}
	peer := startOFTP2Peer(t, dir, senderDER, "FREIGHTCTL_LOCAL_IDENTITY=O0013FINAL")
	proxy := startFaultProxy(t, peer.address)

	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	consumer.MaxFile, consumer.MaxStored = 32<<20, 256<<20
	private := t.TempDir()
	reference := func(name string, value []byte) string {
		t.Helper()
		ref := filepath.Join(private, name)
		f, err := protectedfs.CreateExclusive(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(value)
		if cerr := f.Close(); err != nil || cerr != nil {
			t.Fatal("reference")
		}
		return ref
	}
	caRef := reference("oftp-ca.pem", peer.caPEM)
	passwordRef := reference("oftp-station.password", []byte("STATION1\n"))
	eerpRef := reference("oftp-eerp.der", peer.signDER)
	strangerRef := reference("stranger.der", strangerDER)
	contract := store.OFTP2ReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock mendelson opensource OFTP2 1.1 build 53 receive fixture: OFTP 2.0 over TLS 1.3, unstructured files kept as their exact octets, signed EERP over the suite's file hash handed over in a later session, an identical virtual file refused as a duplicate (SFNA 13); not enterprise qualification")),
		Response: "signed-eerp", Duplicates: "virtual-file-identity", Payload: "unstructured-exact-octets"}
	request := func(address string, options ...func(*delivery.OFTP2Request)) *delivery.OFTP2Request {
		r := &delivery.OFTP2Request{
			Destination: secure.OFTPDestination{Address: address, ServerName: oftp2ServerName, CAFile: caRef, CASHA256: secure.Digest(peer.caPEM)},
			StationCode: oftp2StationCode, StationPassword: passwordRef, PartnerCode: oftp2PartnerCode,
			EERPCertificate: eerpRef, EERPPin: secure.Digest(peer.signDER), Dataset: "ORDERS.CSV", Description: "December call-offs",
			CipherSuite: secure.OFTPSuiteAESSHA256, ReceiverContract: contract,
		}
		for _, o := range options {
			o(r)
		}
		return r
	}
	accept := func(name string, data []byte) *store.File {
		t.Helper()
		file, _, err := consumer.Accept(t.Context(), scope, name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	cookie, csrf := loginBrowser(t, server, scope, token)
	reviewerToken, reviewer := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"inspect", "workflow_approve"})
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "oftp2-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	type virtualFile struct {
		Dataset string `json:"dataset"`
		Date    string `json:"date"`
		Time    string `json:"time"`
		Suite   int    `json:"cipher_suite"`
	}
	fileOf := func(d *store.Delivery) virtualFile {
		var def struct {
			OFTP2 virtualFile `json:"oftp2"`
		}
		if json.Unmarshal(d.Definition, &def) != nil || def.OFTP2.Time == "" {
			t.Fatalf("definition: %s", d.Definition)
		}
		return def.OFTP2
	}
	step := 0
	approve := func(d *store.Delivery) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the send", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("oftp2-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil {
			t.Fatalf("preview: %s", previewRaw)
		}
		effect, vf := preview.Definition.Effect, fileOf(d)
		if preview.Definition.Schema != 13 || preview.ExternalContact || preview.GrantsFileAccess || effect.OFTP2 == nil || effect.Protocol != "oftp2" ||
			effect.FinalPath != vf.Dataset+"|"+vf.Date+"|"+vf.Time || effect.OFTP2.Profile != "freightctl-oftp2-send-tls-v1" ||
			effect.OFTP2.PartnerCode != oftp2PartnerCode || effect.OFTP2.ServerName != oftp2ServerName ||
			bytes.Contains(previewRaw, []byte(private)) || bytes.Contains(previewRaw, []byte("STATION1")) {
			t.Fatalf("reviewed OFTP2 meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_oftp2_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("oftp2-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("oftp2-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("oftp2-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		if bytes.Contains(d.Observation, []byte(private)) || bytes.Contains(d.Observation, []byte("STATION1")) {
			t.Fatalf("an observation carries a reference or password: %s", d.Observation)
		}
		return o.Code
	}
	n := 0
	create := func(data []byte, r *delivery.OFTP2Request) *store.Delivery {
		t.Helper()
		n++
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("oftp2-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("orders-%d", n), data).ID, Filename: fmt.Sprintf("orders-%d.csv", n), OFTP2: r})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery
	}
	receiptOf := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("receipt: %s", d.Observation)
		}
		return r
	}
	// settle reconciles until the partner's signed EERP proves the
	// delivery: mendelson signs it after the session that delivered the
	// file and hands it over when freightctl next calls.
	settle := func(d *store.Delivery) (*store.Delivery, int) {
		t.Helper()
		for i := 1; i <= 30; i++ {
			got, err := engine.Reconcile(t.Context(), scope, d.ID)
			if err != nil || got.State != "succeeded" && got.State != "ambiguous" {
				t.Fatalf("reconcile %d: %+v %v", i, got, err)
			}
			if got.State == "succeeded" {
				return got, i
			}
			time.Sleep(2 * time.Second)
		}
		t.Fatal("the signed EERP never arrived")
		return nil, 0
	}
	keptFor := func(d *store.Delivery) (eerps, nerps int) {
		t.Helper()
		vf := fileOf(d)
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(context.Background())
		kept, err := tx.OFTPOutboundResponses(t.Context(), oftp2StationCode, oftp2PartnerCode, vf.Dataset, vf.Date, vf.Time, 64)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range kept {
			if r.Command == "EERP" {
				eerps++
			} else {
				nerps++
			}
		}
		return eerps, nerps
	}
	exactlyOnce := func(data []byte) {
		t.Helper()
		if copies, _ := peer.held(data); copies != 1 {
			t.Fatalf("mendelson holds %d copies (want exactly one with the accepted octets)", copies)
		}
	}

	// 1. The operator pinned another EERP certificate. Mendelson holds the
	// file (EFPA) and later hands over its EERP, signed with its own key:
	// freightctl keeps it, acknowledges it (so mendelson stops owing it),
	// and the delivery stays ambiguous however often it is reconciled.
	wrongPin := []byte("CALLOFF;0001;2026-12-04;PART-4711;40;PCS\r\n")
	d1 := create(wrongPin, request(peer.address, func(r *delivery.OFTP2Request) {
		r.EERPCertificate, r.EERPPin, r.Dataset = strangerRef, secure.Digest(strangerDER), "CALLOFF.CSV"
	}))
	approve(d1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("wrong pin send: %+v %v", worked, err)
	}
	exactlyOnce(wrongPin)
	for i := 0; ; i++ {
		got, err := engine.Reconcile(t.Context(), scope, d1.ID)
		if err != nil || got.State != "ambiguous" {
			t.Fatalf("reconcile accepted an EERP from an unpinned key: %+v %v", got, err)
		}
		if eerps, _ := keptFor(d1); eerps > 0 {
			break
		}
		if i == 30 {
			t.Fatal("mendelson never handed over the EERP for the unpinned delivery")
		}
		time.Sleep(2 * time.Second)
	}
	if got, err := engine.Reconcile(t.Context(), scope, d1.ID); err != nil || got.State != "ambiguous" || code(got) != "oftp2_eerp_pending" {
		t.Fatalf("a kept EERP from an unpinned key resolved the delivery: %+v %v", got, err)
	}
	exactlyOnce(wrongPin)

	// 2. A 2 MiB file with CRLF lines, suite 04 (SHA-256). Mendelson
	// accepts it (EFPA) and signs its EERP after the session, so the first
	// attempt is ambiguous with the EERP pending. Reconciliation offers the
	// identical virtual file: mendelson refuses it as a duplicate and hands
	// over the signed EERP, whose hash is the SHA-256 of the accepted
	// octets. The earlier invalid EERP no longer blocks anything.
	first := bytes.Repeat([]byte("ORDER;4711;2026-12-04;PART-0815;12;PCS\r\n"), 52429)
	d2 := create(first, request(peer.address))
	approve(d2)
	if worked, err = engine.Work(t.Context(), scope, d2.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" || worked.Attempts != 1 {
		t.Fatalf("send: %+v %v", worked, err)
	}
	exactlyOnce(first)
	if again, err := engine.Work(t.Context(), scope, d2.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous send was worked again", err)
	}
	settled, tries := settle(d2)
	r := receiptOf(settled)
	vf := fileOf(d2)
	if r["code"] != "oftp2_eerp_verified" || r["reconciled"] != true || r["business_acceptance"] != "unknown" || r["file_hash"] != secure.Digest(first) ||
		r["sha256"] != secure.Digest(first) || r["eerp_certificate_sha256"] != secure.Digest(peer.signDER) || r["time"] != vf.Time || r["dataset"] != "ORDERS.CSV" {
		t.Fatalf("receipt: %s", settled.Observation)
	}
	exactlyOnce(first)
	// An EERP handed over in freightctl's own resend session records when
	// the certificate mendelson presented there expires (two days out); a
	// duplicate refusal means it came that way. Attention then warns about
	// that partner before deliveries fail on it.
	if v := r["receiver_certificate_not_after"]; v != nil && v != peer.notAfter || r["held_before_resend"] == true && v != peer.notAfter {
		t.Fatalf("partner certificate expiry %v (held_before_resend=%v), want %s", v, r["held_before_resend"], peer.notAfter)
	}
	if r["receiver_certificate_not_after"] == peer.notAfter {
		attention, err := consumer.DB.Attention(t.Context(), scope, 7*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		warned := false
		for _, section := range attention.Sections {
			for _, item := range section.Items {
				warned = warned || section.Kind == "partner_certificate_expiry" && item.Label == peer.address && item.Detail == "expires_soon"
			}
		}
		if !warned {
			t.Fatalf("Attention did not warn about mendelson's certificate: %+v", attention.Sections)
		}
	}
	t.Logf("2 MiB suite 04: proven after %d reconciliation(s), held_before_resend=%v, partner certificate expiry %v", tries, r["held_before_resend"], r["receiver_certificate_not_after"])

	// 3. Suite 06 (SHA-512): the EERP carries the SHA-512 of the octets.
	second := bytes.Repeat([]byte("DESADV;9001;2026-12-04;PALLET-17;1;PAL\n"), 8000)
	d3 := create(second, request(peer.address, func(r *delivery.OFTP2Request) {
		r.CipherSuite, r.Dataset, r.Description = secure.OFTPSuiteAESSHA512, "DESADV.TXT", ""
	}))
	approve(d3)
	if worked, err = engine.Work(t.Context(), scope, d3.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("SHA-512 send: %+v %v", worked, err)
	}
	settled, _ = settle(d3)
	h := secure.OFTPFileHash(secure.OFTPSuiteAESSHA512)
	h.Write(second)
	if r = receiptOf(settled); r["cipher_suite"] != float64(6) || r["file_hash"] != fmt.Sprintf("%x", h.Sum(nil)) || r["sha256"] != secure.Digest(second) {
		t.Fatalf("SHA-512 receipt: %s", settled.Observation)
	}
	exactlyOnce(second)

	// 3b. Compressed (receiver contract cms-zlib-decompressed-exact-octets):
	// freightctl sends the octets ZLIB-compressed in a CMS envelope
	// (SFIDCOMP 1, SFIDENV 1). Mendelson unpacks it into its inbox as
	// exactly the accepted octets, and its signed EERP carries the SHA-256
	// of the envelope as it travelled, which the receipt names.
	packedContract := contract
	packedContract.Payload = "cms-zlib-decompressed-exact-octets"
	packed := bytes.Repeat([]byte("DELFOR;4711;2026-12-04;PART-0815;W52;1200;PCS\r\n"), 60000)
	d3b := create(packed, request(peer.address, func(r *delivery.OFTP2Request) {
		r.Dataset, r.ReceiverContract = "PACKED.CSV", packedContract
	}))
	approve(d3b)
	if worked, err = engine.Work(t.Context(), scope, d3b.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("compressed send: %+v %v", worked, err)
	}
	settled, _ = settle(d3b)
	layout, err := secure.MeasureCMSCompressed(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	envelope, _ := io.ReadAll(secure.CMSCompressedReader(bytes.NewReader(packed), layout))
	if r = receiptOf(settled); r["file_hash"] != secure.Digest(envelope) || r["compressed_sha256"] != secure.Digest(envelope) ||
		r["compressed_size_bytes"] != float64(len(envelope)) || len(envelope) >= len(packed)/10 || r["sha256"] != secure.Digest(packed) {
		t.Fatalf("compressed receipt: %s", settled.Observation)
	}
	exactlyOnce(packed)
	t.Logf("compressed: %d octets sent as a %d-octet CMS envelope; mendelson holds the original once", len(packed), len(envelope))

	// 3c. Signed (receiver contract names signed_by_certificate_sha256):
	// freightctl signs the file with its own key as CMS SignedData
	// (SFIDSEC 02, SFIDENV 1). Mendelson verifies the signature with the
	// certificate it was given and keeps exactly the accepted octets; its
	// signed EERP hashes the signed envelope as it travelled.
	signedContract := contract
	signedContract.SignedBy = secure.Digest(senderDER)
	senderCertRef, senderKeyRef := reference("sender-sign.der", senderDER), reference("sender-sign.p8", senderKey)
	sealed := bytes.Repeat([]byte("INVOIC;8008;2026-12-04;EUR;990.00;DUE-20270104\r\n"), 40000)
	d3c := create(sealed, request(peer.address, func(r *delivery.OFTP2Request) {
		r.Dataset, r.ReceiverContract = "SIGNED.CSV", signedContract
		r.FileSigningCertificate, r.FileSigningKey = senderCertRef, senderKeyRef
	}))
	approve(d3c)
	if worked, err = engine.Work(t.Context(), scope, d3c.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("signed send: %+v %v", worked, err)
	}
	settled, _ = settle(d3c)
	if r = receiptOf(settled); r["file_hash"] != r["signed_sha256"] || r["signed_size_bytes"].(float64) <= float64(len(sealed)) || r["sha256"] != secure.Digest(sealed) {
		t.Fatalf("signed receipt: %s", settled.Observation)
	}
	exactlyOnce(sealed)
	verified, _ := oftp2Docker("exec", peer.container, "sh", "-c", "grep -ih 'SIGNED.CSV' /opt/oftp2/log/*/oftp2.log | grep -i 'signature'")
	t.Logf("mendelson on SIGNED.CSV:\n%s", verified)
	if !strings.Contains(strings.ToLower(string(verified)), "verif") {
		t.Fatal("mendelson did not report verifying the file signature")
	}
	t.Logf("signed: %d octets sent in a %v-octet CMS SignedData; mendelson verified it and holds the original once", len(sealed), r["signed_size_bytes"])

	// 3c'. Signed and compressed (both in the contract): signed first, then
	// the signed envelope compressed (RFC 5024 §6.1), sent as SFIDSEC 02,
	// SFIDCOMP 1, SFIDENV 1. Mendelson unpacks, verifies the signature and
	// keeps exactly the accepted octets; its signed EERP hashes the
	// compressed envelope as it travelled.
	bothContract := signedContract
	bothContract.Payload = "cms-zlib-decompressed-exact-octets"
	both := bytes.Repeat([]byte("DESADV;9119;2026-12-04;PALLET-42;PART-0815;600;PCS\r\n"), 50000)
	d3cc := create(both, request(peer.address, func(r *delivery.OFTP2Request) {
		r.Dataset, r.ReceiverContract = "SIGNPACK.CSV", bothContract
		r.FileSigningCertificate, r.FileSigningKey = senderCertRef, senderKeyRef
	}))
	approve(d3cc)
	if worked, err = engine.Work(t.Context(), scope, d3cc.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("signed and compressed send: %+v %v", worked, err)
	}
	settled, _ = settle(d3cc)
	if r = receiptOf(settled); r["file_hash"] != r["compressed_sha256"] || r["compressed_size_bytes"].(float64) >= float64(len(both)/10) ||
		r["sha256"] != secure.Digest(both) || r["signed_sha256"] != nil {
		t.Fatalf("signed and compressed receipt: %s", settled.Observation)
	}
	exactlyOnce(both)
	verified, _ = oftp2Docker("exec", peer.container, "sh", "-c", "grep -ih 'SIGNPACK.CSV' /opt/oftp2/log/*/oftp2.log | grep -i 'signature\\|compress'")
	t.Logf("mendelson on SIGNPACK.CSV:\n%s", verified)
	if !strings.Contains(strings.ToLower(string(verified)), "verif") {
		t.Fatal("mendelson did not report verifying the signature of the signed and compressed file")
	}
	t.Logf("signed and compressed: %d octets sent in a %v-octet CMS envelope; mendelson verified it and holds the original once", len(both), r["compressed_size_bytes"])

	// 3e. Encrypted (receiver contract names encrypted_to_certificate_sha256):
	// freightctl seals the file once to mendelson's certificate as CMS
	// EnvelopedData (AES-256-CBC, SFIDSEC 01, SFIDENV 1), keeps the sealed
	// envelope in custody and sends exactly it. Mendelson decrypts and keeps
	// exactly the accepted octets; its signed EERP hashes the envelope as it
	// travelled. Then the same with all three services (signed, compressed,
	// encrypted, SFIDSEC 03, SFIDCOMP 1).
	for _, tc := range []struct {
		name, dataset string
		contract      store.OFTP2ReceiverContract
		signs         bool
		data          []byte
	}{
		{"encrypted", "SEALED.CSV", func() store.OFTP2ReceiverContract {
			c := contract
			c.EncryptedTo = secure.Digest(peer.signDER)
			return c
		}(), false,
			bytes.Repeat([]byte("REMADV;7007;2026-12-04;EUR;4410.50;PAID\r\n"), 30000)},
		{"signed, compressed and encrypted", "ALLTHREE.CSV", func() store.OFTP2ReceiverContract {
			c := bothContract
			c.EncryptedTo = secure.Digest(peer.signDER)
			return c
		}(), true, bytes.Repeat([]byte("ORDRSP;6006;2026-12-04;PART-0815;ACCEPTED;800;PCS\r\n"), 40000)},
	} {
		dx := create(tc.data, request(peer.address, func(r *delivery.OFTP2Request) {
			r.Dataset, r.ReceiverContract, r.FileEncryptionCertificate = tc.dataset, tc.contract, eerpRef
			if tc.signs {
				r.FileSigningCertificate, r.FileSigningKey = senderCertRef, senderKeyRef
			}
		}))
		approve(dx)
		if worked, err = engine.Work(t.Context(), scope, dx.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
			t.Fatalf("%s send: %+v %v", tc.name, worked, err)
		}
		settled, _ = settle(dx)
		r = receiptOf(settled)
		if r["file_hash"] != r["encrypted_sha256"] || r["sha256"] != secure.Digest(tc.data) || r["compressed_sha256"] != nil || r["signed_sha256"] != nil {
			t.Fatalf("%s receipt: %s", tc.name, settled.Observation)
		}
		var prepared int
		var preparedSHA string
		ptx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		err = ptx.Tx.QueryRow(t.Context(), `SELECT count(*),coalesce(max(sha256),'') FROM oftp2_prepared_files WHERE delivery_id=$1`, dx.ID).Scan(&prepared, &preparedSHA)
		ptx.Tx.Rollback(t.Context())
		if err != nil || prepared != 1 || preparedSHA != r["encrypted_sha256"] {
			t.Fatalf("%s: %d prepared envelopes (%s) %v", tc.name, prepared, preparedSHA, err)
		}
		exactlyOnce(tc.data)
		logged, _ := oftp2Docker("exec", peer.container, "sh", "-c", "grep -ih '"+tc.dataset+"' /opt/oftp2/log/*/oftp2.log | grep -i 'encrypt\\|decrypt\\|signature\\|compress'")
		t.Logf("mendelson on %s:\n%s", tc.dataset, logged)
		if !strings.Contains(strings.ToLower(string(logged)), "decrypt") {
			t.Fatalf("mendelson did not report decrypting %s", tc.dataset)
		}
		t.Logf("%s: %d octets sent in a %v-octet sealed CMS EnvelopedData; mendelson decrypted it and holds the original once", tc.name, len(tc.data), r["encrypted_size_bytes"])
	}

	// 3f. Secure authentication (SSIDAUTH Y, RFC 5024 §4.2.4) with a second
	// stock mendelson station that requires it: each side opens a random
	// challenge sealed to its own certificate (freightctl's authentication
	// certificate, mendelson's station certificate) before any file.
	authPeer := startOFTP2Peer(t, dir, senderDER, "FREIGHTCTL_SESSION_AUTH=1")
	authCARef, authEERPRef := reference("oftp-auth-ca.pem", authPeer.caPEM), reference("oftp-auth-eerp.der", authPeer.signDER)
	provingContract := contract
	provingContract.AuthenticatedBy = secure.Digest(senderDER)
	proven := bytes.Repeat([]byte("INVRPT;5005;2026-12-04;WAREHOUSE-7;PART-0815;1200;PCS\r\n"), 20000)
	authRequest := func(c store.OFTP2ReceiverContract, dataset string) *delivery.OFTP2Request {
		return request(authPeer.address, func(r *delivery.OFTP2Request) {
			r.Destination.CAFile, r.Destination.CASHA256 = authCARef, secure.Digest(authPeer.caPEM)
			r.EERPCertificate, r.EERPPin, r.Dataset, r.ReceiverContract = authEERPRef, secure.Digest(authPeer.signDER), dataset, c
			if c.AuthenticatedBy != "" {
				r.AuthenticationCertificate, r.AuthenticationKey = senderCertRef, senderKeyRef
			}
		})
	}
	d3f := create(proven, authRequest(provingContract, "PROVEN.CSV"))
	approve(d3f)
	if worked, err = engine.Work(t.Context(), scope, d3f.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("authenticated send: %+v %v", worked, err)
	}
	settled, _ = settle(d3f)
	if r = receiptOf(settled); r["sha256"] != secure.Digest(proven) || r["file_hash"] != secure.Digest(proven) {
		t.Fatalf("authenticated receipt: %s", settled.Observation)
	}
	if copies, _ := authPeer.held(proven); copies != 1 {
		t.Fatalf("the authenticating mendelson holds %d copies", copies)
	}
	authLog, _ := oftp2Docker("exec", authPeer.container, "sh", "-c", "grep -ih 'authentic\\|challenge\\|AUCH\\|AURP' /opt/oftp2/log/*/oftp2.log | head -20")
	t.Logf("mendelson on secure authentication:\n%s", authLog)
	// The same station without secure authentication is turned away
	// (ESID 12) before any file: nothing is held and nothing succeeds.
	unproven := []byte("INVRPT;5006;2026-12-04;WAREHOUSE-7;PART-4711;10;PCS\r\n")
	d3g := create(unproven, authRequest(contract, "UNPROVEN.CSV"))
	approve(d3g)
	if worked, err = engine.Work(t.Context(), scope, d3g.ID); err != nil || worked.State == "succeeded" {
		t.Fatalf("unauthenticated send: %+v %v", worked, err)
	}
	if copies, _ := authPeer.held(unproven); copies != 0 {
		t.Fatalf("the authenticating mendelson holds %d copies of an unauthenticated file", copies)
	}
	t.Logf("secure authentication: %d octets delivered after both stations proved their keys; without it: %s %s", len(proven), worked.State, worked.Observation)

	// 3g. Text and record files: freightctl sends a text file (T), fixed
	// records (F, 40 octets each, stored back to back) and variable
	// records (V, each stored behind a 2-octet length) record by record
	// with the end-of-record flag; mendelson's signed EERP proves each.
	var fixedRecords, variableStored, variableLines []byte
	for i := 0; i < 2000; i++ {
		fixedRecords = append(fixedRecords, []byte(fmt.Sprintf("ORDER%06d;PART-0815;12;PCS;2026-12-04  ", i))[:40]...)
		line := []byte(fmt.Sprintf("LIN+%d++PART-%04d:BP'", i, i%997))
		variableStored = append(append(variableStored, byte(len(line)>>8), byte(len(line))), line...)
		variableLines = append(variableLines, line...)
	}
	textFile := bytes.Repeat([]byte("Lieferschein 4711, Palette 42, Teil 0815, 600 Stück\r\n"), 3000)
	for _, tc := range []struct {
		format string
		length int64
		name   string
		data   []byte
	}{{"T", 0, "TEXT.TXT", textFile}, {"F", 40, "FIXED.DAT", fixedRecords}, {"V", 200, "VARIABLE.EDI", variableStored}} {
		rc := contract
		rc.RecordFormat, rc.RecordLength = tc.format, tc.length
		dr := create(tc.data, request(peer.address, func(r *delivery.OFTP2Request) { r.Dataset, r.ReceiverContract = tc.name, rc }))
		approve(dr)
		if worked, err = engine.Work(t.Context(), scope, dr.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
			t.Fatalf("%s send: %+v %v", tc.format, worked, err)
		}
		settled, _ = settle(dr)
		if settled.State != "succeeded" {
			t.Fatalf("%s: %+v %s", tc.format, settled.State, settled.Observation)
		}
		// Mendelson keeps F and T as the octets sent and V as the record
		// data alone; its signed EERP hashed exactly that.
		kept := tc.data
		if tc.format == "V" {
			kept = variableLines
		}
		exactlyOnce(kept)
		held, _ := oftp2Docker("exec", peer.container, "sh", "-c", "cd /opt/oftp2 && for f in $(grep -rl '' messages/*/inbox 2>/dev/null | grep '"+tc.name+"'); do wc -c < $f; head -c 120 $f | od -c | head -3; done")
		logged, _ := oftp2Docker("exec", peer.container, "sh", "-c", "grep -ih '"+tc.name+"' /opt/oftp2/log/*/oftp2.log | grep -i 'format\\|record\\|hash' | head -6")
		t.Logf("%s file %s: receipt %s\nmendelson holds:\n%s\nmendelson log:\n%s", tc.format, tc.name, settled.Observation, held, logged)
	}

	// 3h. Routed through a clearing centre (receiver contract names
	// routed_destination_code): the file is addressed to the final station
	// O0013FINAL (a local identity of the stock station), which the partner
	// session carries; that station's signed EERP comes back through the
	// partner and proves the delivery.
	routedContract := contract
	routedContract.RoutedDestination = "O0013FINAL"
	routedData := bytes.Repeat([]byte("INVOIC;ROUTED;O0013FINAL;EUR 77.00\r\n"), 30000)
	drt := create(routedData, request(peer.address, func(r *delivery.OFTP2Request) { r.Dataset, r.ReceiverContract = "ROUTED.CSV", routedContract }))
	approve(drt)
	if worked, err = engine.Work(t.Context(), scope, drt.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("routed send: %+v %v", worked, err)
	}
	settled, _ = settle(drt)
	if settled.State != "succeeded" {
		t.Fatalf("routed: %s %s", settled.State, settled.Observation)
	}
	exactlyOnce(routedData)
	routedLog, _ := oftp2Docker("exec", peer.container, "sh", "-c", "grep -ih 'ROUTED.CSV' /opt/oftp2/log/*/oftp2.log | grep -i 'detected\\|EERP\\|partner' | head -6 | cut -c1-300")
	t.Logf("routed: %d octets addressed to O0013FINAL through the partner, proven by its signed EERP; mendelson:\n%s", len(routedData), routedLog)

	// 3d. Signed with a key mendelson was never given: it cannot verify the
	// signature and answers with a negative end-to-end response (NERP),
	// which freightctl keeps and reports; nothing claims delivery.
	s3OpenSSL(t, keys, "pkcs8", "-topk8", "-nocrypt", "-in", "stranger.key", "-outform", "DER", "-out", "stranger.p8")
	strangerKey, err := os.ReadFile(filepath.Join(keys, "stranger.p8"))
	if err != nil {
		t.Fatal(err)
	}
	untrustedContract := contract
	untrustedContract.SignedBy = secure.Digest(strangerDER)
	strangerSignRef, strangerKeyRef := reference("stranger-sign.der", strangerDER), reference("stranger-sign.p8", strangerKey)
	untrusted := bytes.Repeat([]byte("REMADV;6006;2026-12-04;EUR;77.00\r\n"), 500)
	d3d := create(untrusted, request(peer.address, func(r *delivery.OFTP2Request) {
		r.Dataset, r.ReceiverContract = "UNTRUSTED.CSV", untrustedContract
		r.FileSigningCertificate, r.FileSigningKey = strangerSignRef, strangerKeyRef
	}))
	approve(d3d)
	if worked, err = engine.Work(t.Context(), scope, d3d.ID); err != nil || worked.State != "ambiguous" {
		t.Fatalf("untrusted signer send: %+v %v", worked, err)
	}
	// Mendelson verifies after the session and owes a NERP, handed over
	// when freightctl next calls. Reconciliation keeps it and never turns
	// the delivery into a success.
	var reason int
	for i := 0; i < 30 && reason == 0; i++ {
		time.Sleep(2 * time.Second)
		if got, err := engine.Reconcile(t.Context(), scope, d3d.ID); err != nil || got.State != "ambiguous" {
			t.Fatalf("reconcile after an untrusted signature: %+v %v", got, err)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		vf := fileOf(d3d)
		kept, err := tx.OFTPOutboundResponses(t.Context(), oftp2StationCode, oftp2PartnerCode, vf.Dataset, vf.Date, vf.Time, 64)
		tx.Tx.Rollback(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range kept {
			if r.Command == "NERP" {
				// Parsed with the six-octet reserved field of RFC 5024 §5.3.14.
				n, err := oftp.ParseNERP(r.Response)
				if err != nil {
					t.Fatalf("kept NERP does not parse: %v %q", err, r.Response)
				}
				reason = n.Reason
				t.Logf("mendelson NERP: reason %02d %q, creator %s", n.Reason, n.Text, n.Creator)
			}
		}
	}
	if reason != 31 {
		t.Fatalf("want NERP reason 31 (file signature not valid), got %d", reason)
	}
	if copies, _ := peer.held(untrusted); copies != 0 {
		t.Fatal("mendelson kept a file whose signature it could not verify")
	}
	t.Logf("untrusted signer: mendelson's NERP 31 kept and parsed; the delivery stays ambiguous")

	// 4. The session is cut after 64 KiB of encrypted bytes. Mendelson
	// keeps the partial file as a pending transmission, offers no OFTP
	// restart, and refuses every identical offer as an existing
	// transmission (SFNA 13) without ever sending an EERP. freightctl
	// claims nothing: the delivery stays ambiguous however often it is
	// reconciled, and mendelson holds no complete copy. The operator,
	// having checked with the partner, cancels it and sends the same
	// accepted file as a new virtual file, which mendelson holds once.
	third := bytes.Repeat([]byte("INVOIC;7007;2026-12-04;EUR;1250.00\r\n"), 30000)
	invoices := func(r *delivery.OFTP2Request) { r.Dataset = "INVOIC.CSV" }
	d4 := create(third, request(proxy.address, invoices))
	approve(d4)
	proxy.arm(1, 64<<10)
	if worked, err = engine.Work(t.Context(), scope, d4.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_response_missing" || proxy.tripped.Load() != 1 {
		t.Fatalf("cut session: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	for i := 0; i < 3; i++ {
		got, err := engine.Reconcile(t.Context(), scope, d4.ID)
		if err != nil || got.State != "ambiguous" {
			t.Fatalf("a cut file was proven: %+v %v", got, err)
		}
		time.Sleep(2 * time.Second)
	}
	if copies, _ := peer.held(third); copies != 0 {
		t.Fatal("mendelson holds a complete copy of a cut file")
	}
	if eerps, nerps := keptFor(d4); eerps+nerps != 0 {
		t.Fatalf("mendelson answered the cut file: %d EERPs, %d NERPs", eerps, nerps)
	}
	current, err := engine.Status(t.Context(), scope, d4.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled, err := engine.Command(t.Context(), scope, d4.ID, "oftp2-cancel-cut", "cancel", current.DefinitionHash, current.Revision); err != nil || cancelled.Delivery.State != "cancelled" {
		t.Fatalf("cancel: %+v %v", cancelled, err)
	}
	d4b, err := engine.Create(t.Context(), scope, "oftp2-create-replacement", delivery.Request{FileID: d4.FileID, Filename: "orders-replacement.csv", OFTP2: request(peer.address, invoices)})
	if err != nil {
		t.Fatal(err)
	}
	if fileOf(d4b.Delivery) == fileOf(d4) {
		t.Fatal("the replacement reused the cut virtual file")
	}
	approve(d4b.Delivery)
	if worked, err = engine.Work(t.Context(), scope, d4b.Delivery.ID); err != nil || worked.State != "ambiguous" || code(worked) != "oftp2_eerp_pending" {
		t.Fatalf("replacement send: %+v %v", worked, err)
	}
	settle(d4b.Delivery)
	exactlyOnce(third)

	// 5. The pinned EERP certificate file is replaced after approval:
	// nothing is sent and no connection is opened.
	changedRef := reference("changed-eerp.der", peer.signDER)
	d5 := create([]byte("ORDER;5005\r\n"), request(proxy.address, func(r *delivery.OFTP2Request) {
		r.EERPCertificate, r.Dataset = changedRef, "CHANGED.CSV"
	}))
	approve(d5)
	if err = os.WriteFile(changedRef, strangerDER, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy.arm(1000, 0)
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "blocked" || code(worked) != "oftp2_trust_reference_changed" || proxy.count.Load() != 0 {
		t.Fatalf("changed certificate: %+v %v connections=%d", worked, err, proxy.count.Load())
	}
	if copies, _ := peer.held([]byte("ORDER;5005\r\n")); copies != 0 {
		t.Fatal("mendelson received a blocked file")
	}

	// 6. PostgreSQL refuses invented responses and receipts on the real rows.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{oftp2,receiver_contract,duplicates}','"none"')`,
		`jsonb_set(definition,'{oftp2,destination,address}','"oftp.partner.test:6619"')`,
		`jsonb_set(definition,'{oftp2,station_password_reference}','"relative"')`,
		`jsonb_set(definition,'{oftp2,time}','"2430450042"')`,
		`definition||'{"as4":{}}'::jsonb`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_oftp2_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d2.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe OFTP2 definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{file_hash}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{time}','"0000000000"')`,
		`jsonb_set(observation,'{eerp_certificate_sha256}','"` + secure.Digest(strangerDER) + `"')`,
		`observation-'eerp_sha256'`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_oftp2_receipt(definition,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d2.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented OFTP2 receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT bool_and(freightctl_oftp2_receipt(definition,observation)) FROM delivery_intents WHERE delivery_id IN ($1,$2,$3) HAVING count(*)=3`, d2.ID, d3.ID, d4b.Delivery.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("genuine receipts were refused", err)
	}
	tx.Tx.Rollback(t.Context())
	keep := func(r store.OFTPOutboundResponse) error {
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(context.Background())
		if err := tx.SaveOFTPOutboundResponse(t.Context(), &r); err != nil {
			return err
		}
		return tx.Tx.Commit(t.Context())
	}
	forged := []byte("E" + strings.Repeat(" ", 80))
	base := store.OFTPOutboundResponse{Command: "EERP", StationCode: oftp2StationCode, PartnerCode: oftp2PartnerCode, Dataset: "ORDERS.CSV",
		Date: vf.Date, Time: vf.Time, SHA256: secure.Digest(forged), DeliveryID: d2.ID, Response: forged}
	if err = keep(base); err != nil {
		t.Fatal("an exact response shape was refused:", err)
	}
	for name, change := range map[string]func(*store.OFTPOutboundResponse){
		"other octets": func(r *store.OFTPOutboundResponse) { r.SHA256 = secure.Digest([]byte("other")) },
		"NERP called EERP": func(r *store.OFTPOutboundResponse) {
			r.Response = []byte("N" + strings.Repeat(" ", 80))
			r.SHA256 = secure.Digest(r.Response)
		},
		"other partner": func(r *store.OFTPOutboundResponse) { r.PartnerCode = "O0013OTHER" },
		"swapped codes": func(r *store.OFTPOutboundResponse) { r.StationCode, r.PartnerCode = r.PartnerCode, r.StationCode },
		"hour 24":       func(r *store.OFTPOutboundResponse) { r.Time = "2430450042" },
		"not OFTP2":     func(r *store.OFTPOutboundResponse) { r.DeliveryID = secure.NewID() },
	} {
		r := base
		r.Response = bytes.Clone(forged)
		r.Response[1] = 'x'
		r.SHA256 = secure.Digest(r.Response)
		change(&r)
		if err := keep(r); err == nil || !strings.Contains(err.Error(), "OFTP outbound response must be the exact octets") {
			t.Fatalf("forged response (%s) was not refused: %v", name, err)
		}
	}
	// Mendelson's own EERP and the committed honest shape; keeping the same
	// octets again changes nothing.
	if err = keep(base); err != nil {
		t.Fatal("keeping the same response again failed:", err)
	}
	if keptE, _ := keptFor(d2); keptE != 2 {
		t.Fatalf("kept EERPs for the 2 MiB file: %d", keptE)
	}
	_, total := peer.held(nil)
	t.Logf("stock mendelson OFTP2 1.1b53 over TLS 1.3: %d files held; 2 MiB suite 04 and SHA-512 suite 06 proven by signed EERPs handed over in later sessions after duplicate refusal; session cut mid-file left ambiguous (mendelson refuses the pending virtual file and offers no restart) and its replacement virtual file held once; EERP from an unpinned key kept, acknowledged and left ambiguous; changed EERP certificate blocked before any connection", total)
}
