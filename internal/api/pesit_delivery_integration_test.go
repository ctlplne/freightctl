//go:build integration && pesitpeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/pesitrecv"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	pesitPeerImage   = "freightctl-pesit-peer:waarp-0.18.0"
	pesitServerName  = "waarp.test"
	pesitRequesterID = "FREIGHTC"
	pesitPassword    = "Pw.4711z"
)

func pesitDocker(args ...string) ([]byte, error) {
	cmd := exec.Command("docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("docker %s: %v: %s", args[0], err, stderr.Bytes())
	}
	return stdout.Bytes(), nil
}

type pesitPeer struct {
	container, address string
	caPEM              []byte
	// notAfter is when Waarp's TLS certificate expires, as OpenSSL reads it
	// (RFC 3339, UTC): a day out.
	notAfter string
}

// startPeSITReceiver runs stock Waarp Gateway 0.18.0 as a PeSIT-TLS
// server (TLS 1.3, its own certificate for waarp.test) with an "inbound"
// rule for names under in/.
func startPeSITReceiver(t *testing.T, dir string, extra ...func(network string) []string) *pesitPeer {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Waarp peer")
	}
	s3OpenSSL(t, dir, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN="+pesitServerName,
		"-addext", "subjectAltName=DNS:"+pesitServerName, "-addext", "extendedKeyUsage=serverAuth", "-keyout", "waarp.key", "-out", "waarp.pem")
	cert, err := os.ReadFile(filepath.Join(dir, "waarp.pem"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "waarp.key"))
	if err != nil {
		t.Fatal(err)
	}
	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if _, err = pesitDocker("network", "create", network); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pesitDocker("network", "rm", network) })
	p := &pesitPeer{container: "freightctl-pesit-waarp-rx-" + id, caPEM: cert}
	enddate, err := exec.Command("openssl", "x509", "-in", filepath.Join(dir, "waarp.pem"), "-noout", "-enddate").Output()
	if err != nil {
		t.Fatal(err)
	}
	notAfter, err := time.Parse("Jan _2 15:04:05 2006 MST", strings.TrimSpace(strings.TrimPrefix(string(enddate), "notAfter=")))
	if err != nil {
		t.Fatalf("Waarp certificate end date %q: %v", enddate, err)
	}
	p.notAfter = notAfter.UTC().Format(time.RFC3339)
	args := []string{"run", "-d", "--name", p.container, "--network", network, "--network-alias", pesitServerName,
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--label", "freightctl.purpose=pesit-interoperability",
		"-e", "FREIGHTCTL_PEER_ROLE=receiver", "-e", "FREIGHTCTL_LISTEN_NAME=" + pesitServerName, "-e", "FREIGHTCTL_SERVER_ID=WAARP",
		"-e", "FREIGHTCTL_LOGIN=" + pesitRequesterID, "-e", "FREIGHTCTL_PASSWORD=" + pesitPassword,
		"-e", "FREIGHTCTL_SERVER_CERT_PEM=" + string(cert), "-e", "FREIGHTCTL_SERVER_KEY_PEM=" + string(key)}
	if runtime.GOOS != "linux" {
		args = append(args, "-p", "127.0.0.1::6330")
	}
	for _, f := range extra {
		args = append(args, f(network)...)
	}
	if _, err = pesitDocker(append(args, pesitPeerImage)...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := pesitDocker("exec", p.container, "sh", "-c", "tail -40 log/gatewayd.log")
			t.Logf("Waarp log:\n%s", logs)
		}
		_, _ = pesitDocker("rm", "-f", p.container)
	})
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := pesitDocker("exec", p.container, "sh", "-c", "grep -c 'has started' log/gatewayd.log || true")
		if strings.TrimSpace(string(out)) == "1" {
			break
		}
		running, _ := pesitDocker("inspect", "-f", "{{.State.Running}}", p.container)
		if time.Now().After(deadline) || strings.TrimSpace(string(running)) == "false" {
			logs, _ := exec.Command("docker", "logs", "--tail", "40", p.container).CombinedOutput()
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	if runtime.GOOS == "linux" {
		ip, err := pesitDocker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", p.container)
		if err != nil {
			t.Fatal(err)
		}
		p.address = strings.TrimSpace(string(ip)) + ":6330"
	} else {
		port, err := pesitDocker("port", p.container, "6330/tcp")
		if err != nil {
			t.Fatal(err)
		}
		p.address = strings.TrimSpace(strings.Split(string(port), "\n")[0])
	}
	return p
}

func (p *pesitPeer) kept(name string) []byte {
	out, err := exec.Command("docker", "exec", p.container, "cat", "data/in/"+name).Output()
	if err != nil {
		return nil
	}
	return out
}

// transfers counts the transfers Waarp received, by state.
func (p *pesitPeer) transfers(t *testing.T) map[string]int {
	t.Helper()
	out, err := pesitDocker("exec", p.container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080", "transfer", "list")
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "(receive as server)") {
			counts[line[strings.LastIndex(line, "[")+1:strings.LastIndex(line, "]")]]++
		}
	}
	return counts
}

// TestPeSITDeliveryStockWaarpConfirmedCountsRefusalAndCutSession: an
// approved schema14 delivery writes an accepted file to stock Waarp
// Gateway 0.18.0 acting as a PeSIT-TLS server over TLS 1.3, and succeeds
// only on Waarp's ACK(TRANS.END) 0 confirming the exact counts; Waarp
// keeps exactly the accepted bytes. A wrong password is refused at
// connection and stays ambiguous with the diagnostic; an invalid password
// reference blocks before anything leaves; a session cut mid-file stays
// ambiguous and reconciliation hands the same transfer over again, which
// Waarp then holds once with the same bytes.
func TestPeSITDeliveryStockWaarpConfirmedCountsRefusalAndCutSession(t *testing.T) {
	dir, err := os.MkdirTemp("", "fc-pesit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	// freightctl's own PeSIT server takes Waarp's end-to-end
	// acknowledgements (its SENDMESSAGE task after each received file).
	peer := startPeSITReceiver(t, dir, func(network string) []string {
		host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
		if runtime.GOOS == "linux" {
			gw, err := pesitDocker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
			if err != nil {
				t.Fatal(err)
			}
			host = strings.TrimSpace(string(gw))
			addHost = "freightctl.test:" + host
		}
		s3OpenSSL(t, dir, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
			"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "ack.key", "-out", "ack.pem")
		if err := os.Chmod(filepath.Join(dir, "ack.key"), 0o600); err != nil {
			t.Fatal(err)
		}
		tcp, err := net.Listen("tcp", host+":0")
		if err != nil {
			t.Fatal(err)
		}
		listener, err := secure.NewPeSITListener(tcp, filepath.Join(dir, "ack.pem"), filepath.Join(dir, "ack.key"))
		if err != nil {
			t.Fatal(err)
		}
		srv, err := pesitrecv.New(t.Context(), consumer, scope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHTCTL",
			Partners: []pesitrecv.Partner{{RequesterID: "WAARPACK", Password: secure.Digest([]byte("Ack.4711")), Directory: "/inbound-acks", Messages: true}}})
		if err != nil {
			t.Fatal(err)
		}
		serving, stop := context.WithCancel(context.Background())
		t.Cleanup(stop)
		go srv.Serve(serving, listener)
		ca, err := os.ReadFile(filepath.Join(dir, "ack.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return []string{"--add-host", addHost, "-e", "FREIGHTCTL_ACK_ADDRESS=freightctl.test:" + strconv.Itoa(tcp.Addr().(*net.TCPAddr).Port),
			"-e", "FREIGHTCTL_ACK_SERVER_ID=FREIGHTCTL", "-e", "FREIGHTCTL_ACK_LOGIN=WAARPACK", "-e", "FREIGHTCTL_ACK_PASSWORD=Ack.4711",
			"-e", "FREIGHTCTL_ACK_CA_PEM=" + string(ca)}
	})
	proxy := startFaultProxy(t, peer.address)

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
	caRef := reference("waarp-ca.pem", peer.caPEM)
	passwordRef := reference("pesit.password", []byte(pesitPassword+"\n"))
	contract := store.PeSITReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock Waarp Gateway 0.18.0 PeSIT-TLS server fixture: PeSIT E hors-SIT over TLS 1.3, binary records kept back to back as exact octets, ACK(TRANS.END) 0 echoing the byte and record counts, a resend of the same transfer under the same name overwriting it with the same bytes; not enterprise qualification")),
		Confirmation: "ack-trans-end-counts", Duplicates: "resend-same-name-same-bytes", Payload: "binary-exact-octets"}
	request := func(address, name string, options ...func(*delivery.PeSITRequest)) *delivery.PeSITRequest {
		r := &delivery.PeSITRequest{
			Destination: secure.PeSITDestination{Address: address, ServerName: pesitServerName, CAFile: caRef, CASHA256: secure.Digest(peer.caPEM)},
			RequesterID: pesitRequesterID, ServerID: "WAARP", PasswordReference: passwordRef, FileName: "in/" + name, RecordLength: 4096,
			ReceiverContract: contract,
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
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "pesit-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	type transfer struct {
		FileName   string `json:"file_name"`
		TransferID int    `json:"transfer_id"`
		Created    string `json:"created"`
	}
	transferOf := func(d *store.Delivery) transfer {
		var def struct {
			PeSIT transfer `json:"pesit"`
		}
		if json.Unmarshal(d.Definition, &def) != nil || def.PeSIT.TransferID == 0 {
			t.Fatalf("definition: %s", d.Definition)
		}
		return def.PeSIT
	}
	step := 0
	approve := func(d *store.Delivery) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the send", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("pesit-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil {
			t.Fatalf("preview: %s", previewRaw)
		}
		effect, tr := preview.Definition.Effect, transferOf(d)
		if preview.Definition.Schema != 14 || preview.ExternalContact || preview.GrantsFileAccess || effect.PeSIT == nil || effect.Protocol != "pesit" ||
			effect.FinalPath != fmt.Sprintf("%s|%d|%s", tr.FileName, tr.TransferID, tr.Created) || effect.PeSIT.Profile != "freightctl-pesit-send-tls-v1" ||
			effect.PeSIT.ServerID != "WAARP" || effect.PeSIT.ServerName != pesitServerName ||
			bytes.Contains(previewRaw, []byte(private)) || bytes.Contains(previewRaw, []byte(pesitPassword)) {
			t.Fatalf("reviewed PeSIT meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_pesit_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("pesit-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("pesit-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("pesit-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	observed := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("observation: %s", d.Observation)
		}
		if bytes.Contains(d.Observation, []byte(private)) || bytes.Contains(d.Observation, []byte(pesitPassword)) {
			t.Fatalf("an observation carries a reference or password: %s", d.Observation)
		}
		return r
	}
	n := 0
	create := func(data []byte, r *delivery.PeSITRequest) *store.Delivery {
		t.Helper()
		n++
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("pesit-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("file-%d", n), data).ID, Filename: fmt.Sprintf("file-%d.bin", n), PeSIT: r})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery
	}

	// 1. A 2 MiB file: confirmed with the exact counts, kept byte for byte.
	first := make([]byte, 2<<20+777)
	rand.NewChaCha8([32]byte{1, 4}).Read(first)
	d1 := create(first, request(peer.address, "ledger.bin"))
	approve(d1)
	done, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || done.State != "succeeded" {
		t.Fatalf("first send: %+v %v", done, err)
	}
	r := observed(done)
	if r["code"] != "pesit_trans_end_confirmed" || r["sha256"] != secure.Digest(first) || r["reconciled"] != false || r["resent"] != false ||
		r["records"].(float64) < 513 || r["sync_points"].(float64) < 32 || r["business_acceptance"] != "unknown" {
		t.Fatalf("receipt: %v", r)
	}
	// The receipt records when the certificate Waarp presented to the
	// connection that carried the file expires (a day out), and Attention
	// warns about that partner before deliveries fail on it.
	if r["receiver_certificate_not_after"] != peer.notAfter {
		t.Fatalf("partner certificate expiry %v, want %s", r["receiver_certificate_not_after"], peer.notAfter)
	}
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
		t.Fatalf("Attention did not warn about Waarp's certificate: %+v", attention.Sections)
	}
	if got := peer.kept("ledger.bin"); !bytes.Equal(got, first) {
		t.Fatalf("Waarp kept %d bytes, want the %d accepted", len(got), len(first))
	}
	t.Logf("confirmed: %v", r)
	// Waarp then acknowledges the file end to end; the acknowledgement is
	// found by the delivery's transfer number and file name.
	var acks []store.PeSITMessage
	for i := 0; i < 60 && len(acks) == 0; i++ {
		if acks, err = engine.PeSITAcknowledgements(t.Context(), scope, d1.ID); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
	}
	if len(acks) != 1 || acks[0].RequesterID != "WAARPACK" || acks[0].TransferID != int64(transferOf(d1).TransferID) || acks[0].FileName != "ledger.bin" || acks[0].FileType != 0 {
		t.Fatalf("acknowledgements for the delivery: %+v", acks)
	}
	t.Logf("acknowledged end to end: %+v", acks[0])
	// The same acknowledgement over HTTP, as the browser review reads it.
	_, ackRaw := exchangeAPIRequest(t, server, "GET", prefix+"/outbound-deliveries/"+d1.ID+"/acknowledgements", nil,
		map[string]string{"Authorization": "Bearer " + string(token.Bytes)}, nil, 200)
	var listed struct {
		Acknowledgements []store.PeSITMessage `json:"acknowledgements"`
	}
	if json.Unmarshal(ackRaw, &listed) != nil || len(listed.Acknowledgements) != 1 || listed.Acknowledgements[0] != acks[0] {
		t.Fatalf("HTTP acknowledgements: %s", ackRaw)
	}

	// 2. A wrong password: refused at connection, nothing sent, ambiguous
	// with the partner's diagnostic; reconciliation is refused the same way.
	wrong := reference("wrong.password", []byte("Nope1234"))
	d2 := create([]byte("refused"), request(peer.address, "refused.bin", func(r *delivery.PeSITRequest) { r.PasswordReference = wrong }))
	approve(d2)
	done, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || done.State != "ambiguous" {
		t.Fatalf("wrong password: %+v %v", done, err)
	}
	if r = observed(done); r["code"] != "pesit_refused" || r["stage"] != "connect" || r["bytes_sent"] != float64(0) {
		t.Fatalf("wrong password observation: %v", r)
	}
	t.Logf("wrong password: %v", r)
	if got, err := engine.Reconcile(t.Context(), scope, d2.ID); err == nil && got.State == "succeeded" {
		t.Fatal("reconciliation succeeded with a wrong password")
	}
	if peer.kept("refused.bin") != nil {
		t.Fatal("Waarp kept a refused file")
	}

	// 3. An invalid password reference (9 characters) blocks the delivery
	// before anything leaves.
	long := reference("long.password", []byte("TooLong12"))
	d3 := create([]byte("blocked"), request(peer.address, "blocked.bin", func(r *delivery.PeSITRequest) { r.PasswordReference = long }))
	approve(d3)
	done, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || done.State != "blocked" || observed(done)["code"] != "pesit_trust_reference_changed" {
		t.Fatalf("invalid password reference: %+v %v", done, err)
	}

	// 4. A session cut after 512 KiB of the file: ambiguous; reconciliation
	// hands the same transfer over again (restarted) and Waarp holds one
	// copy of the same bytes.
	cut := make([]byte, 3<<20+11)
	rand.NewChaCha8([32]byte{2, 7}).Read(cut)
	d4 := create(cut, request(proxy.address, "cut.bin"))
	approve(d4)
	proxy.arm(1, 512<<10)
	done, err = engine.Work(t.Context(), scope, d4.ID)
	if err != nil || done.State != "ambiguous" || proxy.tripped.Load() != 1 {
		t.Fatalf("cut send: %+v %v", done, err)
	}
	r = observed(done)
	if r["code"] != "pesit_send_incomplete" && r["code"] != "pesit_confirmation_missing" {
		t.Fatalf("cut observation: %v", r)
	}
	t.Logf("cut: %v", r)
	// Waarp 0.18.0 keeps the cut transfer RUNNING (its server does not end
	// it when the connection drops), so it refuses the same transfer again,
	// restarted or whole: reconciliation stays ambiguous, claims nothing.
	settled, err := engine.Reconcile(t.Context(), scope, d4.ID)
	if err != nil || settled.State != "ambiguous" {
		t.Fatalf("reconcile while Waarp holds the cut transfer: %+v %v", settled, err)
	}
	// Waarp's operator ends the stuck transfer; reconciliation then hands
	// the same transfer over and Waarp confirms it.
	list, _ := pesitDocker("exec", peer.container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080", "transfer", "list")
	running := ""
	for _, line := range strings.Split(string(list), "\n") {
		if strings.Contains(line, "(receive as server) [RUNNING]") {
			running = strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "-Transfer "))[0]
		}
	}
	if running == "" {
		t.Fatalf("no running transfer at Waarp:\n%s", list)
	}
	// Pausing keeps the transfer resumable; cancelling ends it (a resend
	// is then a new transfer). Pause first.
	ended := "paused"
	if _, err := pesitDocker("exec", peer.container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080", "transfer", "pause", running); err != nil {
		t.Logf("Waarp could not pause transfer %s (%v); cancelling it", running, err)
		ended = "cancelled"
		if out, err := pesitDocker("exec", peer.container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080", "transfer", "cancel", running); err != nil {
			t.Fatal(string(out), err)
		}
	}
	for i := 1; ; i++ {
		settled, err = engine.Reconcile(t.Context(), scope, d4.ID)
		if err != nil || settled.State != "succeeded" && settled.State != "ambiguous" {
			t.Fatalf("reconcile %d: %+v %v", i, settled, err)
		}
		if settled.State == "succeeded" {
			t.Logf("reconciled on attempt %d after Waarp's operator %s transfer %s", i, ended, running)
			break
		}
		if i == 10 {
			list, _ := pesitDocker("exec", peer.container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080", "transfer", "list")
			t.Fatalf("reconciliation never confirmed: %s\nWaarp transfers:\n%s", settled.Observation, list)
		}
		time.Sleep(2 * time.Second)
	}
	// The resend's own connection saw the certificate too.
	if r = observed(settled); r["reconciled"] != true || r["resent"] != true || r["sha256"] != secure.Digest(cut) || r["receiver_certificate_not_after"] != peer.notAfter {
		t.Fatalf("reconciled receipt: %v", r)
	}
	// A paused transfer is resumed after the checkpoint Waarp held.
	if ended == "paused" && r["resumed_at_checkpoint"].(float64) < 1 {
		t.Fatalf("the paused transfer was not resumed: %v", r)
	}
	t.Logf("reconciled receipt: %v", r)
	if got := peer.kept("cut.bin"); !bytes.Equal(got, cut) {
		t.Fatalf("Waarp kept %d bytes after the resend, want the %d accepted", len(got), len(cut))
	}
	t.Logf("Waarp transfers by state: %v", peer.transfers(t))
}
