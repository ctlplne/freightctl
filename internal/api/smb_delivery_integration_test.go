//go:build integration && smbpeer && (linux || darwin)

package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent receiver is stock Samba 4.21.9 from Alpine's own package
// (scripts/peers/samba), in a task-owned container capped at 512 MiB and
// one CPU. Three smbd instances share one disk:
//
//	445  SMB 3.1.1 only, signing mandatory, encryption required
//	1445 SMB 3.1.1, signing mandatory, encryption off
//	2445 SMB 3.0.2 at most, encryption required
//
// The receiver's operator uses Samba's own smbclient as a second account,
// "rival", to put competing files, and reads what arrived from the disk.

const (
	smbPeerImage  = "freightctl-smb-peer:4.21.9-r1"
	smbServerName = "files.partner.test"
)

type smbPeer struct {
	t                      *testing.T
	name                   string
	receiver, plain, older string
	acmePassword           []byte
	stdin                  io.WriteCloser
	cmd                    *exec.Cmd
}

func startSMBPeer(t *testing.T) *smbPeer {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Samba peer")
	}
	out, err := exec.Command("docker", "image", "inspect", "--format", `{{index .Config.Labels "freightctl.peer.samba"}}`, smbPeerImage).Output()
	if err != nil || strings.TrimSpace(string(out)) != "4.21.9-r1" {
		t.Fatalf("build the stock Samba peer first: docker build --tag %s scripts/peers/samba (%v)", smbPeerImage, err)
	}
	p := &smbPeer{t: t, name: "freightctl-smb-" + secure.NewID()[:8], acmePassword: []byte(secure.NewID())}
	p.cmd = exec.Command("docker", "run", "-i", "--rm", "--name", p.name, "--memory", "512m", "--cpus", "1", "--pids-limit", "256",
		"--label", "freightctl.purpose=smb-interoperability", "-p", "127.0.0.1::445", "-p", "127.0.0.1::1445", "-p", "127.0.0.1::2445", smbPeerImage)
	// smbd stops when its stdin closes, so the open pipe is the container's
	// lifetime.
	if p.stdin, err = p.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	var logMu sync.Mutex
	p.cmd.Stderr = &lockedWriter{w: &log, mu: &logMu}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.stdin.Close()
		_ = exec.Command("docker", "stop", "--time", "5", p.name).Run()
		_ = p.cmd.Wait()
		if t.Failed() {
			logMu.Lock()
			t.Logf("Samba output (last 4000 bytes):\n%s", log.Bytes()[max(0, log.Len()-4000):])
			logMu.Unlock()
		}
	})
	if _, err = fmt.Fprintf(p.stdin, "%s\n%s\n", p.acmePassword, secure.NewID()); err != nil {
		t.Fatal(err)
	}
	ready := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		signalled := false
		for scanner.Scan() {
			logMu.Lock()
			log.WriteString(scanner.Text() + "\n")
			logMu.Unlock()
			if !signalled && scanner.Text() == "freightctl-samba-ready" {
				signalled = true
				ready <- true
			}
		}
		if !signalled {
			ready <- false
		}
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("the Samba peer stopped before it was ready")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the Samba peer did not become ready")
	}
	port := func(inner string) string {
		out, err := exec.Command("docker", "port", p.name, inner+"/tcp").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(strings.Split(string(out), "\n")[0])
	}
	p.receiver, p.plain, p.older = port("445"), port("1445"), port("2445")
	// The listeners answer once smbclient can list the share.
	for i := 0; ; i++ {
		if _, err := p.exec(nil, "smbclient", "//127.0.0.1/inbound", "-A", "/etc/samba/rival.auth", "-m", "SMB3_11", "--client-protection=encrypt", "-c", "ls"); err == nil {
			break
		} else if i > 60 {
			t.Fatal("Samba did not answer:", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return p
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func (p *smbPeer) exec(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("docker", append([]string{"exec", "-i", p.name}, args...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %s%s", err, stdout.Bytes(), stderr.Bytes())
	}
	return stdout.Bytes(), nil
}

// put is someone else writing a file through stock smbclient, over the
// same encrypted SMB 3.1.1 receiver freightctl uses.
func (p *smbPeer) put(path string, data []byte) {
	p.t.Helper()
	if _, err := p.exec(data, "sh", "-c", `cat > /tmp/put && smbclient //127.0.0.1/inbound -A /etc/samba/rival.auth -m SMB3_11 --client-protection=encrypt -c "put /tmp/put \"$1\"" && rm /tmp/put`, "sh", path); err != nil {
		p.t.Fatal("operator put:", err)
	}
}

// file is the receiver's own disk view of one share-relative path.
func (p *smbPeer) file(path string) ([]byte, bool) {
	p.t.Helper()
	out, err := p.exec(nil, "sh", "-c", `test -f "/srv/inbound/$1" && cat "/srv/inbound/$1"`, "sh", path)
	if err != nil {
		return nil, false
	}
	return out, true
}

// files lists every file on the shares' disk.
func (p *smbPeer) files() []string {
	p.t.Helper()
	out, err := p.exec(nil, "find", "/srv", "-type", "f")
	if err != nil {
		p.t.Fatal(err)
	}
	list := strings.Fields(string(out))
	sort.Strings(list)
	return list
}

// smbFaultProxy forwards one SMB connection at a time and understands only
// the direct-TCP framing: a 4-byte length, then the frame. Every frame
// after sign-in is encrypted, so the proxy cannot read commands. It finds
// the rename by its exact length instead: a transform header (52 bytes)
// around an SMB2 header (64), a SET_INFO request (32) and a rename record
// (20 plus the UTF-16 target path).
type smbFaultProxy struct {
	address  string
	down     atomic.Bool
	mu       sync.Mutex
	rule     *smbFault
	tripped  atomic.Int32
	lengths  []int
	lengthMu sync.Mutex
}

type smbFault struct {
	length, minLength int // match a client frame of exactly length, or at least minLength
	after             int // act on the after-th client frame following the match
	action            string
	cutAfter          int
	hook              func()
	matched           bool
}

func smbRenameFrame(final string) int {
	return 4 + 52 + 64 + 32 + 20 + 2*len(utf16.Encode([]rune(strings.ReplaceAll(final, "/", `\`))))
}

func startSMBFaultProxy(t *testing.T, upstream string) *smbFaultProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &smbFaultProxy{address: l.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { l.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			// While the receiver is "down", connections are accepted and
			// closed at once, like a server that is restarting.
			if p.down.Load() {
				client.Close()
				continue
			}
			server, err := net.Dial("tcp", upstream)
			if err != nil {
				client.Close()
				continue
			}
			var lost atomic.Bool
			closeBoth := func() { client.Close(); server.Close() }
			wg.Add(2)
			go func() { // server -> client
				defer wg.Done()
				buf := make([]byte, 64<<10)
				for {
					n, err := server.Read(buf)
					if n > 0 && !lost.Load() {
						if _, werr := client.Write(buf[:n]); werr != nil {
							closeBoth()
							return
						}
					}
					if err != nil {
						client.Close()
						return
					}
				}
			}()
			go func() { // client -> server, one frame at a time
				defer wg.Done()
				defer closeBoth()
				header := make([]byte, 4)
				for {
					if _, err := io.ReadFull(client, header); err != nil {
						return
					}
					size := int(binary.BigEndian.Uint32(header) & 0xFFFFFF)
					frame := make([]byte, 4+size)
					copy(frame, header)
					if _, err := io.ReadFull(client, frame[4:]); err != nil {
						return
					}
					p.lengthMu.Lock()
					p.lengths = append(p.lengths, len(frame))
					p.lengthMu.Unlock()
					act := p.next(len(frame))
					switch {
					case act == nil:
					case act.action == "hook":
						act.hook()
					case act.action == "cut":
						return
					case act.action == "cut-within":
						_, _ = server.Write(frame[:act.cutAfter])
						return
					case act.action == "lose-answer":
						lost.Store(true)
						if _, err := server.Write(frame); err != nil {
							return
						}
						// Samba answers, the answer is discarded, then the
						// connection drops.
						time.Sleep(1500 * time.Millisecond)
						return
					}
					if _, err := server.Write(frame); err != nil {
						return
					}
				}
			}()
		}
	}()
	return p
}

// next returns the armed fault if this frame triggers it.
func (p *smbFaultProxy) next(length int) *smbFault {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.rule
	if r == nil {
		return nil
	}
	if !r.matched {
		if length != r.length && (r.minLength == 0 || length < r.minLength) {
			return nil
		}
		r.matched = true
	} else {
		r.after--
	}
	if r.after > 0 {
		return nil
	}
	p.rule = nil
	p.tripped.Add(1)
	return r
}

func (p *smbFaultProxy) arm(f smbFault) {
	p.mu.Lock()
	p.rule = &f
	p.mu.Unlock()
	p.lengthMu.Lock()
	p.lengths = nil
	p.lengthMu.Unlock()
}

func (p *smbFaultProxy) seen() []int {
	p.lengthMu.Lock()
	defer p.lengthMu.Unlock()
	return append([]int(nil), p.lengths...)
}

func TestSMBDeliveryStockSambaEncryptedHiddenPartialNoReplaceRenameAndLostAnswer(t *testing.T) {
	peer := startSMBPeer(t)
	proxy := startSMBFaultProxy(t, peer.receiver)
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
			t.Fatal("password reference")
		}
		return ref
	}
	passwordRef := reference("smb-password", peer.acmePassword)
	contract := store.SMBReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock Samba 4.21.9 fixture: SMB 3.1.1 with encryption required; hidden partial name; rename never replaces; file name carries the delivery; full read-back; not enterprise qualification")),
		Visibility: "hidden-partial-then-rename", Overwrite: "rename-no-replace", Duplicates: "file-names-delivery-id", Receipt: "full-readback"}
	type option func(*delivery.SMBDefinition)
	definition := func(address string, options ...option) *delivery.SMBDefinition {
		d := &delivery.SMBDefinition{Destination: secure.SMBDestination{Address: address, ServerName: smbServerName, Share: "inbound", Domain: "FILES", User: "acme",
			PasswordFile: passwordRef, PasswordSHA256: secure.Digest(peer.acmePassword)}, Folder: "acme/invoices", ReceiverContract: contract}
		for _, o := range options {
			o(d)
		}
		return d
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
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "smb-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	share := "inbound"
	approve := func(d *store.Delivery, path string) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the upload", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("smb-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 11 || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Effect.SMB == nil ||
			preview.Definition.Effect.FinalPath != path || preview.Definition.Effect.SMB.Share != share || preview.Definition.Effect.User != "acme" ||
			preview.Definition.Effect.SMB.Profile != "freightctl-smb3-encrypted-v1" ||
			bytes.Contains(previewRaw, []byte(private)) || bytes.Contains(previewRaw, peer.acmePassword) {
			t.Fatalf("reviewed SMB meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_smb_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("smb-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("smb-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("smb-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		if bytes.Contains(d.Observation, peer.acmePassword) || bytes.Contains(d.Observation, []byte(private)) {
			t.Fatalf("an observation carries a credential or its location: %s", d.Observation)
		}
		return o.Code
	}
	n := 0
	create := func(data []byte, s *delivery.SMBDefinition) (*store.Delivery, string) {
		t.Helper()
		n++
		name := fmt.Sprintf("invoices-%d.csv", n)
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("smb-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("invoices-%d", n), data).ID, Filename: name, SMB: s})
		if err != nil {
			t.Fatal(err)
		}
		path := created.Delivery.ID + "-" + name
		if s.Folder != "" {
			path = s.Folder + "/" + path
		}
		return created.Delivery, path
	}
	partial := func(d *store.Delivery) string { return "acme/invoices/.freightctl-" + d.ID + ".partial" }
	receiptOf := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("receipt: %s", d.Observation)
		}
		return r
	}
	waitNext := func(d *store.Delivery) { time.Sleep(time.Until(d.NextAt) + 200*time.Millisecond) }

	// 1. One file: written under the hidden partial name, read back, renamed
	// without replacing, read back again. The operator's disk holds exactly
	// these bytes under the delivery's name and no partial file.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00\n"), 3000)
	d1, path1 := create(first, definition(peer.receiver))
	approve(d1, path1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("upload: %+v %v", worked, err)
	}
	r := receiptOf(worked)
	if r["path"] != path1 || r["share"] != "inbound" || r["server_name"] != smbServerName || r["dialect"] != "3.1.1" || r["encrypted"] != true ||
		r["rename_acknowledged"] != true || r["reconciled"] != false || r["business_acceptance"] != "unknown" {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	if data, ok := peer.file(path1); !ok || !bytes.Equal(data, first) {
		t.Fatal("the operator's disk differs from the accepted file")
	}
	if _, ok := peer.file(partial(d1)); ok {
		t.Fatal("a partial file was left behind")
	}

	// 1b. An empty file.
	d1b, path1b := create([]byte{}, definition(peer.receiver))
	approve(d1b, path1b)
	if worked, err = engine.Work(t.Context(), scope, d1b.ID); err != nil || worked.State != "succeeded" {
		t.Fatalf("empty file: %+v %v", worked, err)
	}
	if data, ok := peer.file(path1b); !ok || len(data) != 0 {
		t.Fatal("empty file missing")
	}

	// 1c. The share root, with no folder.
	d1c, path1c := create([]byte("invoice 1003\n"), definition(peer.receiver, func(s *delivery.SMBDefinition) { s.Folder = "" }))
	approve(d1c, path1c)
	if worked, err = engine.Work(t.Context(), scope, d1c.ID); err != nil || worked.State != "succeeded" || receiptOf(worked)["path"] != d1c.ID+"-invoices-3.csv" {
		t.Fatalf("share root: %+v %v", worked, err)
	}

	// 2. A 20 MiB file is twenty 1 MiB writes. The connection carrying the
	// second write is cut after 256 KiB. Only the hidden partial name has
	// bytes; the next attempt removes it and writes everything again.
	second := bytes.Repeat([]byte("invoice 2002;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	d2, path2 := create(second, definition(proxy.address))
	approve(d2, path2)
	proxy.arm(smbFault{minLength: 1 << 20, after: 1, action: "cut-within", cutAfter: 256 << 10})
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "retry" || code(worked) != "smb_upload_incomplete" || proxy.tripped.Load() != 1 {
		t.Fatalf("broken upload: %+v %v tripped=%d lengths=%v", worked, err, proxy.tripped.Load(), proxy.seen())
	}
	if _, ok := peer.file(path2); ok {
		t.Fatal("a broken upload became visible under the final name")
	}
	if data, ok := peer.file(partial(d2)); !ok || len(data) >= len(second) {
		t.Fatal("the broken upload did not leave a short hidden partial file", len(data))
	}
	waitNext(worked)
	if worked, err = engine.Work(t.Context(), scope, d2.ID); err != nil || worked.State != "succeeded" || worked.Attempts != 2 {
		t.Fatalf("second attempt: %+v %v", worked, err)
	}
	if data, _ := peer.file(path2); secure.Digest(data) != secure.Digest(second) {
		t.Fatal("the file differs from the accepted file")
	}
	if _, ok := peer.file(partial(d2)); ok {
		t.Fatal("the earlier partial file was left behind")
	}

	// 3. The rename answer is lost after Samba renamed. freightctl stays
	// ambiguous, never renames again, and a read-only reconciliation proves
	// the exact bytes without claiming the rename answer.
	third := bytes.Repeat([]byte("invoice 3003;net 15;EUR 75.00\n"), 4000)
	d3, path3 := create(third, definition(proxy.address))
	approve(d3, path3)
	proxy.arm(smbFault{length: smbRenameFrame(path3), action: "lose-answer"})
	worked, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "smb_rename_outcome_uncertain" || proxy.tripped.Load() != 2 {
		t.Fatalf("lost rename answer: %+v %v tripped=%d lengths=%v want %d", worked, err, proxy.tripped.Load(), proxy.seen(), smbRenameFrame(path3))
	}
	if data, ok := peer.file(path3); !ok || !bytes.Equal(data, third) {
		t.Fatal("the fault did not happen after Samba renamed")
	}
	before := peer.files()
	if again, err := engine.Work(t.Context(), scope, d3.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous rename was attempted again", err)
	}
	reconciled, err := engine.Reconcile(t.Context(), scope, d3.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 {
		t.Fatalf("read-only reconcile: %+v %v", reconciled, err)
	}
	if r = receiptOf(reconciled); r["reconciled"] != true || r["rename_acknowledged"] != false {
		t.Fatalf("reconciliation invented an acknowledgement: %s", reconciled.Observation)
	}
	if after := peer.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("reconciliation wrote: %v -> %v", before, after)
	}

	// 3a. Another lost rename answer, then someone replaces the renamed
	// file before reconciliation. The partial file is gone, so only the full
	// read-back tells the bytes are not the accepted file.
	d3a, path3a := create([]byte("invoice 3005\n"), definition(proxy.address))
	approve(d3a, path3a)
	proxy.arm(smbFault{length: smbRenameFrame(path3a), action: "lose-answer"})
	if worked, err = engine.Work(t.Context(), scope, d3a.ID); err != nil || worked.State != "ambiguous" || code(worked) != "smb_rename_outcome_uncertain" {
		t.Fatalf("second lost rename answer: %+v %v", worked, err)
	}
	peer.put(path3a, []byte("invoice 3006\n"))
	if _, ok := peer.file(partial(d3a)); ok {
		t.Fatal("the rename did not happen before the replacement")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d3a.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted replaced bytes: %+v %v", reconciled, err)
	}

	// 3b. The rename request never reaches Samba. The bytes stay under the
	// hidden name, and reconciliation finds nothing to claim.
	d3b, path3b := create([]byte("invoice 3004\n"), definition(proxy.address))
	approve(d3b, path3b)
	proxy.arm(smbFault{length: smbRenameFrame(path3b), action: "cut"})
	if worked, err = engine.Work(t.Context(), scope, d3b.ID); err != nil || worked.State != "ambiguous" || code(worked) != "smb_rename_outcome_uncertain" || proxy.tripped.Load() != 4 {
		t.Fatalf("lost rename request: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if _, ok := peer.file(path3b); ok {
		t.Fatal("the rename happened although its request was cut")
	}
	if data, ok := peer.file(partial(d3b)); !ok || string(data) != "invoice 3004\n" {
		t.Fatal("the verified partial file is missing")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d3b.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile claimed a file that is not there: %+v %v", reconciled, err)
	}

	// 4. A file already at this delivery's name is never replaced, nor is
	// one whose name differs only in case: Samba compares names without
	// case, like Windows.
	d4, path4 := create([]byte("invoice 4004\n"), definition(peer.receiver))
	approve(d4, path4)
	peer.put(path4, []byte("not the accepted file"))
	if worked, err = engine.Work(t.Context(), scope, d4.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_file_occupied" {
		t.Fatalf("occupied name: %+v %v", worked, err)
	}
	if data, _ := peer.file(path4); string(data) != "not the accepted file" {
		t.Fatal("the existing file was replaced")
	}
	d4a, path4a := create([]byte("invoice 4005\n"), definition(peer.receiver))
	approve(d4a, path4a)
	upper := "acme/invoices/" + strings.ToUpper(strings.TrimPrefix(path4a, "acme/invoices/"))
	peer.put(upper, []byte("other case"))
	if worked, err = engine.Work(t.Context(), scope, d4a.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_file_occupied" {
		t.Fatalf("case-variant name: %+v %v", worked, err)
	}
	if data, _ := peer.file(upper); string(data) != "other case" {
		t.Fatal("the case-variant file was replaced")
	}

	// 4b. A file appears at the name after the probe, just before the
	// rename. Samba refuses the no-replace rename; the other file stays
	// exactly as it was, and reconciliation does not claim it.
	d4b, path4b := create([]byte("invoice 4006\n"), definition(proxy.address))
	approve(d4b, path4b)
	proxy.arm(smbFault{length: smbRenameFrame(path4b), action: "hook", hook: func() { peer.put(path4b, []byte("arrived first")) }})
	if worked, err = engine.Work(t.Context(), scope, d4b.ID); err != nil || worked.State != "ambiguous" || code(worked) != "smb_rename_refused_file_exists" {
		t.Fatalf("racing file: %+v %v", worked, err)
	}
	if data, _ := peer.file(path4b); string(data) != "arrived first" {
		t.Fatal("the rename replaced a file that arrived first")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4b.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted the other file: %+v %v", reconciled, err)
	}

	// 4c. The same bytes arrive from someone else just before the rename.
	// The partial file is still there, which proves this delivery renamed
	// nothing, so reconciliation claims nothing.
	same := []byte("invoice 4007\n")
	d4c, path4c := create(same, definition(proxy.address))
	approve(d4c, path4c)
	proxy.arm(smbFault{length: smbRenameFrame(path4c), action: "hook", hook: func() { peer.put(path4c, same) }})
	if worked, err = engine.Work(t.Context(), scope, d4c.ID); err != nil || worked.State != "ambiguous" || code(worked) != "smb_rename_refused_file_exists" {
		t.Fatalf("same bytes from someone else: %+v %v", worked, err)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4c.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile claimed a file it did not rename: %+v %v", reconciled, err)
	}

	// 4d. The file is replaced right after the rename, before the read-back
	// opens it (rename frame, its close, then the read-back's open), by
	// bytes of the same length: only the SHA-256 tells them apart.
	d4d, path4d := create([]byte("invoice 4008\n"), definition(proxy.address))
	approve(d4d, path4d)
	proxy.arm(smbFault{length: smbRenameFrame(path4d), after: 2, action: "hook", hook: func() { peer.put(path4d, []byte("invoice 4009\n")) }})
	if worked, err = engine.Work(t.Context(), scope, d4d.ID); err != nil || worked.State != "ambiguous" || code(worked) != "smb_readback_uncertain" {
		t.Fatalf("swapped file: %+v %v", worked, err)
	}

	// 4e. The receiver is down: nothing is written and the delivery retries;
	// once the receiver is back, the next attempt succeeds.
	outage := []byte("invoice 4010\n")
	d4e, path4e := create(outage, definition(proxy.address))
	approve(d4e, path4e)
	proxy.down.Store(true)
	if worked, err = engine.Work(t.Context(), scope, d4e.ID); err != nil || worked.State != "retry" || code(worked) != "smb_receiver_unavailable" {
		t.Fatalf("receiver down: %+v %v", worked, err)
	}
	proxy.down.Store(false)
	waitNext(worked)
	if worked, err = engine.Work(t.Context(), scope, d4e.ID); err != nil || worked.State != "succeeded" || worked.Attempts != 2 {
		t.Fatalf("after the outage: %+v %v", worked, err)
	}
	if data, _ := peer.file(path4e); !bytes.Equal(data, outage) {
		t.Fatal("the file after the outage differs")
	}

	// 5. A folder or share the server does not have, and a share this
	// account may only read.
	d5, path5 := create([]byte("invoice 5005\n"), definition(peer.receiver, func(s *delivery.SMBDefinition) { s.Folder = "acme/missing" }))
	approve(d5, path5)
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_share_or_folder_missing" {
		t.Fatalf("missing folder: %+v %v", worked, err)
	}
	share = "nosuch"
	d5b, path5b := create([]byte("invoice 5006\n"), definition(peer.receiver, func(s *delivery.SMBDefinition) { s.Destination.Share = "nosuch" }))
	approve(d5b, path5b)
	if worked, err = engine.Work(t.Context(), scope, d5b.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_share_or_folder_missing" {
		t.Fatalf("missing share: %+v %v", worked, err)
	}
	share = "readonly"
	d5c, path5c := create([]byte("invoice 5007\n"), definition(peer.receiver, func(s *delivery.SMBDefinition) { s.Destination.Share, s.Folder = "readonly", "" }))
	approve(d5c, path5c)
	if worked, err = engine.Work(t.Context(), scope, d5c.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_access_denied" {
		t.Fatalf("read-only share: %+v %v", worked, err)
	}
	share = "inbound"

	// 6. Sign-in and session protection: a wrong password, a changed
	// password file, a server that signs but does not encrypt, and a server
	// that offers only SMB 3.0.2.
	wrong := []byte("not-the-password")
	wrongRef := reference("wrong-password", wrong)
	d6, path6 := create([]byte("invoice 6006\n"), definition(peer.receiver, func(s *delivery.SMBDefinition) {
		s.Destination.PasswordFile, s.Destination.PasswordSHA256 = wrongRef, secure.Digest(wrong)
	}))
	approve(d6, path6)
	if worked, err = engine.Work(t.Context(), scope, d6.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_credentials_refused" {
		t.Fatalf("wrong password: %+v %v", worked, err)
	}
	changedRef := reference("changed-password", peer.acmePassword)
	d6b, path6b := create([]byte("invoice 6007\n"), definition(peer.receiver, func(s *delivery.SMBDefinition) { s.Destination.PasswordFile = changedRef }))
	approve(d6b, path6b)
	if err = os.WriteFile(changedRef, append(append([]byte{}, peer.acmePassword...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if worked, err = engine.Work(t.Context(), scope, d6b.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_trust_reference_changed" {
		t.Fatalf("changed password file: %+v %v", worked, err)
	}
	d6c, path6c := create([]byte("invoice 6008\n"), definition(peer.plain))
	approve(d6c, path6c)
	if worked, err = engine.Work(t.Context(), scope, d6c.ID); err != nil || worked.State != "blocked" || code(worked) != "smb_encryption_refused" {
		t.Fatalf("unencrypted server: %+v %v", worked, err)
	}
	d6d, path6d := create([]byte("invoice 6009\n"), definition(peer.older))
	approve(d6d, path6d)
	if worked, err = engine.Work(t.Context(), scope, d6d.ID); err != nil || worked.State != "retry" || code(worked) != "smb_receiver_unavailable" {
		t.Fatalf("SMB 3.0.2 server: %+v %v", worked, err)
	}
	for _, d := range []*store.Delivery{d5, d5b, d5c, d6, d6b, d6c, d6d} {
		for _, f := range peer.files() {
			if strings.Contains(f, d.ID) {
				t.Fatal("bytes left despite a refusal:", f)
			}
		}
	}

	// 7. PostgreSQL itself refuses mixed or weaker definitions and invented
	// receipts on the real rows.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{schema_version}','10')`,
		`jsonb_set(definition,'{smb,receiver_contract,overwrite}','"replace"')`,
		`jsonb_set(definition,'{smb,folder}','"acme/../payroll"')`,
		`jsonb_set(definition,'{smb,folder}','"/acme"')`,
		`jsonb_set(definition,'{smb,destination,address}','"files.partner.test:445"')`,
		`jsonb_set(definition,'{smb,destination,server_name}','"127.0.0.1"')`,
		`jsonb_set(definition,'{smb,destination,share}','"IPC$"')`,
		`jsonb_set(definition,'{smb,destination,password_reference}','"relative/password"')`,
		`jsonb_set(definition,'{smb,destination,password}','"x"')`,
		`jsonb_set(definition,'{filename}','"con.csv"')`,
		`jsonb_set(definition,'{directory}','"/inbox"')`,
		`definition||'{"workflow_binding":{}}'::jsonb`,
		`definition||'{"gcs":{}}'::jsonb`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_smb_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe SMB definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{path}','"acme/invoices/other"')`,
		`jsonb_set(observation,'{share}','"readonly"')`,
		`jsonb_set(observation,'{encrypted}','false')`,
		`jsonb_set(observation,'{dialect}','"3.0.2"')`,
		`observation-'readback_matched'`,
		`jsonb_set(observation,'{reconciled}','true')`,
		`jsonb_set(observation,'{rename_acknowledged}','false')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_smb_receipt(definition,delivery_id,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented SMB receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_smb_receipt(definition,delivery_id,observation) FROM delivery_intents WHERE delivery_id IN ($1,$2,$3,$4,$5) GROUP BY 1 HAVING count(*)=5`, d1.ID, d1b.ID, d1c.ID, d2.ID, d3.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("genuine receipts were refused", err)
	}
	tx.Tx.Rollback(t.Context())

	// 8. For the delivery whose rename never happened, the only path to
	// success is a receipt PostgreSQL accepts, even through the store's
	// journaled write.
	forge := func(change func(map[string]any)) error {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(context.Background())
		d, err := tx.Delivery(t.Context(), d3b.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		claimed := map[string]any{"code": "smb_file_integrity_observed", "protocol": "smb", "server_name": smbServerName, "share": "inbound", "path": path3b,
			"size_bytes": len("invoice 3004\n"), "sha256": secure.Digest([]byte("invoice 3004\n")), "dialect": "3.1.1", "encrypted": true,
			"rename_acknowledged": false, "readback_matched": true, "reconciled": true, "business_acceptance": "unknown"}
		change(claimed)
		d.Observation, _ = json.Marshal(claimed)
		previous := d.Revision
		d.Revision++
		d.State = "succeeded"
		return tx.SaveDelivery(t.Context(), d, previous)
	}
	for name, change := range map[string]func(map[string]any){
		"business acceptance": func(o map[string]any) { o["business_acceptance"] = "accepted" },
		"other bytes":         func(o map[string]any) { o["sha256"] = secure.Digest([]byte("other")) },
		"other path":          func(o map[string]any) { o["path"] = "acme/invoices/other" },
		"no read-back":        func(o map[string]any) { o["readback_matched"] = false },
		"invented rename":     func(o map[string]any) { o["rename_acknowledged"] = true },
		"unencrypted":         func(o map[string]any) { o["encrypted"] = false },
	} {
		if err := forge(change); err == nil || !strings.Contains(err.Error(), "SMB success requires the exact file receipt") {
			t.Fatalf("forged receipt (%s) was not refused by the receipt guard: %v", name, err)
		}
	}
	if err := forge(func(map[string]any) {}); err != nil {
		t.Fatal("the honest receipt shape was refused:", err)
	}

	// 9. A restored record: the database went back to a backup taken before
	// this delivery's rename while the share kept the file. Its own name
	// already holds exactly its bytes and its partial name is gone, so the
	// first attempt the record knows of records what the share shows
	// (reconciled) instead of writing a second copy.
	ninthBytes := []byte("invoice 9119;restored record\n")
	d9r, path9r := create(ninthBytes, definition(peer.receiver))
	approve(d9r, path9r)
	peer.put(path9r, ninthBytes)
	filesBefore := len(peer.files())
	if worked, err = engine.Work(t.Context(), scope, d9r.ID); err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("restored record: %+v %v", worked, err)
	}
	if r = receiptOf(worked); r["path"] != path9r || r["reconciled"] != true || r["rename_acknowledged"] != false {
		t.Fatalf("restored record receipt: %s", worked.Observation)
	}
	if data, ok := peer.file(path9r); !ok || !bytes.Equal(data, ninthBytes) || len(peer.files()) != filesBefore {
		t.Fatal("the restored delivery wrote a second copy or a partial")
	}
	t.Logf("stock Samba 4.21.9: a restored record's own file reconciled without a second copy; SMB 3.1.1 encrypted delivery of empty, share-root and 20 MiB files; 1 broken upload retried from a fresh partial; lost rename answer reconciled read-only; a renamed file replaced before reconciliation left ambiguous; lost rename request left hidden and unclaimed; occupied and case-variant names kept; racing file kept by the no-replace rename; same bytes from someone else never claimed; swapped file left ambiguous; receiver outage retried then delivered; missing folder, missing share, read-only share, wrong password, changed password file, unencrypted server and SMB 3.0.2 server all refused; 20 MiB SHA-256 %s", secure.Digest(second))
}
