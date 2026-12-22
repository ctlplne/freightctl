//go:build integration

package as4recv_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

type identity struct{ certPath, keyPath, pin string }

// newIdentity makes an RSA-3072 signing certificate with OpenSSL, the
// way a partner would hand one over: DER certificate, PKCS#8 DER key.
func newIdentity(t *testing.T, dir, name string) identity {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	run("req", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1", "-subj", "/CN="+name, "-addext", "keyUsage=critical,digitalSignature", "-addext", "basicConstraints=critical,CA:FALSE",
		"-keyout", name+".key", "-outform", "DER", "-out", name+".der")
	run("pkcs8", "-topk8", "-nocrypt", "-in", name+".key", "-outform", "DER", "-out", name+".p8")
	for _, f := range []string{name + ".key", name + ".der", name + ".p8"} {
		if err := os.Chmod(filepath.Join(dir, f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	der, err := os.ReadFile(filepath.Join(dir, name+".der"))
	if err != nil {
		t.Fatal(err)
	}
	return identity{certPath: filepath.Join(dir, name+".der"), keyPath: filepath.Join(dir, name+".p8"), pin: secure.Digest(der)}
}

func (i identity) read(t *testing.T) (cert, key []byte) {
	t.Helper()
	cert, err := os.ReadFile(i.certPath)
	if err == nil {
		key, err = os.ReadFile(i.keyPath)
	}
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

type sent struct {
	m           secure.AS4UserMessage
	prepared    *secure.AS4Prepared
	body        []byte
	contentType string
}

func message(t *testing.T, signer identity, id string, payload []byte, edit func(*secure.AS4UserMessage)) sent {
	t.Helper()
	sum := secure.Digest(payload)
	m := secure.AS4UserMessage{MessageID: id, Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		From: secure.AS4Party{ID: "urn:partner:sender", Role: "Sender"}, To: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver",
		ConversationID: "conversation-1", PayloadID: "p-" + strings.TrimPrefix(id, "m-"), PayloadMIME: "text/csv",
		PayloadSHA256: sum, PayloadSize: int64(len(payload))}
	if edit != nil {
		edit(&m)
	}
	cert, key := signer.read(t)
	prepared, err := secure.PrepareAS4UserMessage(m, cert, key, signer.pin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before, after := secure.AS4MIMEFraming(m, prepared)
	_, contentType := secure.AS4MIME(m)
	return sent{m: m, prepared: prepared, body: append(append(append([]byte(nil), before...), payload...), after...), contentType: contentType}
}

type receiveFixture struct {
	ctx                context.Context
	dir                string
	db                 *store.Store
	disk               *custody.Disk
	service            *custody.Service
	scope, writerScope store.Scope
	writerID, writer   string
	receipt            identity
	cfg                as4recv.Config
}

// newReceiveFixture provisions a fresh tenant in the task-owned
// PostgreSQL, a write-only receiving account, private custody storage, an
// /inbound directory and freightctl's receipt signing identity.
func newReceiveFixture(t *testing.T, ctx context.Context, maxFile int64) *receiveFixture {
	t.Helper()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	dir := filepath.Join(t.TempDir(), "freightctl-as4-receive")
	if f, err := protectedfs.CreateDirectoryExclusive(dir); err != nil {
		t.Fatal(err)
	} else if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	token := func(name string) (string, string) {
		value := strings.ReplaceAll(secure.NewID()+secure.NewID(), "-", "")
		path := filepath.Join(dir, name+".token")
		f, err := protectedfs.CreateExclusive(path)
		if err == nil {
			_, err = f.Write([]byte(value))
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			t.Fatal(err)
		}
		return path, secure.Digest([]byte(value))
	}
	adminToken, adminHash := token("admin")
	_, writerHash := token("writer")
	f := &receiveFixture{ctx: ctx, dir: dir}
	f.scope = store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: adminHash}
	f.writerScope = store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: writerHash}
	if err := store.Provision(ctx, adminRef, f.scope.Tenant, f.scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.db, err = store.Open(ctx, runtimeRef); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.db.Pool.Close)
	f.writerID = secure.NewID()
	if _, err = f.db.ChangeAccount(ctx, f.scope, "as4-inbound-writer", store.AccountCommand{Operation: "create", ID: f.writerID, CredentialHash: writerHash,
		Policy: &store.AccountPolicy{Label: "AS4 inbound actor", Root: "/", Permissions: []string{"write"}}}); err != nil {
		t.Fatal(err)
	}
	if f.disk, err = custody.Open(filepath.Join(dir, "storage")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.disk.Close() })
	f.service = &custody.Service{DB: f.db, Disk: f.disk, MaxFile: maxFile, MaxStored: 16 * maxFile, NamespaceMaxEntries: 100}
	f.receipt = newIdentity(t, dir, "receipt")
	f.cfg = as4recv.Config{Schema: 1, From: secure.AS4Party{ID: "urn:partner:sender", Role: "Sender"}, To: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", Directory: "/inbound",
		ReceiptCert: f.receipt.certPath, ReceiptKey: f.receipt.keyPath, ReceiptPin: f.receipt.pin}
	if _, err = f.service.PathCommand(ctx, f.writerScope, "mkdir-inbound", store.PathCommand{Operation: "mkdir", Path: "/inbound"}); err != nil {
		t.Fatal(err)
	}
	x, err := f.db.Begin(ctx, f.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	f.writer = x.Actor
	x.Tx.Rollback(ctx)
	return f
}

func (f *receiveFixture) key(from, to, messageID string) string {
	return store.AS4InboundBinding{From: from, To: to, MessageID: messageID}.Key()
}

// counts returns how many messages and receipts PostgreSQL holds for a key.
func (f *receiveFixture) counts(t *testing.T, key string) (messages, receipts int) {
	t.Helper()
	x, err := f.db.Begin(f.ctx, f.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(f.ctx)
	if err = x.Tx.QueryRow(f.ctx, `SELECT count(*) FROM as4_inbound_messages WHERE request_key=$1`, key).Scan(&messages); err == nil {
		err = x.Tx.QueryRow(f.ctx, `SELECT count(*) FROM as4_inbound_receipts WHERE request_key=$1`, key).Scan(&receipts)
	}
	if err != nil {
		t.Fatal(err)
	}
	return messages, receipts
}

// stored returns the accepted bytes for a key, read back from custody.
func (f *receiveFixture) stored(t *testing.T, key string) []byte {
	t.Helper()
	_, file, err := f.service.Download(f.ctx, f.scope, store.AS4InboundFileID(f.writerScope, key))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// staged reports whether any object exists for a key in custody storage.
func (f *receiveFixture) staged(key string) bool {
	_, err := os.Stat(filepath.Join(f.dir, "storage", custody.Name(f.writerScope.Tenant, f.writerScope.Partner, store.AS4InboundFileID(f.writerScope, key))))
	return !errors.Is(err, os.ErrNotExist)
}

func TestAS4ReceiveCustodyDuplicatesAndRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	fx := newReceiveFixture(t, ctx, 4<<20)
	dir, db, disk, service, scope, writerScope, writerID, receipt := fx.dir, fx.db, fx.disk, fx.service, fx.scope, fx.writerScope, fx.writerID, fx.receipt
	partner, stranger := newIdentity(t, dir, "partner"), newIdentity(t, dir, "stranger")
	cfg := fx.cfg
	cfg.SenderCert, cfg.SenderPin = partner.certPath, partner.pin
	var err error
	for name, bad := range map[string]func(*as4recv.Config){
		"same pins":                 func(c *as4recv.Config) { c.ReceiptPin = c.SenderPin },
		"same party":                func(c *as4recv.Config) { c.To.ID = c.From.ID },
		"relative key":              func(c *as4recv.Config) { c.ReceiptKey = "receipt.p8" },
		"key is cert":               func(c *as4recv.Config) { c.ReceiptKey = c.ReceiptCert },
		"control path":              func(c *as4recv.Config) { c.Directory = "/.freightctl" },
		"blank action":              func(c *as4recv.Config) { c.Action = "" },
		"upper-case pin":            func(c *as4recv.Config) { c.SenderPin = strings.ToUpper(c.SenderPin) },
		"too many messages at once": func(c *as4recv.Config) { c.MaxConcurrent = 1025 },
	} {
		c := cfg
		bad(&c)
		if _, err := as4recv.New(ctx, service, writerScope, c); !errors.Is(err, as4recv.ErrConfiguration) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	handler, err := as4recv.New(ctx, service, writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	post := func(s sent) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, server.URL+as4recv.ReceivePath, bytes.NewReader(s.body))
		req.Header.Set("Content-Type", s.contentType)
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, body
	}
	receiptCert, _ := receipt.read(t)
	verify := func(s sent, body []byte) *secure.AS4Receipt {
		t.Helper()
		r, err := secure.VerifyAS4Receipt(body, s.m, s.prepared, receiptCert, receipt.pin, time.Now())
		if err != nil {
			t.Fatalf("receipt for %s: %v %.300s", s.m.MessageID, err, body)
		}
		return r
	}
	refused := func(what, code string, status int, body []byte) {
		t.Helper()
		if status != http.StatusOK || !bytes.Contains(body, []byte(`errorCode="`+code+`"`)) || bytes.Contains(body, []byte("Receipt")) {
			t.Fatalf("%s: want %s, got %d %.300s", what, code, status, body)
		}
	}
	tx := func() *store.Transaction {
		t.Helper()
		x, err := db.Begin(ctx, writerScope)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	key := func(s sent) string {
		return store.AS4InboundBinding{From: s.m.From.ID, To: s.m.To.ID, MessageID: s.m.MessageID}.Key()
	}
	counts := func(s sent) (files, receipts int) {
		t.Helper()
		x := tx()
		defer x.Tx.Rollback(ctx)
		if err := x.Tx.QueryRow(ctx, `SELECT count(*) FROM as4_inbound_messages WHERE request_key=$1`, key(s)).Scan(&files); err != nil {
			t.Fatal(err)
		}
		if err := x.Tx.QueryRow(ctx, `SELECT count(*) FROM as4_inbound_receipts WHERE request_key=$1`, key(s)).Scan(&receipts); err != nil {
			t.Fatal(err)
		}
		return files, receipts
	}
	stored := func(s sent) []byte {
		t.Helper()
		_, f, err := service.Download(ctx, scope, store.AS4InboundFileID(writerScope, key(s)))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		data, _ := io.ReadAll(f)
		return data
	}

	// 1. A signed message is kept as exact bytes, published under its
	// message key, and answered with a receipt the sender can verify.
	payload := []byte("id,amount\r\n1,10\n2,20\r\n")
	first := message(t, partner, "m-first@freightctl.invalid", payload, nil)
	status, body := post(first)
	if status != http.StatusOK {
		t.Fatalf("accept: %d %s", status, body)
	}
	r1 := verify(first, body)
	if got := stored(first); !bytes.Equal(got, payload) {
		t.Fatalf("stored %q", got)
	}
	if f, r := counts(first); f != 1 || r != 1 {
		t.Fatalf("after accept: %d messages %d receipts", f, r)
	}
	x := tx()
	var path string
	if err = x.Tx.QueryRow(ctx, `SELECT path FROM namespace_entries WHERE file_id=$1 AND NOT deleted`, store.AS4InboundFileID(writerScope, key(first))).Scan(&path); err != nil ||
		path != "/inbound/"+key(first)+".bin" {
		t.Fatalf("published at %q: %v", path, err)
	}
	x.Tx.Rollback(ctx)

	// 2. The identical resend (the partner lost our answer) is answered
	// with a new signed receipt; nothing else is stored.
	status, body = post(first)
	r2 := verify(first, body)
	if status != http.StatusOK || r2.MessageID == r1.MessageID {
		t.Fatalf("resend: %d %s", status, r2.MessageID)
	}
	if f, r := counts(first); f != 1 || r != 2 {
		t.Fatalf("after resend: %d messages %d receipts", f, r)
	}
	x = tx()
	receipts, err := x.AS4Receipts(ctx, key(first))
	x.Tx.Rollback(ctx)
	if err != nil || len(receipts) != 2 || receipts[0].Duplicate || !receipts[1].Duplicate || receipts[0].ReceiptSHA256 != r1.SHA256 || receipts[1].ReceiptSHA256 != r2.SHA256 {
		t.Fatalf("receipt history %+v %v", receipts, err)
	}

	// A resend whose bytes changed in transit is not the same parcel: it
	// is refused and no receipt is signed for it.
	changed := first
	changed.body = bytes.Replace(first.body, []byte("2,20"), []byte("2,99"), 1)
	if bytes.Equal(changed.body, first.body) {
		t.Fatal("test resend was not changed")
	}
	status, body = post(changed)
	refused("changed resend", "EBMS:0101", status, body)
	if f, r := counts(first); f != 1 || r != 2 || !bytes.Equal(stored(first), payload) {
		t.Fatalf("after changed resend: %d %d", f, r)
	}

	// 3. Another payload under a used message id is refused; the first
	// message stays as it was.
	other := message(t, partner, "m-first@freightctl.invalid", []byte("id,amount\n9,99\n"), nil)
	status, body = post(other)
	refused("reused message id", "EBMS:0004", status, body)
	if f, r := counts(first); f != 1 || r != 2 || !bytes.Equal(stored(first), payload) {
		t.Fatalf("after reuse: %d %d", f, r)
	}

	// 4. Bytes changed in transit: the header is genuine, the digest is
	// not, and nothing is sealed or kept.
	tampered := message(t, partner, "m-tampered@freightctl.invalid", payload, nil)
	tampered.body = bytes.Replace(tampered.body, []byte("2,20"), []byte("2,99"), 1)
	status, body = post(tampered)
	refused("changed bytes", "EBMS:0101", status, body)
	if f, _ := counts(tampered); f != 0 {
		t.Fatal("changed bytes were kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "storage", custody.Name(writerScope.Tenant, writerScope.Partner, store.AS4InboundFileID(writerScope, key(tampered))))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("changed bytes left an object behind:", err)
	}

	// 5. A signer that is not pinned, and 6. an action outside the
	// agreement, are refused before any byte is stored.
	status, body = post(message(t, stranger, "m-stranger@freightctl.invalid", payload, nil))
	refused("unpinned signer", "EBMS:0101", status, body)
	cancelled := message(t, partner, "m-cancel@freightctl.invalid", payload, func(m *secure.AS4UserMessage) { m.Action = "Cancel" })
	status, body = post(cancelled)
	refused("other action", "EBMS:0010", status, body)
	if f, _ := counts(cancelled); f != 0 {
		t.Fatal("a mismatched message was kept")
	}

	// A different file already sits at the message's path (someone put it
	// there by hand). Retrying cannot help, so the partner is refused, and
	// the existing file is left alone.
	squatted := message(t, partner, "m-squatted@freightctl.invalid", []byte("partner copy\n"), nil)
	squatter := []byte("operator copy\n")
	if _, _, err = service.AcceptAt(ctx, scope, "as4-squatter", int64(len(squatter)), secure.Digest(squatter), bytes.NewReader(squatter),
		custody.UploadTarget{Path: "/inbound/" + key(squatted) + ".bin"}); err != nil {
		t.Fatal(err)
	}
	status, body = post(squatted)
	refused("occupied path", "EBMS:0004", status, body)
	if f, r := counts(squatted); f != 0 || r != 0 {
		t.Fatalf("occupied path: %d %d", f, r)
	}

	// 7. Crash recovery: the object was sealed but the acceptance never
	// committed. The partner's resend completes it from the same object.
	recovered := message(t, partner, "m-recovered@freightctl.invalid", []byte("late\n"), nil)
	b := store.AS4InboundBinding{Profile: store.AS4ReceiveProfile, From: "urn:partner:sender", FromRole: "Sender", To: "urn:freightctl:acme", ToRole: "Receiver",
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", ConversationID: "conversation-1",
		MessageID: recovered.m.MessageID, PayloadMIME: "text/csv", PayloadSHA256: recovered.m.PayloadSHA256, SenderPin: partner.pin, ReceiptPin: receipt.pin,
		Target: "/inbound/" + key(recovered) + ".bin", StorageID: disk.Identity(), Authority: 1}
	x = tx()
	b.Authority = x.AuthorityRevision
	writer := x.Actor
	x.Tx.Rollback(ctx)
	if _, _, err = service.StageAS4Attachment(ctx, writerScope, writer, b, 1024, bytes.NewReader([]byte("late\n")), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	status, body = post(recovered)
	verify(recovered, body)
	if f, r := counts(recovered); status != http.StatusOK || f != 1 || r != 1 || string(stored(recovered)) != "late\n" {
		t.Fatalf("recovery: %d %d %d", status, f, r)
	}

	// 8. PostgreSQL refuses invented or edited receipts and messages from
	// the runtime role itself.
	x = tx()
	var evidence string
	if err = x.Tx.QueryRow(ctx, `SELECT evidence::text FROM as4_inbound_receipts WHERE request_key=$1 AND sequence=1`, key(first)).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	x.Tx.Rollback(ctx)
	attempt := func(what, sql string, args ...any) {
		t.Helper()
		x := tx()
		defer x.Tx.Rollback(ctx)
		if _, err := x.Tx.Exec(ctx, sql, args...); err == nil {
			if err = x.Tx.Commit(ctx); err == nil {
				t.Fatalf("%s: accepted", what)
			}
		}
	}
	attempt("edit a receipt", `UPDATE as4_inbound_receipts SET evidence=evidence WHERE request_key=$1`, key(first))
	attempt("delete a receipt", `DELETE FROM as4_inbound_receipts WHERE request_key=$1`, key(first))
	attempt("delete a message", `DELETE FROM as4_inbound_messages WHERE request_key=$1`, key(first))
	// Acceptance and receipt events cannot be invented without their rows.
	for _, kind := range []string{"AS4InboundAccepted", "AS4ReceiptSigned"} {
		attempt("orphan "+kind, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload)
			VALUES ($1,$2,gen_random_uuid(),$3,$4,$5,'{}'::jsonb)`,
			writerScope.Tenant, writerScope.Partner, writer, kind, store.AS4InboundFileID(writerScope, key(first)))
	}
	// Each forged row goes through the same SQL as an honest third receipt,
	// which must commit: the refusals come from the guards, not the SQL.
	insertReceipt := func(mutate string, sequence int, noEvent bool) error {
		x := tx()
		defer x.Tx.Rollback(ctx)
		_, err := x.Tx.Exec(ctx, `WITH e AS (SELECT jsonb_set(`+mutate+`,'{receipt_message_id}',to_jsonb($2::text)) v),
			ev AS (INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload)
			 SELECT $3,$4,gen_random_uuid(),$5,'AS4ReceiptSigned',$6,CASE WHEN $7 THEN '{}'::jsonb ELSE v END FROM e RETURNING event_id)
			INSERT INTO as4_inbound_receipts(tenant_id,partner_id,actor_id,request_key,receipt_id,sequence,evidence,event_id)
			SELECT $3,$4,$5,$8,$2,$9,(SELECT v FROM e),event_id FROM ev`,
			evidence, secure.NewAS4MessageID("r"), writerScope.Tenant, writerScope.Partner, writer,
			store.AS4InboundFileID(writerScope, key(first)), noEvent, key(first), sequence)
		if err == nil {
			err = x.Tx.Commit(ctx)
		}
		return err
	}
	honest := `jsonb_set($1::jsonb,'{duplicate}','true')`
	for name, mutate := range map[string]string{
		"no event":            honest,
		"other attachment":    `jsonb_set(` + honest + `,'{references,2,digest}','"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="')`,
		"two references":      `jsonb_set(` + honest + `,'{references}',($1::jsonb->'references')-2)`,
		"other message":       `jsonb_set(` + honest + `,'{ref_to_message_id}','"m-other@freightctl.invalid"')`,
		"other receipt pin":   `jsonb_set(` + honest + `,'{receipt_certificate_sha256}','"` + partner.pin + `"')`,
		"not duplicate":       `$1::jsonb`,
		"extra field":         honest + `||'{"business_acceptance":"accepted"}'`,
		"malformed timestamp": `jsonb_set(` + honest + `,'{timestamp}','"yesterday"')`,
		"stale authority":     `jsonb_set(` + honest + `,'{authority_revision}','0')`,
	} {
		if err := insertReceipt(mutate, 3, name == "no event"); err == nil {
			t.Fatalf("receipt %s: accepted", name)
		}
	}
	if err := insertReceipt(honest, 4, false); err == nil {
		t.Fatal("a receipt skipped a sequence number")
	}
	if err := insertReceipt(honest, 3, false); err != nil {
		t.Fatal("the honest control receipt was refused:", err)
	}
	if f, r := counts(first); f != 1 || r != 3 {
		t.Fatalf("after control: %d %d", f, r)
	}

	// 9. Losing write authority stops receiving: the partner is told to
	// retry later and nothing is kept.
	if _, err = db.ChangeAccount(ctx, scope, "as4-revoke", store.AccountCommand{Operation: "revoke", ID: writerID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	late := message(t, partner, "m-late@freightctl.invalid", []byte("after revocation\n"), nil)
	if status, body = post(late); status != http.StatusServiceUnavailable || bytes.Contains(body, []byte("Receipt")) {
		t.Fatalf("revoked writer: %d %s", status, body)
	}
	if _, err := os.Stat(filepath.Join(dir, "storage", custody.Name(writerScope.Tenant, writerScope.Partner, store.AS4InboundFileID(writerScope, key(late))))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a revoked writer staged bytes:", err)
	}
	// A resend of an accepted message is not acknowledged either.
	if status, body = post(first); status != http.StatusServiceUnavailable || bytes.Contains(body, []byte("Receipt")) {
		t.Fatalf("revoked writer resend: %d %s", status, body)
	}
	// The writer can no longer read either; the tenant administrator can.
	admin, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Tx.Rollback(ctx)
	var receiptsAfter int
	if err = admin.Tx.QueryRow(ctx, `SELECT count(*) FROM as4_inbound_receipts WHERE request_key=$1`, key(first)).Scan(&receiptsAfter); err != nil || receiptsAfter != 3 {
		t.Fatalf("after revoked resend: %d receipts %v", receiptsAfter, err)
	}
}

// Several agreements on one listener: each route and folder is one
// agreement's, and the single-agreement fields and pull are not mixed in.
func TestAS4ReceiveAgreementsConfiguration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	fx := newReceiveFixture(t, ctx, 1<<20)
	a, b := newIdentity(t, fx.dir, "sender-a"), newIdentity(t, fx.dir, "sender-b")
	base := fx.cfg
	base.From, base.To, base.Agreement, base.Service, base.ServiceType, base.Action, base.Directory = secure.AS4Party{}, secure.AS4Party{}, "", "", "", "", ""
	first := as4recv.Agreement{From: fx.cfg.From, To: fx.cfg.To, Agreement: fx.cfg.Agreement, Service: fx.cfg.Service, ServiceType: fx.cfg.ServiceType,
		Action: fx.cfg.Action, Directory: "/inbound", SenderCert: a.certPath, SenderPin: a.pin}
	second := first
	second.From.ID, second.Directory, second.SenderCert, second.SenderPin = "urn:partner:second", "/second", b.certPath, b.pin
	good := base
	good.Agreements = []as4recv.Agreement{first, second}
	if _, err := as4recv.New(ctx, fx.service, fx.writerScope, good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*as4recv.Config){
		"same route":      func(c *as4recv.Config) { c.Agreements[1].From.ID = first.From.ID },
		"shared folder":   func(c *as4recv.Config) { c.Agreements[1].Directory = "/inbound" },
		"top-level mixed": func(c *as4recv.Config) { c.Action = "Deliver" },
		"receipt key pin": func(c *as4recv.Config) { c.Agreements[1].SenderPin = c.ReceiptPin },
		"with pull": func(c *as4recv.Config) {
			c.Pull = &as4recv.PullConfig{}
		},
	} {
		bad := good
		bad.Agreements = append([]as4recv.Agreement(nil), good.Agreements...)
		change(&bad)
		if _, err := as4recv.New(ctx, fx.service, fx.writerScope, bad); err != as4recv.ErrConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
}
