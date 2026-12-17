//go:build integration

package oftprecv_test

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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/oftprecv"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	station  = "O0013FREIGHTCTL"
	partner  = "O0013PARTNER"
	password = "PARTNER1"
)

type identity struct{ certPath, keyPath, pin string }

// newIdentity makes an RSA-3072 signing certificate with OpenSSL: DER
// certificate, PKCS#8 DER key.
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
	run("req", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1", "-subj", "/CN="+name, "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
		"-addext", "basicConstraints=critical,CA:FALSE", "-keyout", name+".key", "-outform", "DER", "-out", name+".der")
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

type fixture struct {
	ctx         context.Context
	dir         string
	db          *store.Store
	service     *custody.Service
	scope       store.Scope
	writerScope store.Scope
	eerp        identity
	cfg         oftprecv.Config
}

func protectedFile(t *testing.T, path string, value []byte) {
	t.Helper()
	f, err := protectedfs.CreateExclusive(path)
	if err == nil {
		_, err = f.Write(value)
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, ctx context.Context, maxFile int64) *fixture {
	t.Helper()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	dir := filepath.Join(t.TempDir(), "freightctl-oftp-receive")
	if f, err := protectedfs.CreateDirectoryExclusive(dir); err != nil {
		t.Fatal(err)
	} else if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	token := func(name string) (string, string) {
		value := strings.ReplaceAll(secure.NewID()+secure.NewID(), "-", "")
		path := filepath.Join(dir, name+".token")
		protectedFile(t, path, []byte(value))
		return path, secure.Digest([]byte(value))
	}
	adminToken, adminHash := token("admin")
	_, writerHash := token("writer")
	fx := &fixture{ctx: ctx, dir: dir}
	fx.scope = store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: adminHash}
	fx.writerScope = store.Scope{Tenant: fx.scope.Tenant, Partner: fx.scope.Partner, TokenHash: writerHash}
	if err := store.Provision(ctx, adminRef, fx.scope.Tenant, fx.scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	var err error
	if fx.db, err = store.Open(ctx, runtimeRef); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fx.db.Pool.Close)
	if _, err = fx.db.ChangeAccount(ctx, fx.scope, "oftp-inbound-writer", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: writerHash,
		Policy: &store.AccountPolicy{Label: "OFTP2 inbound actor", Root: "/", Permissions: []string{"check_release", "check_run", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	disk, err := custody.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	fx.service = &custody.Service{DB: fx.db, Disk: disk, MaxFile: maxFile, MaxStored: 16 * maxFile, NamespaceMaxEntries: 100}
	fx.eerp = newIdentity(t, dir, "eerp")
	protectedFile(t, filepath.Join(dir, "station.password"), []byte("STATION1\n"))
	fx.cfg = oftprecv.Config{Schema: 1, StationCode: station, StationPassword: filepath.Join(dir, "station.password"), PartnerCode: partner,
		PartnerPassword: secure.Digest([]byte(password)), Directory: "/inbound", EERPCert: fx.eerp.certPath, EERPKey: fx.eerp.keyPath,
		EERPPin: fx.eerp.pin, BufferSize: 4096, Credit: 8}
	if _, err = fx.service.PathCommand(ctx, fx.writerScope, "mkdir-inbound", store.PathCommand{Operation: "mkdir", Path: "/inbound"}); err != nil {
		t.Fatal(err)
	}
	return fx
}

func (fx *fixture) count(t *testing.T, table string) int {
	t.Helper()
	x, err := fx.db.Begin(fx.ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(fx.ctx)
	var n int
	if err = x.Tx.QueryRow(fx.ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (fx *fixture) stored(t *testing.T, key string) []byte {
	t.Helper()
	_, file, err := fx.service.Download(fx.ctx, fx.scope, store.OFTPInboundFileID(fx.writerScope, key))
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

func (fx *fixture) staged(key string) bool {
	_, err := os.Stat(filepath.Join(fx.dir, "storage", custody.Name(fx.writerScope.Tenant, fx.writerScope.Partner, store.OFTPInboundFileID(fx.writerScope, key))))
	return !errors.Is(err, os.ErrNotExist)
}

// initiator is the partner's station on the other end of a pipe.
type initiator struct {
	t      *testing.T
	conn   net.Conn
	r      *bufio.Reader
	done   chan error
	buffer int
	credit int
}

func (fx *fixture) connect(t *testing.T, srv *oftprecv.Server) *initiator {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	done := make(chan error, 1)
	go func() { done <- srv.Session(fx.ctx, a) }()
	p := &initiator{t: t, conn: b, r: bufio.NewReader(b), done: done}
	if err := oftp.ParseSSRM(p.expect(oftp.CmdSSRM)); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *initiator) send(b []byte) {
	p.t.Helper()
	p.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := oftp.WriteBuffer(p.conn, b); err != nil {
		p.t.Fatalf("send %q: %v", b[:1], err)
	}
}

func (p *initiator) expect(id byte) []byte {
	p.t.Helper()
	p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
	if err != nil {
		p.t.Fatalf("waiting for %q: %v", id, err)
	}
	if b[0] != id {
		p.t.Fatalf("want %q, got %.120q", id, b)
	}
	return b
}

func (p *initiator) login(pw string) *oftp.SSID {
	p.t.Helper()
	ssid, _ := (&oftp.SSID{Level: 5, Code: partner, Password: []byte(pw), BufferSize: 8192, Mode: 'S', Credit: 16}).Marshal()
	p.send(ssid)
	b := p.expect(oftp.CmdSSID)
	own, err := oftp.ParseSSID(b)
	if err != nil {
		p.t.Fatal(err)
	}
	p.buffer, p.credit = own.BufferSize, own.Credit
	return own
}

func virtualFile(name, clock string, signed bool, suite int, size int) *oftp.SFID {
	return &oftp.SFID{Dataset: name, Date: "20261204", Time: clock, Destination: station, Originator: partner, Format: 'U',
		FileSize: int64(size/1024 + 1), OriginalSize: int64(size/1024 + 1), SignedEERP: signed, CipherSuite: suite, Description: "Lieferschein März"}
}

// transmit sends SFID, the octets in credit windows and EFID, and returns
// the listener's answer to EFID (EFPA or EFNA). units overrides the count.
func (p *initiator) transmit(f *oftp.SFID, content []byte, units int64) []byte {
	p.t.Helper()
	sfid, err := f.Marshal()
	if err != nil {
		p.t.Fatal(err)
	}
	p.send(sfid)
	p.expect(oftp.CmdSFPA)
	sent := 0
	for rest := content; len(rest) > 0; {
		b, used := oftp.EncodeData(rest, p.buffer, true)
		p.send(b)
		rest = rest[used:]
		if sent++; sent == p.credit {
			p.expect(oftp.CmdCDT)
			sent = 0
		}
	}
	p.send(oftp.EFID{Units: units}.Marshal())
	p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
	if err != nil {
		p.t.Fatalf("waiting for the end-of-file answer: %v", err)
	}
	return b
}

// collect takes the turn back and gathers the EERPs owed, acknowledging
// each, until the listener hands the turn back or ends the session.
func (p *initiator) collect() []*oftp.EERP {
	p.t.Helper()
	p.send(oftp.CD())
	var out []*oftp.EERP
	for {
		p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
		if err != nil {
			p.t.Fatal(err)
		}
		switch b[0] {
		case oftp.CmdEERP:
			e, err := oftp.ParseEERP(b)
			if err != nil {
				p.t.Fatal(err)
			}
			out = append(out, e)
			p.send(oftp.RTR())
		case oftp.CmdCD:
			return out
		case oftp.CmdESID:
			return out
		default:
			p.t.Fatalf("unexpected %q", b)
		}
	}
}

func (p *initiator) release() {
	p.t.Helper()
	p.send(oftp.ESID(oftp.Answer{Reason: oftp.ReasonNormal}))
	if err := <-p.done; err != nil {
		p.t.Fatal(err)
	}
}

// TestOFTPReceiveCustodyEERPsAndRefusals drives serve-oftp2's responder
// with an OFTP2 initiator against real PostgreSQL and custody: files are
// accepted durably before EFPA, signed EERPs carry the suite's hash of the
// octets and verify against the pinned certificate, a resend of an
// accepted file is refused as a duplicate, an EERP the partner never
// acknowledged is sent again in the next session and recorded once, and
// nothing refused leaves a record or an object.
func TestOFTPReceiveCustodyEERPsAndRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	const limit = 512 << 10
	fx := newFixture(t, ctx, limit)
	for name, bad := range map[string]func(*oftprecv.Config){
		"same codes":         func(c *oftprecv.Config) { c.PartnerCode = c.StationCode },
		"lower-case code":    func(c *oftprecv.Config) { c.PartnerCode = "o0013partner" },
		"password not a pin": func(c *oftprecv.Config) { c.PartnerPassword = password },
		"relative key":       func(c *oftprecv.Config) { c.EERPKey = "eerp.p8" },
		"key is cert":        func(c *oftprecv.Config) { c.EERPKey = c.EERPCert },
		"root directory":     func(c *oftprecv.Config) { c.Directory = "/" },
		"tiny buffer":        func(c *oftprecv.Config) { c.BufferSize = 64 },
		"credit 1000":        func(c *oftprecv.Config) { c.Credit = 1000 },
	} {
		c := fx.cfg
		bad(&c)
		if _, err := oftprecv.New(ctx, fx.service, fx.writerScope, c); !errors.Is(err, oftprecv.ErrConfiguration) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, fx.cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.Timeout = 30 * time.Second
	key := func(f *oftp.SFID) string {
		return store.OFTPInboundBinding{Originator: f.Originator, Destination: f.Destination, Dataset: f.Dataset, Date: f.Date, Time: f.Time}.Key()
	}

	// 1. A wrong password is refused before anything else.
	p := fx.connect(t, srv)
	p.send(func() []byte {
		b, _ := (&oftp.SSID{Level: 5, Code: partner, Password: []byte("GUESS"), BufferSize: 8192, Mode: 'S', Credit: 16}).Marshal()
		return b
	}())
	if a, err := oftp.ParseESID(p.expect(oftp.CmdESID)); err != nil || a.Reason != oftp.ReasonPassword {
		t.Fatalf("wrong password: %+v %v", a, err)
	}
	<-p.done

	// 2. One session: a signed-EERP file (suite 04, SHA-256), an
	// unsigned text file, then four refusals before any octet travels.
	invoices := bytes.Repeat([]byte("INV;4711;2026-12-04;EUR;1200.00\r\n"), 9000) // 297,000 octets
	signed := virtualFile("INVOICES.EDI", "1530450001", true, secure.OFTPSuiteAESSHA256, len(invoices))
	text := virtualFile("NOTES.TXT", "1530450002", false, 0, 40)
	text.Format = 'T'
	p = fx.connect(t, srv)
	if own := p.login(password); own.Code != station || string(own.Password) != "STATION1" || own.Mode != 'R' || own.Credit != 8 || own.BufferSize != 4096 {
		t.Fatalf("station identified as %+v", own)
	}
	if b := p.transmit(signed, invoices, int64(len(invoices))); !bytes.Equal(b, oftp.EFPA(true)) {
		t.Fatalf("signed file: %q", b)
	}
	// EFPA means custody already holds it.
	if got := fx.stored(t, key(signed)); !bytes.Equal(got, invoices) {
		t.Fatalf("stored %d octets", len(got))
	}
	note := []byte("Delivery 4711 arrives Monday.\nDock 3.\n")
	if b := p.transmit(text, note, int64(len(note))); !bytes.Equal(b, oftp.EFPA(true)) {
		t.Fatalf("text file: %q", b)
	}
	for name, tc := range map[string]struct {
		edit   func(*oftp.SFID)
		reason int
	}{
		"encrypted":          {func(f *oftp.SFID) { f.Security, f.CipherSuite = 1, 4 }, oftp.FileEncryptedRefused},
		"compressed":         {func(f *oftp.SFID) { f.Compression = 1 }, oftp.FileCompressionRefused},
		"SHA-1 signed EERP":  {func(f *oftp.SFID) { f.SignedEERP, f.CipherSuite = true, 2 }, oftp.FileCipherSuite},
		"someone else's":     {func(f *oftp.SFID) { f.Originator = "O0013STRANGER" }, oftp.FileInvalidOrigin},
		"not for us":         {func(f *oftp.SFID) { f.Destination = "O0013ELSEWHERE" }, oftp.FileInvalidDestination},
		"records over 65535": {func(f *oftp.SFID) { f.Format, f.RecordLength = 'V', 70000 }, oftp.FileRecordLength},
		"too big":            {func(f *oftp.SFID) { f.FileSize = limit/1024 + 2 }, oftp.FileTooBig},
	} {
		f := virtualFile("REFUSED", "1530450003", false, 0, 10)
		tc.edit(f)
		sfid, _ := f.Marshal()
		p.send(sfid)
		if a, err := oftp.ParseSFNA(p.expect(oftp.CmdSFNA)); err != nil || a.Reason != tc.reason || a.Retry {
			t.Fatalf("%s: %+v %v", name, a, err)
		}
	}
	eerps := p.collect()
	if len(eerps) != 2 {
		t.Fatalf("got %d EERPs", len(eerps))
	}
	byName := map[string]*oftp.EERP{}
	for _, e := range eerps {
		byName[e.Dataset] = e
		if e.Destination != partner || e.Originator != station || e.Date != "20261204" {
			t.Fatalf("EERP addressed %+v", e)
		}
	}
	e := byName["INVOICES.EDI"]
	if e == nil || len(e.Hash) != 32 || secure.Digest(invoices) != strings.ToLower(hexString(e.Hash)) {
		t.Fatalf("signed EERP hash %x", e.Hash)
	}
	content, _ := e.SignedContent()
	cert, _ := os.ReadFile(fx.eerp.certPath)
	if err = secure.VerifyOFTPEERP(content, e.Signature, secure.OFTPSuiteAESSHA256, cert, fx.eerp.pin, time.Now()); err != nil {
		t.Fatalf("EERP signature: %v", err)
	}
	if u := byName["NOTES.TXT"]; u == nil || len(u.Hash) != 0 || len(u.Signature) != 0 {
		t.Fatalf("unsigned EERP %+v", u)
	}
	p.release()
	if n, r := fx.count(t, "oftp_inbound_files"), fx.count(t, "oftp_inbound_responses"); n != 2 || r != 2 {
		t.Fatalf("%d files, %d responses", n, r)
	}
	if fx.staged(key(virtualFile("REFUSED", "1530450003", false, 0, 10))) {
		t.Fatal("a refused file was staged")
	}

	// 3. The same virtual file again is a duplicate; nothing is owed, so
	// the station ends the session when the partner hands over the turn.
	p = fx.connect(t, srv)
	p.login(password)
	sfid, _ := signed.Marshal()
	p.send(sfid)
	if a, err := oftp.ParseSFNA(p.expect(oftp.CmdSFNA)); err != nil || a.Reason != oftp.FileDuplicate || a.Retry {
		t.Fatalf("resend: %+v %v", a, err)
	}
	p.send(oftp.CD())
	if a, err := oftp.ParseESID(p.expect(oftp.CmdESID)); err != nil || a.Reason != oftp.ReasonNormal {
		t.Fatalf("release: %+v %v", a, err)
	}
	<-p.done

	// 4. Counts that disagree with the octets are refused at the end, and
	// a file past the limit ends the session; neither is kept.
	p = fx.connect(t, srv)
	p.login(password)
	short := virtualFile("SHORT.EDI", "1530450004", false, 0, 100)
	if b := p.transmit(short, bytes.Repeat([]byte("x"), 100), 101); b[0] != oftp.CmdEFNA {
		t.Fatalf("count mismatch: %q", b)
	} else if a, _ := oftp.ParseEFNA(b); a.Reason != oftp.FileInvalidByteCount {
		t.Fatalf("count mismatch: %+v", a)
	}
	big := virtualFile("BIG.EDI", "1530450005", false, 0, 100)
	sfid, _ = big.Marshal()
	p.send(sfid)
	p.expect(oftp.CmdSFPA)
	// The partner keeps sending past the limit while the station reads
	// its answers: credit (CDT) until the station gives up with ESID.
	conn, buffer := p.conn, p.buffer
	chunk := bytes.Repeat([]byte("y"), buffer)
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	writing := make(chan struct{})
	go func() {
		defer close(writing)
		for sent := 0; sent <= 2*limit; {
			b, used := oftp.EncodeData(chunk, buffer, false)
			if oftp.WriteBuffer(conn, b) != nil {
				return
			}
			sent += used
		}
	}()
	var answer []byte
	for answer == nil {
		p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		reply, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
		if err != nil {
			t.Fatal(err)
		}
		if reply[0] != oftp.CmdCDT {
			answer = reply
		}
	}
	if a, err := oftp.ParseESID(answer); err != nil || a.Reason == oftp.ReasonNormal {
		t.Fatalf("over the limit: %q %v", answer, err)
	}
	if err := <-p.done; !errors.Is(err, oftp.ErrSession) {
		t.Fatalf("over the limit session: %v", err)
	}
	conn.Close()
	<-writing
	for _, f := range []*oftp.SFID{short, big} {
		if fx.staged(key(f)) {
			t.Fatalf("%s left an object", f.Dataset)
		}
	}
	if n := fx.count(t, "oftp_inbound_files"); n != 2 {
		t.Fatalf("%d files after refusals", n)
	}

	// 5. An EERP the partner never acknowledged is owed until it is: the
	// partner drops the line instead of RTR, then calls again.
	ledger := bytes.Repeat([]byte("LEDGER;2026-12;"), 7000)
	sha512 := virtualFile("LEDGER.EDI", "1530450006", true, secure.OFTPSuiteAESSHA512, len(ledger))
	p = fx.connect(t, srv)
	p.login(password)
	if b := p.transmit(sha512, ledger, int64(len(ledger))); !bytes.Equal(b, oftp.EFPA(true)) {
		t.Fatalf("SHA-512 file: %q", b)
	}
	p.send(oftp.CD())
	first, err := oftp.ParseEERP(p.expect(oftp.CmdEERP))
	if err != nil || len(first.Hash) != 64 {
		t.Fatalf("SHA-512 EERP: %+v %v", first, err)
	}
	p.conn.Close()
	if err := <-p.done; err == nil {
		t.Fatal("dropped session ended normally")
	}
	if r := fx.count(t, "oftp_inbound_responses"); r != 2 {
		t.Fatalf("an unacknowledged EERP was recorded: %d", r)
	}
	p = fx.connect(t, srv)
	p.login(password)
	again := p.collect()
	if len(again) != 1 || again[0].Dataset != "LEDGER.EDI" || !bytes.Equal(again[0].Signature, first.Signature) {
		t.Fatalf("EERP again: %+v", again)
	}
	content, _ = again[0].SignedContent()
	if err = secure.VerifyOFTPEERP(content, again[0].Signature, secure.OFTPSuiteAESSHA512, cert, fx.eerp.pin, time.Now()); err != nil {
		t.Fatalf("SHA-512 EERP signature: %v", err)
	}
	p.release()
	if r := fx.count(t, "oftp_inbound_responses"); r != 3 {
		t.Fatalf("%d responses", r)
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// collectRaw is collect for EERPs and NERPs: it returns each response's
// octets, acknowledging each with RTR.
func (p *initiator) collectRaw() [][]byte {
	p.t.Helper()
	p.send(oftp.CD())
	var out [][]byte
	for {
		p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
		if err != nil {
			p.t.Fatal(err)
		}
		switch b[0] {
		case oftp.CmdEERP, oftp.CmdNERP:
			out = append(out, b)
			p.send(oftp.RTR())
		case oftp.CmdCD, oftp.CmdESID:
			return out
		default:
			p.t.Fatalf("unexpected %q", b)
		}
	}
}

// TestOFTPReceiveHeldFilesAnswerOnlyAfterTheirChecks: with an intake policy
// every received file is held. While held, the partner is owed nothing. A
// file whose check passes and is released gets its signed EERP; one whose
// check is rejected gets a signed NERP 34 (file processing failed); each is
// handed over once, and PostgreSQL refuses an EERP for a held file.
func TestOFTPReceiveHeldFilesAnswerOnlyAfterTheirChecks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 1<<20)
	checking := &checks.Service{Custody: fx.service}
	if _, err := checking.Register(ctx, fx.scope, "oftp-held-policy", checks.PolicyRequest{Definition: checks.Policy{Schema: 1, Kind: "csv",
		Columns: []checks.Column{{Name: "account", Type: "text", Required: true}}}}); err != nil {
		t.Fatal(err)
	}
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, fx.cfg)
	if err != nil {
		t.Fatal(err)
	}
	good, bad := []byte("account\nA-1\nA-2\n"), []byte("customer\nX\n")
	p := fx.connect(t, srv)
	p.login(password)
	for _, f := range []struct {
		name, clock string
		data        []byte
	}{{"GOOD.CSV", "1530450001", good}, {"BAD.CSV", "1530450002", bad}} {
		if answer := p.transmit(virtualFile(f.name, f.clock, true, secure.OFTPSuiteAESSHA256, len(f.data)), f.data, int64(len(f.data))); answer[0] != oftp.CmdEFPA {
			t.Fatalf("%s: %q", f.name, answer)
		}
	}
	if owed := p.collectRaw(); len(owed) != 0 {
		t.Fatalf("held files were answered: %d responses", len(owed))
	}
	p.release()

	// The receiving account checks both files: GOOD passes and is
	// released, BAD is rejected (wrong header).
	files := map[string]string{}
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := x.Tx.Query(ctx, `SELECT evidence->'binding'->>'dataset',file_id::text,evidence->>'held' FROM oftp_inbound_files`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var dataset, id, held string
		if err = rows.Scan(&dataset, &id, &held); err != nil || held != "true" {
			t.Fatalf("%s held=%s %v", dataset, held, err)
		}
		files[dataset] = id
	}
	rows.Close()
	// While held, PostgreSQL refuses to record an EERP as delivered.
	x.Tx.Exec(ctx, "SAVEPOINT forge")
	if _, err = x.Tx.Exec(ctx, `INSERT INTO oftp_inbound_responses(tenant_id,partner_id,actor_id,request_key,event_id,evidence) SELECT tenant_id,partner_id,actor_id,request_key,event_id,evidence FROM oftp_inbound_files LIMIT 1`); err == nil {
		t.Fatal("a response was recorded for a held file")
	}
	x.Tx.Rollback(ctx)
	for dataset, id := range files {
		if _, err = checking.Run(ctx, fx.writerScope, id, "oftp-held-check-"+dataset); err != nil {
			t.Fatal(err)
		}
	}
	view, err := checking.Get(ctx, fx.writerScope, files["GOOD.CSV"])
	if err != nil || view.Check.State != "passed" {
		t.Fatalf("GOOD.CSV check: %+v %v", view, err)
	}
	if _, err = checking.Release(ctx, fx.writerScope, files["GOOD.CSV"], "oftp-held-release", checks.ReleaseDecision{SHA256: secure.Digest(good),
		PolicyHash: view.Check.PolicyHash, ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}); err != nil {
		t.Fatal(err)
	}
	if view, err = checking.Get(ctx, fx.writerScope, files["BAD.CSV"]); err != nil || view.Check.State != "rejected" {
		t.Fatalf("BAD.CSV check: %+v %v", view, err)
	}

	// The partner calls again: an EERP for GOOD, a NERP 34 for BAD, each
	// signed by the pinned station certificate over the right fields.
	p = fx.connect(t, srv)
	p.login(password)
	owed := p.collectRaw()
	p.release()
	cert, _ := os.ReadFile(fx.eerp.certPath)
	var eerps, nerps int
	for _, raw := range owed {
		switch raw[0] {
		case oftp.CmdEERP:
			e, err := oftp.ParseEERP(raw)
			if err != nil || e.Dataset != "GOOD.CSV" || hexString(e.Hash) != secure.Digest(good) {
				t.Fatalf("EERP %+v %v", e, err)
			}
			content, _ := e.SignedContent()
			if err = secure.VerifyOFTPEERP(content, e.Signature, secure.OFTPSuiteAESSHA256, cert, fx.eerp.pin, time.Now()); err != nil {
				t.Fatal("EERP signature", err)
			}
			eerps++
		case oftp.CmdNERP:
			n, err := oftp.ParseNERP(raw)
			if err != nil || n.Dataset != "BAD.CSV" || n.Reason != 34 || n.Destination != partner || n.Originator != station || n.Creator != station ||
				hexString(n.Hash) != secure.Digest(bad) {
				t.Fatalf("NERP %+v %v", n, err)
			}
			content, _ := n.SignedContent()
			if err = secure.VerifyOFTPNERP(content, n.Signature, secure.OFTPSuiteAESSHA256, cert, fx.eerp.pin, time.Now()); err != nil {
				t.Fatal("NERP signature", err)
			}
			nerps++
		}
	}
	if eerps != 1 || nerps != 1 || fx.count(t, "oftp_inbound_responses") != 2 {
		t.Fatalf("%d EERPs, %d NERPs, %d recorded", eerps, nerps, fx.count(t, "oftp_inbound_responses"))
	}
	// Each was acknowledged and is not offered again.
	p = fx.connect(t, srv)
	p.login(password)
	if again := p.collectRaw(); len(again) != 0 {
		t.Fatalf("%d responses offered again", len(again))
	}
	// With nothing owed the station ends the session itself (ESID).
	if err := <-p.done; err != nil {
		t.Fatal(err)
	}
}

// TestOFTPReceiveRestartsAnInterruptedFile: with restart agreed, a 3 MiB
// file whose session breaks after 2.5 MiB continues in the next session
// from the whole 1K blocks freightctl synced (never more than asked), the
// end-of-file count is the whole file's, and only the complete file is
// sealed and published; its partial is then gone.
func TestOFTPReceiveRestartsAnInterruptedFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 8<<20)
	cfg := fx.cfg
	cfg.Restart = true
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("ORDER;4711;2026-12-04;PART-0815;12;PCS\r\n"), 3<<20/40)
	file := virtualFile("BIG.CSV", "1530450009", true, secure.OFTPSuiteAESSHA256, len(content))
	login := func(restart bool) *initiator {
		p := fx.connect(t, srv)
		ssid, _ := (&oftp.SSID{Level: 5, Code: partner, Password: []byte(password), BufferSize: 8192, Mode: 'S', Credit: 16, Restart: restart}).Marshal()
		p.send(ssid)
		own, err := oftp.ParseSSID(p.expect(oftp.CmdSSID))
		if err != nil || own.Restart != restart {
			t.Fatalf("restart agreed %v, want %v (%v)", own.Restart, restart, err)
		}
		p.buffer, p.credit = own.BufferSize, own.Credit
		return p
	}
	start := func(p *initiator, restart int64) int64 {
		f := *file
		f.Restart = restart
		sfid, _ := f.Marshal()
		p.send(sfid)
		answer := p.expect(oftp.CmdSFPA)
		count, err := strconv.ParseInt(string(answer[1:18]), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	send := func(p *initiator, data []byte, stopAfter int) {
		sent := 0
		for rest := data; len(rest) > 0 && stopAfter != 0; stopAfter-- {
			b, used := oftp.EncodeData(rest, p.buffer, true)
			p.send(b)
			rest = rest[used:]
			if sent++; sent == p.credit {
				p.expect(oftp.CmdCDT)
				sent = 0
			}
		}
	}
	partials := func() int {
		entries, _ := os.ReadDir(filepath.Join(fx.dir, "storage"))
		n := 0
		for _, e := range entries {
			if strings.Contains(e.Name(), ".oftp-restart") {
				n++
			}
		}
		return n
	}

	// 1. Restart agreed; the session breaks after 2.5 MiB (320 buffers).
	p := login(true)
	if count := start(p, 0); count != 0 {
		t.Fatalf("fresh start answered %d", count)
	}
	send(p, content, 320)
	p.conn.Close()
	<-p.done
	if partials() == 0 {
		entries, err := os.ReadDir(filepath.Join(fx.dir, "storage"))
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("no partial was kept: %v %v", names, err)
	}

	// 2. The partner asks to restart further than freightctl holds: the
	// answer is what was synced, in whole 1K blocks.
	p = login(true)
	count := start(p, 4000)
	if count < 1 || count > 2560 || count > 4000 {
		t.Fatalf("restart answered %d blocks", count)
	}
	send(p, content[count*1024:], -1)
	// EFIDUCNT is the whole file, even after a restart.
	p.send(oftp.EFID{Units: int64(len(content))}.Marshal())
	if answer := p.expect(oftp.CmdEFPA); answer[0] != oftp.CmdEFPA {
		t.Fatal(answer)
	}
	p.release()
	b := store.OFTPInboundBinding{Originator: partner, Destination: station, Dataset: "BIG.CSV", Date: file.Date, Time: file.Time}
	if stored := fx.stored(t, b.Key()); !bytes.Equal(stored, content) {
		t.Fatalf("stored %d octets, want the whole %d", len(stored), len(content))
	}
	if partials() != 0 {
		t.Fatal("the partial outlived the accepted file")
	}
	t.Logf("restarted at %d KiB of %d; sealed the whole file", count, len(content)/1024)

	// 2b. A partial abandoned for longer than three days is removed when
	// the receiver starts.
	p = login(true)
	abandoned := *file
	abandoned.Dataset = "ABANDONED.CSV"
	sfid, _ := abandoned.Marshal()
	p.send(sfid)
	p.expect(oftp.CmdSFPA)
	send(p, content, 200)
	p.conn.Close()
	<-p.done
	if partials() == 0 {
		t.Fatal("no partial for the abandoned file")
	}
	old := time.Now().Add(-80 * time.Hour)
	entries, _ := os.ReadDir(filepath.Join(fx.dir, "storage"))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".oftp-restart") {
			os.Chtimes(filepath.Join(fx.dir, "storage", e.Name()), old, old)
		}
	}
	if _, err = oftprecv.New(ctx, fx.service, fx.writerScope, cfg); err != nil {
		t.Fatal(err)
	}
	if partials() != 0 {
		t.Fatal("an abandoned partial survived the sweep")
	}

	// 3. Without restart agreed, a restart request is answered with 0.
	p = login(false)
	other := *file
	other.Dataset, other.Restart = "SMALL.CSV", 10
	sfid, _ = other.Marshal()
	p.send(sfid)
	if answer := p.expect(oftp.CmdSFPA); string(answer[1:18]) != "00000000000000000" {
		t.Fatalf("restart without agreement answered %q", answer[1:18])
	}
}

// recordBuffers splits records into data buffers of at most size octets,
// each record's last subrecord carrying the end-of-record flag.
func recordBuffers(rs [][]byte, size int) [][]byte {
	var out [][]byte
	b := []byte{oftp.CmdDATA}
	for _, r := range rs {
		for {
			n := min(63, len(r), size-len(b)-1)
			if n < 0 || (n == 0 && len(r) > 0) {
				out = append(out, b)
				b = []byte{oftp.CmdDATA}
				continue
			}
			h := byte(n)
			if n == len(r) {
				h |= 0x80
			}
			b = append(append(b, h), r[:n]...)
			r = r[n:]
			if h&0x80 != 0 {
				break
			}
		}
	}
	return append(out, b)
}

// TestOFTPReceiveKeepsFixedAndVariableRecords: F files are stored as their
// records back to back, V files with each record behind its 2-octet length;
// unequal fixed records and a wrong record count are refused after the
// last octet.
func TestOFTPReceiveKeepsFixedAndVariableRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 1<<20)
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, fx.cfg)
	if err != nil {
		t.Fatal(err)
	}
	send := func(p *initiator, name, clock string, format byte, lrecl int64, rs [][]byte, recordCount int64) []byte {
		units := 0
		for _, r := range rs {
			units += len(r)
		}
		// VARIABLE.DAT asks for a signed EERP: its hash covers the record
		// data alone, as transmitted.
		f := virtualFile(name, clock, name == "VARIABLE.DAT", secure.OFTPSuiteAESSHA256, units)
		f.Format, f.RecordLength = format, lrecl
		sfid, _ := f.Marshal()
		p.send(sfid)
		p.expect(oftp.CmdSFPA)
		sent := 0
		for _, b := range recordBuffers(rs, p.buffer) {
			p.send(b)
			if sent++; sent == p.credit {
				p.expect(oftp.CmdCDT)
				sent = 0
			}
		}
		p.send(oftp.EFID{Records: recordCount, Units: int64(units)}.Marshal())
		p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var fixed, variable [][]byte
	for i := 0; i < 300; i++ {
		fixed = append(fixed, []byte(fmt.Sprintf("ORDER%06d;PART-0815;12;PCS;2026-12-04  ", i))[:40])
		variable = append(variable, bytes.Repeat([]byte{byte('A' + i%26)}, i%97))
	}
	p := fx.connect(t, srv)
	p.login(password)
	if a := send(p, "FIXED.DAT", "1530450011", 'F', 40, fixed, 300); a[0] != oftp.CmdEFPA {
		t.Fatalf("F file: %q", a)
	}
	if a := send(p, "VARIABLE.DAT", "1530450012", 'V', 200, variable, 300); a[0] != oftp.CmdEFPA {
		t.Fatalf("V file: %q", a)
	}
	if a := send(p, "UNEVEN.DAT", "1530450013", 'F', 40, [][]byte{fixed[0], fixed[1][:30]}, 2); a[0] != oftp.CmdEFNA {
		t.Fatalf("unequal fixed records accepted: %q", a)
	}
	if a := send(p, "MISCOUNT.DAT", "1530450014", 'V', 200, variable[:10], 11); a[0] != oftp.CmdEFNA {
		t.Fatalf("a wrong record count was accepted: %q", a)
	} else if n, _ := oftp.ParseEFNA(a); n == nil || n.Reason != oftp.FileInvalidRecordCount {
		t.Fatalf("record count refusal %+v", n)
	}
	// A compressed V file: its records travel inside the CMS envelope with
	// their 2-octet lengths (RFC 5024 §6.5); a broken record structure
	// inside a valid envelope is refused.
	envelope := func(content []byte) []byte {
		layout, err := secure.MeasureCMSCompressed(bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		e, err := io.ReadAll(secure.CMSCompressedReader(bytes.NewReader(content), layout))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	var vform []byte
	for _, r := range variable[:50] {
		vform = append(append(vform, byte(len(r)>>8), byte(len(r))), r...)
	}
	for _, c := range []struct {
		name, clock string
		content     []byte
		want        byte
	}{{"PACKEDV.DAT", "1530450015", vform, oftp.CmdEFPA}, {"BROKENV.DAT", "1530450016", vform[:len(vform)-3], oftp.CmdEFNA}} {
		e := envelope(c.content)
		f := virtualFile(c.name, c.clock, false, secure.OFTPSuiteAESSHA256, len(e))
		f.Format, f.RecordLength, f.Compression, f.Envelope = 'V', 200, 1, 1
		if a := p.transmit(f, e, int64(len(e))); a[0] != c.want {
			t.Fatalf("%s: %q", c.name, a)
		}
	}
	var recordData []byte
	for _, r := range variable {
		recordData = append(recordData, r...)
	}
	signedV := false
	for _, e := range p.collect() {
		if e.Dataset == "VARIABLE.DAT" {
			signedV = hexString(e.Hash) == secure.Digest(recordData) && len(e.Signature) > 0
		}
	}
	if !signedV {
		t.Fatal("the V file's signed EERP does not carry the hash of its record data")
	}
	p.release()
	stored := func(name, clock string) []byte {
		b := store.OFTPInboundBinding{Originator: partner, Destination: station, Dataset: name, Date: "20261204", Time: clock}
		return fx.stored(t, b.Key())
	}
	if got := stored("FIXED.DAT", "1530450011"); !bytes.Equal(got, bytes.Join(fixed, nil)) {
		t.Fatalf("F stored %d octets", len(got))
	}
	var want []byte
	for _, r := range variable {
		want = append(append(want, byte(len(r)>>8), byte(len(r))), r...)
	}
	if got := stored("VARIABLE.DAT", "1530450012"); !bytes.Equal(got, want) {
		t.Fatalf("V stored %d octets, want %d", len(got), len(want))
	}
	if got := stored("PACKEDV.DAT", "1530450015"); !bytes.Equal(got, vform) {
		t.Fatalf("enveloped V stored %d octets, want %d", len(got), len(vform))
	}
	if n := fx.count(t, "oftp_inbound_files"); n != 3 {
		t.Fatalf("%d files recorded, want 3", n)
	}
}

// loginAs is login for any partner code.
func (p *initiator) loginAs(code, pw string) []byte {
	p.t.Helper()
	ssid, _ := (&oftp.SSID{Level: 5, Code: code, Password: []byte(pw), BufferSize: 8192, Mode: 'S', Credit: 16}).Marshal()
	p.send(ssid)
	p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
	if err != nil {
		p.t.Fatal(err)
	}
	if b[0] == oftp.CmdSSID {
		own, err := oftp.ParseSSID(b)
		if err != nil {
			p.t.Fatal(err)
		}
		p.buffer, p.credit = own.BufferSize, own.Credit
	}
	return b
}

// One listener, two partner stations: each logs in with its own code and
// password, its files land in its own folder under its own code, its
// EERPs go to it alone, and neither can pass as the other.
func TestOFTPReceiveServesSeveralPartnersApart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 1<<20)
	if _, err := fx.service.PathCommand(ctx, fx.writerScope, "mkdir-second", store.PathCommand{Operation: "mkdir", Path: "/second"}); err != nil {
		t.Fatal(err)
	}
	const second, secondPW = "O0013SECOND", "SECOND1"
	cfg := fx.cfg
	cfg.PartnerCode, cfg.PartnerPassword, cfg.Directory = "", "", ""
	cfg.Partners = []oftprecv.Partner{
		{Code: partner, Password: secure.Digest([]byte(password)), Directory: "/inbound"},
		{Code: second, Password: secure.Digest([]byte(secondPW)), Directory: "/second"},
	}
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	send := func(code, pw, name, clock string, content []byte) []*oftp.EERP {
		p := fx.connect(t, srv)
		if b := p.loginAs(code, pw); b[0] != oftp.CmdSSID {
			t.Fatalf("%s login: %q", code, b)
		}
		f := virtualFile(name, clock, false, secure.OFTPSuiteAESSHA256, len(content))
		f.Originator = code
		if a := p.transmit(f, content, int64(len(content))); a[0] != oftp.CmdEFPA {
			t.Fatalf("%s %s: %q", code, name, a)
		}
		eerps := p.collect()
		p.release()
		return eerps
	}
	first := bytes.Repeat([]byte("DELFOR;4711;A\r\n"), 100)
	other := bytes.Repeat([]byte("DELFOR;9119;B\r\n"), 120)
	if e := send(partner, password, "ORDERS.A", "1530450101", first); len(e) != 1 || e[0].Destination != partner || e[0].Dataset != "ORDERS.A" {
		t.Fatalf("first partner's EERPs: %+v", e)
	}
	if e := send(second, secondPW, "ORDERS.B", "1530450102", other); len(e) != 1 || e[0].Destination != second || e[0].Dataset != "ORDERS.B" {
		t.Fatalf("second partner's EERPs: %+v", e)
	}
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := x.Tx.Query(ctx, `SELECT m.evidence->'binding' FROM oftp_inbound_files m ORDER BY m.request_key`)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]store.OFTPInboundBinding{}
	for rows.Next() {
		var raw []byte
		var b store.OFTPInboundBinding
		if err = rows.Scan(&raw); err != nil || json.Unmarshal(raw, &b) != nil {
			t.Fatal(err)
		}
		seen[b.PartnerCode] = b
	}
	rows.Close()
	x.Tx.Rollback(ctx)
	a, b := seen[partner], seen[second]
	if len(seen) != 2 || a.Originator != partner || !strings.HasPrefix(a.Target, "/inbound/") || b.Originator != second || !strings.HasPrefix(b.Target, "/second/") {
		t.Fatalf("records: %+v", seen)
	}
	if !bytes.Equal(fx.stored(t, a.Key()), first) || !bytes.Equal(fx.stored(t, b.Key()), other) {
		t.Fatal("stored octets differ")
	}
	// Refusals: an unknown code (ESID 03), the second code with the first
	// password (ESID 04), and the second partner sending a file it claims
	// the first originated (SFNA invalid origin).
	for name, tc := range map[string]struct{ code, pw string }{"unknown": {"O0013NOBODY", "NOBODY1"}, "borrowed password": {second, password}} {
		p := fx.connect(t, srv)
		reply := p.loginAs(tc.code, tc.pw)
		esid, err := oftp.ParseESID(reply)
		want := map[string]int{"unknown": oftp.ReasonUnknownUser, "borrowed password": oftp.ReasonPassword}[name]
		if err != nil || esid.Reason != want {
			t.Fatalf("%s: %q", name, reply)
		}
		<-p.done
	}
	p := fx.connect(t, srv)
	p.loginAs(second, secondPW)
	f := virtualFile("FORGED.A", "1530450103", false, secure.OFTPSuiteAESSHA256, 10)
	f.Originator = partner
	sfid, _ := f.Marshal()
	p.send(sfid)
	if refusal, err := oftp.ParseSFNA(p.expect(oftp.CmdSFNA)); err != nil || refusal.Reason != oftp.FileInvalidOrigin {
		t.Fatalf("forged origin: %+v %v", refusal, err)
	}
	// Nothing is owed to the second partner, so the listener ends the
	// session normally (ESID 00) once it has the turn.
	if e := p.collect(); len(e) != 0 {
		t.Fatalf("EERPs after a refused file: %+v", e)
	}
	if err := <-p.done; err != nil {
		t.Fatal(err)
	}
	// Configuration: codes and folders are each one partner's.
	for name, change := range map[string]func(*oftprecv.Config){
		"duplicate code":   func(c *oftprecv.Config) { c.Partners[1].Code = partner },
		"shared folder":    func(c *oftprecv.Config) { c.Partners[1].Directory = "/inbound" },
		"nested folder":    func(c *oftprecv.Config) { c.Partners[1].Directory = "/inbound/b" },
		"top-level mixed":  func(c *oftprecv.Config) { c.PartnerCode = partner },
		"the station code": func(c *oftprecv.Config) { c.Partners[1].Code = station },
	} {
		bad := cfg
		bad.Partners = append([]oftprecv.Partner(nil), cfg.Partners...)
		change(&bad)
		if _, err := oftprecv.New(ctx, fx.service, fx.writerScope, bad); err != oftprecv.ErrConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A partner acting as a clearing centre routes a file from another
// originating station: it is accepted when that originator is listed for
// the partner, recorded as routed, and its EERP is addressed to the
// originator and handed to the partner; other originators are refused.
func TestOFTPReceiveRoutedThroughAClearingCentre(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 1<<20)
	const origin = "O0013ORIGIN"
	cfg := fx.cfg
	cfg.RoutedOriginators = []string{origin}
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := fx.connect(t, srv)
	p.login(password)
	content := bytes.Repeat([]byte("DESADV;ROUTED;4711\r\n"), 50)
	f := virtualFile("ROUTED.DAT", "1530450201", false, secure.OFTPSuiteAESSHA256, len(content))
	f.Originator = origin
	if a := p.transmit(f, content, int64(len(content))); a[0] != oftp.CmdEFPA {
		t.Fatalf("routed file: %q", a)
	}
	stranger := virtualFile("STRANGER.DAT", "1530450202", false, secure.OFTPSuiteAESSHA256, 10)
	stranger.Originator = "O0013STRANGER"
	sfid, _ := stranger.Marshal()
	p.send(sfid)
	if refusal, err := oftp.ParseSFNA(p.expect(oftp.CmdSFNA)); err != nil || refusal.Reason != oftp.FileInvalidOrigin {
		t.Fatalf("unlisted originator: %+v %v", refusal, err)
	}
	eerps := p.collect()
	p.release()
	if len(eerps) != 1 || eerps[0].Destination != origin || eerps[0].Originator != station || eerps[0].Dataset != "ROUTED.DAT" {
		t.Fatalf("EERPs: %+v", eerps)
	}
	b := store.OFTPInboundBinding{Originator: origin, Destination: station, Dataset: "ROUTED.DAT", Date: "20261204", Time: "1530450201"}
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := x.OFTPInbound(ctx, b.Key())
	x.Tx.Rollback(ctx)
	if err != nil || !rec.Binding.Routed || rec.Binding.PartnerCode != partner || rec.Binding.Originator != origin || !bytes.Equal(fx.stored(t, b.Key()), content) {
		t.Fatalf("routed record %+v %v", rec, err)
	}
	for name, change := range map[string]func(*oftprecv.Config){
		"the partner itself": func(c *oftprecv.Config) { c.RoutedOriginators = []string{partner} },
		"this station":       func(c *oftprecv.Config) { c.RoutedOriginators = []string{station} },
		"twice":              func(c *oftprecv.Config) { c.RoutedOriginators = []string{origin, origin} },
		"not a code":         func(c *oftprecv.Config) { c.RoutedOriginators = []string{"bad code"} },
	} {
		bad := cfg
		change(&bad)
		if _, err := oftprecv.New(ctx, fx.service, fx.writerScope, bad); err != oftprecv.ErrConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
}
