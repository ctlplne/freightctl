//go:build integration && oftppeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/oftprecv"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestOFTP2DeliveryResumesACutFileWhereTheReceiverHoldsIt: freightctl's
// delivery engine sends a 2 MiB file over OFTP2 to freightctl's own
// receiver, both offering restart (SSIDREST Y). A proxy cuts the first
// session after 256 KiB; the delivery is ambiguous with how far it got.
// Reconciliation calls again: the sender asks to restart where it got to,
// the receiver answers with the whole blocks it synced, the sender skips
// them, and the receiver seals the complete file and hands over its signed
// EERP, which proves the delivery. Both ends are freightctl; no stock
// OFTP2 station offering restart was available (stock mendelson resends
// only as a new transaction).
func TestOFTP2DeliveryResumesACutFileWhereTheReceiverHoldsIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	dir := t.TempDir()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	// Each end is its own tenant with its own custody.
	provision := func(name string) (store.Scope, *custody.Service) {
		t.Helper()
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		tokenFile := filepath.Join(dir, name+".token")
		if err := secure.WriteToken(tokenFile); err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokenFile); err != nil {
			t.Fatal(err)
		}
		token, _ := secure.ReadSecret(tokenFile, 64)
		scope.TokenHash = secure.Digest(token.Bytes)
		token.Close()
		disk, err := custody.Open(filepath.Join(dir, name+"-storage"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { disk.Close() })
		return scope, &custody.Service{DB: db, Disk: disk, MaxFile: 32 << 20, MaxStored: 256 << 20, NamespaceMaxEntries: 100}
	}
	scope, sender := provision("sender")
	private := filepath.Join(dir, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	reference := func(name string, value []byte) string {
		t.Helper()
		ref := filepath.Join(private, name)
		f, err := protectedfs.CreateExclusive(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(value)
		if cerr := f.Close(); err != nil || cerr != nil {
			t.Fatal("reference", err, cerr)
		}
		return ref
	}
	const senderCode, receiverCode, serverName = "O0013000000ACME", "O0013000000RECEIVER", "oftp.receiver.test"

	// The receiver: its own tenant, custody, TLS identity and EERP key.
	receiverScope, receiver := provision("receiver")
	if _, err = receiver.PathCommand(ctx, receiverScope, "mkdir-inbound", store.PathCommand{Operation: "mkdir", Path: "/inbound"}); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "keys")
	os.Mkdir(keys, 0o700)
	s3OpenSSL(t, keys, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN="+serverName,
		"-addext", "subjectAltName=DNS:"+serverName, "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	s3OpenSSL(t, keys, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "1", "-subj", "/CN=receiver-eerp",
		"-addext", "keyUsage=critical,digitalSignature", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "eerp.key", "-outform", "DER", "-out", "eerp.der")
	s3OpenSSL(t, keys, "pkcs8", "-topk8", "-nocrypt", "-in", "eerp.key", "-outform", "DER", "-out", "eerp.p8")
	tlsPEM, _ := os.ReadFile(filepath.Join(keys, "tls.pem"))
	eerpDER, _ := os.ReadFile(filepath.Join(keys, "eerp.der"))
	eerpKey, _ := os.ReadFile(filepath.Join(keys, "eerp.p8"))
	cfg := oftprecv.Config{Schema: 1, StationCode: receiverCode, StationPassword: reference("receiver.password", []byte("PARTNER1\n")),
		PartnerCode: senderCode, PartnerPassword: secure.Digest([]byte("STATION1")), Directory: "/inbound",
		EERPCert: reference("receiver-eerp.der", eerpDER), EERPKey: reference("receiver-eerp.p8", eerpKey), EERPPin: secure.Digest(eerpDER), Restart: true}
	srv, err := oftprecv.New(ctx, receiver, receiverScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewOFTPListener(tcp, filepath.Join(keys, "tls.pem"), filepath.Join(keys, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx, listener)
	t.Cleanup(func() { listener.Close() })
	// A proxy that cuts the first session after 256 KiB from the sender and
	// counts what each later session carries from the sender.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxyLn.Close() })
	var sessions atomic.Int32
	var later atomic.Int64
	go func() {
		for {
			client, err := proxyLn.Accept()
			if err != nil {
				return
			}
			n := sessions.Add(1)
			go func() {
				server, err := net.Dial("tcp", tcp.Addr().String())
				if err != nil {
					client.Close()
					return
				}
				go func() { io.Copy(client, server); client.Close() }()
				if n == 1 {
					io.CopyN(server, client, 256<<10)
					client.Close()
					server.Close()
					return
				}
				m, _ := io.Copy(server, client)
				later.Add(m)
				server.Close()
			}()
		}
	}()

	// The sender's delivery.
	content := bytes.Repeat([]byte("DELFOR;4711;2026-12-04;PART-0815;W52;1200;PCS\r\n"), 2<<20/48)
	file, _, err := sender.Accept(ctx, scope, "restart-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: sender}
	request := &delivery.OFTP2Request{
		Destination: secure.OFTPDestination{Address: proxyLn.Addr().String(), ServerName: serverName, CAFile: reference("receiver-tls.pem", tlsPEM), CASHA256: secure.Digest(tlsPEM)},
		StationCode: senderCode, StationPassword: reference("station.password", []byte("STATION1\n")), PartnerCode: receiverCode,
		EERPCertificate: reference("partner-eerp.der", eerpDER), EERPPin: secure.Digest(eerpDER), Dataset: "DELFOR.CSV", Description: "",
		CipherSuite: secure.OFTPSuiteAESSHA256, ReceiverContract: store.OFTP2ReceiverContract{Schema: 1,
			DocumentSHA256: secure.Digest([]byte("freightctl receiver with restart, test fixture")), Response: "signed-eerp", Duplicates: "virtual-file-identity", Payload: "unstructured-exact-octets"}}
	created, err := engine.Create(ctx, scope, "restart-create", delivery.Request{FileID: file.ID, Filename: "delfor.csv", OFTP2: request})
	if err != nil {
		t.Fatal(err)
	}
	d := created.Delivery
	if _, err = engine.Command(ctx, scope, d.ID, "restart-approve", "approve", d.DefinitionHash, d.Revision); err != nil {
		t.Fatal(err)
	}
	worked, err := engine.Work(ctx, scope, d.ID)
	var first struct {
		Code string `json:"code"`
		Sent int64  `json:"octets_sent"`
	}
	if err != nil || worked.State != "ambiguous" || json.Unmarshal(worked.Observation, &first) != nil || first.Code != "oftp2_response_missing" || first.Sent < 64<<10 || first.Sent >= int64(len(content)) {
		t.Fatalf("cut attempt: %+v %v", worked, err)
	}
	held := 0
	entries, _ := os.ReadDir(filepath.Join(dir, "receiver-storage"))
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".oftp-restart" {
			held++
		}
	}
	if held != 1 {
		t.Fatal("the receiver kept no partial of the cut file")
	}
	settled, err := engine.Reconcile(ctx, scope, d.ID)
	if err != nil || settled.State != "succeeded" {
		t.Fatalf("resumed attempt: %+v %v", settled, err)
	}
	var receipt map[string]any
	json.Unmarshal(settled.Observation, &receipt)
	if receipt["file_hash"] != secure.Digest(content) || receipt["sha256"] != secure.Digest(content) {
		t.Fatalf("receipt: %s", settled.Observation)
	}
	// The receiver holds exactly the file; its partial is gone.
	key := store.OFTPInboundBinding{Originator: senderCode, Destination: receiverCode, Dataset: "DELFOR.CSV"}
	var def struct {
		OFTP2 struct {
			Date string `json:"date"`
			Time string `json:"time"`
		} `json:"oftp2"`
	}
	json.Unmarshal(d.Definition, &def)
	key.Date, key.Time = def.OFTP2.Date, def.OFTP2.Time
	_, stored, err := receiver.Download(ctx, receiverScope, store.OFTPInboundFileID(receiverScope, key.Key()))
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	var got bytes.Buffer
	got.ReadFrom(stored)
	if !bytes.Equal(got.Bytes(), content) {
		t.Fatalf("receiver holds %d octets, want %d", got.Len(), len(content))
	}
	entries, _ = os.ReadDir(filepath.Join(dir, "receiver-storage"))
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".oftp-restart" {
			t.Fatal("the receiver's partial survived")
		}
	}
	// The resumed session carried the rest, not the whole file again.
	if sessions.Load() != 2 || later.Load() >= int64(len(content))-(64<<10) {
		t.Fatalf("%d sessions; the resumed one carried %d octets of a %d-octet file", sessions.Load(), later.Load(), len(content))
	}
	t.Logf("cut after %d octets of %d; the resumed session carried %d octets (TLS included); proven by the signed EERP", first.Sent, len(content), later.Load())
}
