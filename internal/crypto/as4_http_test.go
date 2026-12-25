package crypto

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

func TestAS4BodyServesFramingPayloadAndClosingAtEveryOffset(t *testing.T) {
	before, payload, after := []byte("BEFORE-"), []byte("0123456789abcdef"), []byte("-AFTER")
	want := append(append(append([]byte(nil), before...), payload...), after...)
	body := &as4Body{before: before, after: after, payload: bytes.NewReader(payload), size: int64(len(payload))}
	for chunk := 1; chunk <= len(want)+2; chunk++ {
		got, err := io.ReadAll(io.NewSectionReader(body, 0, int64(len(want))))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("whole read: %q %v", got, err)
		}
		for off := 0; off < len(want); off++ {
			p := make([]byte, chunk)
			n, err := body.ReadAt(p, int64(off))
			end := min(off+chunk, len(want))
			if n != end-off || !bytes.Equal(p[:n], want[off:end]) || (end == len(want)) != (err == io.EOF) || (err != nil && err != io.EOF) {
				t.Fatalf("chunk %d offset %d: %q %v", chunk, off, p[:n], err)
			}
		}
	}
	// A payload shorter than promised is an error at the first read that
	// reaches the gap, never silent padding and never a read that returns
	// nothing forever (which would hold the connection open).
	short := &as4Body{before: before, after: after, payload: bytes.NewReader(payload[:4]), size: int64(len(payload))}
	readAt := func(p []byte, off int64) (int, error) {
		type result struct {
			n   int
			err error
		}
		done := make(chan result, 1)
		go func() { n, err := short.ReadAt(p, off); done <- result{n, err} }()
		select {
		case r := <-done:
			return r.n, r.err
		case <-time.After(5 * time.Second):
			t.Fatal("a read of a short payload never returned")
			return 0, nil
		}
	}
	if n, err := readAt(make([]byte, len(want)), 0); err != io.ErrUnexpectedEOF || n >= len(want) {
		t.Fatal("a short payload was not refused at once:", n, err)
	}
	if n, err := readAt(make([]byte, 8), int64(len(before)+4)); err != io.ErrUnexpectedEOF || n != 0 {
		t.Fatal("a read past the short payload's end was not refused:", n, err)
	}
}

type as4Peer struct {
	receiver as4Identity
	sender   *as4Identity
	answer   func(w http.ResponseWriter, envelope []byte, payload []byte, refs []AS4Reference, m AS4UserMessage)
	requests atomic.Int32
	last     atomic.Value
}

func (p *as4Peer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.requests.Add(1)
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/related" || params["type"] != "application/soap+xml" {
		http.Error(w, "type", http.StatusBadRequest)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	p.last.Store(raw)
	reader := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
	soap, err := reader.NextRawPart()
	if err != nil {
		http.Error(w, "soap", http.StatusBadRequest)
		return
	}
	envelope, _ := io.ReadAll(soap)
	attachment, err := reader.NextRawPart()
	if err != nil || attachment.Header.Get("Content-Type") != "application/octet-stream" {
		http.Error(w, "attachment", http.StatusBadRequest)
		return
	}
	payload, _ := io.ReadAll(attachment)
	cid := "cid:" + strings.Trim(attachment.Header.Get("Content-ID"), "<>")
	_, refs, err := verifyAS4Signature(envelope, as4PeerKey(p.sender.cert), map[string]string{cid: as4Digest(payload)})
	if err != nil {
		http.Error(w, "signature", http.StatusBadRequest)
		return
	}
	p.answer(w, envelope, payload, refs, AS4UserMessage{})
}

func as4WriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// as4HTTPFixture starts a TLS AS4 peer behind a pinned CA and writes the
// sender's and receiver's references.
func as4HTTPFixture(t *testing.T, peer *as4Peer) (AS4Destination, AS4Keys, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "as4.partner.test"}, DNSNames: []string{"as4.partner.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(peer)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	private := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	d := AS4Destination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "as4.partner.test", Path: "/holodeckb2b/as4", CAFile: filepath.Join(private, "ca.pem"), CASHA256: Digest(ca)}
	k := AS4Keys{SignerKey: filepath.Join(private, "sender.p8"), SignerCertificate: filepath.Join(private, "sender.der"), SignerPin: peer.sender.pin,
		ReceiverCertificate: filepath.Join(private, "receiver.der"), ReceiverPin: peer.receiver.pin}
	for path, data := range map[string][]byte{d.CAFile: ca, k.SignerKey: peer.sender.pkcs8, k.SignerCertificate: peer.sender.cert, k.ReceiverCertificate: peer.receiver.cert} {
		as4WriteFile(t, path, data)
	}
	return d, k, private
}

func TestAS4PostSendsTheSignedMessageAndVerifiesTheReceipt(t *testing.T) {
	sender, receiver := newAS4Identity(t, "sender"), newAS4Identity(t, "receiver")
	payload := bytes.Repeat([]byte("id,amount\r\n1,10\n"), 4096)
	m := testAS4Message(payload)
	signedReceipt := func(signer as4Identity, refTo string) func(http.ResponseWriter, []byte, []byte, []AS4Reference, AS4UserMessage) {
		return func(w http.ResponseWriter, _ []byte, _ []byte, refs []AS4Reference, _ AS4UserMessage) {
			r, err := SignAS4Receipt("r-1@freightctl.invalid", "2026-12-04T12:00:01.000Z", refTo, refs, signer.cert, signer.pkcs8, signer.pin, as4TestNow)
			if err != nil {
				panic(err)
			}
			w.Header().Set("Content-Type", "application/soap+xml; charset=UTF-8")
			_, _ = w.Write(r)
		}
	}
	peer := &as4Peer{receiver: receiver, sender: &sender, answer: signedReceipt(receiver, m.MessageID)}
	d, k, private := as4HTTPFixture(t, peer)
	source := bytes.NewReader(payload)
	ok := func() error { return nil }
	send, err := NewAS4Send(d, k, m, source, ok, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := send.Post(egresstest.Here(context.Background()))
	if err != nil || receipt.RefToMessageID != m.MessageID || !as4SameReferences(receipt.References, send.Prepared().References) {
		t.Fatalf("receipt %+v %v", receipt, err)
	}
	first := peer.last.Load().([]byte)
	if _, err = send.Post(egresstest.Here(context.Background())); !errors.Is(err, ErrAS4HTTPS) || peer.requests.Load() != 1 {
		t.Fatal("one AS4Send posted twice")
	}
	// A resend of the same message is byte-identical.
	again, err := NewAS4Send(d, k, m, source, ok, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = again.Post(egresstest.Here(context.Background())); err != nil || !bytes.Equal(peer.last.Load().([]byte), first) {
		t.Fatalf("resend differs: %v", err)
	}

	for name, answer := range map[string]func(http.ResponseWriter, []byte, []byte, []AS4Reference, AS4UserMessage){
		"other signer":  signedReceipt(sender, m.MessageID),
		"other message": signedReceipt(receiver, "m-0002@freightctl.invalid"),
		"plain text": func(w http.ResponseWriter, _ []byte, _ []byte, _ []AS4Reference, _ AS4UserMessage) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("OK"))
		},
	} {
		peer.answer = answer
		s, err := NewAS4Send(d, k, m, source, ok, as4TestNow)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Post(egresstest.Here(context.Background())); !errors.Is(err, ErrAS4Receipt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	peer.answer = func(w http.ResponseWriter, _ []byte, _ []byte, _ []AS4Reference, _ AS4UserMessage) {
		w.Header().Set("Content-Type", "application/soap+xml")
		_, _ = w.Write([]byte(`<S12:Envelope xmlns:S12="` + as4SOAP + `" xmlns:eb="` + as4EB + `"><S12:Header><eb:Messaging><eb:SignalMessage><eb:MessageInfo><eb:Timestamp>2026-12-04T12:00:01.000Z</eb:Timestamp><eb:MessageId>e@x</eb:MessageId><eb:RefToMessageId>` + m.MessageID + `</eb:RefToMessageId></eb:MessageInfo><eb:Error errorCode="EBMS:0004" severity="failure" refToMessageInError="` + m.MessageID + `"/></eb:SignalMessage></eb:Messaging></S12:Header><S12:Body/></S12:Envelope>`))
	}
	s, _ := NewAS4Send(d, k, m, source, ok, as4TestNow)
	var signal *AS4ErrorSignal
	if _, err = s.Post(egresstest.Here(context.Background())); !errors.As(err, &signal) {
		t.Fatalf("error signal: %v", err)
	}
	peer.answer = func(w http.ResponseWriter, _ []byte, _ []byte, _ []AS4Reference, _ AS4UserMessage) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}
	s, _ = NewAS4Send(d, k, m, source, ok, as4TestNow)
	if _, err = s.Post(egresstest.Here(context.Background())); !errors.Is(err, ErrAS4HTTPS) {
		t.Fatalf("cut connection: %v", err)
	}
	// Authority lost before the send: nothing leaves.
	before := peer.requests.Load()
	denied := errors.New("authority revoked")
	s, _ = NewAS4Send(d, k, m, source, func() error { return denied }, as4TestNow)
	if _, err = s.Post(egresstest.Here(context.Background())); !errors.Is(err, denied) || peer.requests.Load() != before {
		t.Fatalf("revoked authority: %v", err)
	}

	// Changed references are refused before anything is signed or sent.
	other := newAS4Identity(t, "other")
	for name, change := range map[string]func(){
		"signer certificate":   func() { as4WriteFile(t, k.SignerCertificate, other.cert) },
		"receiver certificate": func() { as4WriteFile(t, k.ReceiverCertificate, other.cert) },
		"signer key":           func() { as4WriteFile(t, k.SignerKey, other.pkcs8) },
		"missing key":          func() { os.Remove(k.SignerKey) },
		"symlinked key":        func() { os.Remove(k.SignerKey); _ = os.Symlink(filepath.Join(private, "sender.der"), k.SignerKey) },
	} {
		change()
		if _, err := NewAS4Send(d, k, m, source, ok, as4TestNow); !errors.Is(err, ErrAS4Trust) {
			t.Errorf("%s: %v", name, err)
		}
		os.Remove(k.SignerKey)
		for path, data := range map[string][]byte{k.SignerKey: sender.pkcs8, k.SignerCertificate: sender.cert, k.ReceiverCertificate: receiver.cert} {
			as4WriteFile(t, path, data)
		}
	}
	if _, err := NewAS4Send(d, k, m, source, ok, as4TestNow.Add(48*time.Hour)); !errors.Is(err, ErrAS4Trust) {
		t.Fatalf("expired certificates: %v", err)
	}
}

func as4PeerKey(der []byte) *rsa.PublicKey {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	key, _ := cert.PublicKey.(*rsa.PublicKey)
	return key
}

// throttled serves a slow receiver: it reads the request body at a bounded
// rate, so the upload takes several idle intervals while bytes keep moving.
type throttled struct {
	answer func(w http.ResponseWriter, body []byte)
	rate   int
}

func (h throttled) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body bytes.Buffer
	chunk := make([]byte, h.rate/20)
	for {
		n, err := io.ReadFull(r.Body, chunk)
		body.Write(chunk[:n])
		if err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	h.answer(w, body.Bytes())
}

// A slow but moving upload is not a stalled peer: the idle bound on reads
// must not cut a request whose body is still being accepted. A peer that
// stops reading, or stops answering after the request, still fails.
func TestPinnedHTTPSUploadOutlivesTheIdleBoundWhileBytesMove(t *testing.T) {
	if httpsIdleTimeout != time.Minute {
		t.Error("a partner has a minute to answer, not", httpsIdleTimeout)
	}
	previous := httpsIdleTimeout
	httpsIdleTimeout = time.Second
	t.Cleanup(func() { httpsIdleTimeout = previous })
	payload := bytes.Repeat([]byte("x"), 8<<20)
	var elapsed time.Duration
	upload := func(h http.Handler) error {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "slow.partner.test"}, DNSNames: []string{"slow.partner.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(h)
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		server.StartTLS()
		defer server.Close()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		caFile := filepath.Join(t.TempDir(), "ca.pem")
		as4WriteFile(t, caFile, ca)
		transport, err := newAS2Transport(strings.TrimPrefix(server.URL, "https://"), "slow.partner.test", caFile, Digest(ca))
		if err != nil {
			t.Fatal(err)
		}
		defer transport.CloseIdleConnections()
		req, _ := http.NewRequestWithContext(egresstest.Here(t.Context()), http.MethodPost, server.URL+"/as4", bytes.NewReader(payload))
		req.Host = "slow.partner.test"
		start := time.Now()
		defer func() { elapsed = time.Since(start) }()
		response, err := transport.RoundTrip(req)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		got, err := io.ReadAll(response.Body)
		if err == nil && string(got) != Digest(payload) {
			err = errors.New("answer differs")
		}
		return err
	}
	answer := func(w http.ResponseWriter, body []byte) { _, _ = w.Write([]byte(Digest(body))) }
	// About four seconds of upload at 2 MiB/s: four idle intervals.
	if err := upload(throttled{answer: answer, rate: 2 << 20}); err != nil || elapsed < 2*httpsIdleTimeout {
		t.Fatal("a moving upload was cut by the idle bound:", err, elapsed)
	}
	// The receiver takes the whole body, then never answers.
	silent := throttled{answer: func(http.ResponseWriter, []byte) { time.Sleep(8 * time.Second) }, rate: 64 << 20}
	if err := upload(silent); err == nil || elapsed > 3*httpsIdleTimeout {
		t.Fatal("a silent receiver was waited for beyond the bound:", err, elapsed)
	}
}

// A large AS4 body rechecks authority before the first byte, at least every
// MiB, and before releasing its last bytes; losing authority stops the
// stream at the next check without releasing the bytes of that read.
func TestGuardedSourceChecksAuthorityPerMiBAndAtTheEnd(t *testing.T) {
	data := bytes.Repeat([]byte("y"), 4<<20+5)
	var checks atomic.Int64
	at := []int64{}
	source := &guardedDeliverySource{ctx: egresstest.Here(t.Context()), every: 1 << 20, source: io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))}
	source.check = func() error { checks.Add(1); at = append(at, source.read.Load()); return nil }
	got, err := io.ReadAll(source)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	// Before byte 0, then before the first read that starts a MiB after the
	// last check (so never more than one 32 KiB read past it), and once more
	// before the last bytes are released.
	if at[0] != 0 || at[len(at)-1] < int64(len(data))-32<<10 || len(at) > 8 {
		t.Fatalf("checks at %v", at)
	}
	for i := 1; i < len(at); i++ {
		if at[i]-at[i-1] > 1<<20+32<<10 {
			t.Fatalf("checks at %v", at)
		}
	}
	denied := errors.New("lease lost")
	var calls atomic.Int64
	lost := &guardedDeliverySource{ctx: egresstest.Here(t.Context()), every: 1 << 20, source: io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data))), check: func() error {
		if calls.Add(1) > 2 {
			return denied
		}
		return nil
	}}
	got, err = io.ReadAll(lost)
	if !errors.Is(err, denied) || len(got) < 2<<20 || len(got) > 2*(1<<20+32<<10) || lost.read.Load() != int64(len(got)) {
		t.Fatalf("after losing authority: %d bytes, %v", len(got), err)
	}
	// The final read is checked after it, so its bytes are never released
	// when authority is lost during it.
	small := []byte("tail")
	var n atomic.Int64
	last := &guardedDeliverySource{ctx: egresstest.Here(t.Context()), every: 1 << 20, source: io.NewSectionReader(bytes.NewReader(small), 0, 4), check: func() error {
		if n.Add(1) == 2 {
			return denied
		}
		return nil
	}}
	buf := make([]byte, 8)
	if k, err := last.Read(buf); k != 0 || !errors.Is(err, denied) || !bytes.Equal(buf[:4], make([]byte, 4)) {
		t.Fatalf("final read released bytes: %d %v", k, err)
	}
}
