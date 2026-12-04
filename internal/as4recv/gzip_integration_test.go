//go:build integration

package as4recv_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestAS4ReceiveUnpacksGzipPayloads drives the receive handler with
// AS4-compressed messages: the signature covers the gzip bytes, custody
// keeps what they unpack to. A parcel that unwraps past the file limit, a
// damaged or doubled gzip member, bytes after the member and a part type
// that disagrees with the signed CompressionType are DecompressionFailure
// (EBMS:0303); gzip bytes changed after signing are a forgery (EBMS:0101).
// Nothing refused leaves an object or a record behind.
func TestAS4ReceiveUnpacksGzipPayloads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	const limit = 64 << 10
	fx := newReceiveFixture(t, ctx, limit)
	partner := newIdentity(t, fx.dir, "partner")
	cfg := fx.cfg
	cfg.SenderCert, cfg.SenderPin = partner.certPath, partner.pin
	handler, err := as4recv.New(ctx, fx.service, fx.writerScope, cfg)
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
	compressed := func(id string, wire []byte) sent {
		return message(t, partner, id, wire, func(m *secure.AS4UserMessage) { m.Compression = secure.AS4Gzip })
	}
	key := func(s sent) string { return fx.key(s.m.From.ID, s.m.To.ID, s.m.MessageID) }
	receiptCert, _ := fx.receipt.read(t)
	refused := func(what, code string, s sent) {
		t.Helper()
		status, body := post(s)
		if status != http.StatusOK || !bytes.Contains(body, []byte(`errorCode="`+code+`"`)) || bytes.Contains(body, []byte("Receipt")) {
			t.Fatalf("%s: want %s, got %d %.300s", what, code, status, body)
		}
		if m, r := fx.counts(t, key(s)); m != 0 || r != 0 || fx.staged(key(s)) {
			t.Fatalf("%s left %d messages, %d receipts, staged=%v", what, m, r, fx.staged(key(s)))
		}
	}

	// 1. A compressed CSV: the receipt verifies against the signed gzip
	// bytes, custody holds the unpacked CSV, and the record binds both
	// digests.
	original := bytes.Repeat([]byte("id,amount,currency\r\n1,10.00,EUR\r\n"), 1900) // 62,700 bytes
	wire := gzipped(t, original)
	if len(wire) > len(original)/20 {
		t.Fatalf("test payload did not compress: %d", len(wire))
	}
	first := compressed("m-gzip@freightctl.invalid", wire)
	if !bytes.Contains(first.body, []byte("Content-Type: application/gzip\r\n")) || !bytes.Contains(first.prepared.Envelope, []byte(`<eb:Property name="CompressionType">application/gzip</eb:Property>`)) {
		t.Fatal("the test sender did not describe compression")
	}
	status, body := post(first)
	if status != http.StatusOK {
		t.Fatalf("accept: %d %s", status, body)
	}
	if _, err = secure.VerifyAS4Receipt(body, first.m, first.prepared, receiptCert, fx.receipt.pin, time.Now()); err != nil {
		t.Fatalf("receipt: %v %.300s", err, body)
	}
	if got := fx.stored(t, key(first)); !bytes.Equal(got, original) {
		t.Fatalf("stored %d bytes, want the %d unpacked bytes", len(got), len(original))
	}
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	record, err := x.AS4Inbound(ctx, key(first))
	x.Tx.Rollback(ctx)
	if err != nil || record.Binding.Profile != store.AS4ReceiveGzipProfile || record.Binding.Compression != secure.AS4Gzip ||
		record.Binding.PayloadSHA256 != secure.Digest(wire) || record.Binding.StoredSHA256 != secure.Digest(original) ||
		record.File.SHA256 != secure.Digest(original) || record.File.Size != int64(len(original)) {
		t.Fatalf("record %+v %v", record, err)
	}

	// 2. The identical resend is acknowledged again; nothing else changes.
	status, body = post(first)
	if _, err = secure.VerifyAS4Receipt(body, first.m, first.prepared, receiptCert, fx.receipt.pin, time.Now()); status != http.StatusOK || err != nil {
		t.Fatalf("resend: %d %v", status, err)
	}
	if m, r := fx.counts(t, key(first)); m != 1 || r != 2 {
		t.Fatalf("after resend: %d messages %d receipts", m, r)
	}

	// 3. The limit applies to what custody keeps: exactly the limit fits,
	// one byte more is refused, and so is a 32 KiB parcel that unwraps to
	// 16 MiB of zeros.
	exact := bytes.Repeat([]byte("x"), limit)
	status, body = post(compressed("m-exact@freightctl.invalid", gzipped(t, exact)))
	if status != http.StatusOK || !bytes.Contains(body, []byte("Receipt")) {
		t.Fatalf("payload of exactly the limit: %d %.300s", status, body)
	}
	refused("one byte over the limit", "EBMS:0303", compressed("m-over@freightctl.invalid", gzipped(t, append(exact, 'x'))))
	bomb := gzipped(t, make([]byte, 16<<20))
	if len(bomb) > 40<<10 {
		t.Fatalf("bomb is %d bytes", len(bomb))
	}
	refused("gzip bomb", "EBMS:0303", compressed("m-bomb@freightctl.invalid", bomb))

	// 4. Signed bytes that are not one well-formed gzip member.
	small := gzipped(t, []byte("id,amount\n1,10\n"))
	badCRC := bytes.Clone(small)
	badCRC[len(badCRC)-8] ^= 0xff
	for name, wire := range map[string][]byte{
		"not gzip":          []byte("id,amount\n1,10\n"),
		"truncated member":  small[:len(small)-4],
		"damaged checksum":  badCRC,
		"bytes after":       append(bytes.Clone(small), "trailer"...),
		"two members":       append(bytes.Clone(small), small...),
		"empty member only": gzipped(t, nil)[:10],
	} {
		refused(name, "EBMS:0303", compressed("m-"+strings.ReplaceAll(name, " ", "-")+"@freightctl.invalid", wire))
	}

	// 5. Gzip bytes changed after signing are a forgery, not a damaged
	// parcel: the signed digest decides before the unpacking does.
	tampered := compressed("m-tampered@freightctl.invalid", wire)
	at := bytes.Index(tampered.body, wire) + len(wire)/2
	tampered.body[at] ^= 0x01
	refused("changed gzip bytes", "EBMS:0101", tampered)

	// 6. The part's type and the signed CompressionType must agree.
	mislabelled := compressed("m-mislabelled@freightctl.invalid", small)
	mislabelled.body = bytes.Replace(mislabelled.body, []byte("Content-Type: application/gzip\r\n"), []byte("Content-Type: application/octet-stream\r\n"), 1)
	refused("compressed payload in an octet-stream part", "EBMS:0303", mislabelled)
	undeclared := message(t, partner, "m-undeclared@freightctl.invalid", small, nil)
	undeclared.body = bytes.Replace(undeclared.body, []byte("Content-Type: application/octet-stream\r\n"), []byte("Content-Type: application/gzip\r\n"), 1)
	refused("gzip part without CompressionType", "EBMS:0303", undeclared)

	// 7. Uncompressed messages are unchanged: kept exactly as sent.
	plain := message(t, partner, "m-plain@freightctl.invalid", small, nil)
	if status, body = post(plain); status != http.StatusOK || !bytes.Equal(fx.stored(t, key(plain)), small) {
		t.Fatalf("plain message: %d %.300s", status, body)
	}
}
