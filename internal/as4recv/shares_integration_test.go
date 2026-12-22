//go:build integration

package as4recv_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission/admissiontest"
	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// AS4 messages that stop half way take only their own address's share. One
// more from there is told to come back; a message from elsewhere gets its
// receipt meanwhile; and so do the slow ones when they go on.
func TestSlowAS4SendersTakeOnlyTheirShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newReceiveFixture(t, ctx, 4<<20)
	partner := newIdentity(t, fx.dir, "partner")
	cfg := fx.cfg
	cfg.SenderCert, cfg.SenderPin, cfg.MaxConcurrent = partner.certPath, partner.pin, 16
	handler, err := as4recv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	listener := admissiontest.Listen(t)
	server := httptest.NewUnstartedServer(handler)
	server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	receiptCert, _ := fx.receipt.read(t)
	type answer struct {
		code  int
		retry string
		body  []byte
		err   error
	}
	send := func(at string, s sent, body io.Reader) answer {
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+at+as4recv.ReceivePath, body)
		r.ContentLength = int64(len(s.body))
		r.Header.Set("Content-Type", s.contentType)
		resp, err := server.Client().Do(r)
		if err != nil {
			return answer{err: err}
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		return answer{resp.StatusCode, resp.Header.Get("Retry-After"), got, err}
	}
	receipt := func(who string, s sent, a answer) {
		t.Helper()
		if a.err != nil || a.code != http.StatusOK {
			t.Fatalf("%s: %d %v %.200s", who, a.code, a.err, a.body)
		}
		if _, err := secure.VerifyAS4Receipt(a.body, s.m, s.prepared, receiptCert, fx.receipt.pin, time.Now()); err != nil {
			t.Fatalf("%s: receipt %v", who, err)
		}
	}
	first, second := listener.First.Addr().String(), listener.Second.Addr().String()
	payload := bytes.Repeat([]byte("1,10\r\n"), 100_000)

	const share = 16 / 4
	type slow struct {
		sent
		more *io.PipeWriter
		done chan answer
	}
	var slows []slow
	for i := range share {
		s := message(t, partner, "m-slow-"+strconv.Itoa(i)+"@freightctl.invalid", payload, nil)
		reader, writer := io.Pipe()
		x := slow{s, writer, make(chan answer, 1)}
		go func() { x.done <- send(first, s, reader) }()
		if _, err := writer.Write(s.body[:len(s.body)/2]); err != nil { // returns when all of it has been taken
			t.Fatal(err)
		}
		slows = append(slows, x)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s := message(t, partner, "m-one-more-"+secure.NewID()+"@freightctl.invalid", []byte("small"), nil)
		if a := send(first, s, bytes.NewReader(s.body)); a.code == http.StatusServiceUnavailable && a.retry != "" {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("one address holds more than its share: %d %.200s", a.code, a.body)
		}
	}
	for i := range 3 {
		s := message(t, partner, "m-elsewhere-"+strconv.Itoa(i)+"@freightctl.invalid", []byte("id,amount\r\n1,10\r\n"), nil)
		receipt("a message from elsewhere", s, send(second, s, bytes.NewReader(s.body)))
	}
	for i, x := range slows {
		if _, err := x.more.Write(x.body[len(x.body)/2:]); err != nil {
			t.Fatal(err)
		}
		x.more.Close()
		receipt("slow message "+strconv.Itoa(i), x.sent, <-x.done)
		if got := fx.stored(t, fx.key(x.m.From.ID, x.m.To.ID, x.m.MessageID)); !bytes.Equal(got, payload) {
			t.Fatal("a slow message's payload differs:", len(got))
		}
	}
}
