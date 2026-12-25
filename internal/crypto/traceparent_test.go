package crypto

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

const fixtureTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestTraceparentOnlyExactVersionZeroShapeIsSent(t *testing.T) {
	for _, h := range []string{fixtureTraceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"} {
		if !validTraceparent(h) || TraceparentFrom(WithTraceparent(egresstest.Here(context.Background()), h)) != h {
			t.Fatalf("valid %q refused", h)
		}
	}
	for _, h := range []string{
		"",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",   // future version: we only originate 00
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",   // uppercase
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",   // zero trace
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",   // zero span
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-ff",   // unknown flags
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",  // trailing data
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7\r\nX", // header injection
		"00_4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7_01",
	} {
		if validTraceparent(h) || TraceparentFrom(WithTraceparent(egresstest.Here(context.Background()), h)) != "" {
			t.Fatalf("invalid %q accepted", h)
		}
	}
}

// Each outbound HTTP builder inside the boundary sends the context's
// traceparent exactly once, and nothing when there is none.
func TestOutboundHTTPCarriesTraceparentToRealTLSReceivers(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if len(r.Header.Values("traceparent")) > 1 {
			t.Error("traceparent sent more than once")
		}
		seen = append(seen, r.Method+" "+r.Header.Get("traceparent"))
	}
	take := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}
	traced := WithTraceparent(egresstest.Here(t.Context()), fixtureTraceparent)

	// HTTPS source reads (WebDAV collection).
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Write([]byte("x"))
	}))
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, ctx := range []context.Context{traced, egresstest.Here(t.Context()), context.WithValue(egresstest.Here(t.Context()), traceparentKey{}, "00-bad\r\nInjected: 1")} {
		response, err := client.Get(ctx, "/remote/source.dat")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	if got := take(); len(got) != 3 || got[0] != "GET "+fixtureTraceparent || got[1] != "GET " || got[2] != "GET " {
		t.Fatalf("HTTPS read traceparent: %q", got)
	}

	// WebDAV delivery: the stage write and its read-back share the attempt's trace.
	data := []byte("traced delivery bytes")
	files := map[string][]byte{}
	dd, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case "PUT":
			body, _ := io.ReadAll(r.Body)
			files[r.URL.Path] = body
			w.WriteHeader(201)
		case "GET":
			body, ok := files[r.URL.Path]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("ETag", `"traced"`)
			w.Write(body)
		default:
			w.WriteHeader(405)
		}
	}))
	writer, err := NewDAVDeliveryClient(egresstest.Here(t.Context()), dd, "/stage/in.partial", "/inbox/in.dat", int64(len(data)), Digest(data), func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err = writer.PutStage(traced, davDeliveryFile(t, data)); err != nil {
		t.Fatal(err)
	}
	if err = writer.VerifyStage(traced); err != nil {
		t.Fatal(err)
	}
	got := take()
	if len(got) < 2 {
		t.Fatalf("WebDAV delivery made %d requests", len(got))
	}
	for _, g := range got {
		if !strings.HasSuffix(g, " "+fixtureTraceparent) {
			t.Fatalf("WebDAV delivery traceparent: %q", got)
		}
	}

	// AS2 asynchronous receipt callback.
	peer := httpsAS2ReceiptPeer(t, record)
	post, err := NewAS2ReceiptPost(peer)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("bounded callback fixture")
	req := AS2ReceiptRequest{From: "freightctl-receiver", To: "stock-sender", MessageID: "<11111111-1111-4111-8111-111111111111@freightctl.invalid>",
		Date: time.Now().UTC().Format(http.TimeFormat), ContentType: "multipart/signed; boundary=fixture", SHA256: Digest(body), Size: int64(len(body))}
	if err = post.Post(traced, req, body, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got = take(); len(got) != 1 || got[0] != "POST "+fixtureTraceparent {
		t.Fatalf("AS2 receipt traceparent: %q", got)
	}
}

func httpsAS2ReceiptPeer(t *testing.T, record func(*http.Request)) AS2ReceiptDestination {
	t.Helper()
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	peer.Config.TLSConfig = TLSConfig()
	peer.StartTLS()
	t.Cleanup(peer.Close)
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, trust, 0o600); err != nil {
		t.Fatal(err)
	}
	return AS2ReceiptDestination{URL: peer.URL + "/as2/HttpReceiver", Address: peer.Listener.Addr().String(), ServerName: "127.0.0.1", CARef: ca, CASHA256: Digest(trust)}
}
