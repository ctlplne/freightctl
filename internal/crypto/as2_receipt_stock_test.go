package crypto

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

func TestStockAS2ReceiptRouteUsesExactPinnedPath(t *testing.T) {
	seen := make(chan string, 1)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Method != http.MethodPost ||
			r.Header.Get("AS2-From") != "freightctl-receiver" || r.Header.Get("AS2-To") != "stock-sender" {
			t.Error("callback reached the stock route without the expected TLS and AS2 identity")
		}
		seen <- r.URL.RequestURI()
		w.WriteHeader(http.StatusNoContent)
	}))
	peer.Config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	peer.StartTLS()
	defer peer.Close()

	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})
	ca := filepath.Join(t.TempDir(), "stock-ca.pem")
	if err := os.WriteFile(ca, trust, 0600); err != nil {
		t.Fatal(err)
	}
	const stockPath = "/as2/HttpReceiver"
	url := peer.URL + stockPath
	destination := AS2ReceiptDestination{URL: url, Address: peer.Listener.Addr().String(),
		ServerName: "127.0.0.1", CARef: ca, CASHA256: Digest(trust)}
	if !destination.Valid() {
		t.Fatal("stock callback route was refused")
	}
	for _, invalid := range []string{
		peer.URL + "/as2/HttpReceiver/extra", peer.URL + "/as2/HttpReceiver?next=/as2/mdn",
		peer.URL + "/as2/httpreceiver", "http://127.0.0.1:8443/as2/HttpReceiver",
	} {
		if ValidAS2ReceiptURL(invalid) {
			t.Fatal("unapproved callback route was admitted", invalid)
		}
	}
	post, err := NewAS2ReceiptPost(destination)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("bounded callback fixture")
	req := AS2ReceiptRequest{From: "freightctl-receiver", To: "stock-sender",
		MessageID: "<11111111-1111-4111-8111-111111111111@freightctl.invalid>",
		Date:      time.Now().UTC().Format(http.TimeFormat), ContentType: "multipart/signed; boundary=fixture",
		SHA256: Digest(body), Size: int64(len(body))}
	if err := post.Post(egresstest.Here(context.Background()), req, body, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != stockPath {
		t.Fatal("receipt did not reach the exact approved stock path", got)
	}
}
