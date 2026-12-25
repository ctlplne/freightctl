//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/otlp"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

// TestOutboundCollectionReadContinuesTheTraceIntoTheReceiver reads a WebDAV
// collection from a second real freightctl server over HTTPS and PostgreSQL.
// The receiver's own exported request span must name the reader's outbound
// span as its parent, under the same trace as the work request that caused
// the read: one search for the trace ID finds both sides.
func TestOutboundCollectionReadContinuesTheTraceIntoTheReceiver(t *testing.T) {
	producer, scope, admin, _ := browserAPI(t, time.Minute)
	var mu sync.Mutex
	var bodies [][]byte
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		bodies = append(bodies, raw)
		mu.Unlock()
	}))
	defer collector.Close()
	exporter, err := otlp.New(collector.URL+"/v1/traces", "freightctl-producer", collector.Client())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(NewWithOptions(producer, &audit.Service{DB: producer.DB}, Options{BrowserSessionLifetime: time.Minute, Spans: exporter}))
	defer server.Close()
	if _, err = producer.PathCommand(t.Context(), scope, "trace-inbox", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"batch":"` + secure.NewID() + `","files":[]}`)
	if _, _, err = producer.AcceptAt(t.Context(), scope, "trace-ready", int64(len(manifest)), secure.Digest(manifest), bytes.NewReader(manifest), custody.UploadTarget{Path: "/inbox/batch.ready.json"}); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	ca, err := secure.NativeProofCertificatePEM(server.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	caRef, tokenRef := filepath.Join(private, "ca.pem"), filepath.Join(private, "token")
	for name, body := range map[string][]byte{caRef: ca, tokenRef: admin.Bytes} {
		if err = os.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source := &delivery.DAVCollectionSource{Schema: 1, Destination: secure.HTTPSReadDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "example.com",
		CAFile: caRef, CASHA256: secure.Digest(ca), TokenFile: tokenRef, TokenSHA256: secure.Digest(admin.Bytes)}}

	// The reading side as an HTTPS work route sees it: a request span and a recorder.
	work := tracecontext.Start("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	var recorded []tracecontext.Finished
	ctx := tracecontext.WithRecorder(tracecontext.With(t.Context(), work), func(f tracecontext.Finished) { recorded = append(recorded, f) })
	check := func() error { return nil }
	peer, err := delivery.OpenDAVCollectionPeer(ctx, source, "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/dav/inbox", check)
	if err != nil {
		t.Fatal(err)
	}
	got, err := peer.ReadManifest(egresstest.Here(t.Context()), "batch.ready.json", check)
	if err != nil || !bytes.Equal(got, manifest) {
		t.Fatalf("manifest over DAV: %v", err)
	}
	peer.Close()
	if len(recorded) != 1 || recorded[0].TraceID != work.TraceID || recorded[0].ParentID != work.SpanID || recorded[0].Name != tracecontext.CollectionRead || recorded[0].Failed {
		t.Fatalf("reader's outbound span: %+v", recorded)
	}
	outbound := recorded[0].Span

	exporter.Close()
	mu.Lock()
	defer mu.Unlock()
	var serverSpans []map[string]any
	for _, body := range bodies {
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct{ Spans []map[string]any }
			}
		}
		if json.Unmarshal(body, &req) != nil {
			t.Fatalf("collector got non-OTLP JSON: %s", body)
		}
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				serverSpans = append(serverSpans, ss.Spans...)
			}
		}
	}
	if len(serverSpans) != 1 {
		t.Fatalf("want the receiver's one DAV request span, got %d: %v", len(serverSpans), serverSpans)
	}
	s := serverSpans[0]
	if s["traceId"] != work.TraceID || s["parentSpanId"] != outbound.SpanID || s["spanId"] == outbound.SpanID || s["kind"] != float64(otlp.KindServer) ||
		!strings.HasPrefix(s["name"].(string), "GET /v1/tenants/{tenant}/partners/{partner}/dav/") {
		t.Fatalf("receiver span is not the reader's child: %v (reader %+v)", s, outbound)
	}
	for _, body := range bodies {
		if bytes.Contains(body, []byte(scope.Tenant)) || bytes.Contains(body, []byte(scope.Partner)) || bytes.Contains(body, admin.Bytes) {
			t.Fatal("exported span carries tenant, partner or credential")
		}
	}
}
