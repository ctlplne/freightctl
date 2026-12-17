//go:build integration && graphcontract && (linux || darwin)

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// A OneDrive/SharePoint folder can be a calendar source: freightctl knocks
// for the due-named ready manifest each poll interval. It must tell three
// answers apart: "this application cannot see the folder" (attention, a
// person must fix sharing), "the folder is there but the manifest is not
// yet" (keep waiting) and "the manifest is there" (ready). Only then is the
// batch admitted, read byte for byte and taken into custody; the drive is
// never written.
func TestGraphDriveCalendarWaitsForDueReadyManifestThenCollects(t *testing.T) {
	fx := startGraphFixture(t)
	g := fx.contract
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := string(token.Bytes)
	if _, err := consumer.PathCommand(t.Context(), scope, "graph-calendar-directory", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
		t.Fatal(err)
	}
	engine := &workflow.Service{Custody: consumer}
	registered, err := engine.RegisterConnection(t.Context(), scope, "graph-calendar-register", workflow.ConnectionRequest{Directory: "/Shared-Documents/outbound", GraphDrive: &delivery.GraphCollectionSource{Schema: 1, Destination: fx.destination()}})
	if err != nil {
		t.Fatal(err)
	}
	var connection workflow.ConnectionView
	if json.Unmarshal(registered.Resource, &connection) != nil || connection.GraphDrive == nil {
		t.Fatal("Graph registration invalid")
	}
	source := workflow.CollectionSource{Kind: "msgraph.collect", Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash},
		Manifest: "ledger-{due_utc}.ready.json", Directory: "/inbox", Contract: workflow.ScheduledCollectionContract, MaxFiles: 4, MaxFile: 4 << 20, MaxTotal: 8 << 20}
	drafted, err := engine.Draft(t.Context(), scope, "graph-calendar-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "SharePoint ledger calendar", Steps: []workflow.Step{}, Source: &source}})
	if err != nil {
		t.Fatal("PostgreSQL or Go refused a scheduled Graph collection workflow", err)
	}
	var declared store.Configuration
	if json.Unmarshal(drafted.Resource, &declared) != nil {
		t.Fatal("workflow draft invalid")
	}
	if _, err = engine.Decide(t.Context(), scope, declared.ID, declared.Version, "graph-calendar-approve", "approve", workflow.Decision{Hash: declared.Hash, Revision: declared.Revision}); err != nil {
		t.Fatal(err)
	}
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	authority := tx.AuthorityRevision
	tx.Tx.Rollback(t.Context())

	id, due, hash := activateRemoteCalendar(t, server, prefix, bearer, workflow.Reference{ID: declared.ID, Version: declared.Version, Hash: declared.Hash}, source, authority,
		func() int {
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.requests
		}, fx.credentialRef)

	// 1. The application cannot see the folder: a person must fix sharing.
	arrival := arrivalProbe(t, server, prefix, bearer, id, hash, "graph-calendar-probe-1")
	if arrival.Arrival.State != "attention" || arrival.Arrival.Reason != "ready_manifest_unavailable" {
		t.Fatalf("invisible folder: %s %s", arrival.Arrival.State, arrival.Arrival.Reason)
	}
	// 2. The folder is shared but the producer has not finished: keep waiting.
	g.mu.Lock()
	g.folders = map[string]bool{"Shared-Documents/outbound": true}
	g.mu.Unlock()
	arrival = arrivalProbe(t, server, prefix, bearer, id, hash, "graph-calendar-probe-2")
	if arrival.Arrival.State != "waiting" || arrival.Arrival.Reason != "expected_ready_manifest_not_observed" {
		t.Fatalf("visible folder without the manifest: %s %s", arrival.Arrival.State, arrival.Arrival.Reason)
	}
	// 3. The producer publishes the file, then the due-named ready note.
	data := bytes.Repeat([]byte("ledger line collected on its calendar slot from SharePoint\n"), 15000)
	manifest := exchangeAPIJSON(t, workflow.CollectionManifest{Schema: 1, Batch: secure.NewID(), Files: []workflow.CollectionFile{{Name: "ledger.csv", Size: int64(len(data)), SHA256: secure.Digest(data)}}})
	ready := "Shared-Documents/outbound/" + strings.Replace(source.Manifest, "{due_utc}", due.Format("20060102T150405Z"), 1)
	g.mu.Lock()
	g.items["Shared-Documents/outbound/ledger.csv"] = data
	g.items["Shared-Documents/outbound/ledger-20000101T000000Z.ready.json"] = []byte("another slot's note is never read")
	g.items[ready] = manifest
	g.mu.Unlock()
	arrival = arrivalProbe(t, server, prefix, bearer, id, hash, "graph-calendar-probe-3")
	if arrival.Arrival.State != "ready" || arrival.Arrival.Reason != "verified_ready_manifest_observed" || arrival.Arrival.ManifestHash == nil || arrival.Collection != nil {
		t.Fatalf("published manifest: %s %s", arrival.Arrival.State, arrival.Arrival.Reason)
	}
	view := admitAndCollectArrival(t, server, prefix, bearer, id, arrival, engine, scope)
	stored, stream, err := consumer.DownloadPath(t.Context(), scope, view.Inputs[0].Target)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := io.ReadAll(io.LimitReader(stream, int64(len(data))+1))
	stream.Close()
	if err != nil || !bytes.Equal(actual, data) || stored.SHA256 != secure.Digest(data) {
		t.Fatal("custody differs from the drive's file")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sessions) != 0 || len(g.items) != 3 || !bytes.Equal(g.items[ready], manifest) {
		t.Fatal("a calendar collection wrote to the drive")
	}
	t.Logf("calendar slot %s: attention, waiting, ready, captured %d bytes; %d Graph requests", due.Format(time.RFC3339), len(data), g.requests)
}
