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
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// arrivalProbe asks for one probe, waiting out the poll interval: a probe
// before the arrival's next poll time is refused with 409 and records
// nothing, so the same idempotency key is safe to send again.
func arrivalProbe(t *testing.T, server *httptest.Server, prefix, token, id, hash, key string) workflow.ScheduleArrivalView {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for {
		request, err := http.NewRequest("POST", server.URL+prefix+"/workflow-schedule-arrivals/"+id+"/probe", bytes.NewReader(exchangeAPIJSON(t, workflow.CollectionWorkRequest{Hash: hash})))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("Content-Type", "application/json")
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		response.Body.Close()
		if response.StatusCode == 200 {
			break
		}
		if response.StatusCode != 409 || time.Now().After(until) {
			t.Fatalf("arrival probe %s: %d %s", key, response.StatusCode, body)
		}
		time.Sleep(200 * time.Millisecond)
	}
	_, raw := exchangeAPIRequest(t, server, "GET", prefix+"/workflow-schedule-arrivals/"+id, nil, map[string]string{"Authorization": "Bearer " + token}, nil, 200)
	var view workflow.ScheduleArrivalView
	if json.Unmarshal(raw, &view) != nil || view.Arrival == nil {
		t.Fatalf("arrival status: %s", raw)
	}
	return view
}

// activateRemoteCalendar previews, drafts and activates a one-slot UTC
// calendar for an approved remote-source workflow over HTTP, checks the
// preview made no source contact, waits for the slot and ticks it. It
// returns the occurrence, its due time and the arrival binding hash.
func activateRemoteCalendar(t *testing.T, server *httptest.Server, prefix, bearer string, workflowRef workflow.Reference, source workflow.CollectionSource, authority int64, requests func() int, secretRef string) (string, time.Time, string) {
	t.Helper()
	headers := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + bearer}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	_, raw := exchangeAPIRequest(t, server, "GET", prefix+"/workflow-schedule-workflows?limit=100", nil, headers(""), nil, 200)
	var offered workflow.SchedulableWorkflowPage
	found := false
	if json.Unmarshal(raw, &offered) == nil {
		for _, w := range offered.Workflows {
			found = found || (w.ID == workflowRef.ID && w.Source != nil && w.Source.Kind == source.Kind)
		}
	}
	if !found {
		t.Fatalf("schedulable workflows omit the %s calendar source: %s", source.Kind, raw)
	}
	due := time.Now().UTC().Truncate(time.Second).Add(3 * time.Second)
	selection := workflow.ScheduleSelection{Name: "Remote source at the due time", Workflow: workflowRef,
		Source:   workflow.ScheduleSourceSelection{Directory: source.Directory, Pattern: source.Manifest, Kind: source.Kind},
		Calendar: calendar.Selection{Zone: "UTC", Start: due, End: due.Add(time.Minute), Times: []string{due.Format("15:04:05")}, Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, Holidays: []string{}, Gap: "skip", Fold: "both"},
		Missed:   "all", CatchUp: 2, MaxActive: 1, MaxFiles: source.MaxFiles, Deadline: 60, Grace: 1, ExpectedAuthority: authority,
		Arrival: &workflow.ScheduleArrivalSelection{LateAfter: 0, Deadline: 40, Poll: 1}}
	before := requests()
	_, raw = exchangeAPIRequest(t, server, "POST", prefix+"/workflow-schedules/preview", nil, headers(""), exchangeAPIJSON(t, selection), 200)
	var preview workflow.SchedulePreview
	if json.Unmarshal(raw, &preview) != nil || preview.ExternalContact || requests() != before || !preview.ApprovalRequired || preview.Definition.Collection == nil ||
		!reflect.DeepEqual(preview.Definition.Collection.Source, source) || bytes.Contains(raw, []byte(secretRef)) {
		t.Fatalf("calendar preview contacted the source or changed it: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", prefix+"/workflow-schedules/drafts", nil, headers("remote-calendar-schedule"), exchangeAPIJSON(t, workflow.ScheduleDraftRequest{Selection: selection, Hash: preview.Hash}), 200)
	var result workflow.Result
	var resource workflow.ScheduleResource
	if json.Unmarshal(raw, &result) != nil || json.Unmarshal(result.Resource, &resource) != nil || resource.Schedule.Hash != preview.Hash {
		t.Fatalf("schedule draft: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", prefix+"/workflow-schedules/"+resource.Schedule.ID+"/"+strconv.Itoa(resource.Schedule.Version)+"/activate", nil, headers("remote-calendar-activate"),
		exchangeAPIJSON(t, workflow.Decision{Hash: resource.Schedule.Hash, Revision: resource.Schedule.Revision}), 200)
	if json.Unmarshal(raw, &result) != nil || json.Unmarshal(result.Resource, &resource) != nil || resource.Schedule.State != "active" {
		t.Fatalf("schedule activation: %s", raw)
	}
	time.Sleep(time.Until(due) + 300*time.Millisecond)
	_, raw = exchangeAPIRequest(t, server, "POST", prefix+"/workflow-schedules/"+resource.Schedule.ID+"/"+strconv.Itoa(resource.Schedule.Version)+"/tick", nil, headers("remote-calendar-tick"), exchangeAPIJSON(t, workflow.ScheduleTickRequest{Limit: 1}), 200)
	var tick workflow.ScheduleTickResult
	if json.Unmarshal(raw, &result) != nil || json.Unmarshal(result.Resource, &tick) != nil || len(tick.Occurrences) != 1 || tick.ExternalContact {
		t.Fatalf("due tick: %s", raw)
	}
	id := tick.Occurrences[0].ID
	_, raw = exchangeAPIRequest(t, server, "GET", prefix+"/workflow-schedule-arrivals/"+id, nil, headers(""), nil, 200)
	var arrival workflow.ScheduleArrivalView
	if json.Unmarshal(raw, &arrival) != nil || arrival.Arrival == nil || arrival.Arrival.State != "waiting" {
		t.Fatalf("arrival after due: %s", raw)
	}
	return id, due, arrival.Arrival.Hash
}

// admitAndCollectArrival admits a ready arrival, works its collection once
// and returns the captured view.
func admitAndCollectArrival(t *testing.T, server *httptest.Server, prefix, bearer, id string, arrival workflow.ScheduleArrivalView, engine *workflow.Service, scope store.Scope) *workflow.CollectionView {
	t.Helper()
	headers := func(key string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + bearer, "Idempotency-Key": key}
	}
	exchangeAPIRequest(t, server, "POST", prefix+"/workflow-schedule-arrivals/"+id+"/admit", nil, headers("remote-calendar-admit"),
		exchangeAPIJSON(t, workflow.Decision{Hash: arrival.Arrival.Hash, Revision: arrival.Arrival.Revision}), 200)
	_, raw := exchangeAPIRequest(t, server, "GET", prefix+"/workflow-schedule-arrivals/"+id, nil, map[string]string{"Authorization": "Bearer " + bearer}, nil, 200)
	if json.Unmarshal(raw, &arrival) != nil || arrival.Collection == nil || arrival.Collection.Job == nil {
		t.Fatalf("admission did not create the collection: %s", raw)
	}
	job := arrival.Collection.Job
	exchangeAPIRequest(t, server, "POST", prefix+"/workflow-collections/"+job.ID+"/work", nil, headers("remote-calendar-work"), exchangeAPIJSON(t, workflow.CollectionWorkRequest{Hash: job.Hash}), 200)
	view, err := engine.CollectionStatus(t.Context(), scope, job.ID)
	if err != nil || !view.Job.Captured || view.Job.State != "captured" || len(view.Inputs) != 1 || view.Job.Attempts != 1 || view.BusinessAcceptance != "unknown" {
		t.Fatalf("scheduled remote collection did not capture: %+v %v", view, err)
	}
	return view
}

// A WebDAV folder can be a calendar source too. Here the WebDAV server is a
// second freightctl (the producer), which answers a plain 404 for a ready
// note that is not published yet: freightctl keeps waiting, then collects
// the batch once the note appears, without changing the producer. This
// proves freightctl's own scheduling, custody and receipts; the stock
// rclone server remains the independent DAV peer of record.
func TestDAVCalendarWaitsForDueReadyManifestThenCollects(t *testing.T) {
	producer, producerScope, producerToken, producerHTTP := browserAPI(t, 10*time.Minute)
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	producerPrefix := "/v1/tenants/" + producerScope.Tenant + "/partners/" + producerScope.Partner
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := string(token.Bytes)
	producerCookie, producerCSRF := loginBrowser(t, producerHTTP, producerScope, producerToken)
	sourceCredential, _ := exchangeAPIParticipant(t, producerHTTP, producerPrefix, producerCookie, producerCSRF, []string{"read", "list"})
	for _, fixture := range []struct {
		service *custody.Service
		scope   store.Scope
	}{{producer, producerScope}, {consumer, scope}} {
		if _, err := fixture.service.PathCommand(t.Context(), fixture.scope, "dav-calendar-directory", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
			t.Fatal(err)
		}
	}
	private := t.TempDir()
	ca, err := secure.NativeProofCertificatePEM(producerHTTP.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	caRef, tokenRef := filepath.Join(private, "producer-ca.pem"), filepath.Join(private, "producer-token")
	for name, body := range map[string][]byte{caRef: ca, tokenRef: sourceCredential.Bytes} {
		if err = os.WriteFile(name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	engine := &workflow.Service{Custody: consumer}
	registered, err := engine.RegisterConnection(t.Context(), scope, "dav-calendar-register", workflow.ConnectionRequest{Directory: producerPrefix + "/dav/inbox", DAV: &delivery.DAVCollectionSource{Schema: 1,
		Destination: secure.HTTPSReadDestination{Address: strings.TrimPrefix(producerHTTP.URL, "https://"), ServerName: "example.com", CAFile: caRef, CASHA256: secure.Digest(ca), TokenFile: tokenRef, TokenSHA256: secure.Digest(sourceCredential.Bytes)}}})
	if err != nil {
		t.Fatal(err)
	}
	var connection workflow.ConnectionView
	if json.Unmarshal(registered.Resource, &connection) != nil || connection.DAV == nil {
		t.Fatal("DAV registration invalid")
	}
	source := workflow.CollectionSource{Kind: "webdav.collect", Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash},
		Manifest: "orders-{due_utc}.ready.json", Directory: "/inbox", Contract: workflow.ScheduledCollectionContract, MaxFiles: 4, MaxFile: 1 << 20, MaxTotal: 4 << 20}
	drafted, err := engine.Draft(t.Context(), scope, "dav-calendar-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "DAV orders calendar", Steps: []workflow.Step{}, Source: &source}})
	if err != nil {
		t.Fatal("PostgreSQL or Go refused a scheduled DAV collection workflow", err)
	}
	var declared store.Configuration
	if json.Unmarshal(drafted.Resource, &declared) != nil {
		t.Fatal("workflow draft invalid")
	}
	if _, err = engine.Decide(t.Context(), scope, declared.ID, declared.Version, "dav-calendar-approve", "approve", workflow.Decision{Hash: declared.Hash, Revision: declared.Revision}); err != nil {
		t.Fatal(err)
	}
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	authority := tx.AuthorityRevision
	tx.Tx.Rollback(t.Context())
	producerChanges := func() int {
		t.Helper()
		tx, err := producer.DB.Begin(t.Context(), producerScope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(t.Context())
		var n int
		if err = tx.Tx.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE kind<>'FileDownloadAuthorized'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	id, due, hash := activateRemoteCalendar(t, server, prefix, bearer, workflow.Reference{ID: declared.ID, Version: declared.Version, Hash: declared.Hash}, source, authority, producerChanges, tokenRef)

	// The producer has not published the due note yet: a real 404, keep waiting.
	arrival := arrivalProbe(t, server, prefix, bearer, id, hash, "dav-calendar-probe-1")
	if arrival.Arrival.State != "waiting" || arrival.Arrival.Reason != "expected_ready_manifest_not_observed" {
		t.Fatalf("unpublished DAV ready note: %s %s", arrival.Arrival.State, arrival.Arrival.Reason)
	}
	data := bytes.Repeat([]byte("order line collected on its calendar slot over WebDAV\n"), 4000)
	if _, _, err = producer.AcceptAt(t.Context(), producerScope, "dav-calendar-file", int64(len(data)), secure.Digest(data), bytes.NewReader(data), custody.UploadTarget{Path: "/inbox/orders.csv"}); err != nil {
		t.Fatal(err)
	}
	manifest := exchangeAPIJSON(t, workflow.CollectionManifest{Schema: 1, Batch: secure.NewID(), Files: []workflow.CollectionFile{{Name: "orders.csv", Size: int64(len(data)), SHA256: secure.Digest(data)}}})
	name := strings.Replace(source.Manifest, "{due_utc}", due.Format("20060102T150405Z"), 1)
	if _, _, err = producer.AcceptAt(t.Context(), producerScope, "dav-calendar-ready-last", int64(len(manifest)), secure.Digest(manifest), bytes.NewReader(manifest), custody.UploadTarget{Path: "/inbox/" + name}); err != nil {
		t.Fatal(err)
	}
	published := producerChanges()
	arrival = arrivalProbe(t, server, prefix, bearer, id, hash, "dav-calendar-probe-2")
	if arrival.Arrival.State != "ready" || arrival.Arrival.Reason != "verified_ready_manifest_observed" || arrival.Arrival.ManifestHash == nil {
		t.Fatalf("published DAV ready note: %s %s", arrival.Arrival.State, arrival.Arrival.Reason)
	}
	view := admitAndCollectArrival(t, server, prefix, bearer, id, arrival, engine, scope)
	stored, stream, err := consumer.DownloadPath(t.Context(), scope, view.Inputs[0].Target)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := io.ReadAll(io.LimitReader(stream, int64(len(data))+1))
	stream.Close()
	if err != nil || !bytes.Equal(actual, data) || stored.SHA256 != secure.Digest(data) {
		t.Fatal("custody differs from the producer's file")
	}
	if producerChanges() != published {
		t.Fatal("a calendar collection changed the DAV producer")
	}
	t.Logf("DAV calendar slot %s: waiting on a real 404, ready, captured %d bytes", due.Format(time.RFC3339), len(data))
}
