//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestSavedActivityReportHTTPSUsesCurrentOwnedDefinitionAndSignedWindow(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	key, public := filepath.Join(t.TempDir(), "audit.key"), filepath.Join(t.TempDir(), "audit.pub")
	if err := secure.GenerateAuditIdentity(key, public); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB, KeyFile: key}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	cookie, csrf := loginBrowser(t, server, scope, admin)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/audit/activity/definitions"
	input := store.ActivityReportDefinitionInput{RequestKey: "owned-morning", Name: "Owned morning", Kinds: []string{"SavedReportAPI", "SavedReportZero"}, WindowSeconds: 3600}
	exchangeAPIRequest(t, server, "POST", prefix, cookie, map[string]string{"Origin": server.URL}, exchangeAPIJSON(t, input), 403)
	_, raw := exchangeAPIRequest(t, server, "POST", prefix, cookie, map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf}, exchangeAPIJSON(t, input), 200)
	var d store.ActivityReportDefinition
	if json.Unmarshal(raw, &d) != nil || !store.ValidID(d.ID) || d.EventID == "" {
		t.Fatal("saved definition missing durable identity")
	}
	_, again := exchangeAPIRequest(t, server, "POST", prefix, nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}, exchangeAPIJSON(t, input), 200)
	var replay store.ActivityReportDefinition
	if json.Unmarshal(again, &replay) != nil || replay.ID != d.ID || replay.EventID != d.EventID {
		t.Fatal("cookie and bearer changed idempotent report definition")
	}
	_, listed := exchangeAPIRequest(t, server, "GET", prefix+"?limit=1", cookie, nil, nil, 200)
	var page store.ActivityReportDefinitionPage
	if json.Unmarshal(listed, &page) != nil || len(page.Definitions) != 1 || page.Definitions[0].ID != d.ID {
		t.Fatal("owned report definition missing from HTTPS listing")
	}
	_, found := exchangeAPIRequest(t, server, "GET", prefix+"/"+d.ID, cookie, nil, nil, 200)
	var status store.ActivityReportDefinition
	if json.Unmarshal(found, &status) != nil || status.Hash != d.Hash {
		t.Fatal("HTTPS status changed saved selectors")
	}
	reader, _ := exchangeAPIParticipant(t, server, "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner, cookie, csrf, []string{"read", "list"})
	exchangeAPIRequest(t, server, "GET", prefix+"/"+d.ID, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, nil, 403)
	tx, err := service.DB.Begin(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(context.Background(), `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,'SavedReportAPI',$5,'{"secret":"saved-report-private"}')`, scope.Tenant, scope.Partner, secure.NewID(), d.Creator, secure.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	exchangeAPIRequest(t, server, "POST", prefix+"/"+d.ID+"/export", cookie, map[string]string{"Origin": server.URL}, nil, 403)
	exchangeAPIRequest(t, server, "POST", prefix+"/"+d.ID+"/export", cookie, map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf}, []byte(`{"widen":true}`), 400)
	_, exported := exchangeAPIRequest(t, server, "POST", prefix+"/"+d.ID+"/export", cookie, map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf}, nil, 200)
	var exportedResult struct {
		Selectors store.ActivityReportRequest `json:"selectors"`
		Envelope  secure.SignedAudit          `json:"envelope"`
	}
	var snapshot store.ActivityReportSnapshot
	if json.Unmarshal(exported, &exportedResult) != nil || json.Unmarshal(exportedResult.Envelope.Payload, &snapshot) != nil || exportedResult.Envelope.Format != secure.ActivityReportFormat || snapshot.Report.Total != 1 || len(snapshot.Events) != 1 || snapshot.Report.Counts[0].Count != 1 || snapshot.Report.Counts[1].Count != 0 || snapshot.Report.From != exportedResult.Selectors.From || snapshot.Report.Until != exportedResult.Selectors.Until {
		t.Fatal("saved definition did not produce a signed bounded snapshot")
	}
	from, _ := time.Parse(time.RFC3339Nano, snapshot.Report.From)
	until, _ := time.Parse(time.RFC3339Nano, snapshot.Report.Until)
	if until.Sub(from) != time.Hour || until.After(time.Now().Add(time.Second)) {
		t.Fatal("signed report window is not the resolved current hour")
	}
}
