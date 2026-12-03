//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestActivityReportScheduleHTTPSManagesOwnedPlanAndReturnsWorkerSignedResult(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	key, public := filepath.Join(t.TempDir(), "audit.key"), filepath.Join(t.TempDir(), "audit.pub")
	if err := secure.GenerateAuditIdentity(key, public); err != nil {
		t.Fatal(err)
	}
	signer := &audit.Service{DB: service.DB, KeyFile: key}
	server := httptest.NewTLSServer(New(service, signer))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	cookie, csrf := loginBrowser(t, server, scope, admin)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/audit/activity"
	write := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf}
	definitionInput := store.ActivityReportDefinitionInput{RequestKey: "schedule-api", Name: "Schedule API", Kinds: []string{"ScheduleAPI"}, WindowSeconds: 3600}
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/definitions", cookie, write, exchangeAPIJSON(t, definitionInput), 200)
	var d store.ActivityReportDefinition
	if json.Unmarshal(raw, &d) != nil || !store.ValidID(d.ID) {
		t.Fatal("definition not saved")
	}
	tx, err := service.DB.Begin(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(context.Background(), `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,'ScheduleAPI',$5,'{"secret":"schedule-api-private"}')`, scope.Tenant, scope.Partner, secure.NewID(), d.Creator, secure.NewID()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	due := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	time.Sleep(time.Until(due) + 50*time.Millisecond)
	plan := store.ActivityReportScheduleInput{RequestKey: "api-hourly", DefinitionID: d.ID, FirstDue: due.Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300}
	exchangeAPIRequest(t, server, "POST", base+"/schedules", cookie, map[string]string{"Origin": server.URL}, exchangeAPIJSON(t, plan), 403)
	exchangeAPIRequest(t, server, "POST", base+"/schedules", cookie, write, []byte(`{"request_key":"api-hourly","definition_id":"`+d.ID+`","first_due":"`+plan.FirstDue+`","every_seconds":3600,"late_grace_seconds":300,"backfill":true}`), 400)
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/schedules", cookie, write, exchangeAPIJSON(t, plan), 200)
	var schedule store.ActivityReportSchedule
	if json.Unmarshal(raw, &schedule) != nil || !store.ValidID(schedule.ID) || schedule.State != "active" || !schedule.NextDue.Equal(due) {
		t.Fatalf("schedule not created: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/schedules", nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}, exchangeAPIJSON(t, plan), 200)
	var replay store.ActivityReportSchedule
	if json.Unmarshal(raw, &replay) != nil || replay.ID != schedule.ID || replay.EventID != schedule.EventID {
		t.Fatal("bearer replay created a second schedule")
	}
	reader, _ := exchangeAPIParticipant(t, server, "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner, cookie, csrf, []string{"read", "list"})
	exchangeAPIRequest(t, server, "GET", base+"/schedules/"+schedule.ID, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, nil, 403)
	result := base + "/schedules/" + schedule.ID + "/result?due=" + url.QueryEscape(due.Format(time.RFC3339))
	exchangeAPIRequest(t, server, "GET", result, cookie, nil, nil, 404)

	// Browsers never sign. The separate worker signs the due window.
	outcomes, err := signer.WorkDueActivityReports(context.Background(), scope, secure.NewID(), 30*time.Second, 10)
	if err != nil || len(outcomes) != 1 || outcomes[0].State != "completed" {
		t.Fatalf("worker: %+v %v", outcomes, err)
	}
	exchangeAPIRequest(t, server, "GET", base+"/schedules/"+schedule.ID+"/result?due="+url.QueryEscape(due.Add(time.Second).Format(time.RFC3339)), cookie, nil, nil, 404)
	exchangeAPIRequest(t, server, "GET", base+"/schedules/"+schedule.ID+"/result?due=yesterday", cookie, nil, nil, 400)
	_, raw = exchangeAPIRequest(t, server, "GET", result, cookie, nil, nil, 200)
	var retrieved struct {
		Selectors  store.ActivityReportRequest `json:"selectors"`
		Envelope   secure.SignedAudit          `json:"envelope"`
		ResultID   string                      `json:"result_id"`
		ScheduleID string                      `json:"schedule_id"`
		Due        time.Time                   `json:"due"`
	}
	var snapshot store.ActivityReportSnapshot
	if json.Unmarshal(raw, &retrieved) != nil || secure.VerifySignedAudit(&retrieved.Envelope, secure.ActivityReportFormat) != nil ||
		json.Unmarshal(retrieved.Envelope.Payload, &snapshot) != nil || snapshot.Report.Total != 1 || snapshot.Report.Until != retrieved.Selectors.Until ||
		retrieved.ResultID != outcomes[0].ResultID || retrieved.ScheduleID != schedule.ID || !retrieved.Due.Equal(due) || bytes.Contains(raw, []byte("schedule-api-private")) {
		t.Fatalf("result retrieval changed signed bytes, selectors or privacy: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/schedules?limit=1", cookie, nil, nil, 200)
	var page store.ActivityReportSchedulePage
	if json.Unmarshal(raw, &page) != nil || len(page.Schedules) != 1 || page.Schedules[0].ID != schedule.ID || !page.Schedules[0].NextDue.Equal(due.Add(time.Hour)) {
		t.Fatalf("listing did not show the advanced due: %s", raw)
	}
	current := page.Schedules[0].Revision
	exchangeAPIRequest(t, server, "POST", base+"/schedules/"+schedule.ID+"/pause", cookie, write, []byte(`{"expected_revision":`+strconv.FormatInt(schedule.Revision, 10)+`}`), 409)
	exchangeAPIRequest(t, server, "POST", base+"/schedules/"+schedule.ID+"/delete", cookie, write, []byte(`{"expected_revision":`+strconv.FormatInt(current, 10)+`}`), 400)
	exchangeAPIRequest(t, server, "POST", base+"/schedules/"+schedule.ID+"/pause", cookie, map[string]string{"Origin": server.URL}, []byte(`{"expected_revision":`+strconv.FormatInt(current, 10)+`}`), 403)
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/schedules/"+schedule.ID+"/pause", cookie, write, []byte(`{"expected_revision":`+strconv.FormatInt(current, 10)+`}`), 200)
	if json.Unmarshal(raw, &schedule) != nil || schedule.State != "paused" {
		t.Fatalf("pause: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/schedules/"+schedule.ID+"/resume", cookie, write, []byte(`{"expected_revision":`+strconv.FormatInt(schedule.Revision, 10)+`}`), 200)
	if json.Unmarshal(raw, &schedule) != nil || schedule.State != "active" {
		t.Fatalf("resume: %s", raw)
	}
}
