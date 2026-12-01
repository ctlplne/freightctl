//go:build integration

package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestActivityReportHTTPSCookieBearerAndAuditPermission(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	cookie, csrf := loginBrowser(t, server, scope, admin)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	reader, _ := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "list"})
	identity, err := service.DB.Identity(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := service.DB.Begin(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(context.Background(), `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,'ActivityReportAPI',$5,'{"secret":"report-private-sentinel"}',$6)`, scope.Tenant, scope.Partner, secure.NewID(), identity.Actor, secure.NewID(), at)
	if err != nil {
		tx.Tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	input := store.ActivityReportRequest{From: at.Format(time.RFC3339Nano), Until: at.Add(time.Microsecond).Format(time.RFC3339Nano), Kinds: []string{"ActivityReportAPI"}}
	path := prefix + "/audit/activity/report"
	exchangeAPIRequest(t, server, "POST", path, cookie, map[string]string{"Origin": server.URL}, exchangeAPIJSON(t, input), 403)
	_, raw := exchangeAPIRequest(t, server, "POST", path, cookie, map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf}, exchangeAPIJSON(t, input), 200)
	var report store.ActivityReportResult
	if json.Unmarshal(raw, &report) != nil || report.Total != 1 || report.Reader != identity.Actor || report.Payloads != "omitted" {
		t.Fatal("cookie report changed scope or count")
	}
	for _, value := range []string{string(admin.Bytes), string(reader.Bytes), "report-private-sentinel", `"payload":`} {
		if strings.Contains(string(raw), value) {
			t.Fatal("report exposed protected data")
		}
	}
	_, bearer := exchangeAPIRequest(t, server, "POST", path, nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}, exchangeAPIJSON(t, input), 200)
	var second store.ActivityReportResult
	if json.Unmarshal(bearer, &second) != nil || second.Total != 1 || second.Counts[0] != report.Counts[0] {
		t.Fatal("bearer report changed count")
	}
	exchangeAPIRequest(t, server, "POST", path, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, exchangeAPIJSON(t, input), 403)
}
