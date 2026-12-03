//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestAttentionHTTPSFiltersSectionsByCallerPermission(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	cookie, csrf := loginBrowser(t, server, scope, admin)
	path := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/attention"
	_, raw := exchangeAPIRequest(t, server, "GET", path+"?horizon_seconds=7200", cookie, nil, nil, 200)
	var a store.Attention
	if json.Unmarshal(raw, &a) != nil || a.Horizon != 7200 || len(a.Sections) != 3 {
		t.Fatalf("attention: %s", raw)
	}
	for _, s := range a.Sections {
		if !s.Visible || s.Items == nil {
			t.Fatalf("administrator section hidden: %s", raw)
		}
	}
	for _, bad := range []string{"60", "7776001", "07200", "1e4", "x"} {
		exchangeAPIRequest(t, server, "GET", path+"?horizon_seconds="+bad, cookie, nil, nil, 400)
	}
	reader, _ := exchangeAPIParticipant(t, server, "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner, cookie, csrf, []string{"read", "list"})
	_, raw = exchangeAPIRequest(t, server, "GET", path, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, nil, 200)
	if json.Unmarshal(raw, &a) != nil || a.Horizon != 86400 || len(a.Sections) != 3 {
		t.Fatalf("reader attention: %s", raw)
	}
	for _, s := range a.Sections {
		if s.Visible || len(s.Items) != 0 {
			t.Fatalf("reader saw %s: %s", s.Kind, raw)
		}
	}
	exchangeAPIRequest(t, server, "GET", path, nil, nil, nil, 401)
}
