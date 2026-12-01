package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/custody"
)

func TestActivityReportHTTPRefusesPayloadsAndAmbiguousFilters(t *testing.T) {
	h := New(&custody.Service{}, nil)
	url := "https://freightctl.invalid/v1/tenants/11111111-1111-4111-8111-111111111111/partners/22222222-2222-4222-8222-222222222222/audit/activity/report"
	for _, body := range []string{`null`, `{}`, `{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["A"],"payloads":true}`, `{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["A"],"KINDS":["B"]}`, strings.Repeat(" ", 8193)} {
		r := httptest.NewRequest("POST", url, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("0", 64))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatalf("invalid report reached storage: %d", w.Code)
		}
	}
}
