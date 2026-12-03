//go:build integration

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

type readinessBody struct {
	Status            string            `json:"status"`
	Checks            map[string]string `json:"checks"`
	AuditSigning      string            `json:"audit_signing"`
	TransferReadiness string            `json:"transfer_readiness"`
	Meaning           string            `json:"meaning"`
}

func TestReadinessRechecksDatabaseIsolationAndStorageWithoutClaimingTransfers(t *testing.T) {
	service, _, _, _ := browserAPI(t, time.Minute)
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	probe := func(want int) readinessBody {
		t.Helper()
		resp, err := server.Client().Get(server.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var body readinessBody
		if resp.StatusCode != want || json.Unmarshal(raw, &body) != nil {
			t.Fatalf("readiness %d: %s", resp.StatusCode, raw)
		}
		if body.TransferReadiness != "not-qualified" || !strings.Contains(body.Meaning, "real peer") {
			t.Fatalf("readiness implied a completed transfer: %s", raw)
		}
		for _, private := range []string{"password", "postgres://", "freightctl_browser_", "pg_class", "relforcerowsecurity"} {
			if strings.Contains(string(raw), private) {
				t.Fatalf("readiness exposed private detail %q: %s", private, raw)
			}
		}
		return body
	}
	ready := probe(200)
	if ready.Status != "ready" || ready.AuditSigning != "unconfigured" || len(ready.Checks) != 6 {
		t.Fatalf("healthy dependencies not ready: %+v", ready)
	}
	for name, state := range ready.Checks {
		if state != "ready" {
			t.Fatalf("%s not ready: %+v", name, ready)
		}
	}

	// One probe at a time: concurrent probes either answer or say busy.
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := server.Client().Get(server.URL + "/readyz")
			if err == nil {
				codes <- resp.StatusCode
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 && code != 503 {
			t.Fatalf("concurrent readiness returned %d", code)
		}
	}

	ctx := context.Background()
	var database string
	if err := service.DB.Pool.QueryRow(ctx, `SELECT current_database()`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal("fixture DSN parse failed")
	}
	u.Path = "/" + database
	admin, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("fixture admin connection failed")
	}
	defer admin.Close(ctx)
	if _, err = admin.Exec(ctx, `ALTER TABLE activity_report_schedule_results NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	weakened := probe(503)
	if weakened.Status != "not_ready" || weakened.Checks["row_security"] != "not_ready" || weakened.Checks["schema"] != "not_checked" ||
		weakened.Checks["runtime_role"] != "ready" || weakened.Checks["storage"] != "ready" {
		t.Fatalf("weakened row security was not reported exactly: %+v", weakened)
	}
	if _, err = admin.Exec(ctx, `ALTER TABLE activity_report_schedule_results FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	if again := probe(200); again.Status != "ready" {
		t.Fatalf("restored isolation not ready: %+v", again)
	}
	if err = service.Disk.Close(); err != nil {
		t.Fatal(err)
	}
	lost := probe(503)
	if lost.Checks["storage"] != "not_ready" || lost.Checks["database"] != "ready" {
		t.Fatalf("lost storage was not reported: %+v", lost)
	}
}
