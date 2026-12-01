package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

func TestActivityReportCLIRejectsUntrustedSelectorBeforeCredentialAndDatabase(t *testing.T) {
	p := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(p, []byte(`{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["FileAccepted"],"include_payload":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	err := runActivityReport(context.Background(), auditHistoryOptions{Tenant: "11111111-1111-4111-8111-111111111111", Partner: "22222222-2222-4222-8222-222222222222", Input: p}, io.Discard)
	if runtime.GOOS == "windows" {
		if err == nil || err.Error() != "activity report selectors must be a protected bounded regular file" {
			t.Fatal("Windows reference did not fail closed", err)
		}
	} else if !errors.Is(err, store.ErrExchangeInput) {
		t.Fatal("invalid report reached credential/database", err)
	}
}
