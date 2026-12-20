//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// The load command against the real HTTPS API, PostgreSQL and custody: a
// clean run moves and verifies every file; a byte quota turns the overflow
// into counted admission refusals rather than failures; a wrong credential
// is a failure, never a refusal.
func TestTransferLoadMeasuresThroughputRefusalsAndFailuresSeparately(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	type target struct{ url, ca, token, tenant, partner string }
	serve := func(name string, maxStored int64) target {
		t.Helper()
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		token := filepath.Join(dir, name+".token")
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
			t.Fatal(err)
		}
		disk, err := custody.Open(filepath.Join(dir, name+"-custody"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { disk.Close() })
		server := httptest.NewTLSServer(api.New(&custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: maxStored}, &audit.Service{DB: db}))
		t.Cleanup(server.Close)
		ca := filepath.Join(dir, name+"-ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		return target{server.URL, ca, token, scope.Tenant, scope.Partner}
	}
	load := func(tg target, extra ...string) (*loadReport, error) {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{"--url", tg.url, "--tenant", tg.tenant, "--partner", tg.partner, "--token-file", tg.token, "--ca-file", tg.ca, "--timeout", "2m"}, extra...)
		err := runTransferLoad(args, &out)
		var r loadReport
		d := json.NewDecoder(&out)
		d.DisallowUnknownFields()
		if derr := d.Decode(&r); derr != nil {
			t.Fatalf("report is not JSON: %v", derr)
		}
		t.Logf("report: %s", bytes.TrimSpace(mustJSON(r)))
		return &r, err
	}

	// 1. Clean: 24 files of 256 KiB, four at a time, all verified and deleted.
	open := serve("open", 64<<20)
	r, err := load(open, "--files", "24", "--size-bytes", "262144", "--concurrency", "4")
	if err != nil || r.Result != "passed" || r.Completed != 24 || r.Refused+r.Failed+r.NotStarted != 0 || r.Cleanup["deleted"] != 24 {
		t.Fatalf("clean run: %+v %v", r, err)
	}
	for _, stage := range []string{"upload", "download", "delete"} {
		l := r.Latency[stage]
		if l.Count != 24 || !(0 < l.P50 && l.P50 <= l.P95 && l.P95 <= l.P99 && l.P99 <= l.Max) {
			t.Fatalf("%s latency: %+v", stage, l)
		}
	}
	if r.VerifiedBytesPerSecond <= 0 || r.FilesPerSecond <= 0 || r.Workload != (loadWorkload{Files: 24, Size: 262144, Concurrency: 4, Delete: true}) {
		t.Fatalf("throughput or workload: %+v", r)
	}

	// 2. A 2 MiB custody quota with files kept: exactly eight 256 KiB files
	// fit, and the other eight are refused by admission, not failed. The
	// run's textfile carries the same numbers for a dashboard.
	textfiles := filepath.Join(dir, "textfiles")
	if err := os.Mkdir(textfiles, 0o755); err != nil {
		t.Fatal(err)
	}
	metrics := func(name string, want ...string) {
		t.Helper()
		path := filepath.Join(textfiles, name)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("textfile mode: %v %v", info, err)
		}
		for _, w := range want {
			if !strings.Contains(string(b), w+"\n") {
				t.Fatalf("%s lacks %q:\n%s", name, w, b)
			}
		}
		// Stock promtool, when given, lints the exposition as Prometheus would.
		if promtool := os.Getenv("FREIGHTCTL_PROMTOOL"); promtool != "" {
			check := exec.Command(promtool, "check", "metrics")
			check.Stdin = bytes.NewReader(b)
			if out, err := check.CombinedOutput(); err != nil || len(bytes.TrimSpace(out)) != 0 {
				t.Fatalf("promtool check metrics %s: %v\n%s", name, err, out)
			}
			t.Logf("stock promtool check metrics: %s has no problems", name)
		}
	}
	full := serve("full", 2<<20)
	r, err = load(full, "--files", "16", "--size-bytes", "262144", "--concurrency", "1", "--delete=false", "--metrics-file", filepath.Join(textfiles, "quota.prom"))
	if err != nil || r.Result != "refused" || r.Completed != 8 || r.Refused != 8 || r.Refusals["storage_quota_reached"] != 8 || r.Failed != 0 || r.Cleanup["kept"] != 8 {
		t.Fatalf("quota run: %+v %v", r, err)
	}
	metrics("quota.prom", "freightctl_transfer_load_success 0", `freightctl_transfer_load_files{outcome="completed"} 8`, `freightctl_transfer_load_files{outcome="refused"} 8`,
		`freightctl_transfer_load_refusals{code="storage_quota_reached"} 8`, `freightctl_transfer_load_cleanup{outcome="kept"} 8`, "freightctl_transfer_load_workload_files 16")

	// 3. Oversubscribed: 32 transfers at once against the API's 8 admission
	// slots. Every transfer either completes verified or is refused with
	// capacity_busy; overload never shows up as a failure or wrong bytes.
	r, err = load(open, "--files", "96", "--size-bytes", "65536", "--concurrency", "32")
	if r.Failed != 0 || r.NotStarted != 0 || r.Completed+r.Refused != 96 || r.Refused != r.Refusals["capacity_busy"] || r.Completed == 0 || (r.Result != "passed" && r.Result != "refused") || err != nil {
		t.Fatalf("oversubscribed run: %+v %v", r, err)
	}

	// 4. A credential the server does not know is a failure with its stage
	// and code, and the command exits non-zero.
	wrong := full
	wrong.token = filepath.Join(dir, "unknown.token")
	if err := secure.WriteToken(wrong.token); err != nil {
		t.Fatal(err)
	}
	r, err = load(wrong, "--files", "3", "--size-bytes", "1024", "--concurrency", "2", "--metrics-file", filepath.Join(textfiles, "failure.prom"))
	if err == nil || r.Result != "failed" || r.Failed != 3 || r.Failures["upload:unauthorized"] != 3 || r.Completed+r.Refused != 0 {
		t.Fatalf("failure run: %+v %v", r, err)
	}
	// A failed run still writes its textfile, so the dashboard shows it.
	metrics("failure.prom", "freightctl_transfer_load_success 0", `freightctl_transfer_load_files{outcome="failed"} 3`, `freightctl_transfer_load_failures{stage="upload",code="unauthorized"} 3`)
	if left, _ := filepath.Glob(filepath.Join(textfiles, ".freightctl-load-*")); len(left) != 0 {
		t.Fatalf("temporary textfiles left behind: %v", left)
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
