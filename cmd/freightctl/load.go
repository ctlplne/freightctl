package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// transfer-load is a repeatable, bounded workload: N files of S random bytes,
// C at a time, each going through the canary's upload, byte-checked download
// and deletion against the real HTTPS listener. Like a stress test on a
// bridge with a known number of trucks of known weight, it answers three
// separate questions: how much got across per second, how often the server
// said "not now" (admission refusals such as a quota or a busy slot, which are
// the server protecting itself), and how often something actually broke
// (connection loss or bytes that came back different).
type loadReport struct {
	Result     string       `json:"result"` // passed, refused (only admission refusals) or failed
	Workload   loadWorkload `json:"workload"`
	StartedAt  time.Time    `json:"started_at"`
	Wall       float64      `json:"wall_seconds"`
	Completed  int          `json:"completed"`
	Refused    int          `json:"refused"`
	Failed     int          `json:"failed"`
	NotStarted int          `json:"not_started"`
	// Bytes that went up and came back verified, divided by wall time.
	VerifiedBytesPerSecond float64                `json:"verified_bytes_per_second"`
	FilesPerSecond         float64                `json:"files_per_second"`
	Latency                map[string]loadLatency `json:"stage_latency_seconds"`
	Refusals               map[string]int         `json:"refusals_by_code"`
	Failures               map[string]int         `json:"failures_by_stage_and_code"`
	Cleanup                map[string]int         `json:"cleanup"`
}

type loadWorkload struct {
	Files       int   `json:"files"`
	Size        int64 `json:"size_bytes"`
	Concurrency int   `json:"concurrency"`
	Delete      bool  `json:"delete"`
}

type loadLatency struct {
	Count int     `json:"count"`
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	P99   float64 `json:"p99"`
	Max   float64 `json:"max"`
}

var errLoadInput = errors.New("transfer-load needs --files 1 to 10000, --concurrency 1 to 64, --size-bytes 1 to 16777216 and --timeout 1s to 30m")

// Admission refusals are the server deliberately declining work it cannot
// take now; everything else that stops a transfer is a failure.
var admissionRefusals = map[string]bool{
	// The server's request admission is full (api: 503 capacity_busy).
	"capacity_busy": true,
	// Custody reached its configured byte quota (api: 507 storage_quota_reached).
	"storage_quota_reached":         true,
	"tenant_storage_quota_reached":  true,
	"partner_storage_quota_reached": true,
	"http_429":                      true,
}

func runTransferLoad(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("transfer-load", flag.ContinueOnError)
	var o canaryOptions
	var files, concurrency int
	f.StringVar(&o.Base, "url", "", "https origin of the freightctl listener")
	f.StringVar(&o.Tenant, "tenant", "", "tenant UUID of the dedicated load partner")
	f.StringVar(&o.Partner, "partner", "", "partner UUID of the dedicated load partner")
	f.StringVar(&o.Token, "token-file", ".private/load.token", "protected credential reference")
	f.StringVar(&o.CA, "ca-file", "", "PEM CA bundle trusted for the listener, in addition to system roots")
	f.Int64Var(&o.Size, "size-bytes", 65536, "random bytes per file, 1 to 16777216")
	f.IntVar(&files, "files", 100, "files in the workload, 1 to 10000")
	f.IntVar(&concurrency, "concurrency", 4, "transfers in flight at once, 1 to 64")
	f.DurationVar(&o.Timeout, "timeout", 10*time.Minute, "whole-run deadline, 1s to 30m; files not started by then are reported as not_started")
	f.BoolVar(&o.Delete, "delete", true, "delete each file after it is verified")
	f.StringVar(&o.Metrics, "metrics-file", "", "Prometheus textfile to replace atomically with the run's results (for node_exporter's textfile collector); empty writes none")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || files < 1 || files > 10000 || concurrency < 1 || concurrency > 64 || o.Timeout < time.Second || o.Timeout > 30*time.Minute {
		return errLoadInput
	}
	whole := o.Timeout
	o.Timeout = min(whole, 10*time.Minute) // canaryClient's own bound
	client, err := canaryClient(o)
	if err != nil {
		return err
	}
	if t, ok := client.Transport.(*http.Transport); ok {
		t.MaxIdleConns, t.MaxIdleConnsPerHost = concurrency, concurrency
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	defer token.Close()
	if len(token.Bytes) != 64 {
		return errCanaryInput
	}
	ctx, cancel := context.WithTimeout(context.Background(), whole)
	defer cancel()
	report := transferLoad(ctx, client, o, token.Bytes, files, concurrency)
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		return err
	}
	if o.Metrics != "" {
		if err := replaceTextfile(o.Metrics, ".freightctl-load-*.prom", loadMetrics(report)); err != nil {
			return err
		}
	}
	if report.Result == "failed" {
		return errors.New("transfer load had failures")
	}
	return nil
}

// metricCode keeps a label value to the closed words freightctl uses for
// codes and stages; anything else is counted as "other", so a server's
// unexpected answer can never inject text into the exposition.
var metricCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func metricWord(v string) string {
	if metricCode.MatchString(v) {
		return v
	}
	return "other"
}

// loadMetrics renders a run's report as Prometheus text exposition: the
// same numbers as the JSON report, as gauges a dashboard can graph run by
// run. Like a scoreboard by the bridge: trucks across, trucks waved back,
// trucks that broke down, and how long each stage took, kept apart.
func loadMetrics(r *loadReport) string {
	var b strings.Builder
	gauge := func(name, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	success := 0
	if r.Result == "passed" {
		success = 1
	}
	gauge("freightctl_transfer_load_success", "1 when every file of the last load run was uploaded, downloaded and verified.")
	fmt.Fprintf(&b, "freightctl_transfer_load_success %d\n", success)
	gauge("freightctl_transfer_load_last_run_timestamp_seconds", "Start of the last load run.")
	fmt.Fprintf(&b, "freightctl_transfer_load_last_run_timestamp_seconds %d\n", r.StartedAt.Unix())
	gauge("freightctl_transfer_load_wall_seconds", "Wall time of the last load run.")
	fmt.Fprintf(&b, "freightctl_transfer_load_wall_seconds %.6f\n", r.Wall)
	gauge("freightctl_transfer_load_workload_files", "Files in the last run's workload.")
	fmt.Fprintf(&b, "freightctl_transfer_load_workload_files %d\n", r.Workload.Files)
	gauge("freightctl_transfer_load_workload_size_bytes", "Bytes per file in the last run's workload.")
	fmt.Fprintf(&b, "freightctl_transfer_load_workload_size_bytes %d\n", r.Workload.Size)
	gauge("freightctl_transfer_load_workload_concurrency", "Transfers in flight at once in the last run's workload.")
	fmt.Fprintf(&b, "freightctl_transfer_load_workload_concurrency %d\n", r.Workload.Concurrency)
	gauge("freightctl_transfer_load_files", "Files of the last run by outcome; the outcomes add up to the workload.")
	for _, o := range []struct {
		name string
		n    int
	}{{"completed", r.Completed}, {"refused", r.Refused}, {"failed", r.Failed}, {"not_started", r.NotStarted}} {
		fmt.Fprintf(&b, "freightctl_transfer_load_files{outcome=%q} %d\n", o.name, o.n)
	}
	gauge("freightctl_transfer_load_verified_bytes_per_second", "Verified round-trip bytes per second of wall time in the last run.")
	fmt.Fprintf(&b, "freightctl_transfer_load_verified_bytes_per_second %.3f\n", r.VerifiedBytesPerSecond)
	gauge("freightctl_transfer_load_files_per_second", "Verified files per second of wall time in the last run.")
	fmt.Fprintf(&b, "freightctl_transfer_load_files_per_second %.6f\n", r.FilesPerSecond)
	gauge("freightctl_transfer_load_stage_seconds", "Nearest-rank latency of each stage in the last run: p50, p95, p99 and max are each a latency one transfer had.")
	stages := make([]string, 0, len(r.Latency))
	for stage := range r.Latency {
		stages = append(stages, stage)
	}
	sort.Strings(stages)
	for _, stage := range stages {
		l := r.Latency[stage]
		for _, p := range []struct {
			name string
			v    float64
		}{{"p50", l.P50}, {"p95", l.P95}, {"p99", l.P99}, {"max", l.Max}} {
			fmt.Fprintf(&b, "freightctl_transfer_load_stage_seconds{stage=%q,percentile=%q} %.6f\n", metricWord(stage), p.name, p.v)
		}
	}
	gauge("freightctl_transfer_load_stage_samples", "Transfers that finished each stage in the last run.")
	for _, stage := range stages {
		fmt.Fprintf(&b, "freightctl_transfer_load_stage_samples{stage=%q} %d\n", metricWord(stage), r.Latency[stage].Count)
	}
	sortedKeys := func(m map[string]int) []string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	gauge("freightctl_transfer_load_refusals", "Admission refusals in the last run, by refusal code (the server protecting itself; retry later).")
	refusals := map[string]int{}
	for code, n := range r.Refusals {
		refusals[metricWord(code)] += n
	}
	for _, code := range sortedKeys(refusals) {
		fmt.Fprintf(&b, "freightctl_transfer_load_refusals{code=%q} %d\n", code, refusals[code])
	}
	gauge("freightctl_transfer_load_failures", "Failures in the last run, by stage and code (a transfer that did not work and needs a person).")
	failures := map[string]int{}
	for key, n := range r.Failures {
		stage, code, _ := strings.Cut(key, ":")
		failures[metricWord(stage)+":"+metricWord(code)] += n
	}
	for _, key := range sortedKeys(failures) {
		stage, code, _ := strings.Cut(key, ":")
		fmt.Fprintf(&b, "freightctl_transfer_load_failures{stage=%q,code=%q} %d\n", stage, code, failures[key])
	}
	gauge("freightctl_transfer_load_cleanup", "Files of the last run by cleanup outcome: deleted, kept, deferred (retention or legal hold) or failed.")
	cleanup := map[string]int{}
	for k, n := range r.Cleanup {
		cleanup[metricWord(k)] += n
	}
	for _, k := range sortedKeys(cleanup) {
		fmt.Fprintf(&b, "freightctl_transfer_load_cleanup{outcome=%q} %d\n", k, cleanup[k])
	}
	return b.String()
}

func transferLoad(ctx context.Context, client *http.Client, o canaryOptions, token []byte, files, concurrency int) *loadReport {
	r := &loadReport{Workload: loadWorkload{Files: files, Size: o.Size, Concurrency: concurrency, Delete: o.Delete}, StartedAt: time.Now().UTC(),
		Latency: map[string]loadLatency{}, Refusals: map[string]int{}, Failures: map[string]int{}, Cleanup: map[string]int{}}
	var mu sync.Mutex
	samples := map[string][]float64{}
	jobs := make(chan struct{})
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				one := transferCanary(ctx, client, o, token)
				mu.Lock()
				for stage, s := range one.Seconds {
					if one.FailedStage != stage {
						samples[stage] = append(samples[stage], s)
					}
				}
				switch {
				case one.Result == "passed":
					r.Completed++
					r.Cleanup[one.Cleanup]++
				case admissionRefusals[one.Refusal]:
					r.Refused++
					r.Refusals[one.Refusal]++
				default:
					r.Failed++
					r.Failures[one.FailedStage+":"+one.Refusal]++
				}
				mu.Unlock()
			}
		}()
	}
	began := time.Now()
	sent := 0
feed:
	for ; sent < files; sent++ {
		select {
		case jobs <- struct{}{}:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	r.Wall = time.Since(began).Seconds()
	r.NotStarted = files - sent
	for stage, s := range samples {
		r.Latency[stage] = summarize(s)
	}
	if r.Wall > 0 {
		r.VerifiedBytesPerSecond = float64(r.Completed) * float64(o.Size) / r.Wall
		r.FilesPerSecond = float64(r.Completed) / r.Wall
	}
	switch {
	case r.Failed > 0 || r.NotStarted > 0:
		r.Result = "failed"
	case r.Refused > 0:
		r.Result = "refused"
	default:
		r.Result = "passed"
	}
	return r
}

// summarize uses the nearest-rank percentile, so every reported value is a
// latency that one transfer actually had.
func summarize(s []float64) loadLatency {
	sort.Float64s(s)
	rank := func(p float64) float64 {
		i := int(math.Ceil(p*float64(len(s)))) - 1
		return s[max(0, min(i, len(s)-1))]
	}
	return loadLatency{Count: len(s), P50: rank(0.50), P95: rank(0.95), P99: rank(0.99), Max: s[len(s)-1]}
}
