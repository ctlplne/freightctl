package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLoadPercentilesAreLatenciesATransferActuallyHad(t *testing.T) {
	s := []float64{5, 1, 4, 2, 3, 9, 8, 7, 6, 10}
	got := summarize(s)
	if got.Count != 10 || got.P50 != 5 || got.P95 != 10 || got.P99 != 10 || got.Max != 10 {
		t.Fatalf("%+v", got)
	}
	if one := summarize([]float64{0.25}); one.P50 != 0.25 || one.P99 != 0.25 {
		t.Fatalf("%+v", one)
	}
}

func TestLoadRefusesUnboundedWorkloads(t *testing.T) {
	for _, args := range [][]string{
		{"--files", "0"}, {"--files", "10001"}, {"--concurrency", "0"}, {"--concurrency", "65"},
		{"--timeout", "31m"}, {"--size-bytes", "16777217"}, {"extra"},
	} {
		base := []string{"--url", "https://127.0.0.1:1", "--tenant", "00000000-0000-4000-8000-000000000001", "--partner", "00000000-0000-4000-8000-000000000002"}
		var out bytes.Buffer
		err := runTransferLoad(append(base, args...), &out)
		if err == nil || out.Len() != 0 || !(errors.Is(err, errLoadInput) || errors.Is(err, errCanaryInput)) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// The textfile carries the report's numbers as gauges, every metric named
// once with its HELP and TYPE, labels from closed words only.
func TestLoadMetricsAreTheReportAsGauges(t *testing.T) {
	r := &loadReport{Result: "failed", Workload: loadWorkload{Files: 10, Size: 1024, Concurrency: 2, Delete: true}, StartedAt: time.Unix(1800000000, 0).UTC(), Wall: 2.5,
		Completed: 6, Refused: 2, Failed: 1, NotStarted: 1, VerifiedBytesPerSecond: 2457.6, FilesPerSecond: 2.4,
		Latency:  map[string]loadLatency{"upload": {Count: 9, P50: 0.1, P95: 0.2, P99: 0.3, Max: 0.4}, "download": {Count: 7, P50: 0.05, P95: 0.06, P99: 0.07, Max: 0.08}},
		Refusals: map[string]int{"capacity_busy": 2},
		Failures: map[string]int{"upload:unauthorized": 1, "download:Bad Code\"\n": 2, "download:other": 1},
		Cleanup:  map[string]int{"deleted": 6}}
	text := loadMetrics(r)
	for _, want := range []string{
		"freightctl_transfer_load_success 0\n",
		"freightctl_transfer_load_last_run_timestamp_seconds 1800000000\n",
		"freightctl_transfer_load_workload_files 10\n",
		`freightctl_transfer_load_files{outcome="completed"} 6` + "\n",
		`freightctl_transfer_load_files{outcome="not_started"} 1` + "\n",
		"freightctl_transfer_load_verified_bytes_per_second 2457.600\n",
		`freightctl_transfer_load_stage_seconds{stage="download",percentile="p50"} 0.050000` + "\n",
		`freightctl_transfer_load_stage_seconds{stage="upload",percentile="max"} 0.400000` + "\n",
		`freightctl_transfer_load_stage_samples{stage="upload"} 9` + "\n",
		`freightctl_transfer_load_refusals{code="capacity_busy"} 2` + "\n",
		// An unexpected code is folded into "other", never written as given.
		`freightctl_transfer_load_failures{stage="download",code="other"} 3` + "\n",
		`freightctl_transfer_load_failures{stage="upload",code="unauthorized"} 1` + "\n",
		`freightctl_transfer_load_cleanup{outcome="deleted"} 6` + "\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "Bad Code") {
		t.Errorf("an unexpected code was written as given:\n%s", text)
	}
	names := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, kind, _ := strings.Cut(name, " ")
			if kind != "gauge" {
				t.Errorf("%s is %s", name, kind)
			}
			names[name]++
			continue
		}
		if strings.HasPrefix(line, "# HELP ") {
			continue
		}
		name, _, _ := strings.Cut(line, "{")
		name, _, _ = strings.Cut(name, " ")
		if names[name] != 1 {
			t.Errorf("sample before or without its TYPE: %q", line)
		}
	}
	if len(names) != 14 {
		t.Errorf("metrics %d, want 14: %v", len(names), names)
	}
}
