package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The shipped alert rules may only name metrics the canary really writes,
// and the promtool unit-test file must expect each rule's exact annotations,
// so a rule edit cannot silently drift from what CI proves.
func TestCanaryRulesNameOnlyWrittenMetrics(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "canary.prom")
	if err := writeCanaryMetrics(path, &canaryResult{Result: "passed", Cleanup: "deleted", StartedAt: time.Unix(1000, 0), Seconds: map[string]float64{"upload": 1, "download": 1, "delete": 1}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	written := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^# TYPE (\S+) gauge$`).FindAllStringSubmatch(string(raw), -1) {
		written[m[1]] = true
	}
	var rules struct {
		Groups []struct {
			Name  string
			Rules []struct {
				Alert, Expr, For string
				Labels           map[string]string
				Annotations      map[string]string
			}
		}
	}
	rulesRaw, err := os.ReadFile("../../deploy/prometheus/freightctl-canary.rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(rulesRaw))
	d.DisallowUnknownFields()
	if err = d.Decode(&rules); err != nil || len(rules.Groups) != 1 || len(rules.Groups[0].Rules) != 5 {
		t.Fatalf("canary rules: %v", err)
	}
	byName := map[string]map[string]string{}
	for _, r := range rules.Groups[0].Rules {
		if len(r.Labels) != 1 || r.Labels["severity"] == "" || r.Annotations["summary"] == "" || r.Annotations["description"] == "" || len(r.Annotations) != 2 {
			t.Fatalf("malformed rule %+v", r)
		}
		for _, name := range regexp.MustCompile(`\bfreightctl_[a-z_]+`).FindAllString(r.Expr, -1) {
			if !written[name] {
				t.Fatalf("%s names %s, which the canary never writes", r.Alert, name)
			}
		}
		byName[r.Alert] = r.Annotations
	}
	var unit struct {
		Tests []struct {
			AlertRuleTest []struct {
				AlertName string `json:"alertname"`
				ExpAlerts []struct {
					ExpAnnotations map[string]string `json:"exp_annotations"`
				} `json:"exp_alerts"`
			} `json:"alert_rule_test"`
		} `json:"tests"`
	}
	unitRaw, err := os.ReadFile("../../deploy/prometheus/freightctl-canary.rules.test.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(unitRaw, &unit); err != nil {
		t.Fatal(err)
	}
	fired := map[string]bool{}
	for _, test := range unit.Tests {
		for _, c := range test.AlertRuleTest {
			want, ok := byName[c.AlertName]
			if !ok {
				t.Fatalf("unit test names unknown alert %s", c.AlertName)
			}
			for _, e := range c.ExpAlerts {
				fired[c.AlertName] = true
				for k, v := range want {
					if e.ExpAnnotations[k] != strings.ReplaceAll(v, "{{ $labels.instance }}", "files-1:9100") {
						t.Fatalf("%s %s annotation drifted from the rule", c.AlertName, k)
					}
				}
			}
		}
	}
	if len(fired) != len(byName) {
		t.Fatalf("every rule needs a firing unit test; fired %v", fired)
	}
}

// A failed run keeps the last real success time, so staleness alerts count
// from the last transfer that actually worked; the file is replaced whole.
func TestCanaryMetricsKeepLastSuccessAcrossFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "canary.prom")
	read := func() string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if err := writeCanaryMetrics(path, &canaryResult{Result: "failed", FailedStage: "upload", Cleanup: "not_attempted", StartedAt: time.Unix(500, 0), Seconds: map[string]float64{"upload": 0.5}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(), "freightctl_transfer_canary_last_success_timestamp_seconds 0\n") || !strings.Contains(read(), "freightctl_transfer_canary_success 0\n") {
		t.Fatalf("never-passed canary: %s", read())
	}
	if err := writeCanaryMetrics(path, &canaryResult{Result: "passed", Cleanup: "deferred", StartedAt: time.Unix(1000, 0), Seconds: map[string]float64{}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(), "freightctl_transfer_canary_last_success_timestamp_seconds 1000\n") || !strings.Contains(read(), "freightctl_transfer_canary_cleanup_ok 0\n") {
		t.Fatalf("passing canary: %s", read())
	}
	if err := writeCanaryMetrics(path, &canaryResult{Result: "failed", FailedStage: "download", Cleanup: "not_attempted", StartedAt: time.Unix(2000, 0), Seconds: map[string]float64{"upload": 0.1, "download": 0.2}}); err != nil {
		t.Fatal(err)
	}
	got := read()
	if !strings.Contains(got, "freightctl_transfer_canary_last_success_timestamp_seconds 1000\n") || !strings.Contains(got, "freightctl_transfer_canary_last_run_timestamp_seconds 2000\n") ||
		!strings.Contains(got, `freightctl_transfer_canary_stage_seconds{stage="download"} 0.200000`) || strings.Contains(got, `stage="delete"`) {
		t.Fatalf("failed after success: %s", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v %v", entries, err)
	}
}
