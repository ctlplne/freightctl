package api

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestAttentionAlertRulesHaveUnitTests keeps the promtool unit test of the
// shipped attention alerts (deploy/prometheus/freightctl-attention.rules.test.yml)
// in step with the rules. Every alert needs a case where it fires and one
// where it stays quiet. Each expected annotation must be the rule's own
// wording, with only the alert's value or section kind filled in. Stock
// promtool runs the cases themselves in
// TestStockPrometheusLoadsRulesAndScrapesTheTokenProtectedEndpoint.
func TestAttentionAlertRulesHaveUnitTests(t *testing.T) {
	read := func(name string, into any) {
		t.Helper()
		raw, err := os.ReadFile("../../deploy/prometheus/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, into); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var rules struct {
		Groups []struct {
			Rules []struct {
				Alert       string            `json:"alert"`
				Annotations map[string]string `json:"annotations"`
			} `json:"rules"`
		} `json:"groups"`
	}
	read("freightctl-attention.rules.yml", &rules)
	want := map[string]map[string]*regexp.Regexp{}
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			m := map[string]*regexp.Regexp{}
			for k, v := range r.Annotations {
				pattern := regexp.QuoteMeta(v)
				pattern = strings.ReplaceAll(pattern, regexp.QuoteMeta("{{ $value }}"), `[0-9]+`)
				pattern = strings.ReplaceAll(pattern, regexp.QuoteMeta("{{ $labels.kind }}"), `[a-z_]+`)
				m[k] = regexp.MustCompile("^" + pattern + "$")
			}
			want[r.Alert] = m
		}
	}
	if len(want) == 0 {
		t.Fatal("no attention alerts")
	}
	var unit struct {
		RuleFiles []string `json:"rule_files"`
		Tests     []struct {
			AlertRuleTest []struct {
				AlertName string `json:"alertname"`
				ExpAlerts []struct {
					ExpAnnotations map[string]string `json:"exp_annotations"`
				} `json:"exp_alerts"`
			} `json:"alert_rule_test"`
		} `json:"tests"`
	}
	read("freightctl-attention.rules.test.yml", &unit)
	if len(unit.RuleFiles) != 1 || unit.RuleFiles[0] != "freightctl-attention.rules.yml" {
		t.Fatalf("the unit test must load exactly the shipped attention rules, not %v", unit.RuleFiles)
	}
	fired, quiet := map[string]bool{}, map[string]bool{}
	for _, test := range unit.Tests {
		for _, c := range test.AlertRuleTest {
			annotations, ok := want[c.AlertName]
			if !ok {
				t.Fatalf("unit test names unknown alert %s", c.AlertName)
			}
			if len(c.ExpAlerts) == 0 {
				quiet[c.AlertName] = true
			}
			for _, e := range c.ExpAlerts {
				fired[c.AlertName] = true
				if len(e.ExpAnnotations) != len(annotations) {
					t.Fatalf("%s expects %d annotations, the rule has %d", c.AlertName, len(e.ExpAnnotations), len(annotations))
				}
				for k, pattern := range annotations {
					if !pattern.MatchString(e.ExpAnnotations[k]) {
						t.Fatalf("%s %s annotation drifted from the rule: %q", c.AlertName, k, e.ExpAnnotations[k])
					}
				}
			}
		}
	}
	for alert := range want {
		if !fired[alert] || !quiet[alert] {
			t.Fatalf("%s needs a unit test case where it fires and one where it stays quiet (fires %v, quiet %v)", alert, fired[alert], quiet[alert])
		}
	}
}
